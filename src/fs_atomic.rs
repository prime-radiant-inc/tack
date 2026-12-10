use std::collections::HashSet;
use std::fs::{File, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use tempfile::NamedTempFile;

use crate::paths::{resolve_symlink_target, validate_identifier};
use crate::{Result, TackError};

/// Advisory exclusive `flock` guard released automatically when dropped.
#[derive(Debug)]
pub struct TackLock {
    file: File,
}

impl TackLock {
    /// Block until an exclusive `flock` is acquired on `lock_path`.
    pub fn acquire_exclusive(lock_path: &Path) -> Result<Self> {
        Self::flock_with_flags(lock_path, libc::LOCK_EX)
    }

    /// Try to acquire an exclusive `flock` on `lock_path` without blocking.
    pub fn try_acquire_exclusive(lock_path: &Path) -> Result<Self> {
        Self::flock_with_flags(lock_path, libc::LOCK_EX | libc::LOCK_NB)
    }

    fn flock_with_flags(lock_path: &Path, flags: libc::c_int) -> Result<Self> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)
            .map_err(|source| TackError::IoAt {
                path: lock_path.to_path_buf(),
                source,
            })?;

        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, flags) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Err(TackError::LockUnavailable {
                    path: lock_path.to_path_buf(),
                    source: err,
                });
            }
            return Err(TackError::IoAt {
                path: lock_path.to_path_buf(),
                source: err,
            });
        }
    }
}

impl Drop for TackLock {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
    }
}

/// Per-mutation backup session storing pre-edit snapshots before atomic writes.
#[derive(Debug)]
pub struct BackupSession {
    session_dir: PathBuf,
    backed_up: HashSet<PathBuf>,
}

impl BackupSession {
    /// Create a backup session rooted at `<backups_root>/<timestamp>`.
    pub fn new(backups_root: &Path, timestamp: &str) -> Result<Self> {
        validate_identifier(timestamp, "backup timestamp")?;
        std::fs::create_dir_all(backups_root).map_err(|source| TackError::IoAt {
            path: backups_root.to_path_buf(),
            source,
        })?;
        Ok(Self {
            session_dir: backups_root.join(timestamp),
            backed_up: HashSet::new(),
        })
    }

    /// Return the backup directory path for this session.
    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    /// Snapshot an existing target referent (once per session) and atomically write `bytes`.
    pub fn atomic_write(
        &mut self,
        path: &Path,
        bytes: &[u8],
        default_mode: u32,
    ) -> Result<PathBuf> {
        atomic_write_inner(path, bytes, default_mode, Some(self))
    }

    fn snapshot_existing(&mut self, real_path: &Path, mode: u32) -> Result<()> {
        let canon = std::fs::canonicalize(real_path).unwrap_or_else(|_| real_path.to_path_buf());
        if !self.backed_up.insert(canon.clone()) {
            return Ok(());
        }

        let rel: PathBuf = canon
            .components()
            .filter_map(|c| match c {
                Component::Normal(seg) => Some(seg),
                _ => None,
            })
            .collect();
        let dest = self.session_dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let original_bytes = std::fs::read(real_path).map_err(|source| TackError::IoAt {
            path: real_path.to_path_buf(),
            source,
        })?;
        std::fs::write(&dest, &original_bytes).map_err(|source| TackError::IoAt {
            path: dest.clone(),
            source,
        })?;
        std::fs::set_permissions(&dest, Permissions::from_mode(mode))
            .map_err(|source| TackError::IoAt { path: dest, source })?;

        Ok(())
    }
}

/// Atomically write `bytes` through symlinks while preserving POSIX mode, without creating a backup.
pub fn atomic_write_no_backup(path: &Path, bytes: &[u8], default_mode: u32) -> Result<PathBuf> {
    atomic_write_inner(path, bytes, default_mode, None)
}

fn atomic_write_inner(
    path: &Path,
    bytes: &[u8],
    default_mode: u32,
    backup: Option<&mut BackupSession>,
) -> Result<PathBuf> {
    let real_path = resolve_symlink_target(path)?;
    let parent = match real_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let target_mode = match std::fs::symlink_metadata(&real_path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(TackError::InvalidPath {
                    path: real_path,
                    reason: "cannot atomically overwrite a directory with a file".to_string(),
                });
            }
            let existing_mode = meta.permissions().mode() & 0o7777;
            if let Some(session) = backup {
                session.snapshot_existing(&real_path, existing_mode)?;
            }
            existing_mode
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => default_mode & 0o7777,
        Err(err) => {
            return Err(TackError::IoAt {
                path: real_path,
                source: err,
            });
        }
    };

    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| TackError::IoAt {
        path: real_path.clone(),
        source,
    })?;
    tmp.as_file_mut()
        .write_all(bytes)
        .map_err(|source| TackError::IoAt {
            path: real_path.clone(),
            source,
        })?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(target_mode))
        .map_err(|source| TackError::IoAt {
            path: real_path.clone(),
            source,
        })?;
    tmp.as_file().sync_all().map_err(|source| TackError::IoAt {
        path: real_path.clone(),
        source,
    })?;
    tmp.persist(&real_path).map_err(|err| TackError::IoAt {
        path: real_path.clone(),
        source: err.error,
    })?;

    Ok(real_path)
}

/// Captured subprocess status and output returned by `CommandRunner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Subprocess invocation specification executed in a neutral working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, PathBuf)>,
    pub stdin: Option<Vec<u8>>,
}

/// Abstraction over external CLI execution so adapters remain testable without shelling out.
pub trait CommandRunner {
    fn run(&self, spec: &CommandSpec, neutral_cwd: &Path) -> Result<CommandOutput>;
}

/// Production subprocess runner that isolates `current_dir` to an empty neutral directory.
#[derive(Debug, Clone, Copy)]
pub struct NeutralCommandRunner {
    non_interactive: bool,
}

impl NeutralCommandRunner {
    /// Construct a `NeutralCommandRunner`, setting `GIT_SSH_COMMAND` batch mode when `non_interactive` is true.
    pub fn new(non_interactive: bool) -> Self {
        Self { non_interactive }
    }

    pub fn is_non_interactive(&self) -> bool {
        self.non_interactive
    }
}

impl CommandRunner for NeutralCommandRunner {
    fn run(&self, spec: &CommandSpec, neutral_cwd: &Path) -> Result<CommandOutput> {
        std::fs::create_dir_all(neutral_cwd).map_err(|source| TackError::IoAt {
            path: neutral_cwd.to_path_buf(),
            source,
        })?;

        let mut cmd = std::process::Command::new(&spec.program);
        cmd.args(&spec.args);
        cmd.current_dir(neutral_cwd);
        for (key, value) in &spec.env {
            cmd.env(key, value);
        }
        if self.non_interactive {
            cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let output = if let Some(stdin_bytes) = &spec.stdin {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().map_err(|err| TackError::CommandFailed {
                program: spec.program.clone(),
                message: err.to_string(),
            })?;
            if let Some(mut stdin_pipe) = child.stdin.take()
                && let Err(err) = stdin_pipe.write_all(stdin_bytes)
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(TackError::CommandFailed {
                    program: spec.program.clone(),
                    message: format!("failed writing stdin: {err}"),
                });
            }
            child
                .wait_with_output()
                .map_err(|err| TackError::CommandFailed {
                    program: spec.program.clone(),
                    message: err.to_string(),
                })?
        } else {
            cmd.stdin(Stdio::null());
            cmd.output().map_err(|err| TackError::CommandFailed {
                program: spec.program.clone(),
                message: err.to_string(),
            })?
        };

        Ok(CommandOutput {
            success: output.status.success(),
            status_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
