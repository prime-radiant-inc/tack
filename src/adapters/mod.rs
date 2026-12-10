pub mod agy;
pub mod claude;
pub mod codex;
pub mod evener;
pub mod kimi;
pub mod qwen;

use std::collections::HashSet;
use std::fs::{File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tempfile::TempDir;

use crate::config::{PluginSpec, TargetKind};
use crate::detect::{DetectedPlugin, compute_tree_digest};
use crate::fs_atomic::{BackupSession, CommandRunner};
use crate::paths::{SourceProtection, TackPaths};
use crate::state::{PluginRecord, TackState};
use crate::{Result, TackError};

/// Origin metadata inferred from an existing target harness installation during `scan()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedOrigin {
    LocalPath(PathBuf),
    OfficialCatalog {
        marketplace: String,
        selector: String,
    },
    GitUrl {
        url: String,
        rev: Option<String>,
        subpath: Option<String>,
        marketplace: Option<String>,
    },
    HarnessLocal {
        reason: String,
    },
}

/// User-scope plugin installation discovered by a [`TargetAdapter::scan`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedPlugin {
    pub native_id: String,
    pub selector: String,
    pub enabled: bool,
    pub origin: ObservedOrigin,
    pub dir_basename: Option<String>,
}

/// Verified per-`(plugin, target)` status reported by [`TargetAdapter::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetStatus {
    Uninitialized,
    Live(PathBuf),
    StagedCurrent,
    Catalog(String),
    CacheStale,
    HookApprovalNeeded,
    SnapshotDrift(String),
    Disabled,
    Missing,
    Unsupported,
}

/// Shared execution context passed to mutating [`TargetAdapter`] operations.
pub struct AdapterContext<'a> {
    pub paths: &'a TackPaths,
    pub guard: &'a SourceProtection,
    pub backups: &'a mut BackupSession,
    pub runner: &'a dyn CommandRunner,
    pub state: &'a mut TackState,
    pub non_interactive: bool,
}

/// Per-harness adapter implementing user-scope inspection, wiring, enable toggling, and unwiring.
pub trait TargetAdapter {
    fn kind(&self) -> TargetKind;

    fn is_initialized(&self, home: &Path) -> bool;

    fn scan(&self, target_id: &str, home: &Path, state: &TackState) -> Result<Vec<ScannedPlugin>>;

    fn status(
        &self,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        spec: &PluginSpec,
        detected: Option<&DetectedPlugin>,
        state: &TackState,
    ) -> Result<TargetStatus>;

    fn wire_source(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        detected: &DetectedPlugin,
        enabled: bool,
    ) -> Result<PluginRecord>;

    fn wire_catalog(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        selector: &str,
        enabled: bool,
    ) -> Result<PluginRecord>;

    fn set_enabled(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        record: &PluginRecord,
        enabled: bool,
    ) -> Result<PluginRecord>;

    fn unwire(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        record: &PluginRecord,
    ) -> Result<()>;
}

pub(crate) fn require_initialized(
    adapter: &dyn TargetAdapter,
    target_id: &str,
    home: &Path,
) -> Result<()> {
    if !adapter.is_initialized(home) {
        return Err(TackError::InvalidPath {
            path: home.to_path_buf(),
            reason: format!(
                "target `{target_id}` ({}) home does not exist; refusing to create uninitialized target directory",
                adapter.kind()
            ),
        });
    }
    Ok(())
}

/// Read a JSON file whose absence or 0-byte/whitespace-only content is treated as `Ok(None)`.
pub(crate) fn read_optional_json_object(path: &Path) -> Result<Option<Map<String, Value>>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(TackError::IoAt {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw).trim();
    if body.is_empty() {
        return Ok(None);
    }

    let value: Value = serde_json::from_str(body).map_err(|err| TackError::Config {
        path: Some(path.to_path_buf()),
        message: format!("invalid JSON: {err}"),
    })?;
    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(TackError::Config {
            path: Some(path.to_path_buf()),
            message: "expected top-level JSON object".to_string(),
        }),
    }
}

/// Create parent directories if missing and atomically write pretty JSON through `backups`.
pub(crate) fn write_json_atomic(
    backups: &mut BackupSession,
    path: &Path,
    value: &Value,
    default_mode: u32,
) -> Result<PathBuf> {
    if let Err(err) = std::fs::symlink_metadata(path)
        && err.kind() == std::io::ErrorKind::NotFound
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let mut bytes = serde_json::to_vec_pretty(value).map_err(|err| TackError::Config {
        path: Some(path.to_path_buf()),
        message: format!("failed to serialize JSON: {err}"),
    })?;
    bytes.push(b'\n');
    backups.atomic_write(path, &bytes, default_mode)
}

/// Remove a file, symlink, or directory after validating `guard.verify_safe_to_delete`.
pub(crate) fn remove_path_with_guard(path: &Path, guard: &SourceProtection) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(TackError::IoAt {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    guard.verify_safe_to_delete(path)?;

    if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(path).map_err(|source| TackError::IoAt {
            path: path.to_path_buf(),
            source,
        })?;
    } else {
        std::fs::remove_dir_all(path).map_err(|source| TackError::IoAt {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// Remove a file, symlink, or directory, unlinking symlinks directly without following them into
/// `SourceProtection` roots while still verifying the symlink's parent is not inside a protected root.
pub(crate) fn remove_entry_allow_external_symlink(
    path: &Path,
    guard: &SourceProtection,
) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(TackError::IoAt {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    if meta.file_type().is_symlink() {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let canon_parent = crate::paths::canonicalize_or_normalize(parent)?;
        guard.verify_safe_to_delete(&canon_parent.join(".tack-symlink-guard-probe"))?;
        std::fs::remove_file(path).map_err(|source| TackError::IoAt {
            path: path.to_path_buf(),
            source,
        })?;
        return Ok(());
    }

    remove_path_with_guard(path, guard)
}

/// Ensure a newly created file has mode `mode` (used only if needed outside `atomic_write`).
#[allow(dead_code)]
pub(crate) fn set_file_mode_if_created(file: &File, path: &Path, mode: u32) -> Result<()> {
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(|source| TackError::IoAt {
            path: path.to_path_buf(),
            source,
        })
}

/// Read `[remote "origin"] url = ...` directly from `.git/config` without spawning a subprocess.
pub(crate) fn read_git_origin_from_dir(repo_dir: &Path) -> Option<String> {
    let dot_git = repo_dir.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let raw = std::fs::read_to_string(&dot_git).ok()?;
        let target = raw.trim().strip_prefix("gitdir:")?.trim();
        let target_path = Path::new(target);
        if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            repo_dir.join(target_path)
        }
    } else {
        return None;
    };

    let config_raw = std::fs::read_to_string(git_dir.join("config")).ok()?;
    let mut in_origin = false;
    for raw_line in config_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_origin = trimmed.eq_ignore_ascii_case(r#"[remote "origin"]"#);
            continue;
        }
        if in_origin
            && let Some((key, val)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            let url = val.trim();
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
    }
    None
}

/// Resolve `home` to an absolute path suitable for subprocess `*_HOME` / `*_CONFIG_DIR` env vars.
pub(crate) fn abs_env_path(home: &Path) -> Result<PathBuf> {
    if home.is_absolute() {
        Ok(home.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(home))
    }
}

pub(crate) fn split_optional_selector(selector: &str) -> Option<(&str, &str)> {
    selector.rsplit_once('@')
}

pub(crate) fn split_catalog_selector<'a>(
    selector: &'a str,
    harness_label: &str,
) -> Result<(&'a str, &'a str)> {
    let trimmed = selector.trim();
    let Some((name, mp)) = trimmed.rsplit_once('@') else {
        return Err(TackError::Config {
            path: None,
            message: format!(
                "{harness_label} catalog selector `{selector}` must be in `<plugin>@<marketplace>` format"
            ),
        });
    };
    if name.is_empty() || mp.is_empty() {
        return Err(TackError::Config {
            path: None,
            message: format!("invalid {harness_label} catalog selector `{selector}`"),
        });
    }
    Ok((name, mp))
}

/// Normalize a safe plugin-relative path, rejecting `..`, backslashes, NULs, URLs, `~`, and absolute paths.
pub(crate) fn normalize_safe_rel_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains("://")
        || trimmed == "~"
        || trimmed.starts_with("~/")
        || trimmed
            .split('/')
            .next()
            .is_some_and(|first| first.contains(':'))
    {
        return None;
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

/// Normalize a non-root plugin-relative subpath (`"."` / `"./"` yield `None`).
pub(crate) fn normalize_safe_subpath(raw: &str) -> Option<String> {
    let normalized = normalize_safe_rel_path(raw)?;
    if normalized.as_os_str().is_empty() {
        None
    } else {
        normalized.to_str().map(str::to_string)
    }
}

pub(crate) fn safe_join_rel(base: &Path, raw: &str) -> Option<PathBuf> {
    let rel = normalize_safe_rel_path(raw)?;
    Some(if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    })
}

pub(crate) fn is_dir_effectively_empty(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry_res in rd {
        match entry_res {
            Ok(entry) if entry.file_name() == ".DS_Store" => continue,
            Ok(_) => return false,
            Err(_) => return false,
        }
    }
    true
}

/// Materialize a clean real-file copy of `canon_root` into `<mp_root>/plugin` (excluding `.git`,
/// `.worktrees`, and `.DS_Store`, and resolving symlinks into real files/dirs) and return
/// `(staged_plugin_dir, tree_digest)`.
pub(crate) fn stage_plugin_copy(
    mp_root: &Path,
    canon_root: &Path,
    guard: &SourceProtection,
) -> Result<(PathBuf, String)> {
    let tmp_dir = TempDir::new_in(mp_root).map_err(|source| TackError::IoAt {
        path: mp_root.to_path_buf(),
        source,
    })?;
    copy_tree_real_excluding(canon_root, tmp_dir.path(), &[b".git", b".worktrees"])?;
    let new_digest = compute_tree_digest(tmp_dir.path())?;

    let staged_plugin_dir = mp_root.join("plugin");
    if staged_plugin_dir.is_dir()
        && let Ok(existing_digest) = compute_tree_digest(&staged_plugin_dir)
        && existing_digest == new_digest
    {
        return Ok((staged_plugin_dir, new_digest));
    }

    remove_path_with_guard(&staged_plugin_dir, guard)?;
    std::fs::rename(tmp_dir.path(), &staged_plugin_dir).map_err(|source| TackError::IoAt {
        path: staged_plugin_dir.clone(),
        source,
    })?;
    let _ = tmp_dir.keep();
    Ok((staged_plugin_dir, new_digest))
}

/// Materialize a clean real-file copy of `src_dir` into `dst_dir`, excluding `.DS_Store` at any depth
/// and `root_excludes` at top level (`depth == 0`), resolving symlinks into real files/directories.
pub(crate) fn copy_tree_real_excluding(
    src_dir: &Path,
    dst_dir: &Path,
    root_excludes: &[&[u8]],
) -> Result<()> {
    let canon_src = std::fs::canonicalize(src_dir).map_err(|source| TackError::IoAt {
        path: src_dir.to_path_buf(),
        source,
    })?;
    let mut ancestors = HashSet::from([canon_src.clone()]);
    copy_plugin_tree_real(&canon_src, dst_dir, 0, false, root_excludes, &mut ancestors)
}

fn copy_plugin_tree_real(
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    in_root_claude: bool,
    root_excludes: &[&[u8]],
    ancestors: &mut HashSet<PathBuf>,
) -> Result<()> {
    let entries = std::fs::read_dir(src_dir).map_err(|source| TackError::IoAt {
        path: src_dir.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: src_dir.to_path_buf(),
            source,
        })?;
        let name_os = entry.file_name();
        let name_bytes = name_os.as_encoded_bytes();
        if name_bytes == b".DS_Store" {
            continue;
        }
        if depth == 0 && root_excludes.contains(&name_bytes) {
            continue;
        }
        if in_root_claude && name_bytes == b"worktrees" {
            continue;
        }

        let child_in_root_claude = depth == 0 && name_bytes == b".claude";
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name_os);
        let sym_meta = std::fs::symlink_metadata(&src_path).map_err(|source| TackError::IoAt {
            path: src_path.clone(),
            source,
        })?;
        let ft = sym_meta.file_type();

        if ft.is_symlink() {
            let canon_target =
                std::fs::canonicalize(&src_path).map_err(|source| TackError::IoAt {
                    path: src_path.clone(),
                    source,
                })?;
            let target_meta =
                std::fs::metadata(&canon_target).map_err(|source| TackError::IoAt {
                    path: canon_target.clone(),
                    source,
                })?;
            if target_meta.is_dir() {
                if !ancestors.insert(canon_target.clone()) {
                    return Err(TackError::InvalidPath {
                        path: src_path,
                        reason: "symlink cycle detected inside plugin tree".to_string(),
                    });
                }
                std::fs::create_dir_all(&dst_path).map_err(|source| TackError::IoAt {
                    path: dst_path.clone(),
                    source,
                })?;
                let res = copy_plugin_tree_real(
                    &canon_target,
                    &dst_path,
                    depth + 1,
                    child_in_root_claude,
                    root_excludes,
                    ancestors,
                );
                ancestors.remove(&canon_target);
                res?;
            } else if target_meta.is_file() {
                copy_regular_file(&canon_target, &dst_path, target_meta.permissions().mode())?;
            } else {
                return Err(TackError::InvalidPath {
                    path: src_path,
                    reason: "unsupported special symlink target in plugin tree".to_string(),
                });
            }
        } else if ft.is_dir() {
            let canon_dir = std::fs::canonicalize(&src_path).map_err(|source| TackError::IoAt {
                path: src_path.clone(),
                source,
            })?;
            if !ancestors.insert(canon_dir.clone()) {
                return Err(TackError::InvalidPath {
                    path: src_path,
                    reason: "directory cycle detected inside plugin tree".to_string(),
                });
            }
            std::fs::create_dir_all(&dst_path).map_err(|source| TackError::IoAt {
                path: dst_path.clone(),
                source,
            })?;
            let res = copy_plugin_tree_real(
                &canon_dir,
                &dst_path,
                depth + 1,
                child_in_root_claude,
                root_excludes,
                ancestors,
            );
            ancestors.remove(&canon_dir);
            res?;
        } else if ft.is_file() {
            copy_regular_file(&src_path, &dst_path, sym_meta.permissions().mode())?;
        } else {
            return Err(TackError::InvalidPath {
                path: src_path,
                reason: "unsupported special file type in plugin tree".to_string(),
            });
        }
    }

    Ok(())
}

fn copy_regular_file(src: &Path, dst: &Path, src_mode: u32) -> Result<()> {
    std::fs::copy(src, dst).map_err(|source| TackError::IoAt {
        path: dst.to_path_buf(),
        source,
    })?;
    let safe_mode = (src_mode & 0o777) | 0o600;
    std::fs::set_permissions(dst, Permissions::from_mode(safe_mode)).map_err(|source| {
        TackError::IoAt {
            path: dst.to_path_buf(),
            source,
        }
    })?;
    Ok(())
}

/// Non-mutatingly check whether releasing `tack_id` from `mp_name` on `target_id` will drop the
/// last consumer of a tack-owned marketplace.
pub(crate) fn would_release_marketplace(
    state: &TackState,
    target_id: &str,
    mp_name: &str,
    tack_id: &str,
    allow_unstated_tack_mp: bool,
    expected_tack_mp: &str,
) -> bool {
    if let Some(mp) = state.marketplace(target_id, mp_name) {
        mp.owned_by_tack && mp.consumers.iter().all(|c| c == tack_id)
    } else {
        allow_unstated_tack_mp && mp_name == expected_tack_mp
    }
}
