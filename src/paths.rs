use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Result, TackError};

const MAX_SYMLINK_HOPS: usize = 32;

/// Resolved filesystem paths used by `tack` for config, state, locking, backups, and staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TackPaths {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub state_path: PathBuf,
    pub lock_path: PathBuf,
    pub empty_cwd: PathBuf,
    pub backups_dir: PathBuf,
    pub repos_dir: PathBuf,
    pub worktrees_dir: PathBuf,
    pub claude_mp_dir: PathBuf,
    pub codex_mp_dir: PathBuf,
    pub evener_mp_dir: PathBuf,
    pub qwen_sources_dir: PathBuf,
}

impl TackPaths {
    /// Resolve all `tack` directories and config-scoped state path from `home` and optional overrides.
    pub fn resolve(
        home: &Path,
        config_override: Option<&Path>,
        state_override: Option<&Path>,
    ) -> Result<Self> {
        let config_path = match config_override {
            Some(override_path) => expand_tilde_path(override_path, home),
            None => home.join(".config/tack/tack.toml"),
        };
        let data_dir = home.join(".local/share/tack");

        let state_path = match state_override {
            Some(override_path) => expand_tilde_path(override_path, home),
            None => {
                let normalized_cfg = canonicalize_or_normalize(&config_path)?;
                let mut hasher = Sha256::new();
                hasher.update(normalized_cfg.as_os_str().as_encoded_bytes());
                let digest_hex = hex::encode(hasher.finalize());
                data_dir
                    .join("state")
                    .join(format!("{}.json", &digest_hex[..16]))
            }
        };

        Ok(Self {
            config_path,
            state_path,
            lock_path: data_dir.join("tack.lock"),
            empty_cwd: data_dir.join("empty-cwd"),
            backups_dir: data_dir.join("backups"),
            repos_dir: data_dir.join("repos"),
            worktrees_dir: data_dir.join("worktrees"),
            claude_mp_dir: data_dir.join("claude-marketplaces"),
            codex_mp_dir: data_dir.join("codex-marketplaces"),
            evener_mp_dir: data_dir.join("evener-marketplaces"),
            qwen_sources_dir: data_dir.join("qwen-sources"),
            data_dir,
        })
    }
}

/// Expand leading `~` or `~/` against `home` while leaving other paths untouched.
pub fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return home.to_path_buf();
        }
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn expand_tilde_path(path: &Path, home: &Path) -> PathBuf {
    match path.to_str() {
        Some(raw) => expand_tilde(raw, home),
        None => path.to_path_buf(),
    }
}

/// Validate that a plugin, target, or manifest identifier cannot cause path traversal.
pub fn validate_identifier(id: &str, label: &str) -> Result<()> {
    if id.is_empty() {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: id.to_string(),
            reason: "must not be empty".to_string(),
        });
    }
    if id == "." || id == ".." {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: id.to_string(),
            reason: "must not be '.' or '..'".to_string(),
        });
    }
    if id.starts_with('-') {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: id.to_string(),
            reason: "must not start with '-'".to_string(),
        });
    }
    if id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: id.to_string(),
            reason: "must not contain '/', '\\', or NUL bytes".to_string(),
        });
    }
    Ok(())
}

/// Walk symlink chains up to 32 hops via `symlink_metadata` + `read_link`, preserving dangling target paths.
pub fn resolve_symlink_target(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not be empty".to_string(),
        });
    }

    let mut current = path.to_path_buf();
    let mut hops = 0usize;

    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if hops >= MAX_SYMLINK_HOPS {
                    return Err(TackError::SymlinkLoop {
                        path: path.to_path_buf(),
                        max_hops: MAX_SYMLINK_HOPS,
                    });
                }
                let link_target =
                    std::fs::read_link(&current).map_err(|source| TackError::IoAt {
                        path: current.clone(),
                        source,
                    })?;
                current = if link_target.is_absolute() {
                    link_target
                } else {
                    match current.parent() {
                        Some(parent) if !parent.as_os_str().is_empty() => parent.join(link_target),
                        _ => link_target,
                    }
                };
                hops += 1;
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(current),
            Err(err) => {
                return Err(TackError::IoAt {
                    path: current,
                    source: err,
                });
            }
        }
    }
}

/// Canonicalize an existing path or canonicalize its deepest existing ancestor plus normalized suffix.
pub(crate) fn canonicalize_or_normalize(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not be empty".to_string(),
        });
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let resolved = resolve_symlink_target(&abs)?;
    let resolved = if resolved.is_absolute() {
        resolved
    } else {
        std::env::current_dir()?.join(resolved)
    };

    match std::fs::canonicalize(&resolved) {
        Ok(canon) => return Ok(canon),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(TackError::IoAt {
                path: resolved,
                source: err,
            });
        }
    }

    let comps: Vec<Component<'_>> = resolved.components().collect();
    for split in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..split].iter().collect();
        match std::fs::canonicalize(&prefix) {
            Ok(mut base) => {
                for comp in &comps[split..] {
                    match comp {
                        Component::CurDir => {}
                        Component::Normal(seg) => base.push(seg),
                        Component::ParentDir => {
                            if base.components().count() > 1 {
                                base.pop();
                            }
                        }
                        Component::RootDir | Component::Prefix(_) => {}
                    }
                }
                return Ok(base);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(TackError::IoAt {
                    path: prefix,
                    source: err,
                });
            }
        }
    }

    Ok(resolved)
}

/// Guards source checkouts against deletion and prevents adopting harness-managed directories.
#[derive(Debug, Clone)]
pub struct SourceProtection {
    protected_roots: Vec<PathBuf>,
    harness_managed_roots: Vec<PathBuf>,
}

impl SourceProtection {
    /// Construct a `SourceProtection` guard by canonicalizing/normalizing all protected and harness roots.
    pub fn new(
        protected_roots: impl IntoIterator<Item = PathBuf>,
        harness_managed_roots: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self> {
        let protected = protected_roots
            .into_iter()
            .map(|p| canonicalize_or_normalize(&p))
            .collect::<Result<Vec<_>>>()?;
        let harness_managed = harness_managed_roots
            .into_iter()
            .map(|p| canonicalize_or_normalize(&p))
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            protected_roots: protected,
            harness_managed_roots: harness_managed,
        })
    }

    /// Reject deletion if `candidate` equals, is an ancestor of, or is a descendant of any protected root.
    pub fn verify_safe_to_delete(&self, candidate: &Path) -> Result<()> {
        let canon_candidate = canonicalize_or_normalize(candidate)?;
        for protected in &self.protected_roots {
            if canon_candidate.starts_with(protected) || protected.starts_with(&canon_candidate) {
                return Err(TackError::SourceProtection {
                    candidate: canon_candidate,
                    protected: protected.clone(),
                });
            }
        }
        Ok(())
    }

    /// Return `true` when `path` resides inside (or equals) any harness-managed directory.
    pub fn is_inside_harness_managed(&self, path: &Path) -> Result<bool> {
        let canon_path = canonicalize_or_normalize(path)?;
        Ok(self
            .harness_managed_roots
            .iter()
            .any(|root| canon_path.starts_with(root)))
    }
}
