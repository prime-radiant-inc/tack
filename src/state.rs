use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::TargetKind;
use crate::fs_atomic::atomic_write_no_backup;
use crate::paths::canonicalize_or_normalize;
use crate::{Result, TackError};

const SUPPORTED_STATE_VERSION: u32 = 1;

/// Lifecycle and ownership disposition of a `(target, plugin)` entry in `state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    ManagedActive,
    ManagedDisabled,
    SuspendedUnsupported,
    IgnoredDisabled,
    RetainedUnmanaged,
}

/// Mechanism used to wire or observe a plugin on a target harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncMode {
    LiveLink,
    ClaudeStagedLocal,
    CodexSkillsLink,
    CodexStagedLocal,
    QwenLocalHybrid,
    Catalog,
    Unmanaged,
}

/// Per-harness native plugin identifiers captured at wire or scan time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeIds {
    pub plugin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marketplace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_basename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qwen_extension_id: Option<String>,
}

/// Bound `(kind, canonical_home)` identity for a target profile in `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetBaseline {
    pub kind: TargetKind,
    pub canonical_home: PathBuf,
}

/// Persisted per-`(target, plugin)` reconciliation baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRecord {
    pub disposition: Disposition,
    pub owned_by_tack: bool,
    pub mode: SyncMode,
    pub native_ids: NativeIds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_digest: Option<String>,
}

/// Reference-counted marketplace registration tracked per target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarketplaceRecord {
    pub owned_by_tack: bool,
    #[serde(alias = "source_path_or_url")]
    pub source: String,
    #[serde(default)]
    pub consumers: BTreeSet<String>,
}

/// Write-ahead journal entry written before a `(target, plugin)` mutation begins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOp {
    pub target_id: String,
    pub plugin_key: String,
    pub action: String,
    pub started_at: String,
}

/// Config-scoped `state.json` baseline, write-ahead journal, and marketplace refcount store.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TackState {
    pub version: u32,
    pub config_path: PathBuf,
    #[serde(default)]
    pub targets: BTreeMap<String, TargetBaseline>,
    #[serde(default)]
    pub pending_ops: Vec<PendingOp>,
    #[serde(default)]
    pub marketplaces: BTreeMap<String, BTreeMap<String, MarketplaceRecord>>,
    #[serde(default)]
    pub records: BTreeMap<String, BTreeMap<String, PluginRecord>>,
    #[serde(skip)]
    runtime_notices: Vec<String>,
    #[serde(skip)]
    runtime_warnings: Vec<String>,
}

impl PartialEq for TackState {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.config_path == other.config_path
            && self.targets == other.targets
            && self.pending_ops == other.pending_ops
            && self.marketplaces == other.marketplaces
            && self.records == other.records
    }
}

impl TackState {
    /// Construct a fresh in-memory state bound to `canonical_config_path`.
    fn new(canonical_config_path: &Path) -> Self {
        Self {
            version: SUPPORTED_STATE_VERSION,
            config_path: canonical_config_path.to_path_buf(),
            targets: BTreeMap::new(),
            pending_ops: Vec::new(),
            marketplaces: BTreeMap::new(),
            records: BTreeMap::new(),
            runtime_notices: Vec::new(),
            runtime_warnings: Vec::new(),
        }
    }

    /// Record an ephemeral runtime notice emitted during an adapter operation.
    pub fn push_notice(&mut self, msg: impl Into<String>) {
        self.runtime_notices.push(msg.into());
    }

    /// Drain and return all accumulated ephemeral runtime notices.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.runtime_notices)
    }

    /// Record an ephemeral runtime warning emitted during an adapter operation.
    pub fn push_warning(&mut self, msg: impl Into<String>) {
        self.runtime_warnings.push(msg.into());
    }

    /// Drain and return all accumulated ephemeral runtime warnings.
    pub fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.runtime_warnings)
    }

    /// Load an existing state file at `state_path` or return a fresh `TackState` if absent.
    ///
    /// Fails with a path-annotated error (without overwriting) if the file is corrupt JSON,
    /// has an unsupported version, or belongs to a different `config_path`.
    pub fn load_or_new(state_path: &Path, canonical_config_path: &Path) -> Result<Self> {
        if canonical_config_path.as_os_str().is_empty() {
            return Err(TackError::InvalidPath {
                path: canonical_config_path.to_path_buf(),
                reason: "config_path must not be empty".to_string(),
            });
        }

        let raw = match std::fs::read_to_string(state_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::new(canonical_config_path));
            }
            Err(err) => {
                return Err(TackError::IoAt {
                    path: state_path.to_path_buf(),
                    source: err,
                });
            }
        };

        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|err| TackError::State {
                message: format!("failed to parse state file {}: {err}", state_path.display()),
            })?;
        if let Some(version_val) = value.get("version")
            && let Some(version) = version_val.as_u64()
            && version != u64::from(SUPPORTED_STATE_VERSION)
        {
            return Err(TackError::State {
                message: format!(
                    "unsupported state version {version} in {} (expected {SUPPORTED_STATE_VERSION})",
                    state_path.display()
                ),
            });
        }

        let loaded: Self = serde_json::from_value(value).map_err(|err| TackError::State {
            message: format!("invalid state schema in {}: {err}", state_path.display()),
        })?;
        if !config_paths_match(&loaded.config_path, canonical_config_path)? {
            return Err(TackError::State {
                message: format!(
                    "state file {} is bound to config {} (expected {})",
                    state_path.display(),
                    loaded.config_path.display(),
                    canonical_config_path.display()
                ),
            });
        }

        Ok(loaded)
    }

    /// Serialize state as pretty JSON and atomically persist it with mode `0600`.
    ///
    /// Creates missing parent directories only when `state_path` itself is absent so dangling
    /// symlinks fail cleanly if their referent's parent directory does not exist.
    pub fn save(&self, state_path: &Path) -> Result<PathBuf> {
        if let Err(err) = std::fs::symlink_metadata(state_path)
            && err.kind() == std::io::ErrorKind::NotFound
            && let Some(parent) = state_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let mut bytes = serde_json::to_vec_pretty(self).map_err(|err| TackError::State {
            message: format!(
                "failed to serialize state for {}: {err}",
                state_path.display()
            ),
        })?;
        bytes.push(b'\n');
        atomic_write_no_backup(state_path, &bytes, 0o600)
    }

    /// Borrow a tracked plugin record for `(target_id, key)`, if present.
    pub fn record(&self, target_id: &str, key: &str) -> Option<&PluginRecord> {
        self.records.get(target_id)?.get(key)
    }

    /// Borrow all tracked plugin records for `target_id`, if any exist.
    pub fn target_records(&self, target_id: &str) -> Option<&BTreeMap<String, PluginRecord>> {
        self.records.get(target_id)
    }

    /// Borrow a tracked marketplace record for `(target_id, mp_name)`, if present.
    pub fn marketplace(&self, target_id: &str, mp_name: &str) -> Option<&MarketplaceRecord> {
        self.marketplaces.get(target_id)?.get(mp_name)
    }

    /// Borrow the slice of incomplete write-ahead operations.
    pub fn pending_ops(&self) -> &[PendingOp] {
        &self.pending_ops
    }

    /// Return `true` if `target_id` has no baseline yet or its `kind` or `canonical_home` changed.
    pub fn target_needs_rebootstrap(
        &self,
        target_id: &str,
        kind: TargetKind,
        canonical_home: &Path,
    ) -> bool {
        match self.targets.get(target_id) {
            Some(baseline) => baseline.kind != kind || baseline.canonical_home != canonical_home,
            None => true,
        }
    }

    /// Record or update the `(kind, canonical_home)` baseline for `target_id`.
    pub fn register_target(&mut self, target_id: &str, kind: TargetKind, canonical_home: &Path) {
        self.targets.insert(
            target_id.to_string(),
            TargetBaseline {
                kind,
                canonical_home: canonical_home.to_path_buf(),
            },
        );
    }

    /// Update `targets[target_id]` and clear stale records, marketplaces, and pending ops for `target_id`.
    pub fn reset_target_baseline(
        &mut self,
        target_id: &str,
        kind: TargetKind,
        canonical_home: &Path,
    ) {
        self.register_target(target_id, kind, canonical_home);
        self.records.remove(target_id);
        self.marketplaces.remove(target_id);
        self.pending_ops.retain(|op| op.target_id != target_id);
    }

    /// Append a write-ahead operation to `pending_ops` and immediately persist `state_path`.
    pub fn begin_op(&mut self, state_path: &Path, op: PendingOp) -> Result<()> {
        self.pending_ops.push(op);
        if let Err(err) = self.save(state_path) {
            self.pending_ops.pop();
            return Err(err);
        }
        Ok(())
    }

    /// Upsert or remove `records[target_id][key]`, clear matching `(target_id, key)` pending ops,
    /// and persist `state_path`.
    pub fn checkpoint_record(
        &mut self,
        state_path: &Path,
        target_id: &str,
        key: &str,
        record: Option<PluginRecord>,
    ) -> Result<()> {
        let mut next = self.clone();
        match record {
            Some(rec) => {
                next.records
                    .entry(target_id.to_string())
                    .or_default()
                    .insert(key.to_string(), rec);
            }
            None => {
                if let Some(target_map) = next.records.get_mut(target_id) {
                    target_map.remove(key);
                    if target_map.is_empty() {
                        next.records.remove(target_id);
                    }
                }
            }
        }
        next.pending_ops
            .retain(|op| !(op.target_id == target_id && op.plugin_key == key));
        next.save(state_path)?;
        *self = next;
        Ok(())
    }

    /// Register `consumer` against marketplace `mp_name` on `target_id`, preserving user ownership.
    pub fn acquire_marketplace(
        &mut self,
        target_id: &str,
        mp_name: &str,
        owned_by_tack: bool,
        source: &str,
        consumer: &str,
    ) {
        let target_mps = self.marketplaces.entry(target_id.to_string()).or_default();
        match target_mps.get_mut(mp_name) {
            Some(existing) => {
                // Never hijack a user-owned marketplace into tack-owned.
                if existing.owned_by_tack && !source.is_empty() {
                    existing.source = source.to_string();
                }
                if !owned_by_tack {
                    existing.owned_by_tack = false;
                }
                existing.consumers.insert(consumer.to_string());
            }
            None => {
                target_mps.insert(
                    mp_name.to_string(),
                    MarketplaceRecord {
                        owned_by_tack,
                        source: source.to_string(),
                        consumers: BTreeSet::from([consumer.to_string()]),
                    },
                );
            }
        }
    }

    /// Release `consumer` from marketplace `mp_name` on `target_id`.
    ///
    /// Returns `true` only when the marketplace is tack-owned and now has zero consumers,
    /// removing its tracking entry so the caller may delete the underlying marketplace.
    pub fn release_marketplace(&mut self, target_id: &str, mp_name: &str, consumer: &str) -> bool {
        let Some(target_mps) = self.marketplaces.get_mut(target_id) else {
            return false;
        };
        let Some(mp) = target_mps.get_mut(mp_name) else {
            return false;
        };
        mp.consumers.remove(consumer);
        let can_delete = mp.owned_by_tack && mp.consumers.is_empty();
        if can_delete {
            target_mps.remove(mp_name);
            if target_mps.is_empty() {
                self.marketplaces.remove(target_id);
            }
        }
        can_delete
    }
}

fn config_paths_match(loaded: &Path, expected: &Path) -> Result<bool> {
    if loaded == expected {
        return Ok(true);
    }
    if loaded.as_os_str().is_empty() || expected.as_os_str().is_empty() {
        return Ok(false);
    }
    let norm_loaded = canonicalize_or_normalize(loaded)?;
    let norm_expected = canonicalize_or_normalize(expected)?;
    Ok(norm_loaded == norm_expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_notices_are_ephemeral_and_excluded_from_equality_and_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("tack.toml");
        let state_path = tmp.path().join("state.json");
        std::fs::write(&cfg_path, "version = 1\n").unwrap();

        let mut a = TackState::load_or_new(&state_path, &cfg_path).unwrap();
        let b = a.clone();
        a.push_notice("Kimi Code is running");
        a.push_warning("drops custom workspaceOverrides");
        assert_eq!(a, b);

        a.save(&state_path).unwrap();
        let raw = std::fs::read_to_string(&state_path).unwrap();
        assert!(!raw.contains("runtime_notices"), "{raw}");
        assert!(!raw.contains("runtime_warnings"), "{raw}");
        assert!(!raw.contains("Kimi Code is running"), "{raw}");
        assert!(!raw.contains("drops custom workspaceOverrides"), "{raw}");

        assert_eq!(a.take_notices(), vec!["Kimi Code is running"]);
        assert!(a.take_notices().is_empty());
        assert_eq!(a.take_warnings(), vec!["drops custom workspaceOverrides"]);
        assert!(a.take_warnings().is_empty());

        let reloaded = TackState::load_or_new(&state_path, &cfg_path).unwrap();
        assert_eq!(reloaded, a);
    }
}
