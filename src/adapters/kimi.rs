use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value, json};

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus,
    read_optional_json_object, remove_path_with_guard, require_initialized, write_json_atomic,
};
use crate::catalog::is_official_catalog;
use crate::config::{PluginSpec, TargetKind};
use crate::detect::DetectedPlugin;
use crate::paths::{canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_INSTALLED_MODE: u32 = 0o600;
const KIMI_OFFICIAL_ZIP_PREFIX: &str = "https://code.kimi.com/kimi-code/plugins/official/";

/// Kimi Code (`kimi`) adapter managing `~/.kimi-code/plugins/installed.json` and `managed/`.
pub struct KimiAdapter {
    is_kimi_running: Box<dyn Fn(&Path) -> bool>,
}

impl Default for KimiAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl KimiAdapter {
    /// Construct a `KimiAdapter` using the default `pgrep -x kimi` process detector.
    pub fn new() -> Self {
        Self::with_process_detector(Box::new(default_is_kimi_running))
    }

    /// Construct a `KimiAdapter` with a custom running-process detector for deterministic testing.
    pub fn with_process_detector(detector: Box<dyn Fn(&Path) -> bool>) -> Self {
        Self {
            is_kimi_running: detector,
        }
    }

    /// Delete directories under `<home>/plugins/managed/` not referenced by `installed.json`,
    /// refusing any deletion while Kimi is running or when `SourceProtection` triggers.
    pub fn prune_orphaned_managed(
        &self,
        home: &Path,
        guard: &crate::paths::SourceProtection,
    ) -> Result<Vec<PathBuf>> {
        if !self.is_initialized(home) {
            return Ok(Vec::new());
        }
        let managed_dir = managed_dir_path(home);
        if !managed_dir.is_dir() {
            return Ok(Vec::new());
        }
        if (self.is_kimi_running)(home) {
            return Ok(Vec::new());
        }

        let installed_map = load_installed_json(&installed_json_path(home))?;
        let mut active_roots = HashSet::new();
        for entry in installed_entries(&installed_map)? {
            if let Some(raw_root) = entry.get("root").and_then(Value::as_str)
                && !raw_root.trim().is_empty()
                && let Ok(canon) = canonicalize_or_normalize(Path::new(raw_root))
            {
                active_roots.insert(canon);
            }
        }

        let rd = std::fs::read_dir(&managed_dir).map_err(|source| TackError::IoAt {
            path: managed_dir.clone(),
            source,
        })?;
        let mut candidates = Vec::new();
        for entry_res in rd {
            let entry = entry_res.map_err(|source| TackError::IoAt {
                path: managed_dir.clone(),
                source,
            })?;
            if entry.file_name() == ".DS_Store" {
                continue;
            }
            candidates.push(entry.path());
        }
        candidates.sort();

        let mut pruned = Vec::new();
        for candidate in candidates {
            let canon = canonicalize_or_normalize(&candidate)?;
            if active_roots.contains(&canon) {
                continue;
            }
            remove_path_with_guard(&candidate, guard)?;
            pruned.push(candidate);
        }

        Ok(pruned)
    }
}

impl TargetAdapter for KimiAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Kimi
    }

    fn is_initialized(&self, home: &Path) -> bool {
        home.is_dir()
    }

    fn scan(
        &self,
        _target_id: &str,
        home: &Path,
        _state: &TackState,
    ) -> Result<Vec<ScannedPlugin>> {
        if !self.is_initialized(home) {
            return Ok(Vec::new());
        }

        let installed_map = load_installed_json(&installed_json_path(home))?;
        let plugins_dir_norm = canonicalize_or_normalize(&plugins_dir_path(home))?;
        let mut scanned = Vec::new();

        for entry in installed_entries(&installed_map)? {
            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                continue;
            };
            validate_identifier(id, "kimi plugin id")?;
            let enabled = entry
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let source = entry.get("source").and_then(Value::as_str);
            let root = entry.get("root").and_then(Value::as_str);
            let original_source = entry.get("originalSource").and_then(Value::as_str);
            let marketplace_source = entry
                .get("marketplaceSource")
                .and_then(Value::as_str)
                .map(str::to_string);

            let origin = classify_kimi_origin(
                &plugins_dir_norm,
                id,
                source,
                root,
                original_source,
                marketplace_source,
            );
            let selector = match &origin {
                ObservedOrigin::OfficialCatalog { selector, .. } => selector.clone(),
                _ => id.to_string(),
            };

            scanned.push(ScannedPlugin {
                native_id: id.to_string(),
                selector,
                enabled,
                origin,
                dir_basename: None,
            });
        }

        Ok(scanned)
    }

    fn status(
        &self,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        spec: &PluginSpec,
        detected: Option<&DetectedPlugin>,
        state: &TackState,
    ) -> Result<TargetStatus> {
        if !self.is_initialized(home) {
            return Ok(TargetStatus::Uninitialized);
        }

        let installed_map = load_installed_json(&installed_json_path(home))?;
        let entries = installed_entries(&installed_map)?;

        match spec {
            PluginSpec::Source { .. } => {
                let Some(det) = detected else {
                    if let Some(rec) = state.record(target_id, tack_id)
                        && rec.disposition == Disposition::SuspendedUnsupported
                    {
                        return Ok(TargetStatus::Unsupported);
                    }
                    return Ok(TargetStatus::Missing);
                };
                let Some(kimi) = det.kimi.as_ref() else {
                    return Ok(TargetStatus::Unsupported);
                };

                let Some(entry) = entries
                    .into_iter()
                    .find(|obj| obj.get("id").and_then(Value::as_str) == Some(&kimi.native_name))
                else {
                    return Ok(TargetStatus::Missing);
                };

                let enabled = entry
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let source = entry.get("source").and_then(Value::as_str);
                let root = entry.get("root").and_then(Value::as_str);

                let points_live = source == Some("local-path")
                    && root.is_some_and(|raw_root| {
                        canonicalize_or_normalize(Path::new(raw_root))
                            .is_ok_and(|canon| canon == det.plugin_root)
                    });

                if !points_live {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "installed.json root is {} (expected {})",
                        root.unwrap_or("<unset>"),
                        det.plugin_root.display()
                    )));
                }

                if enabled {
                    Ok(TargetStatus::Live(det.plugin_root.clone()))
                } else {
                    Ok(TargetStatus::Disabled)
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                let Some(selector) = catalog.get(&TargetKind::Kimi) else {
                    return Ok(TargetStatus::Unsupported);
                };
                let selector = validate_kimi_catalog_selector(selector)?;
                let state_id = state
                    .record(target_id, tack_id)
                    .map(|r| r.native_ids.plugin_id.as_str());

                let matched = entries.into_iter().find(|obj| {
                    let id = obj.get("id").and_then(Value::as_str);
                    let orig = obj.get("originalSource").and_then(Value::as_str);
                    orig == Some(selector)
                        || id == Some(selector)
                        || state_id.is_some_and(|sid| id == Some(sid))
                });

                let Some(entry) = matched else {
                    return Ok(TargetStatus::Missing);
                };
                let enabled = entry
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if enabled {
                    Ok(TargetStatus::Catalog(selector.to_string()))
                } else {
                    Ok(TargetStatus::Disabled)
                }
            }
        }
    }

    fn wire_source(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        detected: &DetectedPlugin,
        enabled: bool,
    ) -> Result<PluginRecord> {
        require_initialized(self, target_id, home)?;
        let kimi = detected.kimi.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Kimi Code manifest"),
        })?;

        let canon_root =
            std::fs::canonicalize(&detected.plugin_root).map_err(|source| TackError::IoAt {
                path: detected.plugin_root.clone(),
                source,
            })?;
        let plugins_dir = plugins_dir_path(home);
        let canon_plugins_dir = canonicalize_or_normalize(&plugins_dir)?;
        if canon_root.starts_with(&canon_plugins_dir)
            || ctx.guard.is_inside_harness_managed(&canon_root)?
        {
            return Err(TackError::SourceProtection {
                candidate: canon_root,
                protected: canon_plugins_dir,
            });
        }
        validate_identifier(&kimi.native_name, "kimi manifest name")?;
        let root_str = canon_root
            .to_str()
            .ok_or_else(|| TackError::InvalidPath {
                path: canon_root.clone(),
                reason: "Kimi plugin root path must be valid UTF-8".to_string(),
            })?
            .to_string();

        let installed_path = installed_json_path(home);
        let mut installed_map = load_installed_json(&installed_path)?;
        let now = now_iso_millis();

        let changed = upsert_installed_local_plugin(
            &mut installed_map,
            &kimi.native_name,
            &root_str,
            enabled,
            &now,
        )?;
        if changed {
            write_json_atomic(
                ctx.backups,
                &installed_path,
                &Value::Object(installed_map),
                DEFAULT_INSTALLED_MODE,
            )?;
        }

        let running = (self.is_kimi_running)(home);
        let managed_subdir = managed_dir_path(home).join(&kimi.native_name);
        let managed_exists = std::fs::symlink_metadata(&managed_subdir).is_ok();
        if managed_exists {
            if running {
                push_kimi_reload_notice(ctx, home, true);
            } else {
                remove_path_with_guard(&managed_subdir, ctx.guard)?;
            }
        } else if running && changed {
            push_kimi_reload_notice(ctx, home, false);
        }

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::LiveLink,
            native_ids: NativeIds {
                plugin_id: kimi.native_name.clone(),
                marketplace_id: None,
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: Some(detected.tree_digest.clone()),
            installed_digest: None,
        })
    }

    fn wire_catalog(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        _tack_id: &str,
        selector: &str,
        enabled: bool,
    ) -> Result<PluginRecord> {
        require_initialized(self, target_id, home)?;
        let selector = validate_kimi_catalog_selector(selector)?;
        let installed_path = installed_json_path(home);
        let mut installed_map = load_installed_json(&installed_path)?;

        let plugins = installed_map
            .get_mut("plugins")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| TackError::Config {
                path: Some(installed_path.clone()),
                message: "`plugins` in Kimi installed.json must be a JSON array".to_string(),
            })?;

        let Some(entry_obj) = plugins.iter_mut().find_map(|item| {
            let obj = item.as_object_mut()?;
            let id = obj.get("id").and_then(Value::as_str);
            let orig = obj.get("originalSource").and_then(Value::as_str);
            if orig == Some(selector) || id == Some(selector) {
                Some(obj)
            } else {
                None
            }
        }) else {
            return Err(TackError::Config {
                path: Some(installed_path),
                message: format!(
                    "Kimi Code has no non-interactive catalog install CLI; install `{selector}` interactively via `/plugins` in Kimi Code and re-run `tack sync`"
                ),
            });
        };

        let plugin_id = entry_obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| TackError::Config {
                path: Some(installed_path.clone()),
                message: format!(
                    "matching Kimi plugin entry for `{selector}` is missing required string field `id`"
                ),
            })?
            .to_string();
        validate_identifier(&plugin_id, "kimi plugin id")?;
        let marketplace_id = entry_obj
            .get("marketplaceSource")
            .and_then(Value::as_str)
            .map(str::to_string);

        let cur_enabled = entry_obj.get("enabled").and_then(Value::as_bool);
        let mut changed = false;
        if cur_enabled != Some(enabled) {
            entry_obj.insert("enabled".to_string(), Value::Bool(enabled));
            entry_obj.insert("updatedAt".to_string(), Value::String(now_iso_millis()));
            changed = true;
        }

        if changed {
            write_json_atomic(
                ctx.backups,
                &installed_path,
                &Value::Object(installed_map),
                DEFAULT_INSTALLED_MODE,
            )?;
            if (self.is_kimi_running)(home) {
                push_kimi_reload_notice(ctx, home, false);
            }
        }

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::Catalog,
            native_ids: NativeIds {
                plugin_id,
                marketplace_id,
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: None,
            installed_digest: None,
        })
    }

    fn set_enabled(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        _tack_id: &str,
        record: &PluginRecord,
        enabled: bool,
    ) -> Result<PluginRecord> {
        require_initialized(self, target_id, home)?;
        validate_identifier(&record.native_ids.plugin_id, "kimi plugin id")?;
        let installed_path = installed_json_path(home);
        let mut installed_map = load_installed_json(&installed_path)?;

        let plugins = installed_map
            .get_mut("plugins")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| TackError::Config {
                path: Some(installed_path.clone()),
                message: "`plugins` in Kimi installed.json must be a JSON array".to_string(),
            })?;

        let Some(entry_obj) = plugins.iter_mut().find_map(|item| {
            let obj = item.as_object_mut()?;
            (obj.get("id").and_then(Value::as_str) == Some(record.native_ids.plugin_id.as_str()))
                .then_some(obj)
        }) else {
            return Err(TackError::State {
                message: format!(
                    "Kimi plugin `{}` not found in {}",
                    record.native_ids.plugin_id,
                    installed_path.display()
                ),
            });
        };

        if entry_obj.get("enabled").and_then(Value::as_bool) != Some(enabled) {
            entry_obj.insert("enabled".to_string(), Value::Bool(enabled));
            entry_obj.insert("updatedAt".to_string(), Value::String(now_iso_millis()));
            write_json_atomic(
                ctx.backups,
                &installed_path,
                &Value::Object(installed_map),
                DEFAULT_INSTALLED_MODE,
            )?;
            if (self.is_kimi_running)(home) {
                push_kimi_reload_notice(ctx, home, false);
            }
        }

        let mut next = record.clone();
        next.disposition = if enabled {
            Disposition::ManagedActive
        } else {
            Disposition::ManagedDisabled
        };
        Ok(next)
    }

    fn unwire(
        &self,
        ctx: &mut AdapterContext<'_>,
        _target_id: &str,
        home: &Path,
        _tack_id: &str,
        record: &PluginRecord,
    ) -> Result<()> {
        validate_identifier(&record.native_ids.plugin_id, "kimi plugin id")?;
        if !self.is_initialized(home) {
            return Ok(());
        }

        let installed_path = installed_json_path(home);
        let mut removed_entry = false;
        if installed_path.exists() {
            let mut installed_map = load_installed_json(&installed_path)?;
            if let Some(plugins) = installed_map
                .get_mut("plugins")
                .and_then(Value::as_array_mut)
            {
                let before = plugins.len();
                plugins.retain(|item| {
                    item.get("id").and_then(Value::as_str)
                        != Some(record.native_ids.plugin_id.as_str())
                });
                removed_entry = plugins.len() != before;
            }
            if removed_entry {
                write_json_atomic(
                    ctx.backups,
                    &installed_path,
                    &Value::Object(installed_map),
                    DEFAULT_INSTALLED_MODE,
                )?;
            }
        }

        let running = (self.is_kimi_running)(home);
        let managed_subdir = managed_dir_path(home).join(&record.native_ids.plugin_id);
        let managed_exists = std::fs::symlink_metadata(&managed_subdir).is_ok();
        if managed_exists {
            if running {
                push_kimi_reload_notice(ctx, home, true);
            } else {
                remove_path_with_guard(&managed_subdir, ctx.guard)?;
            }
        } else if running && removed_entry {
            push_kimi_reload_notice(ctx, home, false);
        }

        Ok(())
    }
}

fn plugins_dir_path(home: &Path) -> PathBuf {
    home.join("plugins")
}

fn installed_json_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("installed.json")
}

fn managed_dir_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("managed")
}

fn load_installed_json(path: &Path) -> Result<Map<String, Value>> {
    let mut map = match read_optional_json_object(path)? {
        Some(map) => map,
        None => {
            let mut empty = Map::new();
            empty.insert("version".to_string(), json!(1));
            empty.insert("plugins".to_string(), Value::Array(Vec::new()));
            return Ok(empty);
        }
    };

    if !map.contains_key("version") {
        map.insert("version".to_string(), json!(1));
    }
    match map.get("plugins") {
        None => {
            map.insert("plugins".to_string(), Value::Array(Vec::new()));
        }
        Some(Value::Array(items)) => {
            for item in items {
                if !item.is_object() {
                    return Err(TackError::Config {
                        path: Some(path.to_path_buf()),
                        message:
                            "each item in `plugins` of Kimi installed.json must be a JSON object"
                                .to_string(),
                    });
                }
            }
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: "`plugins` in Kimi installed.json must be a JSON array".to_string(),
            });
        }
    }
    Ok(map)
}

fn installed_entries(installed_map: &Map<String, Value>) -> Result<Vec<&Map<String, Value>>> {
    let Some(plugins_val) = installed_map.get("plugins") else {
        return Ok(Vec::new());
    };
    let arr = plugins_val.as_array().ok_or_else(|| TackError::Config {
        path: None,
        message: "`plugins` in Kimi installed.json must be a JSON array".to_string(),
    })?;
    arr.iter()
        .map(|v| {
            v.as_object().ok_or_else(|| TackError::Config {
                path: None,
                message: "Kimi installed.json plugin entry must be a JSON object".to_string(),
            })
        })
        .collect()
}

fn classify_kimi_origin(
    plugins_dir_norm: &Path,
    id: &str,
    source: Option<&str>,
    root: Option<&str>,
    original_source: Option<&str>,
    marketplace_source: Option<String>,
) -> ObservedOrigin {
    if source == Some("zip-url")
        && let Some(orig) = original_source
        && orig.starts_with(KIMI_OFFICIAL_ZIP_PREFIX)
    {
        return ObservedOrigin::HarnessLocal {
            reason: format!("official Kimi plugin ({orig})"),
        };
    }

    if source == Some("local-path") {
        if let Some(raw_root) = root
            && !raw_root.trim().is_empty()
        {
            let root_path = Path::new(raw_root);
            if matches!(canonicalize_or_normalize(root_path), Ok(ref canon) if !canon.starts_with(plugins_dir_norm))
            {
                return ObservedOrigin::LocalPath(
                    std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf()),
                );
            }
        }
        if let Some(orig) = original_source
            && !orig.trim().is_empty()
            && !looks_like_remote_url(orig)
        {
            let orig_path = Path::new(orig);
            if matches!(canonicalize_or_normalize(orig_path), Ok(ref canon) if !canon.starts_with(plugins_dir_norm))
            {
                return ObservedOrigin::LocalPath(
                    std::fs::canonicalize(orig_path).unwrap_or_else(|_| orig_path.to_path_buf()),
                );
            }
        }
    }

    if let Some(mp) = &marketplace_source
        && is_official_catalog(mp)
    {
        return ObservedOrigin::OfficialCatalog {
            marketplace: mp.clone(),
            selector: original_source.unwrap_or(id).to_string(),
        };
    }

    if let Some(orig) = original_source
        && (looks_like_remote_url(orig) || matches!(source, Some("git" | "git-url")))
    {
        return ObservedOrigin::GitUrl {
            url: orig.to_string(),
            rev: None,
            subpath: None,
            marketplace: marketplace_source,
        };
    }

    ObservedOrigin::HarnessLocal {
        reason: format!("Kimi plugin source `{}`", source.unwrap_or("unknown")),
    }
}

fn looks_like_remote_url(raw: &str) -> bool {
    raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with("ssh://")
        || raw.starts_with("git://")
        || raw.starts_with("git@")
}

fn upsert_installed_local_plugin(
    installed_map: &mut Map<String, Value>,
    native_name: &str,
    root_str: &str,
    enabled: bool,
    now_iso: &str,
) -> Result<bool> {
    let plugins = installed_map
        .entry("plugins".to_string())
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| TackError::Config {
            path: None,
            message: "`plugins` in Kimi installed.json must be a JSON array".to_string(),
        })?;

    if let Some(existing_obj) = plugins.iter_mut().find_map(|item| {
        let obj = item.as_object_mut()?;
        (obj.get("id").and_then(Value::as_str) == Some(native_name)).then_some(obj)
    }) {
        let root_changed = existing_obj.get("root").and_then(Value::as_str) != Some(root_str);
        let source_changed =
            existing_obj.get("source").and_then(Value::as_str) != Some("local-path");
        let enabled_changed = existing_obj.get("enabled").and_then(Value::as_bool) != Some(enabled);
        let orig_changed =
            existing_obj.get("originalSource").and_then(Value::as_str) != Some(root_str);

        if !(root_changed || source_changed || enabled_changed || orig_changed) {
            return Ok(false);
        }

        existing_obj.insert("root".to_string(), Value::String(root_str.to_string()));
        existing_obj.insert(
            "source".to_string(),
            Value::String("local-path".to_string()),
        );
        existing_obj.insert("enabled".to_string(), Value::Bool(enabled));
        existing_obj.insert(
            "originalSource".to_string(),
            Value::String(root_str.to_string()),
        );
        existing_obj.insert("updatedAt".to_string(), Value::String(now_iso.to_string()));
        return Ok(true);
    }

    plugins.push(json!({
        "id": native_name,
        "root": root_str,
        "source": "local-path",
        "enabled": enabled,
        "installedAt": now_iso,
        "updatedAt": now_iso,
        "originalSource": root_str,
        "origin": "custom",
    }));
    Ok(true)
}

fn now_iso_millis() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn validate_kimi_catalog_selector(selector: &str) -> Result<&str> {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.starts_with('-') {
        return Err(TackError::Config {
            path: None,
            message: format!("invalid Kimi catalog selector `{selector}`"),
        });
    }
    Ok(trimmed)
}

fn default_is_kimi_running(_home: &Path) -> bool {
    Command::new("pgrep")
        .args(["-x", "kimi"])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn push_kimi_reload_notice(
    ctx: &mut AdapterContext<'_>,
    home: &Path,
    deferred_managed_delete: bool,
) {
    if deferred_managed_delete {
        ctx.state.push_notice(format!(
            "Kimi Code is running for {}; deferred removing orphaned managed snapshot directory — run `/plugins reload` (or `/new`) in Kimi and `tack doctor --prune` after closing Kimi",
            home.display()
        ));
    } else {
        ctx.state.push_notice(format!(
            "Kimi Code is running for {}; run `/plugins reload` (or `/new`) in any open Kimi session",
            home.display()
        ));
    }
}
