use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus,
    read_git_origin_from_dir, read_optional_json_object, remove_path_with_guard,
    require_initialized, write_json_atomic,
};
use crate::catalog::is_official_catalog;
use crate::config::{PluginSpec, TargetKind};
use crate::detect::DetectedPlugin;
use crate::fs_atomic::CommandSpec;
use crate::paths::{canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_CONFIG_MODE: u32 = 0o600;
const AGY_MANIFEST_CANDIDATES: [&str; 3] = [
    ".antigravity-plugin/plugin.json",
    ".gemini-plugin/plugin.json",
    "plugin.json",
];

/// Antigravity (`agy`) adapter managing `~/.gemini/config/{plugins.json,config.json,import_manifest.json,plugins/*}`.
#[derive(Debug, Clone, Default)]
pub struct AgyAdapter;

struct AgyDirManifest {
    manifest_name: String,
    dir_basename: String,
    default_disabled: bool,
    marketplace: Option<String>,
}

struct SnapshotEntry {
    path: PathBuf,
    dir_basename: String,
    manifest_name: String,
    default_disabled: bool,
    marketplace: Option<String>,
}

impl TargetAdapter for AgyAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Agy
    }

    fn is_initialized(&self, home: &Path) -> bool {
        home.is_dir()
    }

    fn scan(&self, target_id: &str, home: &Path, state: &TackState) -> Result<Vec<ScannedPlugin>> {
        if !self.is_initialized(home) {
            return Ok(Vec::new());
        }

        let config_map = load_config_json(&config_json_path(home))?;
        let plugins_map = load_plugins_json(&plugins_json_path(home))?;
        let import_map = load_import_manifest(&import_manifest_path(home))?;
        let imported_sources = collect_import_sources(&import_map);

        let mut scanned = Vec::new();

        for snap in scan_snapshot_dirs(home)? {
            let enabled = config_plugin_enabled(&config_map, &snap.dir_basename)
                .unwrap_or(!snap.default_disabled);
            let origin = classify_snapshot_origin(target_id, &snap, &imported_sources, state);
            let selector = match &origin {
                ObservedOrigin::OfficialCatalog { selector, .. } => selector.clone(),
                _ => snap.manifest_name.clone(),
            };
            scanned.push(ScannedPlugin {
                native_id: snap.manifest_name,
                selector,
                enabled,
                origin,
                dir_basename: Some(snap.dir_basename),
            });
        }

        for entry_obj in plugins_entries(&plugins_map)? {
            let Some(raw_parent) = entry_obj.get("path").and_then(Value::as_str) else {
                continue;
            };
            let parent_path = Path::new(raw_parent);
            // Antigravity ignores relative and `~/`-prefixed paths in `plugins.json`.
            if !parent_path.is_absolute() {
                continue;
            }

            if let Some(include_val) = entry_obj.get("include_only") {
                if let Some(items) = include_val.as_array() {
                    for item in items {
                        let Some(dir_basename) = item.as_str() else {
                            continue;
                        };
                        if validate_identifier(dir_basename, "agy include_only entry").is_err() {
                            continue;
                        }
                        if let Some(plugin) = scan_local_plugin_entry(
                            &parent_path.join(dir_basename),
                            dir_basename,
                            &config_map,
                        )? {
                            scanned.push(plugin);
                        }
                    }
                }
            } else if parent_path.is_dir() {
                for entry in read_dir_sorted(parent_path)? {
                    if !entry.is_dir() {
                        continue;
                    }
                    let Some(dir_basename) = entry.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Some(plugin) =
                        scan_local_plugin_entry(&entry, dir_basename, &config_map)?
                    {
                        scanned.push(plugin);
                    }
                }
            }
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

        let config_map = load_config_json(&config_json_path(home))?;
        let plugins_map = load_plugins_json(&plugins_json_path(home))?;
        let snapshots = scan_snapshot_dirs(home)?;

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
                let Some(agy) = det.agy.as_ref() else {
                    return Ok(TargetStatus::Unsupported);
                };

                if let Some(snap) = snapshots.iter().find(|snap| {
                    (snap.dir_basename == agy.dir_basename
                        || snap.manifest_name == agy.manifest_name)
                        && canonicalize_or_normalize(&snap.path)
                            .map(|p| p != det.plugin_root)
                            .unwrap_or(true)
                }) {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "snapshot directory at {} shadows live plugin",
                        snap.path.display()
                    )));
                }

                let wired_in_plugins_json = det.plugin_root.parent().is_some_and(|parent| {
                    plugins_json_wires_dir(&plugins_map, parent, &agy.dir_basename)
                });
                if !wired_in_plugins_json || !det.plugin_root.is_dir() {
                    return Ok(TargetStatus::Missing);
                }

                let effective_enabled = config_plugin_enabled(&config_map, &agy.dir_basename)
                    .unwrap_or(!agy.default_disabled);
                if effective_enabled {
                    Ok(TargetStatus::Live(det.plugin_root.clone()))
                } else {
                    Ok(TargetStatus::Disabled)
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                let Some(selector) = catalog.get(&TargetKind::Agy) else {
                    return Ok(TargetStatus::Unsupported);
                };
                let selector = selector.trim();
                let (plugin_name, marketplace) = split_catalog_selector(selector)?;
                validate_identifier(plugin_name, "agy catalog plugin name")?;
                if let Some(mp) = marketplace {
                    validate_identifier(mp, "agy catalog marketplace")?;
                }
                let state_basename = state
                    .record(target_id, tack_id)
                    .and_then(|rec| rec.native_ids.dir_basename.as_deref());

                let matched = snapshots.iter().find(|snap| {
                    state_basename.is_some_and(|db| db == snap.dir_basename)
                        || snap.manifest_name == plugin_name
                        || snap.dir_basename == plugin_name
                });

                let Some(snap) = matched else {
                    return Ok(TargetStatus::Missing);
                };
                let effective_enabled = config_plugin_enabled(&config_map, &snap.dir_basename)
                    .unwrap_or(!snap.default_disabled);
                if effective_enabled {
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
        let agy = detected.agy.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Antigravity manifest"),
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

        let parent_dir = canon_root.parent().ok_or_else(|| TackError::InvalidPath {
            path: canon_root.clone(),
            reason: "Antigravity plugin root must have a parent directory".to_string(),
        })?;
        let canon_parent = canonicalize_or_normalize(parent_dir)?;
        let parent_str = parent_dir
            .to_str()
            .ok_or_else(|| TackError::InvalidPath {
                path: parent_dir.to_path_buf(),
                reason: "Antigravity plugin parent path must be valid UTF-8".to_string(),
            })?
            .to_string();

        let dir_basename = &agy.dir_basename;
        let manifest_name = &agy.manifest_name;
        validate_identifier(dir_basename, "agy directory basename")?;
        validate_identifier(manifest_name, "agy manifest name")?;

        let mut config_map = load_config_json(&config_json_path(home))?;
        let mut plugins_map = load_plugins_json(&plugins_json_path(home))?;

        // Step 1: Reject `dir_basename` collision with another active `agy` plugin.
        check_dir_basename_collision(
            ctx.state,
            target_id,
            tack_id,
            dir_basename,
            &canon_parent,
            &plugins_map,
            &config_map,
        )?;

        // Step 2: Clean up matching snapshot directories under `<home>/config/plugins/*` and `import_manifest.json`.
        let mut removed_snapshot_basenames = Vec::new();
        for snap in scan_snapshot_dirs(home)? {
            if snap.dir_basename == *dir_basename || snap.manifest_name == *manifest_name {
                let canon_snap = canonicalize_or_normalize(&snap.path)?;
                if canon_snap.starts_with(&canon_root) || canon_root.starts_with(&canon_snap) {
                    return Err(TackError::SourceProtection {
                        candidate: canon_snap,
                        protected: canon_root,
                    });
                }
                remove_path_with_guard(&snap.path, ctx.guard)?;
                if snap.dir_basename != *dir_basename {
                    removed_snapshot_basenames.push(snap.dir_basename);
                }
            }
        }

        let import_path = import_manifest_path(home);
        let mut import_map = load_import_manifest(&import_path)?;
        if remove_from_import_manifest(&mut import_map, manifest_name)? {
            write_json_atomic(
                ctx.backups,
                &import_path,
                &Value::Object(import_map),
                DEFAULT_CONFIG_MODE,
            )?;
        }

        // Step 3: Upsert `{ "path": "<canonical_parent_abs_path>", "include_only": [...] }` in `plugins.json`.
        upsert_plugins_json_entry(&mut plugins_map, &canon_parent, &parent_str, dir_basename)?;
        write_json_atomic(
            ctx.backups,
            &plugins_json_path(home),
            &Value::Object(plugins_map),
            DEFAULT_CONFIG_MODE,
        )?;

        // Step 4: Set `config.json["plugins"][<dir_basename>]["enabled"] = enabled`, preserving mode and sibling keys.
        for stale_basename in removed_snapshot_basenames {
            remove_config_plugin_entry(&mut config_map, &stale_basename);
        }
        set_config_plugin_enabled(&mut config_map, dir_basename, enabled)?;
        write_json_atomic(
            ctx.backups,
            &config_json_path(home),
            &Value::Object(config_map),
            DEFAULT_CONFIG_MODE,
        )?;

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::LiveLink,
            native_ids: NativeIds {
                plugin_id: manifest_name.clone(),
                marketplace_id: None,
                dir_basename: Some(dir_basename.clone()),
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
        let isolated_home = resolve_isolated_agy_home(home)?;

        let selector = selector.trim();
        let (plugin_name, marketplace) = split_catalog_selector(selector)?;
        validate_identifier(plugin_name, "agy catalog plugin name")?;
        if let Some(mp) = marketplace {
            validate_identifier(mp, "agy catalog marketplace")?;
        }

        let existing = find_installed_catalog_snapshot(home, plugin_name)?;
        let installed_dir_basename = if let Some(snap) = existing {
            snap.dir_basename
        } else {
            let before: BTreeSet<String> = scan_snapshot_dirs(home)?
                .into_iter()
                .map(|s| s.dir_basename)
                .collect();

            let output = ctx.runner.run(
                &CommandSpec {
                    program: "agy".to_string(),
                    args: vec![
                        "plugin".to_string(),
                        "install".to_string(),
                        selector.to_string(),
                    ],
                    env: vec![("HOME".to_string(), isolated_home)],
                    stdin: None,
                },
                &ctx.paths.empty_cwd,
            )?;
            if !output.success {
                return Err(TackError::CommandFailed {
                    program: "agy".to_string(),
                    message: format!(
                        "`agy plugin install {selector}` failed (exit {:?}): {}",
                        output.status_code,
                        output.stderr.trim()
                    ),
                });
            }

            if let Some(found) = find_installed_catalog_snapshot(home, plugin_name)? {
                found.dir_basename
            } else {
                let after = scan_snapshot_dirs(home)?;
                after
                    .into_iter()
                    .find(|s| !before.contains(&s.dir_basename))
                    .map(|s| s.dir_basename)
                    .unwrap_or_else(|| plugin_name.to_string())
            }
        };

        let mut config_map = load_config_json(&config_json_path(home))?;
        set_config_plugin_enabled(&mut config_map, &installed_dir_basename, enabled)?;
        write_json_atomic(
            ctx.backups,
            &config_json_path(home),
            &Value::Object(config_map),
            DEFAULT_CONFIG_MODE,
        )?;

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::Catalog,
            native_ids: NativeIds {
                plugin_id: selector.to_string(),
                marketplace_id: marketplace.map(str::to_string),
                dir_basename: Some(installed_dir_basename),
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
        let dir_basename = record
            .native_ids
            .dir_basename
            .as_deref()
            .unwrap_or_else(|| selector_plugin_name(&record.native_ids.plugin_id));
        validate_identifier(dir_basename, "agy directory basename")?;

        let mut config_map = load_config_json(&config_json_path(home))?;
        set_config_plugin_enabled(&mut config_map, dir_basename, enabled)?;
        write_json_atomic(
            ctx.backups,
            &config_json_path(home),
            &Value::Object(config_map),
            DEFAULT_CONFIG_MODE,
        )?;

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
        if !self.is_initialized(home) {
            return Ok(());
        }

        let dir_basename = record
            .native_ids
            .dir_basename
            .as_deref()
            .unwrap_or_else(|| selector_plugin_name(&record.native_ids.plugin_id));
        let manifest_name = selector_plugin_name(&record.native_ids.plugin_id);

        if record.mode == SyncMode::Catalog {
            for snap in scan_snapshot_dirs(home)? {
                if snap.dir_basename == dir_basename || snap.manifest_name == manifest_name {
                    remove_path_with_guard(&snap.path, ctx.guard)?;
                }
            }
            let import_path = import_manifest_path(home);
            if import_path.exists() {
                let mut import_map = load_import_manifest(&import_path)?;
                if remove_from_import_manifest(&mut import_map, manifest_name)? {
                    write_json_atomic(
                        ctx.backups,
                        &import_path,
                        &Value::Object(import_map),
                        DEFAULT_CONFIG_MODE,
                    )?;
                }
            }
        } else {
            let p_path = plugins_json_path(home);
            if p_path.exists() {
                let mut plugins_map = load_plugins_json(&p_path)?;
                if remove_from_plugins_json(&mut plugins_map, dir_basename)? {
                    write_json_atomic(
                        ctx.backups,
                        &p_path,
                        &Value::Object(plugins_map),
                        DEFAULT_CONFIG_MODE,
                    )?;
                }
            }
        }

        let cfg_path = config_json_path(home);
        if cfg_path.exists() {
            let mut config_map = load_config_json(&cfg_path)?;
            if remove_config_plugin_entry(&mut config_map, dir_basename) {
                write_json_atomic(
                    ctx.backups,
                    &cfg_path,
                    &Value::Object(config_map),
                    DEFAULT_CONFIG_MODE,
                )?;
            }
        }

        Ok(())
    }
}

fn config_dir_path(home: &Path) -> PathBuf {
    home.join("config")
}

fn plugins_dir_path(home: &Path) -> PathBuf {
    config_dir_path(home).join("plugins")
}

fn plugins_json_path(home: &Path) -> PathBuf {
    config_dir_path(home).join("plugins.json")
}

fn import_manifest_path(home: &Path) -> PathBuf {
    config_dir_path(home).join("import_manifest.json")
}

fn config_json_path(home: &Path) -> PathBuf {
    config_dir_path(home).join("config.json")
}

fn load_config_json(path: &Path) -> Result<Map<String, Value>> {
    let mut map = read_optional_json_object(path)?.unwrap_or_default();
    if let Some(plugins_val) = map.get("plugins")
        && !plugins_val.is_object()
    {
        return Err(TackError::Config {
            path: Some(path.to_path_buf()),
            message: "`plugins` in Antigravity config.json must be a JSON object".to_string(),
        });
    }
    if !map.contains_key("plugins") {
        map.insert("plugins".to_string(), Value::Object(Map::new()));
    }
    Ok(map)
}

fn load_plugins_json(path: &Path) -> Result<Map<String, Value>> {
    let mut map = read_optional_json_object(path)?.unwrap_or_default();
    match map.get("entries") {
        None => {
            map.insert("entries".to_string(), Value::Array(Vec::new()));
        }
        Some(Value::Array(items)) => {
            for item in items {
                if !item.is_object() {
                    return Err(TackError::Config {
                        path: Some(path.to_path_buf()),
                        message: "each item in `entries` of plugins.json must be a JSON object"
                            .to_string(),
                    });
                }
            }
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: "`entries` in Antigravity plugins.json must be a JSON array".to_string(),
            });
        }
    }
    Ok(map)
}

fn load_import_manifest(path: &Path) -> Result<Map<String, Value>> {
    let mut map = read_optional_json_object(path)?.unwrap_or_default();
    match map.get("imports") {
        None => {
            map.insert("imports".to_string(), Value::Array(Vec::new()));
        }
        Some(Value::Array(_)) => {}
        Some(_) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: "`imports` in Antigravity import_manifest.json must be a JSON array"
                    .to_string(),
            });
        }
    }
    Ok(map)
}

fn plugins_entries(plugins_map: &Map<String, Value>) -> Result<Vec<&Map<String, Value>>> {
    let Some(entries_val) = plugins_map.get("entries") else {
        return Ok(Vec::new());
    };
    let arr = entries_val.as_array().ok_or_else(|| TackError::Config {
        path: None,
        message: "`entries` in Antigravity plugins.json must be a JSON array".to_string(),
    })?;
    arr.iter()
        .map(|v| {
            v.as_object().ok_or_else(|| TackError::Config {
                path: None,
                message: "plugins.json entry must be a JSON object".to_string(),
            })
        })
        .collect()
}

fn config_plugin_enabled(config_map: &Map<String, Value>, dir_basename: &str) -> Option<bool> {
    config_map
        .get("plugins")?
        .as_object()?
        .get(dir_basename)?
        .as_object()?
        .get("enabled")?
        .as_bool()
}

fn set_config_plugin_enabled(
    config_map: &mut Map<String, Value>,
    dir_basename: &str,
    enabled: bool,
) -> Result<()> {
    let plugins_obj = config_map
        .entry("plugins".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| TackError::Config {
            path: None,
            message: "`plugins` in Antigravity config.json must be a JSON object".to_string(),
        })?;
    let plugin_entry = plugins_obj
        .entry(dir_basename.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !plugin_entry.is_object() {
        *plugin_entry = Value::Object(Map::new());
    }
    if let Some(obj) = plugin_entry.as_object_mut() {
        obj.insert("enabled".to_string(), Value::Bool(enabled));
    }
    Ok(())
}

fn remove_config_plugin_entry(config_map: &mut Map<String, Value>, dir_basename: &str) -> bool {
    let Some(plugins_obj) = config_map.get_mut("plugins").and_then(Value::as_object_mut) else {
        return false;
    };
    plugins_obj.remove(dir_basename).is_some()
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = std::fs::read_dir(dir).map_err(|source| TackError::IoAt {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut paths = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: dir.to_path_buf(),
            source,
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn read_agy_dir_manifest(plugin_dir: &Path, dir_basename: &str) -> Result<Option<AgyDirManifest>> {
    if !plugin_dir.is_dir() {
        return Ok(None);
    }
    let Some(manifest_path) = AGY_MANIFEST_CANDIDATES
        .iter()
        .map(|rel| plugin_dir.join(rel))
        .find(|p| p.is_file())
    else {
        return Ok(None);
    };

    let raw = std::fs::read_to_string(&manifest_path).map_err(|source| TackError::IoAt {
        path: manifest_path.clone(),
        source,
    })?;
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let value: Value = serde_json::from_str(body).map_err(|err| TackError::Config {
        path: Some(manifest_path.clone()),
        message: format!("invalid JSON: {err}"),
    })?;
    let obj = value.as_object().ok_or_else(|| TackError::Config {
        path: Some(manifest_path.clone()),
        message: "expected top-level JSON object".to_string(),
    })?;

    let manifest_name = match obj.get("name") {
        None | Some(Value::Null) => dir_basename.to_string(),
        Some(Value::String(name)) => {
            validate_identifier(name, "agy manifest name")?;
            name.clone()
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(manifest_path),
                message: "field `name` must be a string".to_string(),
            });
        }
    };
    let default_disabled = obj
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let marketplace = obj
        .get("marketplace")
        .or_else(|| obj.get("catalog"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(Some(AgyDirManifest {
        manifest_name,
        dir_basename: dir_basename.to_string(),
        default_disabled,
        marketplace,
    }))
}

fn scan_local_plugin_entry(
    plugin_dir: &Path,
    dir_basename: &str,
    config_map: &Map<String, Value>,
) -> Result<Option<ScannedPlugin>> {
    let Some(manifest) = read_agy_dir_manifest(plugin_dir, dir_basename)? else {
        return Ok(None);
    };
    let enabled =
        config_plugin_enabled(config_map, dir_basename).unwrap_or(!manifest.default_disabled);
    let canon_dir = std::fs::canonicalize(plugin_dir).unwrap_or_else(|_| plugin_dir.to_path_buf());
    Ok(Some(ScannedPlugin {
        native_id: manifest.manifest_name.clone(),
        selector: manifest.manifest_name,
        enabled,
        origin: ObservedOrigin::LocalPath(canon_dir),
        dir_basename: Some(manifest.dir_basename),
    }))
}

fn scan_snapshot_dirs(home: &Path) -> Result<Vec<SnapshotEntry>> {
    let plugins_dir = plugins_dir_path(home);
    if !plugins_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for subdir in read_dir_sorted(&plugins_dir)? {
        if !subdir.is_dir() {
            continue;
        }
        let Some(dir_basename) = subdir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(manifest) = read_agy_dir_manifest(&subdir, dir_basename)? else {
            continue;
        };
        out.push(SnapshotEntry {
            path: subdir,
            dir_basename: manifest.dir_basename,
            manifest_name: manifest.manifest_name,
            default_disabled: manifest.default_disabled,
            marketplace: manifest.marketplace,
        });
    }
    Ok(out)
}

fn collect_import_sources(import_map: &Map<String, Value>) -> Vec<(String, Option<String>)> {
    let Some(items) = import_map.get("imports").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if let Some(name) = item.as_str() {
            out.push((name.to_string(), None));
        } else if let Some(obj) = item.as_object()
            && let Some(name) = obj.get("name").and_then(Value::as_str)
        {
            let source = obj
                .get("source")
                .and_then(Value::as_str)
                .map(str::to_string);
            out.push((name.to_string(), source));
        }
    }
    out
}

fn classify_snapshot_origin(
    target_id: &str,
    snap: &SnapshotEntry,
    imported_sources: &[(String, Option<String>)],
    state: &TackState,
) -> ObservedOrigin {
    if let Some(records) = state.target_records(target_id) {
        for rec in records.values() {
            if rec.mode == SyncMode::Catalog
                && (rec.native_ids.dir_basename.as_deref() == Some(snap.dir_basename.as_str())
                    || selector_plugin_name(&rec.native_ids.plugin_id) == snap.manifest_name)
                && let Some(mp) = &rec.native_ids.marketplace_id
            {
                let selector = if rec.native_ids.plugin_id.contains('@') {
                    rec.native_ids.plugin_id.clone()
                } else {
                    format!("{}@{mp}", snap.manifest_name)
                };
                return ObservedOrigin::OfficialCatalog {
                    marketplace: mp.clone(),
                    selector,
                };
            }
        }
    }

    if let Some(mp) = &snap.marketplace
        && is_official_catalog(mp)
    {
        return ObservedOrigin::OfficialCatalog {
            marketplace: mp.clone(),
            selector: format!("{}@{mp}", snap.manifest_name),
        };
    }

    if let Some((_, Some(source))) = imported_sources
        .iter()
        .find(|(name, _)| name == &snap.manifest_name)
        && is_official_catalog(source)
    {
        return ObservedOrigin::OfficialCatalog {
            marketplace: source.clone(),
            selector: format!("{}@{source}", snap.manifest_name),
        };
    }

    if let Some(url) = read_git_origin_from_dir(&snap.path) {
        return ObservedOrigin::GitUrl {
            url,
            rev: None,
            subpath: None,
            marketplace: None,
        };
    }

    ObservedOrigin::HarnessLocal {
        reason: format!("harness-local snapshot at {}", snap.path.display()),
    }
}

fn plugins_json_wires_dir(
    plugins_map: &Map<String, Value>,
    expected_parent: &Path,
    dir_basename: &str,
) -> bool {
    let Ok(canon_expected_parent) = canonicalize_or_normalize(expected_parent) else {
        return false;
    };
    let Ok(entries) = plugins_entries(plugins_map) else {
        return false;
    };

    entries.iter().any(|entry| {
        let Some(raw_path) = entry.get("path").and_then(Value::as_str) else {
            return false;
        };
        let p = Path::new(raw_path);
        if !p.is_absolute() {
            return false;
        }
        let Ok(canon_entry_parent) = canonicalize_or_normalize(p) else {
            return false;
        };
        if canon_entry_parent != canon_expected_parent {
            return false;
        }
        match entry.get("include_only") {
            None | Some(Value::Null) => true,
            Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(dir_basename)),
            Some(_) => false,
        }
    })
}

fn check_dir_basename_collision(
    state: &TackState,
    target_id: &str,
    tack_id: &str,
    dir_basename: &str,
    canon_parent: &Path,
    plugins_map: &Map<String, Value>,
    config_map: &Map<String, Value>,
) -> Result<()> {
    if let Some(records) = state.target_records(target_id) {
        for (other_id, rec) in records {
            if other_id != tack_id
                && rec.owned_by_tack
                && matches!(
                    rec.disposition,
                    Disposition::ManagedActive | Disposition::ManagedDisabled
                )
                && rec.native_ids.dir_basename.as_deref() == Some(dir_basename)
            {
                return Err(TackError::Config {
                    path: None,
                    message: format!(
                        "Antigravity directory basename `{dir_basename}` is already wired by plugin `{other_id}`"
                    ),
                });
            }
        }
    }

    let self_owns_basename = state.record(target_id, tack_id).is_some_and(|rec| {
        rec.owned_by_tack
            && matches!(
                rec.disposition,
                Disposition::ManagedActive | Disposition::ManagedDisabled
            )
            && rec.native_ids.dir_basename.as_deref() == Some(dir_basename)
    });

    for entry in plugins_entries(plugins_map)? {
        let Some(raw_path) = entry.get("path").and_then(Value::as_str) else {
            continue;
        };
        let entry_path = Path::new(raw_path);
        if !entry_path.is_absolute() {
            continue;
        }
        let canon_entry_parent = canonicalize_or_normalize(entry_path)?;
        if canon_entry_parent == canon_parent {
            continue;
        }
        let has_explicit_include = entry.get("include_only").is_some_and(Value::is_array);
        let includes_basename = match entry.get("include_only") {
            Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(dir_basename)),
            None | Some(Value::Null) => entry_path.join(dir_basename).is_dir(),
            Some(_) => false,
        };
        if !includes_basename {
            continue;
        }

        // Allow migrating a tack-owned `include_only` entry across parent directories for the same `tack_id`.
        if self_owns_basename && has_explicit_include {
            continue;
        }

        let candidate_dir = entry_path.join(dir_basename);
        let manifest = read_agy_dir_manifest(&candidate_dir, dir_basename)
            .ok()
            .flatten();
        if entry.get("include_only").is_none_or(Value::is_null) && manifest.is_none() {
            continue;
        }
        let default_disabled = manifest.is_some_and(|m| m.default_disabled);
        let is_active =
            config_plugin_enabled(config_map, dir_basename).unwrap_or(!default_disabled);
        if is_active {
            return Err(TackError::Config {
                path: None,
                message: format!(
                    "Antigravity directory basename `{dir_basename}` collides with already-active entry under `{raw_path}`"
                ),
            });
        }
    }

    Ok(())
}

fn remove_from_import_manifest(
    import_map: &mut Map<String, Value>,
    manifest_name: &str,
) -> Result<bool> {
    let Some(items) = import_map.get_mut("imports").and_then(Value::as_array_mut) else {
        return Ok(false);
    };
    let before_len = items.len();
    items.retain(|item| {
        if let Some(s) = item.as_str() {
            return s != manifest_name;
        }
        if let Some(obj) = item.as_object()
            && let Some(name) = obj.get("name").and_then(Value::as_str)
        {
            return name != manifest_name;
        }
        true
    });
    Ok(items.len() != before_len)
}

fn upsert_plugins_json_entry(
    plugins_map: &mut Map<String, Value>,
    canon_parent: &Path,
    parent_str: &str,
    dir_basename: &str,
) -> Result<()> {
    let entries = plugins_map
        .entry("entries".to_string())
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| TackError::Config {
            path: None,
            message: "`entries` in Antigravity plugins.json must be a JSON array".to_string(),
        })?;

    // Remove `dir_basename` from any stale entry pointing at a different parent directory.
    let mut matched_idx: Option<usize> = None;
    let mut retained = Vec::with_capacity(entries.len());

    for entry in entries.drain(..) {
        let mut obj = match entry {
            Value::Object(obj) => obj,
            other => {
                retained.push(other);
                continue;
            }
        };

        let same_parent = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|raw| Path::new(raw).is_absolute())
            .and_then(|raw| canonicalize_or_normalize(Path::new(raw)).ok())
            .is_some_and(|canon| canon == canon_parent);

        if same_parent {
            match matched_idx {
                None => {
                    matched_idx = Some(retained.len());
                    retained.push(Value::Object(obj));
                }
                Some(idx) => {
                    if let Some(Value::Array(more_items)) = obj.get("include_only")
                        && let Some(Value::Object(first_obj)) = retained.get_mut(idx)
                    {
                        let existing = first_obj
                            .entry("include_only".to_string())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Some(arr) = existing.as_array_mut() {
                            arr.extend(more_items.iter().cloned());
                        }
                    }
                }
            }
            continue;
        }

        if let Some(Value::Array(items)) = obj.get_mut("include_only") {
            items.retain(|v| v.as_str() != Some(dir_basename));
            if items.is_empty() {
                continue;
            }
        }
        retained.push(Value::Object(obj));
    }

    if let Some(idx) = matched_idx {
        let obj = retained[idx].as_object_mut().expect("object entry");
        obj.insert("path".to_string(), Value::String(parent_str.to_string()));
        let mut names = BTreeSet::new();
        if let Some(Value::Array(items)) = obj.get("include_only") {
            for item in items {
                if let Some(s) = item.as_str() {
                    names.insert(s.to_string());
                }
            }
        }
        names.insert(dir_basename.to_string());
        obj.insert(
            "include_only".to_string(),
            Value::Array(names.into_iter().map(Value::String).collect()),
        );
    } else {
        retained.push(json!({
            "path": parent_str,
            "include_only": [dir_basename],
        }));
    }

    *entries = retained;
    Ok(())
}

fn remove_from_plugins_json(
    plugins_map: &mut Map<String, Value>,
    dir_basename: &str,
) -> Result<bool> {
    let Some(entries) = plugins_map.get_mut("entries").and_then(Value::as_array_mut) else {
        return Ok(false);
    };

    let mut changed = false;
    let mut retained = Vec::with_capacity(entries.len());

    for entry in entries.drain(..) {
        let mut obj = match entry {
            Value::Object(obj) => obj,
            other => {
                retained.push(other);
                continue;
            }
        };

        if let Some(Value::Array(items)) = obj.get_mut("include_only") {
            let before = items.len();
            items.retain(|v| v.as_str() != Some(dir_basename));
            if items.len() != before {
                changed = true;
            }
            if items.is_empty() {
                continue;
            }
        }
        retained.push(Value::Object(obj));
    }

    *entries = retained;
    Ok(changed)
}

fn resolve_isolated_agy_home(home: &Path) -> Result<PathBuf> {
    if home.file_name() == Some(OsStr::new(".gemini"))
        && let Some(parent) = home.parent()
        && !parent.as_os_str().is_empty()
    {
        return Ok(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
    }

    if let Some(env_home) = std::env::var_os("HOME") {
        let env_home_path = PathBuf::from(&env_home);
        let default_gemini = env_home_path.join(".gemini");
        if let (Ok(canon_home), Ok(canon_default)) = (
            std::fs::canonicalize(home),
            std::fs::canonicalize(&default_gemini),
        ) && canon_home == canon_default
        {
            return Ok(env_home_path);
        }
    }

    Err(TackError::Config {
        path: Some(home.to_path_buf()),
        message: format!(
            "Antigravity catalog installs require target home to end in `.gemini` (or match `$HOME/.gemini`); got `{}`",
            home.display()
        ),
    })
}

fn split_catalog_selector(selector: &str) -> Result<(&str, Option<&str>)> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(TackError::Config {
            path: None,
            message: "catalog selector must not be empty".to_string(),
        });
    }
    if let Some((name, mp)) = trimmed.split_once('@') {
        if name.is_empty() || mp.is_empty() {
            return Err(TackError::Config {
                path: None,
                message: format!("invalid catalog selector `{selector}`"),
            });
        }
        Ok((name, Some(mp)))
    } else {
        Ok((trimmed, None))
    }
}

fn selector_plugin_name(selector: &str) -> &str {
    selector.split('@').next().unwrap_or(selector)
}

fn find_installed_catalog_snapshot(
    home: &Path,
    plugin_name: &str,
) -> Result<Option<SnapshotEntry>> {
    let snapshots = scan_snapshot_dirs(home)?;
    Ok(snapshots
        .into_iter()
        .find(|snap| snap.manifest_name == plugin_name || snap.dir_basename == plugin_name))
}
