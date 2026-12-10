use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value, json};

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus, abs_env_path,
    normalize_safe_subpath, read_optional_json_object, remove_path_with_guard, require_initialized,
    safe_join_rel, split_catalog_selector, split_optional_selector, would_release_marketplace,
    write_json_atomic,
};
use crate::catalog::is_official_catalog;
use crate::config::{PluginSpec, TargetKind};
use crate::detect::{
    DetectedPlugin, EvenerSupport, is_evener_kebab_case, validate_evener_marketplace_name,
};
use crate::fs_atomic::{CommandSpec, TackLock, atomic_write_no_backup};
use crate::paths::{canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_JSON_MODE: u32 = 0o644;
const TACK_MP_PREFIX: &str = "tack-";

/// Evener (`evener`) adapter managing `<home>/plugins/{installed_plugins.json,known_marketplaces.json,.lock}`
/// and `evener-marketplaces/tack-<tack_id>/`.
#[derive(Debug, Clone, Default)]
pub struct EvenerAdapter;

#[derive(Debug, Clone)]
enum SourceWiringMode {
    DirectDirectory { mp_name: String },
    WrapperDirectory { mp_name: String },
}

impl SourceWiringMode {
    fn mp_name(&self) -> &str {
        match self {
            Self::DirectDirectory { mp_name } | Self::WrapperDirectory { mp_name } => mp_name,
        }
    }
}

impl TargetAdapter for EvenerAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Evener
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

        let installed_map = load_installed_plugins(&installed_plugins_path(home))?;
        let known_marketplaces = load_known_marketplaces(&known_marketplaces_path(home))?;
        let plugins_dir_norm = canonicalize_or_normalize(&plugins_dir_path(home))?;

        let Some(plugins_obj) = installed_map.get("plugins").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };

        let mut scanned = Vec::new();
        for (selector, entries_val) in plugins_obj {
            let Some(entries) = entries_val.as_array() else {
                continue;
            };
            let Some(entry) = entries.first().and_then(Value::as_object) else {
                continue;
            };

            let (native_id, mp_opt) = match split_optional_selector(selector) {
                Some((name, mp)) => {
                    validate_identifier(name, "evener plugin id")?;
                    validate_identifier(mp, "evener marketplace id")?;
                    (name.to_string(), Some(mp.to_string()))
                }
                None => {
                    validate_identifier(selector, "evener plugin id")?;
                    (selector.to_string(), None)
                }
            };

            let enabled = entry
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let origin = classify_evener_origin(
                &plugins_dir_norm,
                selector,
                mp_opt.as_deref(),
                entry,
                &known_marketplaces,
            );

            scanned.push(ScannedPlugin {
                native_id,
                selector: selector.clone(),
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

        validate_identifier(tack_id, "tack plugin id")?;
        let installed_map = load_installed_plugins(&installed_plugins_path(home))?;
        let known_marketplaces = load_known_marketplaces(&known_marketplaces_path(home))?;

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
                let Some(evener) = det.evener.as_ref() else {
                    return Ok(TargetStatus::Unsupported);
                };
                validate_evener_native_name(&evener.native_name, "evener manifest name")?;
                let canon_root = canonicalize_or_normalize(&det.plugin_root)?;

                let mode =
                    choose_source_wiring_mode(&canon_root, tack_id, evener, &known_marketplaces)?;
                let expected_mp = mode.mp_name();
                let expected_selector = format!("{}@{expected_mp}", evener.native_name);

                let installed_entry_opt = installed_entry(&installed_map, &expected_selector);
                let other_selector = find_other_selectors(
                    &installed_map,
                    &evener.native_name,
                    &expected_selector,
                    true,
                )
                .into_iter()
                .next();

                let Some(entry) = installed_entry_opt else {
                    if let Some(shadow) = other_selector {
                        return Ok(TargetStatus::SnapshotDrift(format!(
                            "Evener plugin `{shadow}` shadows `{expected_selector}`"
                        )));
                    }
                    return Ok(TargetStatus::Missing);
                };

                if let Some(shadow) = other_selector {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "duplicate Evener plugin `{shadow}` coexists with `{expected_selector}`"
                    )));
                }

                let raw_install_path = entry
                    .get("installPath")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let install_path = Path::new(raw_install_path);
                if raw_install_path.is_empty()
                    || !install_path.is_absolute()
                    || !install_path.is_dir()
                    || !canonicalize_or_normalize(install_path).is_ok_and(|p| p == canon_root)
                {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "Evener installPath for `{expected_selector}` is {} (expected {})",
                        if raw_install_path.is_empty() {
                            "<unset>"
                        } else {
                            raw_install_path
                        },
                        canon_root.display()
                    )));
                }

                if entry.get("autoUpgrade").and_then(Value::as_bool) == Some(true) {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "Evener plugin `{expected_selector}` has autoUpgrade enabled for an in-place install"
                    )));
                }

                if let Some(expected_version) = evener.version.as_deref() {
                    let installed_version = entry.get("version").and_then(Value::as_str);
                    if installed_version != Some(expected_version) {
                        return Ok(TargetStatus::SnapshotDrift(format!(
                            "Evener plugin `{expected_selector}` version {:?} does not match manifest version {expected_version:?}",
                            installed_version.unwrap_or("<unset>")
                        )));
                    }
                }

                match &mode {
                    SourceWiringMode::DirectDirectory { mp_name } => {
                        let Some(mp_entry) =
                            known_marketplaces.get(mp_name).and_then(Value::as_object)
                        else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener marketplace `{mp_name}` is missing from known_marketplaces.json"
                            )));
                        };
                        if !known_marketplace_points_to_dir(mp_entry, &canon_root) {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener marketplace `{mp_name}` does not point to {}",
                                canon_root.display()
                            )));
                        }
                    }
                    SourceWiringMode::WrapperDirectory { mp_name } => {
                        let Some(mp_entry) =
                            known_marketplaces.get(mp_name).and_then(Value::as_object)
                        else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace `{mp_name}` is missing from known_marketplaces.json"
                            )));
                        };
                        let Some(mp_root) = extract_directory_marketplace_path(mp_entry) else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace `{mp_name}` is not a directory marketplace"
                            )));
                        };
                        let Ok(canon_mp_root) = canonicalize_or_normalize(&mp_root) else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace `{mp_name}` has invalid path {}",
                                mp_root.display()
                            )));
                        };
                        if !known_marketplace_points_to_dir(mp_entry, &canon_mp_root) {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace `{mp_name}` installLocation does not match source path"
                            )));
                        }
                        if let Some(mp_rec) = state.marketplace(target_id, mp_name)
                            && !mp_rec.source.is_empty()
                            && canonicalize_or_normalize(Path::new(&mp_rec.source)).ok()
                                != Some(canon_mp_root)
                        {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace `{mp_name}` points to {} (expected {})",
                                mp_root.display(),
                                mp_rec.source
                            )));
                        }
                        let mp_json_path = mp_root.join(".claude-plugin/marketplace.json");
                        if !wrapper_marketplace_points_to_dir(
                            &mp_json_path,
                            mp_name,
                            &evener.native_name,
                            &canon_root,
                        ) {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Evener wrapper marketplace manifest {} does not point to {}",
                                mp_json_path.display(),
                                canon_root.display()
                            )));
                        }
                    }
                }

                let enabled = entry
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if enabled {
                    Ok(TargetStatus::Live(det.plugin_root.clone()))
                } else {
                    Ok(TargetStatus::Disabled)
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                let Some(selector) = catalog.get(&TargetKind::Evener) else {
                    return Ok(TargetStatus::Unsupported);
                };
                let selector = selector.trim();
                let (plugin_name, mp_name) = split_catalog_selector(selector, "Evener")?;
                validate_identifier(plugin_name, "evener catalog plugin id")?;
                validate_evener_marketplace_name(mp_name, "evener catalog marketplace id")?;

                let Some(entry) = installed_entry(&installed_map, selector) else {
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
        validate_identifier(tack_id, "tack plugin id")?;
        validate_evener_marketplace_name(&tack_marketplace_name(tack_id), "evener marketplace id")?;

        let evener = detected.evener.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Evener manifest"),
        })?;
        validate_evener_native_name(&evener.native_name, "evener manifest name")?;

        let canon_root =
            std::fs::canonicalize(&detected.plugin_root).map_err(|source| TackError::IoAt {
                path: detected.plugin_root.clone(),
                source,
            })?;
        check_evener_source_protection(home, ctx, &canon_root)?;
        let canon_root_str = path_utf8(&canon_root, "Evener plugin root")?;

        let _lock = TackLock::acquire_exclusive(&store_lock_path(home))?;

        let known_path = known_marketplaces_path(home);
        let installed_path = installed_plugins_path(home);
        let mut known_marketplaces = load_known_marketplaces(&known_path)?;
        let mut installed_map = load_installed_plugins(&installed_path)?;

        let mode = choose_source_wiring_mode(&canon_root, tack_id, evener, &known_marketplaces)?;
        let now = now_iso_millis();

        let (mp_name, mp_location_canon, mp_location_str, mp_owned_by_tack, plugin_source_val) =
            match &mode {
                SourceWiringMode::DirectDirectory { mp_name } => {
                    let already_known = known_marketplaces.contains_key(mp_name);
                    let mp_owned_by_tack = ctx
                        .state
                        .marketplace(target_id, mp_name)
                        .map(|m| m.owned_by_tack)
                        .unwrap_or(!already_known);
                    (
                        mp_name.clone(),
                        canon_root.clone(),
                        canon_root_str.clone(),
                        mp_owned_by_tack,
                        json!({
                            "source": "directory",
                            "path": "./",
                            "rel": true,
                        }),
                    )
                }
                SourceWiringMode::WrapperDirectory { mp_name } => {
                    let mp_root = ctx.paths.evener_mp_dir.join(mp_name);
                    write_wrapper_marketplace_json(
                        &mp_root,
                        mp_name,
                        &evener.native_name,
                        &canon_root_str,
                    )?;
                    let canon_mp_root = canonicalize_or_normalize(&mp_root)?;
                    let mp_root_str = path_utf8(&canon_mp_root, "Evener wrapper marketplace")?;
                    (
                        mp_name.clone(),
                        canon_mp_root,
                        mp_root_str,
                        true,
                        json!({
                            "source": "directory",
                            "path": canon_root_str,
                        }),
                    )
                }
            };

        let needs_mp_upsert = match known_marketplaces.get(&mp_name).and_then(Value::as_object) {
            Some(existing) => {
                !known_marketplace_points_to_dir(existing, &mp_location_canon)
                    || optional_nonempty_str(existing, "installLocation").is_none()
            }
            None => true,
        };
        if needs_mp_upsert || !known_path.exists() {
            known_marketplaces.insert(
                mp_name.clone(),
                json!({
                    "source": {
                        "source": "directory",
                        "path": mp_location_str,
                    },
                    "installLocation": mp_location_str,
                    "lastUpdated": now,
                }),
            );
            write_json_atomic(
                ctx.backups,
                &known_path,
                &Value::Object(known_marketplaces.clone()),
                DEFAULT_JSON_MODE,
            )?;
        }

        let new_selector = format!("{}@{mp_name}", evener.native_name);
        let mut old_selectors = BTreeSet::new();
        for sel in find_other_selectors(&installed_map, &evener.native_name, &new_selector, false) {
            old_selectors.insert(sel);
        }

        let prev_rec_mp = ctx
            .state
            .record(target_id, tack_id)
            .and_then(|rec| {
                let (_p_name, mp_opt, prev_sel) =
                    resolve_record_selector(rec.mode, &rec.native_ids).ok()?;
                if prev_sel != new_selector
                    && installed_map
                        .get("plugins")
                        .and_then(Value::as_object)
                        .is_some_and(|m| m.contains_key(&prev_sel))
                {
                    old_selectors.insert(prev_sel);
                }
                mp_opt
            })
            .filter(|mp| mp != &mp_name);

        let expected_version = evener.version.as_deref().unwrap_or("unknown");
        let plugins_dir_norm = canonicalize_or_normalize(&plugins_dir_path(home))?;
        let installed_changed = upsert_installed_in_place_plugin(
            &mut installed_map,
            &new_selector,
            &old_selectors,
            &canon_root,
            &canon_root_str,
            expected_version,
            enabled,
            &plugin_source_val,
            &plugins_dir_norm,
            &now,
        )?;
        if installed_changed || !installed_path.exists() {
            installed_map.insert("version".to_string(), json!(2));
            write_json_atomic(
                ctx.backups,
                &installed_path,
                &Value::Object(installed_map),
                DEFAULT_JSON_MODE,
            )?;
        }

        let mut old_mps_to_release = BTreeSet::new();
        for old_sel in &old_selectors {
            if let Some((_, old_mp)) = split_optional_selector(old_sel)
                && old_mp != mp_name
            {
                old_mps_to_release.insert(old_mp.to_string());
            }
        }
        if let Some(prev_mp) = prev_rec_mp {
            old_mps_to_release.insert(prev_mp);
        }

        for old_mp in old_mps_to_release {
            let allow_unstated = old_mp == tack_marketplace_name(tack_id);
            cleanup_evener_marketplace_if_released(
                ctx,
                target_id,
                &known_path,
                &mut known_marketplaces,
                tack_id,
                &old_mp,
                allow_unstated,
            )?;
        }

        ctx.state.acquire_marketplace(
            target_id,
            &mp_name,
            mp_owned_by_tack,
            &mp_location_str,
            tack_id,
        );

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::LiveLink,
            native_ids: NativeIds {
                plugin_id: evener.native_name.clone(),
                marketplace_id: Some(mp_name),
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
        tack_id: &str,
        selector: &str,
        enabled: bool,
    ) -> Result<PluginRecord> {
        require_initialized(self, target_id, home)?;
        validate_identifier(tack_id, "tack plugin id")?;
        let selector = selector.trim();
        let (plugin_name, mp_name) = split_catalog_selector(selector, "Evener")?;
        validate_identifier(plugin_name, "evener catalog plugin id")?;
        validate_evener_marketplace_name(mp_name, "evener catalog marketplace id")?;

        let installed_path = installed_plugins_path(home);
        let installed_before = load_installed_plugins(&installed_path)?;

        if installed_entry(&installed_before, selector).is_none() {
            let xdg_config_home = resolve_evener_xdg_config_home(home)?;
            let evener_env = vec![("XDG_CONFIG_HOME".to_string(), xdg_config_home)];
            let args = ["plugin", "install", "--yes", selector];
            let output = ctx.runner.run(
                &CommandSpec {
                    program: "evener".to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                    env: evener_env,
                    stdin: None,
                },
                &ctx.paths.empty_cwd,
            )?;
            if !output.success {
                return Err(TackError::CommandFailed {
                    program: "evener".to_string(),
                    message: format!(
                        "`evener {}` failed (exit {:?}): {}",
                        args.join(" "),
                        output.status_code,
                        output.stderr.trim()
                    ),
                });
            }
        }

        {
            let _lock = TackLock::acquire_exclusive(&store_lock_path(home))?;
            let mut installed_map = load_installed_plugins(&installed_path)?;
            let Some(entry_obj) = installed_entry_mut(&mut installed_map, selector) else {
                return Err(TackError::State {
                    message: format!(
                        "`evener plugin install --yes {selector}` succeeded without recording entry in {}",
                        installed_path.display()
                    ),
                });
            };
            if entry_obj.get("enabled").and_then(Value::as_bool) != Some(enabled) {
                entry_obj.insert("enabled".to_string(), Value::Bool(enabled));
                entry_obj.insert("lastUpdated".to_string(), Value::String(now_iso_millis()));
                installed_map.insert("version".to_string(), json!(2));
                write_json_atomic(
                    ctx.backups,
                    &installed_path,
                    &Value::Object(installed_map),
                    DEFAULT_JSON_MODE,
                )?;
            }
        }

        ctx.state
            .acquire_marketplace(target_id, mp_name, false, "", tack_id);

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::Catalog,
            native_ids: NativeIds {
                plugin_id: plugin_name.to_string(),
                marketplace_id: Some(mp_name.to_string()),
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
        tack_id: &str,
        record: &PluginRecord,
        enabled: bool,
    ) -> Result<PluginRecord> {
        require_initialized(self, target_id, home)?;
        validate_identifier(tack_id, "tack plugin id")?;
        let (plugin_name, mp_opt, selector) =
            resolve_record_selector(record.mode, &record.native_ids)?;
        validate_identifier(&plugin_name, "evener plugin id")?;
        if let Some(mp) = mp_opt.as_deref() {
            validate_evener_marketplace_name(mp, "evener marketplace id")?;
        }

        let _lock = TackLock::acquire_exclusive(&store_lock_path(home))?;
        let installed_path = installed_plugins_path(home);
        let mut installed_map = load_installed_plugins(&installed_path)?;

        let Some(entry_obj) = installed_entry_mut(&mut installed_map, &selector) else {
            return Err(TackError::State {
                message: format!(
                    "Evener plugin `{selector}` not found in {}",
                    installed_path.display()
                ),
            });
        };

        if entry_obj.get("enabled").and_then(Value::as_bool) != Some(enabled) {
            entry_obj.insert("enabled".to_string(), Value::Bool(enabled));
            entry_obj.insert("lastUpdated".to_string(), Value::String(now_iso_millis()));
            installed_map.insert("version".to_string(), json!(2));
            write_json_atomic(
                ctx.backups,
                &installed_path,
                &Value::Object(installed_map),
                DEFAULT_JSON_MODE,
            )?;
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
        target_id: &str,
        home: &Path,
        tack_id: &str,
        record: &PluginRecord,
    ) -> Result<()> {
        validate_identifier(tack_id, "tack plugin id")?;
        let (plugin_name, mp_opt, selector) =
            resolve_record_selector(record.mode, &record.native_ids)?;
        validate_identifier(&plugin_name, "evener plugin id")?;
        if let Some(mp) = mp_opt.as_deref() {
            validate_evener_marketplace_name(mp, "evener marketplace id")?;
        }

        if !self.is_initialized(home) {
            return Ok(());
        }

        let _lock = TackLock::acquire_exclusive(&store_lock_path(home))?;

        let installed_path = installed_plugins_path(home);
        if installed_path.exists() {
            let mut installed_map = load_installed_plugins(&installed_path)?;
            if let Some(plugins_obj) = installed_map
                .get_mut("plugins")
                .and_then(Value::as_object_mut)
                && plugins_obj.remove(&selector).is_some()
            {
                installed_map.insert("version".to_string(), json!(2));
                write_json_atomic(
                    ctx.backups,
                    &installed_path,
                    &Value::Object(installed_map),
                    DEFAULT_JSON_MODE,
                )?;
            }
        }

        if let Some(mp_name) = mp_opt.as_deref() {
            let known_path = known_marketplaces_path(home);
            let mut known_marketplaces = load_known_marketplaces(&known_path)?;
            let allow_unstated =
                record.mode != SyncMode::Catalog && mp_name == tack_marketplace_name(tack_id);
            cleanup_evener_marketplace_if_released(
                ctx,
                target_id,
                &known_path,
                &mut known_marketplaces,
                tack_id,
                mp_name,
                allow_unstated,
            )?;
        }

        Ok(())
    }
}

fn plugins_dir_path(home: &Path) -> PathBuf {
    home.join("plugins")
}

fn installed_plugins_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("installed_plugins.json")
}

fn known_marketplaces_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("known_marketplaces.json")
}

fn store_lock_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join(".lock")
}

fn tack_marketplace_name(tack_id: &str) -> String {
    format!("{TACK_MP_PREFIX}{tack_id}")
}

fn now_iso_millis() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn path_utf8(path: &Path, label: &str) -> Result<String> {
    path.to_str()
        .ok_or_else(|| TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{label} path must be valid UTF-8"),
        })
        .map(str::to_string)
}

fn validate_evener_native_name(name: &str, label: &str) -> Result<()> {
    if !is_evener_kebab_case(name) {
        return Err(TackError::InvalidIdentifier {
            label: label.to_string(),
            value: name.to_string(),
            reason: "must be strict lowercase kebab-case (`^[a-z0-9]+(-[a-z0-9]+)*$`)".to_string(),
        });
    }
    Ok(())
}

fn resolve_evener_xdg_config_home(home: &Path) -> Result<PathBuf> {
    let abs_home = abs_env_path(home)?;
    if abs_home.file_name() == Some(OsStr::new("evener"))
        && let Some(parent) = abs_home.parent()
        && !parent.as_os_str().is_empty()
    {
        return Ok(parent.to_path_buf());
    }
    Err(TackError::Config {
        path: Some(home.to_path_buf()),
        message: format!(
            "Evener catalog installs require target home to end in `/evener` (derived from `$XDG_CONFIG_HOME/evener`); got `{}`",
            home.display()
        ),
    })
}

fn check_evener_source_protection(
    home: &Path,
    ctx: &AdapterContext<'_>,
    canon_root: &Path,
) -> Result<()> {
    let plugins_dir = canonicalize_or_normalize(&plugins_dir_path(home))?;
    if canon_root.starts_with(&plugins_dir) || plugins_dir.starts_with(canon_root) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: plugins_dir,
        });
    }
    let evener_mp_dir = canonicalize_or_normalize(&ctx.paths.evener_mp_dir)?;
    if canon_root.starts_with(&evener_mp_dir) || evener_mp_dir.starts_with(canon_root) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: evener_mp_dir,
        });
    }
    if ctx.guard.is_inside_harness_managed(canon_root)? {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: plugins_dir,
        });
    }
    Ok(())
}

fn load_installed_plugins(path: &Path) -> Result<Map<String, Value>> {
    let mut map = match read_optional_json_object(path)? {
        Some(map) => map,
        None => {
            let mut empty = Map::new();
            empty.insert("version".to_string(), json!(2));
            empty.insert("plugins".to_string(), Value::Object(Map::new()));
            return Ok(empty);
        }
    };

    match map.get("version") {
        None => {
            map.insert("version".to_string(), json!(2));
        }
        Some(v) if matches!(v.as_u64(), Some(1 | 2)) => {}
        Some(other) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: format!(
                    "unsupported Evener installed_plugins.json version {other} (expected 1 or 2)"
                ),
            });
        }
    }

    match map.get("plugins") {
        None | Some(Value::Null) => {
            map.insert("plugins".to_string(), Value::Object(Map::new()));
        }
        Some(Value::Object(plugins_obj)) => {
            for (selector, entries) in plugins_obj {
                let Some(arr) = entries.as_array() else {
                    return Err(TackError::Config {
                        path: Some(path.to_path_buf()),
                        message: format!(
                            "`plugins.{selector}` in Evener installed_plugins.json must be a JSON array"
                        ),
                    });
                };
                if arr.iter().any(|item| !item.is_object()) {
                    return Err(TackError::Config {
                        path: Some(path.to_path_buf()),
                        message: format!(
                            "each entry in `plugins.{selector}` of Evener installed_plugins.json must be a JSON object"
                        ),
                    });
                }
            }
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: "`plugins` in Evener installed_plugins.json must be a JSON object"
                    .to_string(),
            });
        }
    }
    Ok(map)
}

fn load_known_marketplaces(path: &Path) -> Result<Map<String, Value>> {
    let map = read_optional_json_object(path)?.unwrap_or_default();
    for (mp_name, val) in &map {
        if !val.is_object() {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: format!(
                    "`{mp_name}` in Evener known_marketplaces.json must be a JSON object"
                ),
            });
        }
    }
    Ok(map)
}

fn installed_entry<'a>(
    installed_map: &'a Map<String, Value>,
    selector: &str,
) -> Option<&'a Map<String, Value>> {
    installed_map
        .get("plugins")?
        .as_object()?
        .get(selector)?
        .as_array()?
        .first()?
        .as_object()
}

fn installed_entry_mut<'a>(
    installed_map: &'a mut Map<String, Value>,
    selector: &str,
) -> Option<&'a mut Map<String, Value>> {
    installed_map
        .get_mut("plugins")?
        .as_object_mut()?
        .get_mut(selector)?
        .as_array_mut()?
        .first_mut()?
        .as_object_mut()
}

fn find_other_selectors(
    installed_map: &Map<String, Value>,
    native_name: &str,
    except_selector: &str,
    require_non_empty: bool,
) -> Vec<String> {
    let Some(plugins_obj) = installed_map.get("plugins").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for (selector, entries_val) in plugins_obj {
        if selector == except_selector {
            continue;
        }
        let Some((name, _)) = split_optional_selector(selector) else {
            continue;
        };
        if name != native_name {
            continue;
        }
        if require_non_empty && entries_val.as_array().is_none_or(|arr| arr.is_empty()) {
            continue;
        }
        matches.push(selector.clone());
    }
    matches
}

fn extract_directory_marketplace_path(entry: &Map<String, Value>) -> Option<PathBuf> {
    let src_obj = entry.get("source")?.as_object()?;
    if src_obj.get("source").and_then(Value::as_str) != Some("directory") {
        return None;
    }
    let raw = optional_nonempty_str(src_obj, "path")
        .or_else(|| optional_nonempty_str(entry, "installLocation"))?;
    let p = Path::new(&raw);
    p.is_absolute().then(|| p.to_path_buf())
}

fn known_marketplace_points_to_dir(entry: &Map<String, Value>, expected_canon_dir: &Path) -> bool {
    let Some(dir_path) = extract_directory_marketplace_path(entry) else {
        return false;
    };
    if !canonicalize_or_normalize(&dir_path).is_ok_and(|c| c == expected_canon_dir) {
        return false;
    }
    if let Some(inst) = optional_nonempty_str(entry, "installLocation") {
        let inst_path = Path::new(&inst);
        if !inst_path.is_absolute()
            || !canonicalize_or_normalize(inst_path).is_ok_and(|c| c == expected_canon_dir)
        {
            return false;
        }
    }
    true
}

fn wrapper_marketplace_points_to_dir(
    mp_json_path: &Path,
    expected_mp_name: &str,
    native_name: &str,
    expected_canon_root: &Path,
) -> bool {
    let Ok(Some(map)) = read_optional_json_object(mp_json_path) else {
        return false;
    };
    if map.get("name").and_then(Value::as_str) != Some(expected_mp_name) {
        return false;
    }
    let Some(plugins) = map.get("plugins").and_then(Value::as_array) else {
        return false;
    };
    let Some(entry) = plugins
        .iter()
        .find(|item| item.get("name").and_then(Value::as_str) == Some(native_name))
    else {
        return false;
    };
    let Some(src_obj) = entry.get("source").and_then(Value::as_object) else {
        return false;
    };
    if src_obj.get("source").and_then(Value::as_str) != Some("directory")
        || src_obj.get("rel").and_then(Value::as_bool) == Some(true)
    {
        return false;
    }
    let Some(raw_path) = optional_nonempty_str(src_obj, "path") else {
        return false;
    };
    let p = Path::new(&raw_path);
    p.is_absolute() && canonicalize_or_normalize(p).is_ok_and(|c| c == expected_canon_root)
}

fn choose_source_wiring_mode(
    canon_root: &Path,
    tack_id: &str,
    evener: &EvenerSupport,
    known_marketplaces: &Map<String, Value>,
) -> Result<SourceWiringMode> {
    let wrapper_mp = tack_marketplace_name(tack_id);
    validate_evener_marketplace_name(&wrapper_mp, "evener marketplace id")?;

    if let Some(local_mp) = evener.local_marketplace_name.as_deref() {
        validate_evener_marketplace_name(local_mp, "evener marketplace id")?;
        if !local_mp.starts_with(TACK_MP_PREFIX) {
            let no_collision = match known_marketplaces.get(local_mp) {
                None => true,
                Some(val) => val
                    .as_object()
                    .is_some_and(|obj| known_marketplace_points_to_dir(obj, canon_root)),
            };
            if no_collision {
                return Ok(SourceWiringMode::DirectDirectory {
                    mp_name: local_mp.to_string(),
                });
            }
        }
    }

    Ok(SourceWiringMode::WrapperDirectory {
        mp_name: wrapper_mp,
    })
}

fn write_wrapper_marketplace_json(
    mp_root: &Path,
    mp_name: &str,
    native_name: &str,
    canon_root_str: &str,
) -> Result<()> {
    let mp_json_path = mp_root.join(".claude-plugin/marketplace.json");
    let mp_json = json!({
        "name": mp_name,
        "owner": {
            "name": "tack",
        },
        "plugins": [
            {
                "name": native_name,
                "source": {
                    "source": "directory",
                    "path": canon_root_str,
                },
            }
        ],
    });
    let mut mp_bytes = serde_json::to_vec_pretty(&mp_json).map_err(|err| TackError::Config {
        path: Some(mp_json_path.clone()),
        message: format!("failed to serialize Evener wrapper marketplace.json: {err}"),
    })?;
    mp_bytes.push(b'\n');

    if std::fs::read(&mp_json_path).ok().as_deref() == Some(mp_bytes.as_slice()) {
        return Ok(());
    }

    if let Err(err) = std::fs::symlink_metadata(&mp_json_path)
        && err.kind() == std::io::ErrorKind::NotFound
        && let Some(parent) = mp_json_path.parent()
    {
        std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    atomic_write_no_backup(&mp_json_path, &mp_bytes, DEFAULT_JSON_MODE)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_installed_in_place_plugin(
    installed_map: &mut Map<String, Value>,
    new_selector: &str,
    old_selectors: &BTreeSet<String>,
    canon_root: &Path,
    canon_root_str: &str,
    expected_version: &str,
    enabled: bool,
    plugin_source_val: &Value,
    plugins_dir_norm: &Path,
    now: &str,
) -> Result<bool> {
    let schema_is_v2 = installed_map.get("version").and_then(Value::as_u64) == Some(2);
    let plugins_obj = installed_map
        .entry("plugins".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| TackError::Config {
            path: None,
            message: "`plugins` in Evener installed_plugins.json must be a JSON object".to_string(),
        })?;

    let existing_single = plugins_obj
        .get(new_selector)
        .and_then(Value::as_array)
        .filter(|arr| arr.len() == 1)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object);

    if schema_is_v2
        && old_selectors.is_empty()
        && let Some(existing) = existing_single
    {
        let install_matches = existing
            .get("installPath")
            .and_then(Value::as_str)
            .is_some_and(|p| p == canon_root_str);
        let version_matches =
            existing.get("version").and_then(Value::as_str) == Some(expected_version);
        let enabled_matches = existing.get("enabled").and_then(Value::as_bool) == Some(enabled);
        let auto_upgrade_matches =
            existing.get("autoUpgrade").and_then(Value::as_bool) == Some(false);
        let source_matches = existing.get("source") == Some(plugin_source_val);
        if install_matches
            && version_matches
            && enabled_matches
            && auto_upgrade_matches
            && source_matches
        {
            return Ok(false);
        }
    }

    let preserved_installed_at = plugins_obj
        .get(new_selector)
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)
        .and_then(|obj| optional_nonempty_str(obj, "installedAt"))
        .or_else(|| {
            old_selectors.iter().find_map(|old_sel| {
                plugins_obj
                    .get(old_sel)
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_object)
                    .and_then(|obj| optional_nonempty_str(obj, "installedAt"))
            })
        })
        .unwrap_or_else(|| now.to_string());

    for old_sel in old_selectors {
        plugins_obj.remove(old_sel);
    }

    let mut next_entry = match plugins_obj
        .get(new_selector)
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_object)
        .cloned()
    {
        Some(mut obj) => {
            let was_cached_or_different = obj
                .get("installPath")
                .and_then(Value::as_str)
                .and_then(|p| canonicalize_or_normalize(Path::new(p)).ok())
                .is_none_or(|p| p.starts_with(plugins_dir_norm) || p != canon_root);
            if was_cached_or_different {
                obj.remove("gitCommitSha");
            }
            obj
        }
        None => Map::new(),
    };

    next_entry.insert(
        "installPath".to_string(),
        Value::String(canon_root_str.to_string()),
    );
    next_entry.insert(
        "version".to_string(),
        Value::String(expected_version.to_string()),
    );
    next_entry.insert(
        "installedAt".to_string(),
        Value::String(preserved_installed_at),
    );
    next_entry.insert("lastUpdated".to_string(), Value::String(now.to_string()));
    next_entry.insert("enabled".to_string(), Value::Bool(enabled));
    next_entry.insert("autoUpgrade".to_string(), Value::Bool(false));
    next_entry.insert("source".to_string(), plugin_source_val.clone());

    plugins_obj.insert(
        new_selector.to_string(),
        Value::Array(vec![Value::Object(next_entry)]),
    );
    Ok(true)
}

fn cleanup_evener_marketplace_if_released(
    ctx: &mut AdapterContext<'_>,
    target_id: &str,
    known_path: &Path,
    known_marketplaces: &mut Map<String, Value>,
    tack_id: &str,
    mp_name: &str,
    allow_unstated_tack_mp: bool,
) -> Result<()> {
    let should_remove_mp = would_release_marketplace(
        ctx.state,
        target_id,
        mp_name,
        tack_id,
        allow_unstated_tack_mp,
        &tack_marketplace_name(tack_id),
    );

    if should_remove_mp {
        let repointed_by_user = !mp_name.starts_with(TACK_MP_PREFIX)
            && ctx
                .state
                .marketplace(target_id, mp_name)
                .filter(|m| !m.source.is_empty())
                .and_then(|m| {
                    let expected = canonicalize_or_normalize(Path::new(&m.source)).ok()?;
                    let entry = known_marketplaces.get(mp_name)?.as_object()?;
                    Some(!known_marketplace_points_to_dir(entry, &expected))
                })
                .unwrap_or(false);

        if !repointed_by_user && known_marketplaces.remove(mp_name).is_some() && known_path.exists()
        {
            write_json_atomic(
                ctx.backups,
                known_path,
                &Value::Object(known_marketplaces.clone()),
                DEFAULT_JSON_MODE,
            )?;
        }

        if mp_name.starts_with(TACK_MP_PREFIX) {
            let wrapper_dir = ctx.paths.evener_mp_dir.join(mp_name);
            remove_path_with_guard(&wrapper_dir, ctx.guard)?;
        }
    }

    ctx.state.release_marketplace(target_id, mp_name, tack_id);
    Ok(())
}

fn resolve_record_selector(
    mode: SyncMode,
    native_ids: &NativeIds,
) -> Result<(String, Option<String>, String)> {
    if let Some((name, mp)) = split_optional_selector(&native_ids.plugin_id) {
        if name.is_empty() || mp.is_empty() {
            return Err(TackError::InvalidIdentifier {
                label: "evener plugin id".to_string(),
                value: native_ids.plugin_id.clone(),
                reason: "selector around `@` must not be empty".to_string(),
            });
        }
        return Ok((
            name.to_string(),
            Some(mp.to_string()),
            native_ids.plugin_id.clone(),
        ));
    }
    let mp = match (&native_ids.marketplace_id, mode) {
        (Some(mp_name), _) => Some(mp_name.clone()),
        (None, SyncMode::LiveLink | SyncMode::Catalog) => {
            return Err(TackError::State {
                message: format!(
                    "Evener record for `{}` is missing marketplace_id",
                    native_ids.plugin_id
                ),
            });
        }
        (None, _) => None,
    };
    let selector = match &mp {
        Some(mp_name) => format!("{}@{mp_name}", native_ids.plugin_id),
        None => native_ids.plugin_id.clone(),
    };
    Ok((native_ids.plugin_id.clone(), mp, selector))
}

fn classify_evener_origin(
    plugins_dir_norm: &Path,
    selector: &str,
    mp_opt: Option<&str>,
    entry: &Map<String, Value>,
    known_marketplaces: &Map<String, Value>,
) -> ObservedOrigin {
    if let Some(mp_name) = mp_opt
        && is_official_catalog(mp_name)
    {
        return ObservedOrigin::OfficialCatalog {
            marketplace: mp_name.to_string(),
            selector: selector.to_string(),
        };
    }

    if let Some(raw_install_path) = optional_nonempty_str(entry, "installPath")
        && let Some(local_origin) =
            external_local_path_origin(Path::new(&raw_install_path), plugins_dir_norm)
    {
        return local_origin;
    }

    if let Some(src_val) = entry.get("source") {
        match src_val {
            Value::Object(src_obj) => {
                if src_obj.get("rel").and_then(Value::as_bool) == Some(true) {
                    let rel_raw = optional_nonempty_str(src_obj, "path");
                    let entry_rev = optional_nonempty_str(src_obj, "ref");
                    if let Some(origin) = classify_relative_in_marketplace(
                        plugins_dir_norm,
                        mp_opt,
                        rel_raw.as_deref(),
                        entry_rev,
                        known_marketplaces,
                    ) {
                        return origin;
                    }
                } else if let Some(origin) =
                    classify_source_object(src_obj, mp_opt, plugins_dir_norm)
                {
                    return origin;
                }
            }
            Value::String(raw) => {
                let trimmed = raw.trim();
                if looks_like_remote_git_url(trimmed) {
                    return ObservedOrigin::GitUrl {
                        url: trimmed.to_string(),
                        rev: None,
                        subpath: None,
                        marketplace: mp_opt.map(str::to_string),
                    };
                }
                if !trimmed.is_empty()
                    && let Some(origin) = classify_relative_in_marketplace(
                        plugins_dir_norm,
                        mp_opt,
                        Some(trimmed),
                        None,
                        known_marketplaces,
                    )
                {
                    return origin;
                }
            }
            _ => {}
        }
    } else if let Some(origin) =
        classify_relative_in_marketplace(plugins_dir_norm, mp_opt, None, None, known_marketplaces)
    {
        return origin;
    }

    ObservedOrigin::HarnessLocal {
        reason: format!("Evener plugin `{selector}`"),
    }
}

fn external_local_path_origin(path: &Path, plugins_dir_norm: &Path) -> Option<ObservedOrigin> {
    if !path.is_absolute() || path.is_file() {
        return None;
    }
    let canon = canonicalize_or_normalize(path).ok()?;
    (!canon.starts_with(plugins_dir_norm)).then_some(ObservedOrigin::LocalPath(canon))
}

fn classify_relative_in_marketplace(
    plugins_dir_norm: &Path,
    mp_opt: Option<&str>,
    rel_raw: Option<&str>,
    entry_rev: Option<String>,
    known_marketplaces: &Map<String, Value>,
) -> Option<ObservedOrigin> {
    let mp_name = mp_opt?;
    let mp_obj = known_marketplaces.get(mp_name)?.as_object()?;
    let mp_src_obj = mp_obj.get("source")?.as_object()?;

    if let Some((url, mp_rev, mp_subpath)) = extract_git_source_coords(mp_src_obj) {
        let rel_subpath = rel_raw.and_then(normalize_safe_subpath);
        let subpath = join_optional_subpaths(mp_subpath, rel_subpath);
        return Some(ObservedOrigin::GitUrl {
            url,
            rev: entry_rev.or(mp_rev),
            subpath,
            marketplace: Some(mp_name.to_string()),
        });
    }

    if mp_src_obj.get("source").and_then(Value::as_str) == Some("directory") {
        let mp_dir = extract_directory_marketplace_path(mp_obj)?;
        let joined = match rel_raw {
            Some(rel) => safe_join_rel(&mp_dir, rel)?,
            None => mp_dir,
        };
        return external_local_path_origin(&joined, plugins_dir_norm);
    }

    None
}

fn classify_source_object(
    src_obj: &Map<String, Value>,
    mp_opt: Option<&str>,
    plugins_dir_norm: &Path,
) -> Option<ObservedOrigin> {
    if let Some((url, rev, subpath)) = extract_git_source_coords(src_obj) {
        return Some(ObservedOrigin::GitUrl {
            url,
            rev,
            subpath,
            marketplace: mp_opt.map(str::to_string),
        });
    }

    if src_obj.get("source").and_then(Value::as_str) == Some("directory") {
        let raw_path = optional_nonempty_str(src_obj, "path")?;
        return external_local_path_origin(Path::new(&raw_path), plugins_dir_norm);
    }

    None
}

fn extract_git_source_coords(
    src_obj: &Map<String, Value>,
) -> Option<(String, Option<String>, Option<String>)> {
    let rev = optional_nonempty_str(src_obj, "ref");
    match src_obj.get("source").and_then(Value::as_str) {
        Some("github") => {
            let repo = optional_nonempty_str(src_obj, "repo")?;
            let subpath = src_obj
                .get("path")
                .and_then(Value::as_str)
                .and_then(normalize_safe_subpath);
            Some((github_repo_to_url(&repo), rev, subpath))
        }
        Some("url" | "git") => {
            let url = optional_nonempty_str(src_obj, "url")?;
            let subpath = src_obj
                .get("path")
                .and_then(Value::as_str)
                .and_then(normalize_safe_subpath);
            Some((url, rev, subpath))
        }
        Some("git-subdir") => {
            let raw_url = optional_nonempty_str(src_obj, "url").or_else(|| {
                optional_nonempty_str(src_obj, "repo").map(|r| github_repo_to_url(&r))
            })?;
            let url = if looks_like_remote_git_url(&raw_url) {
                raw_url
            } else {
                github_repo_to_url(&raw_url)
            };
            let subpath = src_obj
                .get("path")
                .and_then(Value::as_str)
                .and_then(normalize_safe_subpath);
            Some((url, rev, subpath))
        }
        _ => None,
    }
}

fn join_optional_subpaths(base: Option<String>, child: Option<String>) -> Option<String> {
    match (base, child) {
        (Some(b), Some(c)) => Some(format!("{b}/{c}")),
        (Some(b), None) => Some(b),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

fn github_repo_to_url(repo: &str) -> String {
    let trimmed = repo.trim().trim_end_matches('/');
    if looks_like_remote_git_url(trimmed) {
        return trimmed.to_string();
    }
    let stripped = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    format!("https://github.com/{stripped}.git")
}

fn looks_like_remote_git_url(raw: &str) -> bool {
    raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with("ssh://")
        || raw.starts_with("git://")
        || raw.starts_with("git@")
}

fn optional_nonempty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
