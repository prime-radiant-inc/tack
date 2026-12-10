use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus, abs_env_path,
    is_dir_effectively_empty, normalize_safe_subpath, read_optional_json_object,
    remove_path_with_guard, require_initialized, safe_join_rel, split_catalog_selector,
    split_optional_selector, stage_plugin_copy, would_release_marketplace, write_json_atomic,
};
use crate::catalog::is_official_catalog;
use crate::config::{PluginSpec, TargetKind};
use crate::detect::{ClaudeSupport, DetectedPlugin, compute_tree_digest};
use crate::fs_atomic::{CommandSpec, atomic_write_no_backup};
use crate::paths::{canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_SETTINGS_MODE: u32 = 0o600;
const DEFAULT_STAGED_JSON_MODE: u32 = 0o644;
const TACK_MP_PREFIX: &str = "tack-";

/// Claude Code (`claude`) adapter managing `<CLAUDE_HOME>/{settings.json,plugins/installed_plugins.json,plugins/known_marketplaces.json}`
/// and `claude-marketplaces/tack-<tack_id>/`.
#[derive(Debug, Clone, Default)]
pub struct ClaudeAdapter;

#[derive(Debug, Clone)]
enum SourceWiringTarget {
    DirectDirectory { mp_name: String },
    StagedTack { mp_name: String },
}

impl SourceWiringTarget {
    fn mp_name(&self) -> &str {
        match self {
            Self::DirectDirectory { mp_name } | Self::StagedTack { mp_name } => mp_name,
        }
    }
}

impl TargetAdapter for ClaudeAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Claude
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
        let settings_map = load_settings_json(&settings_json_path(home))?;
        let plugins_dir_norm = canonicalize_or_normalize(&plugins_dir_path(home))?;

        let Some(plugins_obj) = installed_map.get("plugins").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };

        let mut scanned = Vec::new();
        for (selector, entries_val) in plugins_obj {
            let Some(entries) = entries_val.as_array() else {
                continue;
            };
            let Some(user_entry) = entries.iter().find_map(|item| {
                let obj = item.as_object()?;
                (obj.get("scope").and_then(Value::as_str) == Some("user")).then_some(obj)
            }) else {
                // Ignore project/local-scoped installations completely.
                continue;
            };

            let (native_id, mp_opt) = match split_optional_selector(selector) {
                Some((name, mp)) => {
                    validate_identifier(name, "claude plugin id")?;
                    validate_identifier(mp, "claude marketplace id")?;
                    (name.to_string(), Some(mp.to_string()))
                }
                None => {
                    validate_identifier(selector, "claude plugin id")?;
                    (selector.to_string(), None)
                }
            };

            let enabled = enabled_plugins_flag(&settings_map, selector).unwrap_or(true);
            let origin = classify_claude_origin(
                home,
                &plugins_dir_norm,
                selector,
                &native_id,
                mp_opt.as_deref(),
                user_entry,
                &known_marketplaces,
                &settings_map,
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
        let settings_map = load_settings_json(&settings_json_path(home))?;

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
                let Some(claude) = det.claude.as_ref() else {
                    return Ok(TargetStatus::Unsupported);
                };
                validate_identifier(&claude.native_name, "claude manifest name")?;
                let canon_root = canonicalize_or_normalize(&det.plugin_root)?;

                let target =
                    choose_source_wiring_mode(&canon_root, tack_id, claude, &known_marketplaces)?;
                let expected_mp = target.mp_name();
                let expected_selector = format!("{}@{expected_mp}", claude.native_name);

                let installed_user = user_scope_entry(&installed_map, &expected_selector);
                let other_user = find_other_user_selectors(
                    &installed_map,
                    &claude.native_name,
                    &expected_selector,
                )
                .into_iter()
                .next();

                if installed_user.is_none() {
                    if let Some(shadow) = other_user {
                        return Ok(TargetStatus::SnapshotDrift(format!(
                            "Claude user-scope plugin `{shadow}` shadows `{expected_selector}`"
                        )));
                    }
                    return Ok(TargetStatus::Missing);
                }

                if let Some(shadow) = other_user {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "duplicate Claude user-scope plugin `{shadow}` coexists with `{expected_selector}`"
                    )));
                }

                match target {
                    SourceWiringTarget::DirectDirectory { ref mp_name } => {
                        let Some(mp_entry) =
                            known_marketplaces.get(mp_name).and_then(Value::as_object)
                        else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Claude marketplace `{mp_name}` is missing from known_marketplaces.json"
                            )));
                        };
                        if !known_marketplace_points_to_dir(mp_entry, &canon_root) {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Claude marketplace `{mp_name}` does not point to {}",
                                canon_root.display()
                            )));
                        }
                        let enabled =
                            enabled_plugins_flag(&settings_map, &expected_selector).unwrap_or(true);
                        if enabled {
                            Ok(TargetStatus::Live(det.plugin_root.clone()))
                        } else {
                            Ok(TargetStatus::Disabled)
                        }
                    }
                    SourceWiringTarget::StagedTack { ref mp_name } => {
                        let Some(mp_entry) =
                            known_marketplaces.get(mp_name).and_then(Value::as_object)
                        else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Claude staged marketplace `{mp_name}` is missing from known_marketplaces.json"
                            )));
                        };
                        let Some(mp_root) = extract_directory_marketplace_path(mp_entry) else {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Claude staged marketplace `{mp_name}` is not a directory marketplace"
                            )));
                        };
                        if let Some(mp_rec) = state.marketplace(target_id, mp_name)
                            && !mp_rec.source.is_empty()
                            && canonicalize_or_normalize(&mp_root).ok()
                                != canonicalize_or_normalize(Path::new(&mp_rec.source)).ok()
                        {
                            return Ok(TargetStatus::SnapshotDrift(format!(
                                "Claude staged marketplace `{mp_name}` points to {} (expected {})",
                                mp_root.display(),
                                mp_rec.source
                            )));
                        }

                        let staged_plugin_dir = mp_root.join("plugin");
                        if !staged_plugin_dir.is_dir() {
                            return Ok(TargetStatus::CacheStale);
                        }
                        let staged_digest = compute_tree_digest(&staged_plugin_dir)?;
                        if let Some(rec) = state.record(target_id, tack_id) {
                            if rec.mode != SyncMode::ClaudeStagedLocal {
                                return Ok(TargetStatus::SnapshotDrift(format!(
                                    "state mode {:?} does not match staged Claude marketplace",
                                    rec.mode
                                )));
                            }
                            if rec.source_digest.as_deref() != Some(det.tree_digest.as_str())
                                || rec.installed_digest.as_deref() != Some(staged_digest.as_str())
                            {
                                return Ok(TargetStatus::CacheStale);
                            }
                        } else if staged_digest != det.tree_digest {
                            return Ok(TargetStatus::CacheStale);
                        }

                        let enabled =
                            enabled_plugins_flag(&settings_map, &expected_selector).unwrap_or(true);
                        if enabled {
                            Ok(TargetStatus::StagedCurrent)
                        } else {
                            Ok(TargetStatus::Disabled)
                        }
                    }
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                let Some(selector) = catalog.get(&TargetKind::Claude) else {
                    return Ok(TargetStatus::Unsupported);
                };
                let selector = selector.trim();
                let (plugin_name, mp_name) = split_catalog_selector(selector, "Claude")?;
                validate_identifier(plugin_name, "claude catalog plugin id")?;
                validate_identifier(mp_name, "claude catalog marketplace id")?;

                if user_scope_entry(&installed_map, selector).is_none() {
                    return Ok(TargetStatus::Missing);
                }

                let enabled = enabled_plugins_flag(&settings_map, selector).unwrap_or(true);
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

        let claude = detected.claude.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Claude Code manifest"),
        })?;
        validate_identifier(&claude.native_name, "claude manifest name")?;

        let canon_root =
            std::fs::canonicalize(&detected.plugin_root).map_err(|source| TackError::IoAt {
                path: detected.plugin_root.clone(),
                source,
            })?;
        check_claude_source_protection(home, ctx, &canon_root)?;

        let known_marketplaces = load_known_marketplaces(&known_marketplaces_path(home))?;
        let installed_before = load_installed_plugins(&installed_plugins_path(home))?;
        let _ = load_settings_json(&settings_json_path(home))?;

        let target = choose_source_wiring_mode(&canon_root, tack_id, claude, &known_marketplaces)?;
        let claude_env = vec![("CLAUDE_CONFIG_DIR".to_string(), abs_env_path(home)?)];

        let (mode, mp_name, mp_dir_for_state, mp_owned_by_tack, installed_digest) = match &target {
            SourceWiringTarget::DirectDirectory { mp_name } => {
                let already_known = known_marketplaces.contains_key(mp_name);
                let mp_owned_by_tack = ctx
                    .state
                    .marketplace(target_id, mp_name)
                    .map(|m| m.owned_by_tack)
                    .unwrap_or(!already_known);

                let canon_root_str = path_utf8(&canon_root, "Claude plugin root")?;
                if !already_known {
                    run_claude_cli(
                        ctx,
                        &claude_env,
                        &[
                            "plugin",
                            "marketplace",
                            "add",
                            "--scope",
                            "user",
                            &canon_root_str,
                        ],
                    )?;
                }

                let new_selector = format!("{}@{mp_name}", claude.native_name);
                if user_scope_entry(&installed_before, &new_selector).is_none() {
                    run_claude_cli(
                        ctx,
                        &claude_env,
                        &["plugin", "install", "--scope", "user", &new_selector],
                    )?;
                }

                verify_claude_source_install(home, &new_selector, mp_name, &canon_root)?;
                (
                    SyncMode::LiveLink,
                    mp_name.clone(),
                    canon_root_str,
                    mp_owned_by_tack,
                    None,
                )
            }
            SourceWiringTarget::StagedTack { mp_name } => {
                let mp_root = ctx.paths.claude_mp_dir.join(mp_name);
                let (_staged_plugin_dir, staged_digest) = stage_claude_marketplace(
                    &mp_root,
                    mp_name,
                    &claude.native_name,
                    &canon_root,
                    ctx.guard,
                )?;
                let canon_mp_root = canonicalize_or_normalize(&mp_root)?;
                let mp_root_str = path_utf8(&mp_root, "Claude staged marketplace")?;

                let mut marketplace_replaced = false;
                if let Some(existing_entry) =
                    known_marketplaces.get(mp_name).and_then(Value::as_object)
                {
                    if !known_marketplace_points_to_dir(existing_entry, &canon_mp_root) {
                        run_claude_cli(
                            ctx,
                            &claude_env,
                            &[
                                "plugin",
                                "marketplace",
                                "remove",
                                "--scope",
                                "user",
                                mp_name,
                            ],
                        )?;
                        run_claude_cli(
                            ctx,
                            &claude_env,
                            &[
                                "plugin",
                                "marketplace",
                                "add",
                                "--scope",
                                "user",
                                &mp_root_str,
                            ],
                        )?;
                        marketplace_replaced = true;
                    }
                } else {
                    run_claude_cli(
                        ctx,
                        &claude_env,
                        &[
                            "plugin",
                            "marketplace",
                            "add",
                            "--scope",
                            "user",
                            &mp_root_str,
                        ],
                    )?;
                }

                let installed_current = if marketplace_replaced {
                    load_installed_plugins(&installed_plugins_path(home))?
                } else {
                    installed_before
                };
                let new_selector = format!("{}@{mp_name}", claude.native_name);
                let already_installed =
                    user_scope_entry(&installed_current, &new_selector).is_some();
                let digests_match = ctx.state.record(target_id, tack_id).is_some_and(|rec| {
                    rec.mode == SyncMode::ClaudeStagedLocal
                        && rec.native_ids.marketplace_id.as_deref() == Some(mp_name.as_str())
                        && rec.installed_digest.as_deref() == Some(staged_digest.as_str())
                });

                if !already_installed || !digests_match || marketplace_replaced {
                    run_claude_cli(
                        ctx,
                        &claude_env,
                        &["plugin", "install", "--scope", "user", &new_selector],
                    )?;
                }

                verify_claude_source_install(home, &new_selector, mp_name, &canon_mp_root)?;
                (
                    SyncMode::ClaudeStagedLocal,
                    mp_name.clone(),
                    mp_root_str,
                    true,
                    Some(staged_digest),
                )
            }
        };

        let new_selector = format!("{}@{mp_name}", claude.native_name);

        // Migrate any duplicate user-scope selectors AFTER the new selector is installed & verified.
        migrate_duplicate_user_selectors(
            ctx,
            target_id,
            home,
            tack_id,
            &claude.native_name,
            &new_selector,
            &mp_name,
            &claude_env,
        )?;

        let settings_path = settings_json_path(home);
        let mut settings_map = load_settings_json(&settings_path)?;
        if set_enabled_plugin_in_settings(&mut settings_map, &new_selector, enabled)? {
            write_json_atomic(
                ctx.backups,
                &settings_path,
                &Value::Object(settings_map),
                DEFAULT_SETTINGS_MODE,
            )?;
        }

        ctx.state.acquire_marketplace(
            target_id,
            &mp_name,
            mp_owned_by_tack,
            &mp_dir_for_state,
            tack_id,
        );

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode,
            native_ids: NativeIds {
                plugin_id: claude.native_name.clone(),
                marketplace_id: Some(mp_name),
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: Some(detected.tree_digest.clone()),
            installed_digest,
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
        let (plugin_name, mp_name) = split_catalog_selector(selector, "Claude")?;
        validate_identifier(plugin_name, "claude catalog plugin id")?;
        validate_identifier(mp_name, "claude catalog marketplace id")?;

        let installed_path = installed_plugins_path(home);
        let installed_before = load_installed_plugins(&installed_path)?;
        let settings_path = settings_json_path(home);
        let _ = load_settings_json(&settings_path)?;

        let claude_env = vec![("CLAUDE_CONFIG_DIR".to_string(), abs_env_path(home)?)];
        if user_scope_entry(&installed_before, selector).is_none() {
            run_claude_cli(
                ctx,
                &claude_env,
                &["plugin", "install", "--scope", "user", selector],
            )?;
            let installed_after = load_installed_plugins(&installed_path)?;
            if user_scope_entry(&installed_after, selector).is_none() {
                return Err(TackError::State {
                    message: format!(
                        "`claude plugin install --scope user {selector}` succeeded without recording user-scope entry in {}",
                        installed_path.display()
                    ),
                });
            }
        }

        let mut settings_map = load_settings_json(&settings_path)?;
        if set_enabled_plugin_in_settings(&mut settings_map, selector, enabled)? {
            write_json_atomic(
                ctx.backups,
                &settings_path,
                &Value::Object(settings_map),
                DEFAULT_SETTINGS_MODE,
            )?;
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
            resolve_record_selector(record.mode, &record.native_ids, tack_id)?;
        validate_identifier(&plugin_name, "claude plugin id")?;
        if let Some(mp) = mp_opt.as_deref() {
            validate_identifier(mp, "claude marketplace id")?;
        }

        let installed_path = installed_plugins_path(home);
        let installed_map = load_installed_plugins(&installed_path)?;
        if user_scope_entry(&installed_map, &selector).is_none() {
            return Err(TackError::State {
                message: format!(
                    "Claude user-scope plugin `{selector}` not found in {}",
                    installed_path.display()
                ),
            });
        }

        let settings_path = settings_json_path(home);
        let mut settings_map = load_settings_json(&settings_path)?;
        if set_enabled_plugin_in_settings(&mut settings_map, &selector, enabled)? {
            write_json_atomic(
                ctx.backups,
                &settings_path,
                &Value::Object(settings_map),
                DEFAULT_SETTINGS_MODE,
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
            resolve_record_selector(record.mode, &record.native_ids, tack_id)?;
        validate_identifier(&plugin_name, "claude plugin id")?;
        if let Some(mp) = mp_opt.as_deref() {
            validate_identifier(mp, "claude marketplace id")?;
        }

        if !self.is_initialized(home) {
            return Ok(());
        }

        let installed_map = load_installed_plugins(&installed_plugins_path(home))?;
        let claude_env = vec![("CLAUDE_CONFIG_DIR".to_string(), abs_env_path(home)?)];

        if user_scope_entry(&installed_map, &selector).is_some() {
            warn_if_nonempty_plugin_data(ctx, home, &selector);
            run_claude_cli(
                ctx,
                &claude_env,
                &[
                    "plugin",
                    "uninstall",
                    "--scope",
                    "user",
                    "--keep-data",
                    &selector,
                ],
            )?;
        }

        let settings_path = settings_json_path(home);
        if settings_path.exists() {
            let mut settings_map = load_settings_json(&settings_path)?;
            if remove_enabled_plugin_from_settings(&mut settings_map, &selector) {
                write_json_atomic(
                    ctx.backups,
                    &settings_path,
                    &Value::Object(settings_map),
                    DEFAULT_SETTINGS_MODE,
                )?;
            }
        }

        if let Some(mp_name) = mp_opt.as_deref() {
            cleanup_claude_marketplace_if_released(
                ctx,
                target_id,
                home,
                tack_id,
                mp_name,
                record.mode == SyncMode::ClaudeStagedLocal,
                &claude_env,
            )?;
        }

        Ok(())
    }
}

fn settings_json_path(home: &Path) -> PathBuf {
    home.join("settings.json")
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

fn plugins_data_dir_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("data")
}

fn tack_marketplace_name(tack_id: &str) -> String {
    format!("{TACK_MP_PREFIX}{tack_id}")
}

fn path_utf8(path: &Path, label: &str) -> Result<String> {
    path.to_str()
        .ok_or_else(|| TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{label} path must be valid UTF-8"),
        })
        .map(str::to_string)
}

fn check_claude_source_protection(
    home: &Path,
    ctx: &AdapterContext<'_>,
    canon_root: &Path,
) -> Result<()> {
    let plugins_dir = canonicalize_or_normalize(&plugins_dir_path(home))?;
    if canon_root.starts_with(&plugins_dir) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: plugins_dir,
        });
    }
    let claude_mp_dir = canonicalize_or_normalize(&ctx.paths.claude_mp_dir)?;
    if canon_root.starts_with(&claude_mp_dir) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: claude_mp_dir,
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

    if !map.contains_key("version") {
        map.insert("version".to_string(), json!(2));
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
                            "`plugins.{selector}` in Claude installed_plugins.json must be a JSON array"
                        ),
                    });
                };
                if arr.iter().any(|item| !item.is_object()) {
                    return Err(TackError::Config {
                        path: Some(path.to_path_buf()),
                        message: format!(
                            "each entry in `plugins.{selector}` of Claude installed_plugins.json must be a JSON object"
                        ),
                    });
                }
            }
        }
        Some(_) => {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: "`plugins` in Claude installed_plugins.json must be a JSON object"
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
                    "`{mp_name}` in Claude known_marketplaces.json must be a JSON object"
                ),
            });
        }
    }
    Ok(map)
}

fn load_settings_json(path: &Path) -> Result<Map<String, Value>> {
    let map = read_optional_json_object(path)?.unwrap_or_default();
    for section in ["enabledPlugins", "extraKnownMarketplaces"] {
        if let Some(val) = map.get(section)
            && !val.is_null()
            && !val.is_object()
        {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: format!("`{section}` in Claude settings.json must be a JSON object"),
            });
        }
    }
    Ok(map)
}

fn user_scope_entry<'a>(
    installed_map: &'a Map<String, Value>,
    selector: &str,
) -> Option<&'a Map<String, Value>> {
    let arr = installed_map
        .get("plugins")?
        .as_object()?
        .get(selector)?
        .as_array()?;
    arr.iter().find_map(|item| {
        let obj = item.as_object()?;
        (obj.get("scope").and_then(Value::as_str) == Some("user")).then_some(obj)
    })
}

fn find_other_user_selectors(
    installed_map: &Map<String, Value>,
    native_name: &str,
    except_selector: &str,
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
        let has_user = entries_val.as_array().is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("scope").and_then(Value::as_str) == Some("user"))
        });
        if has_user {
            matches.push(selector.clone());
        }
    }
    matches
}

fn enabled_plugins_flag(settings_map: &Map<String, Value>, selector: &str) -> Option<bool> {
    settings_map
        .get("enabledPlugins")?
        .as_object()?
        .get(selector)?
        .as_bool()
}

fn set_enabled_plugin_in_settings(
    settings_map: &mut Map<String, Value>,
    selector: &str,
    enabled: bool,
) -> Result<bool> {
    if matches!(settings_map.get("enabledPlugins"), Some(Value::Null)) {
        settings_map.remove("enabledPlugins");
    }
    let ep_obj = settings_map
        .entry("enabledPlugins".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| TackError::Config {
            path: None,
            message: "`enabledPlugins` in Claude settings.json must be a JSON object".to_string(),
        })?;
    if ep_obj.get(selector).and_then(Value::as_bool) == Some(enabled) {
        return Ok(false);
    }
    ep_obj.insert(selector.to_string(), Value::Bool(enabled));
    Ok(true)
}

fn remove_enabled_plugin_from_settings(
    settings_map: &mut Map<String, Value>,
    selector: &str,
) -> bool {
    let Some(ep_obj) = settings_map
        .get_mut("enabledPlugins")
        .and_then(Value::as_object_mut)
    else {
        return false;
    };
    ep_obj.remove(selector).is_some()
}

fn settings_has_extra_marketplace(settings_map: &Map<String, Value>, mp_name: &str) -> bool {
    settings_map
        .get("extraKnownMarketplaces")
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(mp_name))
}

fn remove_extra_marketplace_from_settings(
    settings_map: &mut Map<String, Value>,
    mp_name: &str,
) -> bool {
    let Some(extra_obj) = settings_map
        .get_mut("extraKnownMarketplaces")
        .and_then(Value::as_object_mut)
    else {
        return false;
    };
    extra_obj.remove(mp_name).is_some()
}

fn extract_directory_marketplace_path(entry: &Map<String, Value>) -> Option<PathBuf> {
    let src_obj = entry.get("source")?.as_object()?;
    if src_obj.get("source").and_then(Value::as_str) != Some("directory") {
        return None;
    }
    let raw = src_obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            entry
                .get("installLocation")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })?;
    let p = Path::new(raw);
    p.is_absolute().then(|| p.to_path_buf())
}

fn known_marketplace_points_to_dir(entry: &Map<String, Value>, expected_canon_dir: &Path) -> bool {
    let Some(dir_path) = extract_directory_marketplace_path(entry) else {
        return false;
    };
    if !canonicalize_or_normalize(&dir_path).is_ok_and(|c| c == expected_canon_dir) {
        return false;
    }
    if let Some(inst) = entry
        .get("installLocation")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let inst_path = Path::new(inst);
        if !inst_path.is_absolute()
            || !canonicalize_or_normalize(inst_path).is_ok_and(|c| c == expected_canon_dir)
        {
            return false;
        }
    }
    true
}

fn choose_source_wiring_mode(
    canon_root: &Path,
    tack_id: &str,
    claude: &ClaudeSupport,
    known_marketplaces: &Map<String, Value>,
) -> Result<SourceWiringTarget> {
    let staged_name = tack_marketplace_name(tack_id);
    if let Some(local_mp) = claude.local_marketplace_name.as_deref() {
        validate_identifier(local_mp, "claude marketplace id")?;
        if local_mp != staged_name {
            let no_collision = match known_marketplaces.get(local_mp) {
                None => true,
                Some(val) => val
                    .as_object()
                    .is_some_and(|obj| known_marketplace_points_to_dir(obj, canon_root)),
            };
            if no_collision {
                return Ok(SourceWiringTarget::DirectDirectory {
                    mp_name: local_mp.to_string(),
                });
            }
        }
    }

    Ok(SourceWiringTarget::StagedTack {
        mp_name: staged_name,
    })
}

fn stage_claude_marketplace(
    mp_root: &Path,
    mp_name: &str,
    native_name: &str,
    canon_root: &Path,
    guard: &crate::paths::SourceProtection,
) -> Result<(PathBuf, String)> {
    std::fs::create_dir_all(mp_root).map_err(|source| TackError::IoAt {
        path: mp_root.to_path_buf(),
        source,
    })?;

    let mp_json_path = mp_root.join(".claude-plugin/marketplace.json");
    if let Some(parent) = mp_json_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mp_json = json!({
        "name": mp_name,
        "owner": {
            "name": "tack",
        },
        "plugins": [
            {
                "name": native_name,
                "source": "./plugin",
            }
        ],
    });
    let mut mp_bytes = serde_json::to_vec_pretty(&mp_json).map_err(|err| TackError::Config {
        path: Some(mp_json_path.clone()),
        message: format!("failed to serialize Claude marketplace.json: {err}"),
    })?;
    mp_bytes.push(b'\n');
    let needs_mp_write = std::fs::read(&mp_json_path).ok().as_deref() != Some(mp_bytes.as_slice());
    if needs_mp_write {
        atomic_write_no_backup(&mp_json_path, &mp_bytes, DEFAULT_STAGED_JSON_MODE)?;
    }

    stage_plugin_copy(mp_root, canon_root, guard)
}

fn run_claude_cli(
    ctx: &AdapterContext<'_>,
    claude_env: &[(String, PathBuf)],
    args: &[&str],
) -> Result<()> {
    let output = ctx.runner.run(
        &CommandSpec {
            program: "claude".to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            env: claude_env.to_vec(),
            stdin: None,
        },
        &ctx.paths.empty_cwd,
    )?;
    if !output.success {
        return Err(TackError::CommandFailed {
            program: "claude".to_string(),
            message: format!(
                "`claude {}` failed (exit {:?}): {}",
                args.join(" "),
                output.status_code,
                output.stderr.trim()
            ),
        });
    }
    Ok(())
}

fn verify_claude_source_install(
    home: &Path,
    expected_selector: &str,
    expected_mp: &str,
    expected_mp_canon_dir: &Path,
) -> Result<()> {
    let known_path = known_marketplaces_path(home);
    let known = load_known_marketplaces(&known_path)?;
    let Some(mp_entry) = known.get(expected_mp).and_then(Value::as_object) else {
        return Err(TackError::State {
            message: format!(
                "Claude marketplace `{expected_mp}` was not recorded in {}",
                known_path.display()
            ),
        });
    };
    if !known_marketplace_points_to_dir(mp_entry, expected_mp_canon_dir) {
        return Err(TackError::State {
            message: format!(
                "Claude marketplace `{expected_mp}` in {} does not point to {}",
                known_path.display(),
                expected_mp_canon_dir.display()
            ),
        });
    }

    let installed_path = installed_plugins_path(home);
    let installed = load_installed_plugins(&installed_path)?;
    if user_scope_entry(&installed, expected_selector).is_none() {
        return Err(TackError::State {
            message: format!(
                "`claude plugin install --scope user {expected_selector}` succeeded without recording user-scope entry in {}",
                installed_path.display()
            ),
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn migrate_duplicate_user_selectors(
    ctx: &mut AdapterContext<'_>,
    target_id: &str,
    home: &Path,
    tack_id: &str,
    native_name: &str,
    new_selector: &str,
    new_mp: &str,
    claude_env: &[(String, PathBuf)],
) -> Result<()> {
    let installed_map = load_installed_plugins(&installed_plugins_path(home))?;
    let mut old_selectors = BTreeSet::new();
    for sel in find_other_user_selectors(&installed_map, native_name, new_selector) {
        old_selectors.insert(sel);
    }

    let prev_rec_mp = ctx
        .state
        .record(target_id, tack_id)
        .and_then(|rec| {
            let (p_name, mp_opt, prev_sel) =
                resolve_record_selector(rec.mode, &rec.native_ids, tack_id).ok()?;
            let _ = p_name;
            if prev_sel != new_selector && user_scope_entry(&installed_map, &prev_sel).is_some() {
                old_selectors.insert(prev_sel);
            }
            mp_opt
        })
        .filter(|mp| mp != new_mp);

    let mut old_mps_to_release = BTreeSet::new();
    for old_sel in &old_selectors {
        warn_if_nonempty_plugin_data(ctx, home, old_sel);
        run_claude_cli(
            ctx,
            claude_env,
            &[
                "plugin",
                "uninstall",
                "--scope",
                "user",
                "--keep-data",
                old_sel,
            ],
        )?;
        if let Some((_, old_mp)) = split_optional_selector(old_sel)
            && old_mp != new_mp
        {
            old_mps_to_release.insert(old_mp.to_string());
        }
    }
    if let Some(prev_mp) = prev_rec_mp {
        old_mps_to_release.insert(prev_mp);
    }

    if !old_selectors.is_empty() {
        let settings_path = settings_json_path(home);
        if settings_path.exists() {
            let mut settings_map = load_settings_json(&settings_path)?;
            let mut changed = false;
            for old_sel in &old_selectors {
                if remove_enabled_plugin_from_settings(&mut settings_map, old_sel) {
                    changed = true;
                }
            }
            if changed {
                write_json_atomic(
                    ctx.backups,
                    &settings_path,
                    &Value::Object(settings_map),
                    DEFAULT_SETTINGS_MODE,
                )?;
            }
        }
    }

    for old_mp in old_mps_to_release {
        let allow_unstated = old_mp == tack_marketplace_name(tack_id);
        cleanup_claude_marketplace_if_released(
            ctx,
            target_id,
            home,
            tack_id,
            &old_mp,
            allow_unstated,
            claude_env,
        )?;
    }

    Ok(())
}

fn warn_if_nonempty_plugin_data(ctx: &mut AdapterContext<'_>, home: &Path, selector: &str) {
    let data_root = plugins_data_dir_path(home);
    let mut candidates = vec![data_root.join(selector.replace('@', "-"))];
    let exact = data_root.join(selector);
    if exact != candidates[0] {
        candidates.push(exact);
    }
    for dir in candidates {
        if dir.is_dir() && !is_dir_effectively_empty(&dir) {
            ctx.state.push_notice(format!(
                "preserving non-empty Claude plugin data directory {} during `--keep-data` uninstall of `{selector}`",
                dir.display()
            ));
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cleanup_claude_marketplace_if_released(
    ctx: &mut AdapterContext<'_>,
    target_id: &str,
    home: &Path,
    tack_id: &str,
    mp_name: &str,
    allow_unstated_tack_mp: bool,
    claude_env: &[(String, PathBuf)],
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
        let known_path = known_marketplaces_path(home);
        let settings_path = settings_json_path(home);
        let known_before = load_known_marketplaces(&known_path)?;
        let settings_before = load_settings_json(&settings_path)?;

        // If a non-tack-prefixed marketplace in known_marketplaces.json was repointed by the user
        // away from what tack registered, never delete the user's marketplace registration.
        let repointed_by_user = !mp_name.starts_with(TACK_MP_PREFIX)
            && ctx
                .state
                .marketplace(target_id, mp_name)
                .filter(|m| !m.source.is_empty())
                .and_then(|m| {
                    let expected = canonicalize_or_normalize(Path::new(&m.source)).ok()?;
                    let entry = known_before.get(mp_name)?.as_object()?;
                    Some(!known_marketplace_points_to_dir(entry, &expected))
                })
                .unwrap_or(false);

        if !repointed_by_user {
            if known_before.contains_key(mp_name)
                || settings_has_extra_marketplace(&settings_before, mp_name)
            {
                run_claude_cli(
                    ctx,
                    claude_env,
                    &[
                        "plugin",
                        "marketplace",
                        "remove",
                        "--scope",
                        "user",
                        mp_name,
                    ],
                )?;
            }

            if known_path.exists() {
                let mut known_after = load_known_marketplaces(&known_path)?;
                if known_after.remove(mp_name).is_some() {
                    write_json_atomic(
                        ctx.backups,
                        &known_path,
                        &Value::Object(known_after),
                        DEFAULT_STAGED_JSON_MODE,
                    )?;
                }
            }

            if settings_path.exists() {
                let mut settings_after = load_settings_json(&settings_path)?;
                if remove_extra_marketplace_from_settings(&mut settings_after, mp_name) {
                    write_json_atomic(
                        ctx.backups,
                        &settings_path,
                        &Value::Object(settings_after),
                        DEFAULT_SETTINGS_MODE,
                    )?;
                }
            }
        }

        if mp_name.starts_with(TACK_MP_PREFIX) {
            let staged_dir = ctx.paths.claude_mp_dir.join(mp_name);
            remove_path_with_guard(&staged_dir, ctx.guard)?;
        }
    }

    ctx.state.release_marketplace(target_id, mp_name, tack_id);
    Ok(())
}

fn resolve_record_selector(
    mode: SyncMode,
    native_ids: &NativeIds,
    tack_id: &str,
) -> Result<(String, Option<String>, String)> {
    if let Some((name, mp)) = split_optional_selector(&native_ids.plugin_id) {
        if name.is_empty() || mp.is_empty() {
            return Err(TackError::InvalidIdentifier {
                label: "claude plugin id".to_string(),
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
        (None, SyncMode::ClaudeStagedLocal) => Some(tack_marketplace_name(tack_id)),
        (None, SyncMode::Catalog | SyncMode::LiveLink) => {
            return Err(TackError::State {
                message: format!(
                    "Claude record for `{}` is missing marketplace_id",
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

#[allow(clippy::too_many_arguments)]
fn classify_claude_origin(
    home: &Path,
    plugins_dir_norm: &Path,
    selector: &str,
    native_id: &str,
    mp_opt: Option<&str>,
    user_entry: &Map<String, Value>,
    known_marketplaces: &Map<String, Value>,
    settings_map: &Map<String, Value>,
) -> ObservedOrigin {
    let Some(mp_name) = mp_opt else {
        return ObservedOrigin::HarnessLocal {
            reason: format!("Claude plugin `{selector}` without marketplace"),
        };
    };

    if is_official_catalog(mp_name) {
        return ObservedOrigin::OfficialCatalog {
            marketplace: mp_name.to_string(),
            selector: selector.to_string(),
        };
    }

    if mp_name.starts_with(TACK_MP_PREFIX) {
        return ObservedOrigin::HarnessLocal {
            reason: format!("tack-managed staged Claude marketplace `{mp_name}`"),
        };
    }

    let mp_obj = known_marketplaces
        .get(mp_name)
        .and_then(Value::as_object)
        .or_else(|| {
            settings_map
                .get("extraKnownMarketplaces")
                .and_then(Value::as_object)
                .and_then(|m| m.get(mp_name))
                .and_then(Value::as_object)
        });

    let Some(mp_obj) = mp_obj else {
        return ObservedOrigin::HarnessLocal {
            reason: format!("Claude plugin `{selector}` with unknown marketplace `{mp_name}`"),
        };
    };

    let Some(src_obj) = mp_obj.get("source").and_then(Value::as_object) else {
        return ObservedOrigin::HarnessLocal {
            reason: format!("Claude marketplace `{mp_name}` missing source object"),
        };
    };

    match src_obj.get("source").and_then(Value::as_str) {
        Some("directory") => {
            let Some(mp_dir) = extract_directory_marketplace_path(mp_obj) else {
                return ObservedOrigin::HarnessLocal {
                    reason: format!("Claude directory marketplace `{mp_name}` has invalid path"),
                };
            };
            if let Some(entry_src) = read_marketplace_plugin_source(&mp_dir, native_id) {
                match entry_src {
                    MarketplacePluginSource::Remote { url, rev, subpath } => {
                        return ObservedOrigin::GitUrl {
                            url,
                            rev,
                            subpath,
                            marketplace: Some(mp_name.to_string()),
                        };
                    }
                    MarketplacePluginSource::Relative(rel) => {
                        let Some(joined) = safe_join_rel(&mp_dir, &rel) else {
                            return ObservedOrigin::HarnessLocal {
                                reason: format!(
                                    "Claude directory marketplace `{mp_name}` has unsafe subpath `{rel}`"
                                ),
                            };
                        };
                        return local_dir_or_harness_local(&joined, plugins_dir_norm, mp_name);
                    }
                }
            }
            local_dir_or_harness_local(&mp_dir, plugins_dir_norm, mp_name)
        }
        Some("github" | "url" | "git") => {
            let Some((mp_url, mp_rev)) = extract_git_marketplace_coords(src_obj) else {
                return ObservedOrigin::HarnessLocal {
                    reason: format!("Claude git marketplace `{mp_name}` missing remote URL/repo"),
                };
            };

            let install_loc = mp_obj
                .get("installLocation")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| plugins_dir_path(home).join("marketplaces").join(mp_name));

            if let Some(entry_src) = read_marketplace_plugin_source(&install_loc, native_id) {
                match entry_src {
                    MarketplacePluginSource::Remote { url, rev, subpath } => {
                        return ObservedOrigin::GitUrl {
                            url,
                            rev: rev.or(mp_rev),
                            subpath,
                            marketplace: Some(mp_name.to_string()),
                        };
                    }
                    MarketplacePluginSource::Relative(rel) => {
                        return ObservedOrigin::GitUrl {
                            url: mp_url,
                            rev: mp_rev,
                            subpath: normalize_safe_subpath(&rel),
                            marketplace: Some(mp_name.to_string()),
                        };
                    }
                }
            }

            let entry_subpath = user_entry
                .get("entryDeclarations")
                .and_then(Value::as_object)
                .and_then(|d| d.get("relativeSource"))
                .and_then(Value::as_str)
                .and_then(normalize_safe_subpath);

            ObservedOrigin::GitUrl {
                url: mp_url,
                rev: mp_rev,
                subpath: entry_subpath,
                marketplace: Some(mp_name.to_string()),
            }
        }
        _ => ObservedOrigin::HarnessLocal {
            reason: format!("Claude marketplace `{mp_name}`"),
        },
    }
}

fn local_dir_or_harness_local(
    plugin_dir: &Path,
    plugins_dir_norm: &Path,
    mp_name: &str,
) -> ObservedOrigin {
    if let Ok(canon) = std::fs::canonicalize(plugin_dir)
        && canon.is_dir()
        && !canon.starts_with(plugins_dir_norm)
    {
        return ObservedOrigin::LocalPath(canon);
    }
    ObservedOrigin::HarnessLocal {
        reason: format!(
            "Claude directory marketplace `{mp_name}` at {}",
            plugin_dir.display()
        ),
    }
}

enum MarketplacePluginSource {
    Remote {
        url: String,
        rev: Option<String>,
        subpath: Option<String>,
    },
    Relative(String),
}

fn read_marketplace_plugin_source(
    mp_root: &Path,
    native_id: &str,
) -> Option<MarketplacePluginSource> {
    let mp_json_path = mp_root.join(".claude-plugin/marketplace.json");
    let raw = std::fs::read_to_string(mp_json_path).ok()?;
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let val: Value = serde_json::from_str(body).ok()?;
    let plugins = val.get("plugins")?.as_array()?;
    let entry = plugins
        .iter()
        .find(|item| item.get("name").and_then(Value::as_str) == Some(native_id))?;
    let src = entry.get("source")?;

    match src {
        Value::String(s) => {
            let trimmed = s.trim();
            if looks_like_remote_git_url(trimmed) {
                Some(MarketplacePluginSource::Remote {
                    url: trimmed.to_string(),
                    rev: None,
                    subpath: None,
                })
            } else {
                Some(MarketplacePluginSource::Relative(trimmed.to_string()))
            }
        }
        Value::Object(obj) => {
            let src_kind = obj.get("source").and_then(Value::as_str);
            let rev = optional_nonempty_str(obj, "ref");
            match src_kind {
                Some("url" | "git") => {
                    let url = optional_nonempty_str(obj, "url")?;
                    let subpath = obj
                        .get("path")
                        .and_then(Value::as_str)
                        .and_then(normalize_safe_subpath);
                    Some(MarketplacePluginSource::Remote { url, rev, subpath })
                }
                Some("github") => {
                    let repo = optional_nonempty_str(obj, "repo")?;
                    Some(MarketplacePluginSource::Remote {
                        url: github_repo_to_url(&repo),
                        rev,
                        subpath: None,
                    })
                }
                Some("git-subdir") => {
                    let raw_url = optional_nonempty_str(obj, "url").or_else(|| {
                        optional_nonempty_str(obj, "repo").map(|r| github_repo_to_url(&r))
                    })?;
                    let url = if looks_like_remote_git_url(&raw_url) {
                        raw_url
                    } else {
                        github_repo_to_url(&raw_url)
                    };
                    let subpath = obj
                        .get("path")
                        .and_then(Value::as_str)
                        .and_then(normalize_safe_subpath);
                    Some(MarketplacePluginSource::Remote { url, rev, subpath })
                }
                None | Some("local" | "directory") => {
                    let rel = optional_nonempty_str(obj, "path")?;
                    Some(MarketplacePluginSource::Relative(rel))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_git_marketplace_coords(
    src_obj: &Map<String, Value>,
) -> Option<(String, Option<String>)> {
    let rev = optional_nonempty_str(src_obj, "ref");
    match src_obj.get("source").and_then(Value::as_str) {
        Some("github") => {
            let repo = optional_nonempty_str(src_obj, "repo")?;
            Some((github_repo_to_url(&repo), rev))
        }
        Some("url" | "git") => {
            let url = optional_nonempty_str(src_obj, "url")?;
            Some((url, rev))
        }
        _ => None,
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
