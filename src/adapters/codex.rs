use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use toml_edit::{DocumentMut, Item, Table, TableLike};

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus, abs_env_path,
    is_dir_effectively_empty, normalize_safe_subpath, remove_entry_allow_external_symlink,
    remove_path_with_guard, require_initialized, safe_join_rel, split_catalog_selector,
    split_optional_selector, stage_plugin_copy, would_release_marketplace,
};
use crate::config::{PluginSpec, TargetKind};
use crate::detect::{CodexMode, DetectedPlugin, compute_tree_digest, detect_plugin};
use crate::fs_atomic::{BackupSession, CommandSpec, atomic_write_no_backup};
use crate::paths::{SourceProtection, canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_CONFIG_MODE: u32 = 0o600;
const DEFAULT_STAGED_JSON_MODE: u32 = 0o644;
const IGNORED_MARKETPLACES: [&str; 2] = ["openai-bundled", "openai-primary-runtime"];
const OFFICIAL_CURATED_MARKETPLACE: &str = "openai-curated";
const REMOTE_CURATED_MARKETPLACE: &str = "openai-curated-remote";
const TACK_MP_PREFIX: &str = "tack-";
const MAX_SKILL_ANCESTOR_HOPS: usize = 4;

/// Codex CLI (`codex`) adapter managing `<CODEX_HOME>/{config.toml,skills/,plugins/cache/,.hook-trust}`
/// and `codex-marketplaces/tack-<tack_id>/`.
#[derive(Debug, Clone, Default)]
pub struct CodexAdapter;

impl TargetAdapter for CodexAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Codex
    }

    fn is_initialized(&self, home: &Path) -> bool {
        home.is_dir()
    }

    fn scan(&self, target_id: &str, home: &Path, state: &TackState) -> Result<Vec<ScannedPlugin>> {
        if !self.is_initialized(home) {
            return Ok(Vec::new());
        }

        let config_path = config_toml_path(home);
        let (doc, _) = load_config_toml(&config_path)?;
        let plugins_dir_norm = canonicalize_or_normalize(&plugins_dir_path(home))?;
        let skills_dir_norm = canonicalize_or_normalize(&skills_dir_path(home))?;

        let mut scanned = Vec::new();
        let mut seen_selectors = BTreeSet::new();

        // 1. Scan `[plugins."<selector>"]` entries in config.toml.
        if let Some(plugins_tbl) = doc.get("plugins").and_then(Item::as_table_like) {
            for (selector, item) in plugins_tbl.iter() {
                let Some(entry_tbl) = item.as_table_like() else {
                    continue;
                };
                let enabled = entry_tbl
                    .get("enabled")
                    .and_then(Item::as_bool)
                    .unwrap_or(true);

                let (native_id, mp_opt) = match split_optional_selector(selector) {
                    Some((name, mp)) => {
                        validate_identifier(name, "codex plugin id")?;
                        validate_identifier(mp, "codex marketplace id")?;
                        (name.to_string(), Some(mp.to_string()))
                    }
                    None => {
                        validate_identifier(selector, "codex plugin id")?;
                        (selector.to_string(), None)
                    }
                };

                if mp_opt
                    .as_deref()
                    .is_some_and(|mp| IGNORED_MARKETPLACES.contains(&mp))
                {
                    continue;
                }

                let origin = match mp_opt.as_deref() {
                    Some(mp) => classify_codex_marketplace_origin(
                        target_id,
                        home,
                        &plugins_dir_norm,
                        &skills_dir_norm,
                        mp,
                        &native_id,
                        &doc,
                        state,
                    )?,
                    None => ObservedOrigin::HarnessLocal {
                        reason: format!("Codex plugin `{selector}` without marketplace"),
                    },
                };

                seen_selectors.insert(selector.to_string());
                scanned.push(ScannedPlugin {
                    native_id,
                    selector: selector.to_string(),
                    enabled,
                    origin,
                    dir_basename: None,
                });
            }
        }

        // 2. Scan account-synced `plugins/cache/openai-curated-remote/<name>/` directories.
        scan_remote_curated_cache(home, &mut seen_selectors, &mut scanned)?;

        // 3. Scan account-synced `[apps.<app_id>]` entries as HarnessLocal.
        if let Some(apps_tbl) = doc.get("apps").and_then(Item::as_table_like) {
            for (app_id, item) in apps_tbl.iter() {
                let Some(app_tbl) = item.as_table_like() else {
                    continue;
                };
                validate_identifier(app_id, "codex app id")?;
                let enabled = app_tbl
                    .get("enabled")
                    .and_then(Item::as_bool)
                    .unwrap_or(true);
                scanned.push(ScannedPlugin {
                    native_id: app_id.to_string(),
                    selector: app_id.to_string(),
                    enabled,
                    origin: ObservedOrigin::HarnessLocal {
                        reason: format!("Codex account-synced app `{app_id}`"),
                    },
                    dir_basename: None,
                });
            }
        }

        // 4. Scan symlinked Case A plugins in `<home>/skills/`.
        scan_skills_symlinks(home, &plugins_dir_norm, &skills_dir_norm, &mut scanned)?;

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
        let config_path = config_toml_path(home);
        let (doc, _) = load_config_toml(&config_path)?;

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
                let Some(codex) = det.codex.as_ref() else {
                    return Ok(TargetStatus::Unsupported);
                };
                validate_identifier(&codex.native_name, "codex manifest name")?;

                match &codex.mode {
                    CodexMode::SkillsLink { skills_rel } => status_case_a(
                        target_id,
                        home,
                        tack_id,
                        det,
                        &codex.native_name,
                        skills_rel,
                        &doc,
                        state,
                    ),
                    CodexMode::StagedPlugin => status_case_b(
                        target_id,
                        home,
                        tack_id,
                        det,
                        &codex.native_name,
                        codex.version.as_deref(),
                        &doc,
                        state,
                    ),
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                let Some(selector) = catalog.get(&TargetKind::Codex) else {
                    return Ok(TargetStatus::Unsupported);
                };
                let selector = selector.trim();
                let (plugin_name, mp_name) = split_catalog_selector(selector, "Codex")?;
                validate_identifier(plugin_name, "codex catalog plugin id")?;
                validate_identifier(mp_name, "codex catalog marketplace")?;

                if let Some(plugin_tbl) = find_plugin_table(&doc, selector) {
                    let enabled = plugin_tbl
                        .get("enabled")
                        .and_then(Item::as_bool)
                        .unwrap_or(true);
                    return Ok(if enabled {
                        TargetStatus::Catalog(selector.to_string())
                    } else {
                        TargetStatus::Disabled
                    });
                }

                if mp_name == REMOTE_CURATED_MARKETPLACE
                    && plugins_cache_dir_path(home)
                        .join(REMOTE_CURATED_MARKETPLACE)
                        .join(plugin_name)
                        .is_dir()
                {
                    return Ok(TargetStatus::Catalog(selector.to_string()));
                }

                Ok(TargetStatus::Missing)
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

        let codex = detected.codex.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Codex CLI manifest"),
        })?;
        validate_identifier(&codex.native_name, "codex manifest name")?;

        let canon_root =
            std::fs::canonicalize(&detected.plugin_root).map_err(|source| TackError::IoAt {
                path: detected.plugin_root.clone(),
                source,
            })?;
        check_codex_source_protection(home, ctx, &canon_root)?;

        match &codex.mode {
            CodexMode::SkillsLink { skills_rel } => self.wire_case_a(
                ctx,
                target_id,
                home,
                tack_id,
                detected,
                &canon_root,
                &codex.native_name,
                skills_rel,
                enabled,
            ),
            CodexMode::StagedPlugin => self.wire_case_b(
                ctx,
                target_id,
                home,
                tack_id,
                detected,
                &canon_root,
                &codex.native_name,
                codex.version.as_deref(),
                enabled,
            ),
        }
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
        let (plugin_name, mp_name) = split_catalog_selector(selector, "Codex")?;
        validate_identifier(plugin_name, "codex catalog plugin id")?;
        validate_identifier(mp_name, "codex catalog marketplace")?;

        let config_path = config_toml_path(home);
        let (doc, _) = load_config_toml(&config_path)?;
        let already_configured = find_plugin_table(&doc, selector).is_some();

        if !already_configured {
            let output = ctx.runner.run(
                &CommandSpec {
                    program: "codex".to_string(),
                    args: vec![
                        "plugin".to_string(),
                        "add".to_string(),
                        selector.to_string(),
                    ],
                    env: vec![("CODEX_HOME".to_string(), abs_env_path(home)?)],
                    stdin: None,
                },
                &ctx.paths.empty_cwd,
            )?;
            if !output.success {
                return Err(TackError::CommandFailed {
                    program: "codex".to_string(),
                    message: format!(
                        "`codex plugin add {selector}` failed (exit {:?}): {}",
                        output.status_code,
                        output.stderr.trim()
                    ),
                });
            }
        }

        let (mut post_doc, post_raw) = load_config_toml(&config_path)?;
        set_plugin_enabled_in_doc(&mut post_doc, selector, enabled)?;
        write_config_toml_if_changed(ctx.backups, &config_path, &post_doc, &post_raw)?;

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

        match record.mode {
            SyncMode::CodexSkillsLink => {
                validate_identifier(&record.native_ids.plugin_id, "codex plugin id")?;
                let link_path = skills_dir_path(home).join(&record.native_ids.plugin_id);
                if enabled {
                    if !link_path.is_dir() {
                        return Err(TackError::State {
                            message: format!(
                                "cannot re-enable Codex Case A skill link `{}` while {} is absent; run `wire_source` with detected plugin root",
                                record.native_ids.plugin_id,
                                link_path.display()
                            ),
                        });
                    }
                } else {
                    remove_codex_skill_symlink_only(&link_path, ctx.guard)?;
                }
            }
            SyncMode::CodexStagedLocal | SyncMode::Catalog => {
                let (plugin_name, mp_opt, selector) =
                    resolve_record_selector(record.mode, &record.native_ids, tack_id)?;
                validate_identifier(&plugin_name, "codex plugin id")?;
                if let Some(mp) = mp_opt.as_deref() {
                    validate_identifier(mp, "codex marketplace id")?;
                }

                let config_path = config_toml_path(home);
                let (mut doc, prev_raw) = load_config_toml(&config_path)?;
                if find_plugin_table(&doc, &selector).is_none() {
                    return Err(TackError::State {
                        message: format!(
                            "Codex plugin `{selector}` not found in {}",
                            config_path.display()
                        ),
                    });
                }
                set_plugin_enabled_in_doc(&mut doc, &selector, enabled)?;
                write_config_toml_if_changed(ctx.backups, &config_path, &doc, &prev_raw)?;
            }
            other => {
                return Err(TackError::State {
                    message: format!("cannot toggle Codex plugin with unsupported mode {other:?}"),
                });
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
        target_id: &str,
        home: &Path,
        tack_id: &str,
        record: &PluginRecord,
    ) -> Result<()> {
        validate_identifier(tack_id, "tack plugin id")?;
        let (plugin_name, mp_opt, selector) =
            resolve_record_selector(record.mode, &record.native_ids, tack_id)?;
        validate_identifier(&plugin_name, "codex plugin id")?;
        if let Some(mp) = mp_opt.as_deref() {
            validate_identifier(mp, "codex marketplace id")?;
        }

        if !self.is_initialized(home) {
            return Ok(());
        }

        match record.mode {
            SyncMode::CodexSkillsLink => {
                let link_path = skills_dir_path(home).join(&plugin_name);
                remove_codex_skill_symlink_only(&link_path, ctx.guard)?;
            }
            SyncMode::CodexStagedLocal | SyncMode::Catalog => {
                let config_path = config_toml_path(home);
                let (mut doc, prev_raw) = load_config_toml(&config_path)?;
                let target = CodexRemovalTarget {
                    plugin_name,
                    marketplace: mp_opt,
                    selector,
                    allow_unstated_tack_mp: record.mode == SyncMode::CodexStagedLocal,
                };
                remove_case_b_or_catalog_plugins(
                    ctx,
                    target_id,
                    home,
                    tack_id,
                    &config_path,
                    &mut doc,
                    &prev_raw,
                    &[target],
                )?;
            }
            SyncMode::Unmanaged | SyncMode::LiveLink => {
                let link_path = skills_dir_path(home).join(&plugin_name);
                if std::fs::symlink_metadata(&link_path).is_ok_and(|m| m.file_type().is_symlink()) {
                    remove_entry_allow_external_symlink(&link_path, ctx.guard)?;
                }
            }
            other => {
                return Err(TackError::State {
                    message: format!("cannot unwire Codex plugin with unsupported mode {other:?}"),
                });
            }
        }

        Ok(())
    }
}

impl CodexAdapter {
    #[allow(clippy::too_many_arguments)]
    fn wire_case_a(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        detected: &DetectedPlugin,
        canon_root: &Path,
        native_name: &str,
        skills_rel: &Path,
        enabled: bool,
    ) -> Result<PluginRecord> {
        let target_skills_dir = resolve_case_a_skills_dir(canon_root, skills_rel)?;
        let skills_dir = skills_dir_path(home);
        let link_path = skills_dir.join(native_name);
        // Validate before mutating config.toml or cleaning cache so non-symlink dirs fail closed.
        ensure_codex_skill_path_is_absent_or_symlink(&link_path)?;

        let config_path = config_toml_path(home);
        let (mut doc, prev_raw) = load_config_toml(&config_path)?;

        cleanup_shadowing_case_b_entries(
            ctx,
            target_id,
            home,
            tack_id,
            native_name,
            &config_path,
            &mut doc,
            &prev_raw,
        )?;

        if enabled {
            std::fs::create_dir_all(&skills_dir).map_err(|source| TackError::IoAt {
                path: skills_dir.clone(),
                source,
            })?;

            let already_points_live = std::fs::symlink_metadata(&link_path)
                .is_ok_and(|m| m.file_type().is_symlink())
                && std::fs::canonicalize(&link_path).is_ok_and(|canon| canon == target_skills_dir);

            if !already_points_live {
                remove_codex_skill_symlink_only(&link_path, ctx.guard)?;
                std::os::unix::fs::symlink(&target_skills_dir, &link_path).map_err(|source| {
                    TackError::IoAt {
                        path: link_path.clone(),
                        source,
                    }
                })?;
            }
        } else {
            remove_codex_skill_symlink_only(&link_path, ctx.guard)?;
        }

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::CodexSkillsLink,
            native_ids: NativeIds {
                plugin_id: native_name.to_string(),
                marketplace_id: None,
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: Some(detected.tree_digest.clone()),
            installed_digest: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn wire_case_b(
        &self,
        ctx: &mut AdapterContext<'_>,
        target_id: &str,
        home: &Path,
        tack_id: &str,
        detected: &DetectedPlugin,
        canon_root: &Path,
        native_name: &str,
        version: Option<&str>,
        enabled: bool,
    ) -> Result<PluginRecord> {
        let mp_name = tack_marketplace_name(tack_id);
        validate_identifier(&mp_name, "codex marketplace id")?;
        let selector = format!("{native_name}@{mp_name}");

        let config_path = config_toml_path(home);
        let (mut doc, prev_raw) = load_config_toml(&config_path)?;

        // 1. Remove `<home>/skills/<native_name>` if transitioning from Case A.
        let skill_link_path = skills_dir_path(home).join(native_name);
        remove_codex_skill_symlink_only(&skill_link_path, ctx.guard)?;

        // 2. Materialize real (non-symlinked) plugin files and `.agents/plugins/marketplace.json`.
        let mp_root = ctx.paths.codex_mp_dir.join(&mp_name);
        let (_staged_plugin_dir, staged_digest) =
            stage_codex_marketplace(&mp_root, &mp_name, native_name, canon_root, ctx.guard)?;
        let mp_root_str = mp_root
            .to_str()
            .ok_or_else(|| TackError::InvalidPath {
                path: mp_root.clone(),
                reason: "Codex staged marketplace path must be valid UTF-8".to_string(),
            })?
            .to_string();

        // 3. Register `[marketplaces."tack-<tack_id>"]` (`source_type = "local"`) before `codex plugin add`.
        ensure_local_marketplace_entry(&mut doc, &mp_name, &mp_root_str)?;
        write_config_toml_if_changed(ctx.backups, &config_path, &doc, &prev_raw)?;

        let existing_cache_ver = find_cached_version_dir(home, &mp_name, native_name, version)?;
        let plugin_entry_present = find_plugin_table(&doc, &selector).is_some();
        let cache_matches = if plugin_entry_present && let Some(ref cached_dir) = existing_cache_ver
        {
            compute_tree_digest(cached_dir)? == staged_digest
        } else {
            false
        };

        let installed_digest = if cache_matches {
            staged_digest
        } else {
            let plugin_cache_dir = plugins_cache_dir_path(home)
                .join(&mp_name)
                .join(native_name);
            remove_path_with_guard(&plugin_cache_dir, ctx.guard)?;

            let output = ctx.runner.run(
                &CommandSpec {
                    program: "codex".to_string(),
                    args: vec!["plugin".to_string(), "add".to_string(), selector.clone()],
                    env: vec![("CODEX_HOME".to_string(), abs_env_path(home)?)],
                    stdin: None,
                },
                &ctx.paths.empty_cwd,
            )?;
            if !output.success {
                return Err(TackError::CommandFailed {
                    program: "codex".to_string(),
                    message: format!(
                        "`codex plugin add {selector}` failed (exit {:?}): {}",
                        output.status_code,
                        output.stderr.trim()
                    ),
                });
            }

            let cached_ver_dir = find_cached_version_dir(home, &mp_name, native_name, version)?
                .ok_or_else(|| TackError::State {
                    message: format!(
                        "`codex plugin add {selector}` succeeded without creating cache directory under {}",
                        plugin_cache_dir.display()
                    ),
                })?;
            let actual_digest = compute_tree_digest(&cached_ver_dir)?;
            if actual_digest != staged_digest {
                return Err(TackError::State {
                    message: format!(
                        "Codex plugin cache digest mismatch for `{selector}`: expected {staged_digest}, got {actual_digest}"
                    ),
                });
            }
            actual_digest
        };

        // 4. Reload config.toml in case `codex plugin add` modified it, and enforce `[plugins."<selector>"].enabled`.
        let (mut post_doc, post_raw) = load_config_toml(&config_path)?;
        ensure_local_marketplace_entry(&mut post_doc, &mp_name, &mp_root_str)?;
        set_plugin_enabled_in_doc(&mut post_doc, &selector, enabled)?;
        write_config_toml_if_changed(ctx.backups, &config_path, &post_doc, &post_raw)?;

        ctx.state
            .acquire_marketplace(target_id, &mp_name, true, &mp_root_str, tack_id);

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::CodexStagedLocal,
            native_ids: NativeIds {
                plugin_id: native_name.to_string(),
                marketplace_id: Some(mp_name),
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: Some(detected.tree_digest.clone()),
            installed_digest: Some(installed_digest),
        })
    }
}

fn ensure_codex_skill_path_is_absent_or_symlink(path: &Path) -> Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(TackError::IoAt {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    Err(TackError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!(
            "refusing to delete non-symlink entry at {}; move or remove it manually before letting tack manage this Codex skill link",
            path.display()
        ),
    })
}

fn remove_codex_skill_symlink_only(path: &Path, guard: &SourceProtection) -> Result<()> {
    if ensure_codex_skill_path_is_absent_or_symlink(path)? {
        remove_entry_allow_external_symlink(path, guard)?;
    }
    Ok(())
}

fn config_toml_path(home: &Path) -> PathBuf {
    home.join("config.toml")
}

fn skills_dir_path(home: &Path) -> PathBuf {
    home.join("skills")
}

fn plugins_dir_path(home: &Path) -> PathBuf {
    home.join("plugins")
}

fn plugins_cache_dir_path(home: &Path) -> PathBuf {
    plugins_dir_path(home).join("cache")
}

fn hook_trust_dir_path(home: &Path) -> PathBuf {
    home.join(".hook-trust")
}

fn tack_marketplace_name(tack_id: &str) -> String {
    format!("{TACK_MP_PREFIX}{tack_id}")
}

fn check_codex_source_protection(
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
    let skills_dir = canonicalize_or_normalize(&skills_dir_path(home))?;
    if canon_root.starts_with(&skills_dir) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: skills_dir,
        });
    }
    let codex_mp_dir = canonicalize_or_normalize(&ctx.paths.codex_mp_dir)?;
    if canon_root.starts_with(&codex_mp_dir) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: codex_mp_dir,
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

fn resolve_case_a_skills_dir(canon_root: &Path, skills_rel: &Path) -> Result<PathBuf> {
    let joined = if skills_rel == Path::new(".") || skills_rel.as_os_str().is_empty() {
        canon_root.to_path_buf()
    } else {
        canon_root.join(skills_rel)
    };
    let canon_skills = std::fs::canonicalize(&joined).map_err(|source| TackError::IoAt {
        path: joined.clone(),
        source,
    })?;
    if !canon_skills.is_dir() {
        return Err(TackError::InvalidPath {
            path: canon_skills,
            reason: "Codex Case A skills path must be a directory".to_string(),
        });
    }
    if !canon_skills.starts_with(canon_root) {
        return Err(TackError::InvalidPath {
            path: canon_skills,
            reason: format!(
                "Codex skills directory escapes plugin root {}",
                canon_root.display()
            ),
        });
    }
    Ok(canon_skills)
}

fn load_config_toml(path: &Path) -> Result<(DocumentMut, String)> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((DocumentMut::new(), String::new()));
        }
        Err(source) => {
            return Err(TackError::IoAt {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let doc = body
        .parse::<DocumentMut>()
        .map_err(|err| TackError::Config {
            path: Some(path.to_path_buf()),
            message: format!("invalid TOML: {err}"),
        })?;

    for section in ["plugins", "marketplaces", "features", "hooks", "apps"] {
        if let Some(item) = doc.get(section)
            && !item.is_table_like()
        {
            return Err(TackError::Config {
                path: Some(path.to_path_buf()),
                message: format!("[{section}] in Codex config.toml must be a TOML table"),
            });
        }
    }
    if let Some(hooks_tbl) = doc.get("hooks").and_then(Item::as_table_like)
        && let Some(state_item) = hooks_tbl.get("state")
        && !state_item.is_table_like()
    {
        return Err(TackError::Config {
            path: Some(path.to_path_buf()),
            message: "[hooks.state] in Codex config.toml must be a TOML table".to_string(),
        });
    }

    Ok((doc, raw))
}

fn write_config_toml_if_changed(
    backups: &mut BackupSession,
    path: &Path,
    doc: &DocumentMut,
    prev_raw: &str,
) -> Result<bool> {
    let rendered = doc.to_string();
    if rendered == prev_raw {
        return Ok(false);
    }
    backups.atomic_write(path, rendered.as_bytes(), DEFAULT_CONFIG_MODE)?;
    Ok(true)
}

fn ensure_top_table_mut<'a>(doc: &'a mut DocumentMut, key: &str) -> Result<&'a mut dyn TableLike> {
    if doc.get(key).is_none() {
        let mut tbl = Table::new();
        tbl.set_implicit(true);
        doc.insert(key, Item::Table(tbl));
    }
    doc.get_mut(key)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| TackError::Config {
            path: None,
            message: format!("[{key}] in Codex config.toml must be a TOML table"),
        })
}

fn set_or_insert_toml_value(tbl: &mut dyn TableLike, key: &str, mut val: toml_edit::Value) {
    if let Some(Item::Value(existing)) = tbl.get_mut(key) {
        *val.decor_mut() = existing.decor().clone();
        *existing = val;
    } else {
        tbl.insert(key, Item::Value(val));
    }
}

fn ensure_local_marketplace_entry(
    doc: &mut DocumentMut,
    mp_name: &str,
    mp_root_str: &str,
) -> Result<()> {
    let mps_tbl = ensure_top_table_mut(doc, "marketplaces")?;
    if let Some(existing) = mps_tbl.get_mut(mp_name) {
        let Some(sub_tbl) = existing.as_table_like_mut() else {
            return Err(TackError::Config {
                path: None,
                message: format!("[marketplaces.\"{mp_name}\"] must be a TOML table"),
            });
        };
        if sub_tbl.get("source_type").and_then(Item::as_str) != Some("local") {
            set_or_insert_toml_value(sub_tbl, "source_type", toml_edit::Value::from("local"));
        }
        if sub_tbl.get("source").and_then(Item::as_str) != Some(mp_root_str) {
            set_or_insert_toml_value(sub_tbl, "source", toml_edit::Value::from(mp_root_str));
        }
        return Ok(());
    }

    let mut sub = Table::new();
    sub.insert("source_type", toml_edit::value("local"));
    sub.insert("source", toml_edit::value(mp_root_str));
    mps_tbl.insert(mp_name, Item::Table(sub));
    Ok(())
}

fn set_plugin_enabled_in_doc(doc: &mut DocumentMut, selector: &str, enabled: bool) -> Result<()> {
    let plugins_tbl = ensure_top_table_mut(doc, "plugins")?;
    if let Some(existing) = plugins_tbl.get_mut(selector) {
        let Some(sub_tbl) = existing.as_table_like_mut() else {
            return Err(TackError::Config {
                path: None,
                message: format!("[plugins.\"{selector}\"] must be a TOML table"),
            });
        };
        if sub_tbl.get("enabled").and_then(Item::as_bool) != Some(enabled) {
            set_or_insert_toml_value(sub_tbl, "enabled", toml_edit::Value::from(enabled));
        }
        return Ok(());
    }

    let mut sub = Table::new();
    sub.insert("enabled", toml_edit::value(enabled));
    plugins_tbl.insert(selector, Item::Table(sub));
    Ok(())
}

fn find_plugin_table<'a>(doc: &'a DocumentMut, selector: &str) -> Option<&'a dyn TableLike> {
    doc.get("plugins")?
        .as_table_like()?
        .get(selector)?
        .as_table_like()
}

fn remove_plugin_entry(doc: &mut DocumentMut, selector: &str) -> bool {
    let Some(plugins_tbl) = doc.get_mut("plugins").and_then(Item::as_table_like_mut) else {
        return false;
    };
    let removed = plugins_tbl.remove(selector).is_some();
    if removed && plugins_tbl.is_empty() {
        doc.remove("plugins");
    }
    removed
}

fn remove_marketplace_entry(doc: &mut DocumentMut, mp_name: &str) -> bool {
    let Some(mps_tbl) = doc
        .get_mut("marketplaces")
        .and_then(Item::as_table_like_mut)
    else {
        return false;
    };
    let removed = mps_tbl.remove(mp_name).is_some();
    if removed && mps_tbl.is_empty() {
        doc.remove("marketplaces");
    }
    removed
}

#[allow(clippy::too_many_arguments)]
fn remove_case_b_or_catalog_plugins(
    ctx: &mut AdapterContext<'_>,
    target_id: &str,
    home: &Path,
    tack_id: &str,
    config_path: &Path,
    doc: &mut DocumentMut,
    prev_raw: &str,
    targets: &[CodexRemovalTarget],
) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }

    // Predict marketplace releases without mutating `ctx.state` before `config.toml` persists.
    let expected_tack_mp = tack_marketplace_name(tack_id);
    let mut pending_mps: Vec<(String, bool)> = Vec::new();
    for target in targets {
        remove_plugin_entry(doc, &target.selector);
        if let Some(mp_name) = target.marketplace.as_deref() {
            let should_remove_mp = would_release_marketplace(
                ctx.state,
                target_id,
                mp_name,
                tack_id,
                target.allow_unstated_tack_mp,
                &expected_tack_mp,
            );
            if should_remove_mp {
                remove_marketplace_entry(doc, mp_name);
            }
            if !pending_mps.iter().any(|(seen, _)| seen == mp_name) {
                pending_mps.push((mp_name.to_string(), should_remove_mp));
            }
        }
    }

    write_config_toml_if_changed(ctx.backups, config_path, doc, prev_raw)?;

    for target in targets {
        if let Some(mp_name) = target.marketplace.as_deref() {
            let cache_plugin_dir = plugins_cache_dir_path(home)
                .join(mp_name)
                .join(&target.plugin_name);
            remove_path_with_guard(&cache_plugin_dir, ctx.guard)?;
        }
    }

    for (mp_name, should_remove_mp) in pending_mps {
        let released = if ctx.state.marketplace(target_id, &mp_name).is_some() {
            ctx.state.release_marketplace(target_id, &mp_name, tack_id)
        } else {
            should_remove_mp
        };
        if released || should_remove_mp {
            let cache_mp_dir = plugins_cache_dir_path(home).join(&mp_name);
            if is_dir_effectively_empty(&cache_mp_dir) {
                remove_path_with_guard(&cache_mp_dir, ctx.guard)?;
            }
            let staged_mp_dir = ctx.paths.codex_mp_dir.join(&mp_name);
            remove_path_with_guard(&staged_mp_dir, ctx.guard)?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cleanup_shadowing_case_b_entries(
    ctx: &mut AdapterContext<'_>,
    target_id: &str,
    home: &Path,
    tack_id: &str,
    native_name: &str,
    config_path: &Path,
    doc: &mut DocumentMut,
    prev_raw: &str,
) -> Result<()> {
    let own_tack_mp = tack_marketplace_name(tack_id);
    let mut candidates: Vec<(String, String)> = Vec::new();

    if let Some(plugins_tbl) = doc.get("plugins").and_then(Item::as_table_like) {
        for (selector, _) in plugins_tbl.iter() {
            if let Some((p_name, mp_name)) = split_optional_selector(selector)
                && p_name == native_name
                && validate_identifier(mp_name, "codex marketplace id").is_ok()
                && !IGNORED_MARKETPLACES.contains(&mp_name)
                && mp_name != REMOTE_CURATED_MARKETPLACE
            {
                candidates.push((p_name.to_string(), mp_name.to_string()));
            }
        }
    }

    if let Some(rec) = ctx.state.record(target_id, tack_id)
        && rec.owned_by_tack
        && rec.mode == SyncMode::CodexStagedLocal
        && let Some(mp_name) = rec.native_ids.marketplace_id.as_deref()
        && validate_identifier(&rec.native_ids.plugin_id, "codex plugin id").is_ok()
        && validate_identifier(mp_name, "codex marketplace id").is_ok()
    {
        let pair = (rec.native_ids.plugin_id.clone(), mp_name.to_string());
        if !candidates.contains(&pair) {
            candidates.push(pair);
        }
    }

    let targets: Vec<CodexRemovalTarget> = candidates
        .into_iter()
        .map(|(p_name, mp_name)| {
            let allow_unstated_tack_mp = mp_name == own_tack_mp;
            CodexRemovalTarget {
                selector: format!("{p_name}@{mp_name}"),
                plugin_name: p_name,
                marketplace: Some(mp_name),
                allow_unstated_tack_mp,
            }
        })
        .collect();

    remove_case_b_or_catalog_plugins(
        ctx,
        target_id,
        home,
        tack_id,
        config_path,
        doc,
        prev_raw,
        &targets,
    )
}

struct CodexRemovalTarget {
    plugin_name: String,
    marketplace: Option<String>,
    selector: String,
    allow_unstated_tack_mp: bool,
}

fn stage_codex_marketplace(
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

    let mp_json_path = mp_root.join(".agents/plugins/marketplace.json");
    if let Some(parent) = mp_json_path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mp_json = json!({
        "name": mp_name,
        "interface": {
            "displayName": mp_name,
        },
        "plugins": [
            {
                "name": native_name,
                "source": {
                    "source": "local",
                    "path": "./plugin",
                },
                "policy": {
                    "installation": "AVAILABLE",
                    "authentication": "ON_INSTALL",
                },
            }
        ],
    });
    let mut mp_bytes = serde_json::to_vec_pretty(&mp_json).map_err(|err| TackError::Config {
        path: Some(mp_json_path.clone()),
        message: format!("failed to serialize Codex marketplace.json: {err}"),
    })?;
    mp_bytes.push(b'\n');
    let needs_mp_write = std::fs::read(&mp_json_path).ok().as_deref() != Some(mp_bytes.as_slice());
    if needs_mp_write {
        atomic_write_no_backup(&mp_json_path, &mp_bytes, DEFAULT_STAGED_JSON_MODE)?;
    }

    stage_plugin_copy(mp_root, canon_root, guard)
}

fn find_cached_version_dir(
    home: &Path,
    mp_name: &str,
    native_name: &str,
    preferred_version: Option<&str>,
) -> Result<Option<PathBuf>> {
    validate_identifier(mp_name, "codex marketplace id")?;
    validate_identifier(native_name, "codex plugin id")?;

    let base = plugins_cache_dir_path(home).join(mp_name).join(native_name);
    if !base.is_dir() {
        return Ok(None);
    }

    if let Some(ver) = preferred_version
        && validate_identifier(ver, "codex plugin version").is_ok()
    {
        let preferred = base.join(ver);
        if preferred.is_dir() {
            return Ok(Some(preferred));
        }
    }

    let mut dirs = Vec::new();
    let rd = std::fs::read_dir(&base).map_err(|source| TackError::IoAt {
        path: base.clone(),
        source,
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: base.clone(),
            source,
        })?;
        if entry.file_name() == ".DS_Store" {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            dirs.push(p);
        }
    }
    dirs.sort();
    Ok(dirs.pop())
}

#[allow(clippy::too_many_arguments)]
fn status_case_a(
    target_id: &str,
    home: &Path,
    tack_id: &str,
    det: &DetectedPlugin,
    native_name: &str,
    skills_rel: &Path,
    doc: &DocumentMut,
    state: &TackState,
) -> Result<TargetStatus> {
    let target_skills_dir = resolve_case_a_skills_dir(&det.plugin_root, skills_rel)?;
    let link_path = skills_dir_path(home).join(native_name);

    match std::fs::symlink_metadata(&link_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                && std::fs::canonicalize(&link_path).is_ok_and(|canon| canon == target_skills_dir)
            {
                if let Some(stale_sel) = find_other_non_ignored_selector(doc, native_name, None) {
                    return Ok(TargetStatus::SnapshotDrift(format!(
                        "cached Codex plugin `{stale_sel}` shadows Case A skill symlink"
                    )));
                }
                return Ok(TargetStatus::Live(det.plugin_root.clone()));
            }
            Ok(TargetStatus::SnapshotDrift(format!(
                "skill entry at {} does not point to {}",
                link_path.display(),
                target_skills_dir.display()
            )))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(stale_sel) = find_other_non_ignored_selector(doc, native_name, None) {
                return Ok(TargetStatus::SnapshotDrift(format!(
                    "cached Codex plugin `{stale_sel}` exists instead of Case A skill symlink"
                )));
            }
            if let Some(rec) = state.record(target_id, tack_id)
                && rec.disposition == Disposition::ManagedDisabled
            {
                return Ok(TargetStatus::Disabled);
            }
            Ok(TargetStatus::Missing)
        }
        Err(source) => Err(TackError::IoAt {
            path: link_path,
            source,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn status_case_b(
    target_id: &str,
    home: &Path,
    tack_id: &str,
    det: &DetectedPlugin,
    native_name: &str,
    version: Option<&str>,
    doc: &DocumentMut,
    state: &TackState,
) -> Result<TargetStatus> {
    let skill_link_path = skills_dir_path(home).join(native_name);
    if std::fs::symlink_metadata(&skill_link_path).is_ok() {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "Case A skill symlink at {} shadows Case B plugin",
            skill_link_path.display()
        )));
    }

    let mp_name = tack_marketplace_name(tack_id);
    let selector = format!("{native_name}@{mp_name}");

    let Some(plugin_tbl) = find_plugin_table(doc, &selector) else {
        if let Some(other_sel) = find_other_non_ignored_selector(doc, native_name, Some(&mp_name)) {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Codex has non-tack plugin `{other_sel}` instead of `{selector}`"
            )));
        }
        return Ok(TargetStatus::Missing);
    };

    let Some(mp_tbl) = doc
        .get("marketplaces")
        .and_then(Item::as_table_like)
        .and_then(|t| t.get(&mp_name))
        .and_then(Item::as_table_like)
    else {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "[plugins.\"{selector}\"] exists without [marketplaces.\"{mp_name}\"]"
        )));
    };
    if mp_tbl.get("source_type").and_then(Item::as_str) != Some("local") {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "[marketplaces.\"{mp_name}\"] source_type is not `local`"
        )));
    }

    let Some(cached_ver_dir) = find_cached_version_dir(home, &mp_name, native_name, version)?
    else {
        return Ok(TargetStatus::Missing);
    };

    let cached_digest = compute_tree_digest(&cached_ver_dir)?;
    if let Some(rec) = state.record(target_id, tack_id) {
        if rec.mode != SyncMode::CodexStagedLocal {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "state mode {:?} does not match Case B staged plugin",
                rec.mode
            )));
        }
        if rec.source_digest.as_deref() != Some(det.tree_digest.as_str())
            || rec.installed_digest.as_deref() != Some(cached_digest.as_str())
        {
            return Ok(TargetStatus::CacheStale);
        }
    } else {
        let staged_matches = mp_tbl
            .get("source")
            .and_then(Item::as_str)
            .map(|src| Path::new(src).join("plugin"))
            .filter(|p| p.is_dir())
            .and_then(|staged| compute_tree_digest(&staged).ok())
            .is_some_and(|staged_digest| staged_digest == cached_digest);
        if !staged_matches || cached_digest != det.tree_digest {
            return Ok(TargetStatus::CacheStale);
        }
    }

    let enabled = plugin_tbl
        .get("enabled")
        .and_then(Item::as_bool)
        .unwrap_or(true);
    if !enabled {
        return Ok(TargetStatus::Disabled);
    }

    if plugin_has_hooks(&cached_ver_dir)? && !hooks_ready(doc, home, &selector, &cached_ver_dir)? {
        return Ok(TargetStatus::HookApprovalNeeded);
    }

    Ok(TargetStatus::StagedCurrent)
}

fn find_other_non_ignored_selector(
    doc: &DocumentMut,
    native_name: &str,
    except_mp: Option<&str>,
) -> Option<String> {
    let plugins_tbl = doc.get("plugins")?.as_table_like()?;
    for (selector, _) in plugins_tbl.iter() {
        let Some((name, mp)) = split_optional_selector(selector) else {
            continue;
        };
        if name != native_name {
            continue;
        }
        if IGNORED_MARKETPLACES.contains(&mp) || mp == REMOTE_CURATED_MARKETPLACE {
            continue;
        }
        if except_mp == Some(mp) {
            continue;
        }
        return Some(selector.to_string());
    }
    None
}

fn plugin_has_hooks(plugin_dir: &Path) -> Result<bool> {
    let manifest_path = plugin_dir.join(".codex-plugin/plugin.json");
    let raw = match std::fs::read_to_string(&manifest_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(plugin_dir.join("hooks/hooks.json").is_file());
        }
        Err(source) => {
            return Err(TackError::IoAt {
                path: manifest_path,
                source,
            });
        }
    };
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let val: Value = serde_json::from_str(body).map_err(|err| TackError::Config {
        path: Some(manifest_path.clone()),
        message: format!("invalid JSON: {err}"),
    })?;
    let Some(obj) = val.as_object() else {
        return Ok(false);
    };

    match obj.get("hooks") {
        None | Some(Value::Null) => Ok(plugin_dir.join("hooks/hooks.json").is_file()),
        Some(Value::Object(map)) => Ok(!map.is_empty()),
        Some(Value::Array(arr)) => Ok(!arr.is_empty()),
        Some(Value::String(s)) => Ok(!s.trim().is_empty()),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::Number(_)) => Ok(true),
    }
}

fn hooks_ready(
    doc: &DocumentMut,
    home: &Path,
    selector: &str,
    cached_plugin_dir: &Path,
) -> Result<bool> {
    let Some(features) = doc.get("features").and_then(Item::as_table_like) else {
        return Ok(false);
    };
    let hooks_enabled = features.get("hooks").and_then(Item::as_bool) == Some(true);
    let plugin_hooks_enabled = features.get("plugin_hooks").and_then(Item::as_bool) == Some(true);
    if !hooks_enabled || !plugin_hooks_enabled {
        return Ok(false);
    }

    let prefix = format!("{selector}:");
    if let Some(hooks_state) = doc
        .get("hooks")
        .and_then(Item::as_table_like)
        .and_then(|h| h.get("state"))
        .and_then(Item::as_table_like)
    {
        for (key, item) in hooks_state.iter() {
            if !key.starts_with(&prefix) {
                continue;
            }
            let Some(entry_tbl) = item.as_table_like() else {
                continue;
            };
            let entry_enabled = entry_tbl.get("enabled").and_then(Item::as_bool) != Some(false);
            let has_hash = entry_tbl
                .get("trusted_hash")
                .and_then(Item::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if entry_enabled
                && (has_hash || entry_tbl.get("enabled").and_then(Item::as_bool) == Some(true))
            {
                return Ok(true);
            }
        }
    }

    has_matching_hook_trust_file(home, selector, cached_plugin_dir)
}

fn has_matching_hook_trust_file(
    home: &Path,
    selector: &str,
    cached_plugin_dir: &Path,
) -> Result<bool> {
    let trust_dir = hook_trust_dir_path(home);
    if !trust_dir.is_dir() {
        return Ok(false);
    }

    let selector_sha256 = hex::encode(Sha256::digest(selector.as_bytes()));
    let hooks_file_sha256 = resolve_hooks_json_path(cached_plugin_dir)
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| hex::encode(Sha256::digest(&bytes)));

    let rd = std::fs::read_dir(&trust_dir).map_err(|source| TackError::IoAt {
        path: trust_dir.clone(),
        source,
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: trust_dir.clone(),
            source,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if fname_str == selector_sha256
            || fname_str == selector
            || hooks_file_sha256.as_deref().is_some_and(|h| fname_str == h)
        {
            return Ok(true);
        }
        if let Ok(content) = std::fs::read_to_string(&path) {
            if content.contains(selector) {
                return Ok(true);
            }
            if let Some(ref hooks_hex) = hooks_file_sha256
                && content.contains(hooks_hex)
            {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn resolve_hooks_json_path(plugin_dir: &Path) -> Option<PathBuf> {
    let manifest_path = plugin_dir.join(".codex-plugin/plugin.json");
    if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
        let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(body)
            && let Some(Value::String(rel)) = obj.get("hooks")
            && let Some(safe) = safe_join_rel(plugin_dir, rel)
            && safe.is_file()
        {
            return Some(safe);
        }
    }
    let default_hooks = plugin_dir.join("hooks/hooks.json");
    default_hooks.is_file().then_some(default_hooks)
}

fn resolve_record_selector(
    mode: SyncMode,
    native_ids: &NativeIds,
    tack_id: &str,
) -> Result<(String, Option<String>, String)> {
    if let Some((name, mp)) = split_optional_selector(&native_ids.plugin_id) {
        if name.is_empty() || mp.is_empty() {
            return Err(TackError::InvalidIdentifier {
                label: "codex plugin id".to_string(),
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
        (None, SyncMode::CodexStagedLocal) => Some(tack_marketplace_name(tack_id)),
        (None, SyncMode::Catalog) => {
            return Err(TackError::State {
                message: format!(
                    "Codex catalog record for `{}` is missing marketplace_id",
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
fn classify_codex_marketplace_origin(
    target_id: &str,
    home: &Path,
    plugins_dir_norm: &Path,
    skills_dir_norm: &Path,
    mp_name: &str,
    native_name: &str,
    doc: &DocumentMut,
    state: &TackState,
) -> Result<ObservedOrigin> {
    if mp_name == OFFICIAL_CURATED_MARKETPLACE {
        return Ok(ObservedOrigin::OfficialCatalog {
            marketplace: OFFICIAL_CURATED_MARKETPLACE.to_string(),
            selector: format!("{native_name}@{OFFICIAL_CURATED_MARKETPLACE}"),
        });
    }
    if mp_name == REMOTE_CURATED_MARKETPLACE {
        return Ok(ObservedOrigin::HarnessLocal {
            reason: "Codex remote curated plugin (openai-curated-remote)".to_string(),
        });
    }
    if mp_name.starts_with(TACK_MP_PREFIX)
        || state
            .marketplace(target_id, mp_name)
            .is_some_and(|m| m.owned_by_tack)
    {
        return Ok(ObservedOrigin::HarnessLocal {
            reason: format!("tack-managed staged Codex marketplace `{mp_name}`"),
        });
    }

    let Some(mp_tbl) = doc
        .get("marketplaces")
        .and_then(Item::as_table_like)
        .and_then(|t| t.get(mp_name))
        .and_then(Item::as_table_like)
    else {
        return Ok(ObservedOrigin::HarnessLocal {
            reason: format!("Codex plugin without configured marketplace `{mp_name}`"),
        });
    };

    let source_type = mp_tbl.get("source_type").and_then(Item::as_str);
    let source = mp_tbl
        .get("source")
        .and_then(Item::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (source_type, source) {
        (Some("git"), Some(url)) => {
            let rev = mp_tbl
                .get("ref")
                .and_then(Item::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let subpath = read_git_marketplace_subpath(home, mp_name, native_name, mp_tbl);
            Ok(ObservedOrigin::GitUrl {
                url: url.to_string(),
                rev,
                subpath,
                marketplace: Some(mp_name.to_string()),
            })
        }
        (Some("local"), Some(raw_path)) => {
            let mp_path = Path::new(raw_path);
            if !mp_path.is_absolute() {
                return Ok(ObservedOrigin::HarnessLocal {
                    reason: format!("Codex local marketplace `{mp_name}` uses relative path"),
                });
            }
            if let Some(plugin_dir) = resolve_local_marketplace_plugin_dir(mp_path, native_name)
                && let Ok(canon_plugin) = std::fs::canonicalize(&plugin_dir)
                && !canon_plugin.starts_with(plugins_dir_norm)
                && !canon_plugin.starts_with(skills_dir_norm)
            {
                return Ok(ObservedOrigin::LocalPath(canon_plugin));
            }
            Ok(ObservedOrigin::HarnessLocal {
                reason: format!("Codex local marketplace `{mp_name}` at {raw_path}"),
            })
        }
        _ => Ok(ObservedOrigin::HarnessLocal {
            reason: format!("Codex marketplace `{mp_name}`"),
        }),
    }
}

fn read_git_marketplace_subpath(
    home: &Path,
    mp_name: &str,
    native_name: &str,
    mp_tbl: &dyn TableLike,
) -> Option<String> {
    if let Some(sub) = mp_tbl.get("subpath").and_then(Item::as_str) {
        return normalize_safe_subpath(sub);
    }
    if let Some(arr) = mp_tbl.get("sparse").and_then(Item::as_array)
        && arr.len() == 1
        && let Some(s) = arr.get(0).and_then(|v| v.as_str())
    {
        return normalize_safe_subpath(s);
    }
    let tmp_mp_root = home.join(".tmp/marketplaces").join(mp_name);
    resolve_subpath_from_marketplace_json(&tmp_mp_root, native_name)
}

fn resolve_subpath_from_marketplace_json(mp_root: &Path, native_name: &str) -> Option<String> {
    let mp_json_path = mp_root.join(".agents/plugins/marketplace.json");
    let raw = std::fs::read_to_string(mp_json_path).ok()?;
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let val: Value = serde_json::from_str(body).ok()?;
    let plugins = val.get("plugins")?.as_array()?;
    let entry = plugins
        .iter()
        .find(|item| item.get("name").and_then(Value::as_str) == Some(native_name))?;
    let src = entry.get("source")?;
    let rel = match src {
        Value::String(s) => s.as_str(),
        Value::Object(map) => {
            let src_kind = map.get("source").and_then(Value::as_str);
            if !matches!(src_kind, None | Some("local" | "directory")) {
                return None;
            }
            map.get("path").and_then(Value::as_str)?
        }
        _ => return None,
    };
    normalize_safe_subpath(rel)
}

fn resolve_local_marketplace_plugin_dir(mp_root: &Path, native_name: &str) -> Option<PathBuf> {
    if !mp_root.is_dir() {
        return None;
    }
    if let Some(sub) = resolve_subpath_from_marketplace_json(mp_root, native_name)
        && let Some(joined) = safe_join_rel(mp_root, &sub)
        && joined.join(".codex-plugin/plugin.json").is_file()
    {
        return Some(joined);
    }
    if mp_root.join(".codex-plugin/plugin.json").is_file() {
        return Some(mp_root.to_path_buf());
    }
    None
}

fn scan_remote_curated_cache(
    home: &Path,
    seen_selectors: &mut BTreeSet<String>,
    scanned: &mut Vec<ScannedPlugin>,
) -> Result<()> {
    let remote_dir = plugins_cache_dir_path(home).join(REMOTE_CURATED_MARKETPLACE);
    if !remote_dir.is_dir() {
        return Ok(());
    }

    let mut entries = Vec::new();
    let rd = std::fs::read_dir(&remote_dir).map_err(|source| TackError::IoAt {
        path: remote_dir.clone(),
        source,
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: remote_dir.clone(),
            source,
        })?;
        if entry.file_name() == ".DS_Store" {
            continue;
        }
        if entry.path().is_dir() {
            entries.push(entry);
        }
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        validate_identifier(&name, "codex remote curated plugin id")?;
        let selector = format!("{name}@{REMOTE_CURATED_MARKETPLACE}");
        if !seen_selectors.insert(selector.clone()) {
            continue;
        }
        scanned.push(ScannedPlugin {
            native_id: name,
            selector,
            enabled: true,
            origin: ObservedOrigin::HarnessLocal {
                reason: "Codex remote curated plugin (openai-curated-remote)".to_string(),
            },
            dir_basename: None,
        });
    }
    Ok(())
}

fn scan_skills_symlinks(
    home: &Path,
    plugins_dir_norm: &Path,
    skills_dir_norm: &Path,
    scanned: &mut Vec<ScannedPlugin>,
) -> Result<()> {
    let skills_dir = skills_dir_path(home);
    if !skills_dir.is_dir() {
        return Ok(());
    }

    let mut paths = Vec::new();
    let rd = std::fs::read_dir(&skills_dir).map_err(|source| TackError::IoAt {
        path: skills_dir.clone(),
        source,
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: skills_dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        if name == ".DS_Store" || name == ".system" {
            continue;
        }
        paths.push(entry.path());
    }
    paths.sort();

    for entry_path in paths {
        let meta = std::fs::symlink_metadata(&entry_path).map_err(|source| TackError::IoAt {
            path: entry_path.clone(),
            source,
        })?;
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Some(entry_name) = entry_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        validate_identifier(entry_name, "codex skill symlink name")?;

        match std::fs::canonicalize(&entry_path) {
            Ok(canon_target) => {
                if canon_target.starts_with(skills_dir_norm)
                    || canon_target.starts_with(plugins_dir_norm)
                {
                    scanned.push(ScannedPlugin {
                        native_id: entry_name.to_string(),
                        selector: entry_name.to_string(),
                        enabled: true,
                        origin: ObservedOrigin::HarnessLocal {
                            reason: format!(
                                "Codex skill symlink pointing inside harness directory {}",
                                canon_target.display()
                            ),
                        },
                        dir_basename: None,
                    });
                    continue;
                }

                if let Some((native_name, plugin_root)) =
                    find_codex_plugin_root_from_skills_target(&canon_target)?
                {
                    scanned.push(ScannedPlugin {
                        native_id: native_name.clone(),
                        selector: native_name,
                        enabled: true,
                        origin: ObservedOrigin::LocalPath(plugin_root),
                        dir_basename: None,
                    });
                } else {
                    scanned.push(ScannedPlugin {
                        native_id: entry_name.to_string(),
                        selector: entry_name.to_string(),
                        enabled: true,
                        origin: ObservedOrigin::HarnessLocal {
                            reason: format!(
                                "standalone Codex skill symlink at {}",
                                entry_path.display()
                            ),
                        },
                        dir_basename: None,
                    });
                }
            }
            Err(_) => {
                // Dangling symlink must not crash scan() and never be adopted as a source checkout.
                scanned.push(ScannedPlugin {
                    native_id: entry_name.to_string(),
                    selector: entry_name.to_string(),
                    enabled: false,
                    origin: ObservedOrigin::HarnessLocal {
                        reason: format!("dangling Codex skill symlink at {}", entry_path.display()),
                    },
                    dir_basename: None,
                });
            }
        }
    }

    Ok(())
}

fn find_codex_plugin_root_from_skills_target(
    canon_target: &Path,
) -> Result<Option<(String, PathBuf)>> {
    let mut candidate = Some(canon_target);
    for _ in 0..=MAX_SKILL_ANCESTOR_HOPS {
        let Some(dir) = candidate else {
            break;
        };
        if dir.join(".codex-plugin/plugin.json").is_file() {
            let detected = detect_plugin(dir)?;
            if let Some(codex) = detected.codex {
                let matches_skills_target = match codex.mode {
                    CodexMode::SkillsLink { ref skills_rel } => {
                        resolve_case_a_skills_dir(&detected.plugin_root, skills_rel)
                            .is_ok_and(|expected| expected == canon_target)
                    }
                    CodexMode::StagedPlugin => {
                        canon_target == detected.plugin_root
                            || canon_target == detected.plugin_root.join("skills")
                    }
                };
                if matches_skills_target {
                    return Ok(Some((codex.native_name, detected.plugin_root)));
                }
            }
            return Ok(None);
        }
        candidate = dir.parent();
    }
    Ok(None)
}
