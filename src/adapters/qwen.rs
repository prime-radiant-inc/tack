use std::collections::BTreeSet;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus, abs_env_path,
    copy_tree_real_excluding, normalize_safe_subpath, read_optional_json_object,
    remove_entry_allow_external_symlink, remove_path_with_guard, require_initialized,
    safe_join_rel, split_optional_selector,
};
use crate::config::{PluginSpec, TargetKind};
use crate::detect::{
    DetectedPlugin, compute_qwen_manifest_and_workflows_digest, compute_tree_digest,
};
use crate::fs_atomic::CommandSpec;
use crate::paths::{SourceProtection, canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const DEFAULT_STAGED_FILE_MODE: u32 = 0o644;
const QWEN_SOURCE_ROOT_EXCLUDES: &[&[u8]] =
    &[b".git", b".worktrees", b"plugin.json", b".claude-plugin"];
const RUNTIME_EXCLUDED_TOP_LEVEL: &[&str] = &[
    "qwen-extension.json",
    "gemini-extension.json",
    ".qwen-extension-install.json",
    "plugin.json",
    ".claude-plugin",
    ".git",
    ".worktrees",
    ".DS_Store",
    "workflows",
];

/// Qwen Code (`qwen`) adapter managing `<QWEN_HOME>/extensions/<native_name>/`,
/// read-only `<QWEN_HOME>/extension-store/state.json` and
/// `<QWEN_HOME>/extensions/extension-enablement.json`, and `qwen-sources/<tack_id>/`.
#[derive(Debug, Clone, Default)]
pub struct QwenAdapter;

#[derive(Debug, Clone)]
struct QwenInstallMetadata {
    install_type: Option<String>,
    source: Option<String>,
    plugin_name: Option<String>,
    git_ref: Option<String>,
    marketplace_config: Option<Map<String, Value>>,
}

#[derive(Debug, Default)]
struct QwenStoreState {
    extensions: Map<String, Value>,
    legacy_enablement: Map<String, Value>,
    canonical_user_home: Option<String>,
    user_home_rule_candidates: Vec<String>,
}

struct QwenStoreLookup {
    ext_id: Option<String>,
    enabled: bool,
    has_workspace_overrides: bool,
}

impl QwenStoreState {
    fn lookup(
        &self,
        source: Option<&str>,
        plugin_name: Option<&str>,
        ext_name: &str,
        dir_name: Option<&str>,
    ) -> QwenStoreLookup {
        if let Some(src) = source.filter(|s| !s.trim().is_empty()) {
            let primary_id = compute_qwen_extension_id(src, plugin_name);
            if let Some(entry) = self.extensions.get(&primary_id).and_then(Value::as_object) {
                return self.lookup_from_entry(Some(primary_id), entry);
            }
            if plugin_name.is_some() {
                let fallback_id = compute_qwen_extension_id(src, None);
                if let Some(entry) = self.extensions.get(&fallback_id).and_then(Value::as_object) {
                    return self.lookup_from_entry(Some(fallback_id), entry);
                }
            }
        }

        for (key, val) in &self.extensions {
            let Some(entry) = val.as_object() else {
                continue;
            };
            let entry_name = entry.get("name").and_then(Value::as_str);
            if entry_name == Some(ext_name) || dir_name.is_some_and(|dn| entry_name == Some(dn)) {
                return self.lookup_from_entry(Some(key.clone()), entry);
            }
        }

        for (key, val) in &self.extensions {
            let Some(entry) = val.as_object() else {
                continue;
            };
            let Some(entry_name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            if entry_name.eq_ignore_ascii_case(ext_name)
                || dir_name.is_some_and(|dn| entry_name.eq_ignore_ascii_case(dn))
            {
                return self.lookup_from_entry(Some(key.clone()), entry);
            }
        }

        QwenStoreLookup {
            ext_id: source
                .filter(|s| !s.trim().is_empty())
                .map(|src| compute_qwen_extension_id(src, plugin_name)),
            enabled: self.evaluate_legacy_enablement(ext_name, dir_name),
            has_workspace_overrides: false,
        }
    }

    fn lookup_from_entry(
        &self,
        ext_id: Option<String>,
        entry: &Map<String, Value>,
    ) -> QwenStoreLookup {
        let enabled = self.evaluate_policy_activation(entry);
        let has_workspace_overrides = entry
            .get("workspaceOverrides")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        QwenStoreLookup {
            ext_id,
            enabled,
            has_workspace_overrides,
        }
    }

    fn evaluate_policy_activation(&self, entry: &Map<String, Value>) -> bool {
        if entry.get("versionSlot").and_then(Value::as_str).is_some() {
            return false;
        }
        let exact = self.canonical_user_home.as_deref().and_then(|canon| {
            entry
                .get("workspaceOverrides")
                .and_then(Value::as_object)
                .and_then(|overrides| overrides.get(canon))
                .and_then(Value::as_str)
        });
        match exact {
            Some("enabled") => return true,
            Some("disabled") => return false,
            _ => {}
        }

        let mut enabled =
            entry.get("defaultActivation").and_then(Value::as_str) != Some("disabled");
        if exact != Some("inherit")
            && let Some(rules) = entry.get("legacyPathRules").and_then(Value::as_array)
        {
            for rule in rules.iter().filter_map(Value::as_str) {
                if let Some(rule_enabled) =
                    match_override_rule(rule, &self.user_home_rule_candidates)
                {
                    enabled = rule_enabled;
                }
            }
        }
        enabled
    }

    fn evaluate_legacy_enablement(&self, ext_name: &str, dir_name: Option<&str>) -> bool {
        let entry = self
            .legacy_enablement
            .get(ext_name)
            .or_else(|| dir_name.and_then(|dn| self.legacy_enablement.get(dn)))
            .or_else(|| {
                self.legacy_enablement.iter().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case(ext_name)
                        || dir_name.is_some_and(|dn| k.eq_ignore_ascii_case(dn))
                    {
                        Some(v)
                    } else {
                        None
                    }
                })
            });

        let Some(overrides) = entry
            .and_then(Value::as_object)
            .and_then(|obj| obj.get("overrides"))
            .and_then(Value::as_array)
        else {
            return true;
        };

        let mut enabled = true;
        for rule in overrides.iter().filter_map(Value::as_str) {
            if let Some(rule_enabled) = match_override_rule(rule, &self.user_home_rule_candidates) {
                enabled = rule_enabled;
            }
        }
        enabled
    }
}

impl TargetAdapter for QwenAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Qwen
    }

    fn is_initialized(&self, home: &Path) -> bool {
        home.is_dir()
    }

    fn scan(&self, target_id: &str, home: &Path, state: &TackState) -> Result<Vec<ScannedPlugin>> {
        if !self.is_initialized(home) {
            return Ok(Vec::new());
        }

        let store_state = load_qwen_store_state(home)?;
        let extensions_dir = extensions_dir_path(home);
        if !extensions_dir.is_dir() {
            return Ok(Vec::new());
        }
        let extensions_dir_norm = canonicalize_or_normalize(&extensions_dir)?;

        let mut scanned = Vec::new();
        for entry_path in read_dir_sorted(&extensions_dir)? {
            let Some(dir_name) = entry_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if dir_name == ".DS_Store" {
                continue;
            }
            let sym_meta = match std::fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(TackError::IoAt {
                        path: entry_path,
                        source,
                    });
                }
            };

            if sym_meta.file_type().is_symlink() {
                validate_identifier(dir_name, "qwen extension directory name")?;
                match std::fs::canonicalize(&entry_path) {
                    Err(_) => {
                        scanned.push(ScannedPlugin {
                            native_id: dir_name.to_string(),
                            selector: dir_name.to_string(),
                            enabled: false,
                            origin: ObservedOrigin::HarnessLocal {
                                reason: format!(
                                    "dangling Qwen extension symlink at {}",
                                    entry_path.display()
                                ),
                            },
                            dir_basename: None,
                        });
                    }
                    Ok(canon_target) => {
                        if !canon_target.is_dir() {
                            continue;
                        }
                        scanned.push(scan_extension_dir(
                            target_id,
                            &canon_target,
                            dir_name,
                            Some(&canon_target),
                            &extensions_dir_norm,
                            &store_state,
                            state,
                        )?);
                    }
                }
                continue;
            }

            if !sym_meta.is_dir() {
                continue;
            }
            validate_identifier(dir_name, "qwen extension directory name")?;
            scanned.push(scan_extension_dir(
                target_id,
                &entry_path,
                dir_name,
                None,
                &extensions_dir_norm,
                &store_state,
                state,
            )?);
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
        let store_state = load_qwen_store_state(home)?;

        match spec {
            PluginSpec::Source { .. } => {
                status_source(target_id, home, tack_id, detected, state, &store_state)
            }
            PluginSpec::Catalog { catalog, .. } => {
                status_catalog(target_id, home, tack_id, catalog, state, &store_state)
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

        let qwen = detected.qwen.as_ref().ok_or_else(|| TackError::Config {
            path: Some(detected.plugin_root.clone()),
            message: format!("plugin `{tack_id}` does not declare a native Qwen Code manifest"),
        })?;
        validate_identifier(&qwen.native_name, "qwen manifest name")?;

        let canon_root =
            std::fs::canonicalize(&detected.plugin_root).map_err(|source| TackError::IoAt {
                path: detected.plugin_root.clone(),
                source,
            })?;
        check_qwen_source_protection(home, ctx, &canon_root)?;

        let staged_source_dir = ctx.paths.qwen_sources_dir.join(tack_id);
        let staged_manifest_bytes = serialize_pretty_json(
            &qwen.qwen_manifest_json,
            &staged_source_dir.join("qwen-extension.json"),
        )?;
        stage_qwen_source_dir(
            &staged_source_dir,
            &canon_root,
            &staged_manifest_bytes,
            ctx.guard,
        )?;
        let staged_source_str = path_utf8(&staged_source_dir, "Qwen source staging directory")?;

        let ext_dir = extensions_dir_path(home).join(&qwen.native_name);
        let store_path = extension_store_state_path(home);
        let store_state = load_qwen_store_state(home)?;
        let qwen_env = vec![("QWEN_HOME".to_string(), abs_env_path(home)?)];

        match std::fs::symlink_metadata(&ext_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                install_local_qwen_from_staged(
                    ctx,
                    home,
                    &qwen_env,
                    &ext_dir,
                    &staged_source_dir,
                    &staged_source_str,
                    &canon_root,
                    &qwen.native_name,
                    enabled,
                )?;
            }
            Err(source) => {
                return Err(TackError::IoAt {
                    path: ext_dir,
                    source,
                });
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                let maybe_install = if ext_dir.is_dir() {
                    read_install_metadata(&ext_dir)?
                } else {
                    None
                };
                warn_if_workspace_overrides(
                    ctx,
                    &store_state,
                    &store_path,
                    maybe_install.as_ref(),
                    &qwen.native_name,
                );
                if ext_dir.is_dir() && maybe_install.is_some() {
                    run_qwen_uninstall(ctx, &qwen_env, &qwen.native_name)?;
                }
                if std::fs::symlink_metadata(&ext_dir).is_ok() {
                    remove_entry_allow_external_symlink(&ext_dir, ctx.guard)?;
                }
                install_local_qwen_from_staged(
                    ctx,
                    home,
                    &qwen_env,
                    &ext_dir,
                    &staged_source_dir,
                    &staged_source_str,
                    &canon_root,
                    &qwen.native_name,
                    enabled,
                )?;
            }
            Ok(_) => {
                let install_meta = read_install_metadata(&ext_dir)?;
                let already_points_staged = install_meta.as_ref().is_some_and(|m| {
                    m.install_type.as_deref() == Some("local")
                        && m.source
                            .as_deref()
                            .is_some_and(|src| paths_match_norm(Path::new(src), &staged_source_dir))
                });

                if !already_points_staged {
                    warn_if_workspace_overrides(
                        ctx,
                        &store_state,
                        &store_path,
                        install_meta.as_ref(),
                        &qwen.native_name,
                    );
                    if install_meta.is_some() {
                        run_qwen_uninstall(ctx, &qwen_env, &qwen.native_name)?;
                    }
                    if std::fs::symlink_metadata(&ext_dir).is_ok() {
                        remove_entry_allow_external_symlink(&ext_dir, ctx.guard)?;
                    }
                    install_local_qwen_from_staged(
                        ctx,
                        home,
                        &qwen_env,
                        &ext_dir,
                        &staged_source_dir,
                        &staged_source_str,
                        &canon_root,
                        &qwen.native_name,
                        enabled,
                    )?;
                } else {
                    let installed_manifest_path = ext_dir.join("qwen-extension.json");
                    let installed_version =
                        read_installed_manifest_version(&installed_manifest_path)?;
                    if installed_version != qwen.version {
                        run_qwen_update(ctx, &qwen_env, &qwen.native_name)?;
                        verify_qwen_local_install(&ext_dir, &staged_source_dir)?;
                    }
                    sync_qwen_manifest_in_place(
                        ctx,
                        &installed_manifest_path,
                        &qwen.qwen_manifest_json,
                        &staged_manifest_bytes,
                    )?;
                    sync_qwen_workflows_real(&ext_dir, &canon_root, ctx.guard)?;
                    sync_qwen_runtime_symlinks(&ext_dir, &canon_root, ctx.guard)?;

                    let post_store = load_qwen_store_state(home)?;
                    let post_install = read_install_metadata(&ext_dir)?;
                    let lookup = post_store.lookup(
                        post_install.as_ref().and_then(|m| m.source.as_deref()),
                        post_install.as_ref().and_then(|m| m.plugin_name.as_deref()),
                        &qwen.native_name,
                        Some(&qwen.native_name),
                    );
                    if lookup.enabled != enabled {
                        run_qwen_set_enabled(ctx, &qwen_env, &qwen.native_name, enabled)?;
                    }
                }
            }
        }

        let final_install = read_install_metadata(&ext_dir)?.ok_or_else(|| TackError::State {
            message: format!(
                "Qwen extension `{}` is missing .qwen-extension-install.json at {}",
                qwen.native_name,
                ext_dir.display()
            ),
        })?;
        let final_source = final_install
            .source
            .as_deref()
            .ok_or_else(|| TackError::State {
                message: format!(
                    "Qwen extension `{}` .qwen-extension-install.json is missing `source`",
                    qwen.native_name
                ),
            })?;
        let qwen_extension_id =
            compute_qwen_extension_id(final_source, final_install.plugin_name.as_deref());

        let installed_manifest = Value::Object(read_required_json_object(
            &ext_dir.join("qwen-extension.json"),
        )?);
        let ext_workflows = ext_dir.join("workflows");
        let installed_digest = compute_qwen_manifest_and_workflows_digest(
            &installed_manifest,
            ext_workflows.is_dir().then_some(ext_workflows.as_path()),
        )?;

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::QwenLocalHybrid,
            native_ids: NativeIds {
                plugin_id: qwen.native_name.clone(),
                marketplace_id: None,
                dir_basename: None,
                qwen_extension_id: Some(qwen_extension_id),
            },
            source_digest: Some(detected.tree_digest.clone()),
            installed_digest: Some(installed_digest),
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
        let selector = validate_qwen_catalog_selector(selector)?;

        let state_native_id = ctx
            .state
            .record(target_id, tack_id)
            .map(|rec| rec.native_ids.plugin_id.as_str());
        let qwen_env = vec![("QWEN_HOME".to_string(), abs_env_path(home)?)];

        let existing = find_installed_catalog_extension(home, selector, state_native_id)?;
        let (ext_dir, ext_name, install_meta) = if let Some(found) = existing {
            found
        } else {
            let before_dirs: BTreeSet<PathBuf> =
                list_extension_subdirs(home)?.into_iter().collect();
            run_qwen_cli(
                ctx,
                &qwen_env,
                &[
                    "extensions",
                    "install",
                    "--scope",
                    "user",
                    selector,
                    "--consent",
                ],
                None,
            )?;
            if let Some(found) = find_installed_catalog_extension(home, selector, state_native_id)?
            {
                found
            } else {
                let after_dirs = list_extension_subdirs(home)?;
                let newly_created = after_dirs
                    .into_iter()
                    .find(|d| !before_dirs.contains(d))
                    .ok_or_else(|| TackError::State {
                        message: format!(
                            "`qwen extensions install --scope user {selector} --consent` succeeded without creating an extension directory under {}",
                            extensions_dir_path(home).display()
                        ),
                    })?;
                let dir_name = newly_created
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(tack_id);
                let meta = read_install_metadata(&newly_created)?;
                let name = read_manifest_name_optional(&newly_created)?
                    .unwrap_or_else(|| dir_name.to_string());
                validate_identifier(&name, "qwen catalog extension name")?;
                (newly_created, name, meta)
            }
        };

        let store_state = load_qwen_store_state(home)?;
        let lookup = store_state.lookup(
            install_meta.as_ref().and_then(|m| m.source.as_deref()),
            install_meta.as_ref().and_then(|m| m.plugin_name.as_deref()),
            &ext_name,
            ext_dir.file_name().and_then(|s| s.to_str()),
        );
        if lookup.enabled != enabled {
            run_qwen_set_enabled(ctx, &qwen_env, &ext_name, enabled)?;
        }

        let marketplace_id = install_meta
            .as_ref()
            .and_then(|m| m.marketplace_config.as_ref())
            .and_then(|mc| mc.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                if !selector.starts_with('@') && !selector.contains("://") {
                    split_optional_selector(selector).map(|(_, mp)| mp.to_string())
                } else {
                    None
                }
            });

        Ok(PluginRecord {
            disposition: if enabled {
                Disposition::ManagedActive
            } else {
                Disposition::ManagedDisabled
            },
            owned_by_tack: true,
            mode: SyncMode::Catalog,
            native_ids: NativeIds {
                plugin_id: ext_name,
                marketplace_id,
                dir_basename: None,
                qwen_extension_id: lookup.ext_id,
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
        validate_identifier(&record.native_ids.plugin_id, "qwen extension name")?;

        let ext_dir = extensions_dir_path(home).join(&record.native_ids.plugin_id);
        if !ext_dir.is_dir() {
            return Err(TackError::State {
                message: format!(
                    "Qwen extension `{}` not found at {}",
                    record.native_ids.plugin_id,
                    ext_dir.display()
                ),
            });
        }

        let qwen_env = vec![("QWEN_HOME".to_string(), abs_env_path(home)?)];
        run_qwen_set_enabled(ctx, &qwen_env, &record.native_ids.plugin_id, enabled)?;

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
        tack_id: &str,
        record: &PluginRecord,
    ) -> Result<()> {
        validate_identifier(tack_id, "tack plugin id")?;
        validate_identifier(&record.native_ids.plugin_id, "qwen extension name")?;

        if !self.is_initialized(home) {
            return Ok(());
        }

        let ext_dir = extensions_dir_path(home).join(&record.native_ids.plugin_id);
        match std::fs::symlink_metadata(&ext_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(TackError::IoAt {
                    path: ext_dir,
                    source,
                });
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                remove_entry_allow_external_symlink(&ext_dir, ctx.guard)?;
            }
            Ok(meta) if meta.is_dir() => {
                let qwen_env = vec![("QWEN_HOME".to_string(), abs_env_path(home)?)];
                run_qwen_uninstall(ctx, &qwen_env, &record.native_ids.plugin_id)?;
            }
            Ok(_) => {
                remove_path_with_guard(&ext_dir, ctx.guard)?;
            }
        }

        if record.mode == SyncMode::QwenLocalHybrid {
            let staged_source_dir = ctx.paths.qwen_sources_dir.join(tack_id);
            remove_path_with_guard(&staged_source_dir, ctx.guard)?;
        }

        Ok(())
    }
}

fn status_source(
    target_id: &str,
    home: &Path,
    tack_id: &str,
    detected: Option<&DetectedPlugin>,
    state: &TackState,
    store_state: &QwenStoreState,
) -> Result<TargetStatus> {
    let Some(det) = detected else {
        if let Some(rec) = state.record(target_id, tack_id)
            && rec.disposition == Disposition::SuspendedUnsupported
        {
            return Ok(TargetStatus::Unsupported);
        }
        return Ok(TargetStatus::Missing);
    };
    let Some(qwen) = det.qwen.as_ref() else {
        return Ok(TargetStatus::Unsupported);
    };
    validate_identifier(&qwen.native_name, "qwen manifest name")?;

    let ext_dir = extensions_dir_path(home).join(&qwen.native_name);
    match std::fs::symlink_metadata(&ext_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TargetStatus::Missing);
        }
        Err(source) => {
            return Err(TackError::IoAt {
                path: ext_dir,
                source,
            });
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen extension `{}` at {} is a symlink instead of local-hybrid install",
                qwen.native_name,
                ext_dir.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen extension `{}` at {} is not a directory",
                qwen.native_name,
                ext_dir.display()
            )));
        }
        Ok(_) => {}
    }

    let Some(install_meta) = read_install_metadata(&ext_dir)? else {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "Qwen extension `{}` is missing .qwen-extension-install.json",
            qwen.native_name
        )));
    };
    let Some(install_source) = install_meta.source.as_deref() else {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "Qwen extension `{}` .qwen-extension-install.json is missing `source`",
            qwen.native_name
        )));
    };

    if install_meta.install_type.as_deref() != Some("local")
        || !is_expected_qwen_source_for_tack_id(install_source, tack_id, &det.plugin_root)
    {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "Qwen extension `{}` is installed from `{install_source}` (type `{}`) instead of qwen-sources/{tack_id}",
            qwen.native_name,
            install_meta.install_type.as_deref().unwrap_or("<unset>")
        )));
    }

    let computed_ext_id =
        compute_qwen_extension_id(install_source, install_meta.plugin_name.as_deref());
    if let Some(rec) = state.record(target_id, tack_id) {
        if rec.mode != SyncMode::QwenLocalHybrid {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "state mode {:?} does not match Qwen local-hybrid install",
                rec.mode
            )));
        }
        if rec
            .native_ids
            .qwen_extension_id
            .as_deref()
            .is_some_and(|expected| expected != computed_ext_id)
        {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen extensionId mismatch for `{}`",
                qwen.native_name
            )));
        }
    }

    if !Path::new(install_source).is_dir() {
        return Ok(TargetStatus::CacheStale);
    }

    if std::fs::symlink_metadata(ext_dir.join("plugin.json")).is_ok()
        || std::fs::symlink_metadata(ext_dir.join(".claude-plugin")).is_ok()
    {
        return Ok(TargetStatus::SnapshotDrift(format!(
            "Qwen extension `{}` contains Agent Plugins hijack files",
            qwen.native_name
        )));
    }

    let installed_manifest_path = ext_dir.join("qwen-extension.json");
    match std::fs::symlink_metadata(&installed_manifest_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen extension `{}` is missing qwen-extension.json",
                qwen.native_name
            )));
        }
        Err(source) => {
            return Err(TackError::IoAt {
                path: installed_manifest_path,
                source,
            });
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen manifest {} must be a regular file, not a symlink",
                installed_manifest_path.display()
            )));
        }
        Ok(_) => {}
    }
    let installed_manifest_map = read_required_json_object(&installed_manifest_path)?;
    let installed_manifest_json = Value::Object(installed_manifest_map);

    let ext_workflows_path = ext_dir.join("workflows");
    let has_installed_workflows = match std::fs::symlink_metadata(&ext_workflows_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen workflows directory {} must be real files, not a symlink",
                ext_workflows_path.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Ok(TargetStatus::SnapshotDrift(format!(
                "Qwen workflows entry {} is not a directory",
                ext_workflows_path.display()
            )));
        }
        Ok(_) => {
            if !qwen.has_workflows {
                return Ok(TargetStatus::CacheStale);
            }
            if dir_contains_symlink(&ext_workflows_path)? {
                return Ok(TargetStatus::SnapshotDrift(format!(
                    "Qwen workflows directory {} contains symlinks",
                    ext_workflows_path.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if qwen.has_workflows {
                return Ok(TargetStatus::CacheStale);
            }
            false
        }
        Err(source) => {
            return Err(TackError::IoAt {
                path: ext_workflows_path,
                source,
            });
        }
    };

    let installed_digest = compute_qwen_manifest_and_workflows_digest(
        &installed_manifest_json,
        has_installed_workflows.then_some(ext_workflows_path.as_path()),
    )?;
    if installed_digest != qwen.manifest_and_workflows_digest {
        return Ok(TargetStatus::CacheStale);
    }
    if let Some(rec) = state.record(target_id, tack_id)
        && rec.installed_digest.as_deref() != Some(installed_digest.as_str())
    {
        return Ok(TargetStatus::CacheStale);
    }

    if let Some(drift_msg) = check_runtime_symlinks_status(&ext_dir, &det.plugin_root)? {
        return Ok(TargetStatus::SnapshotDrift(drift_msg));
    }

    let lookup = store_state.lookup(
        Some(install_source),
        install_meta.plugin_name.as_deref(),
        &qwen.native_name,
        Some(&qwen.native_name),
    );
    if lookup.enabled {
        Ok(TargetStatus::Live(det.plugin_root.clone()))
    } else {
        Ok(TargetStatus::Disabled)
    }
}

fn status_catalog(
    target_id: &str,
    home: &Path,
    tack_id: &str,
    catalog: &std::collections::BTreeMap<TargetKind, String>,
    state: &TackState,
    store_state: &QwenStoreState,
) -> Result<TargetStatus> {
    let Some(selector) = catalog.get(&TargetKind::Qwen) else {
        return Ok(TargetStatus::Unsupported);
    };
    let selector = validate_qwen_catalog_selector(selector)?;
    let state_native_id = state
        .record(target_id, tack_id)
        .map(|rec| rec.native_ids.plugin_id.as_str());
    let Some((ext_dir, ext_name, install_meta)) =
        find_installed_catalog_extension(home, selector, state_native_id)?
    else {
        return Ok(TargetStatus::Missing);
    };

    let lookup = store_state.lookup(
        install_meta.as_ref().and_then(|m| m.source.as_deref()),
        install_meta.as_ref().and_then(|m| m.plugin_name.as_deref()),
        &ext_name,
        ext_dir.file_name().and_then(|s| s.to_str()),
    );
    if lookup.enabled {
        Ok(TargetStatus::Catalog(selector.to_string()))
    } else {
        Ok(TargetStatus::Disabled)
    }
}

fn validate_qwen_catalog_selector(selector: &str) -> Result<&str> {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.starts_with('-') {
        return Err(TackError::Config {
            path: None,
            message: format!("invalid Qwen catalog selector `{selector}`"),
        });
    }
    Ok(trimmed)
}

fn extensions_dir_path(home: &Path) -> PathBuf {
    home.join("extensions")
}

fn extension_store_state_path(home: &Path) -> PathBuf {
    home.join("extension-store/state.json")
}

fn extension_enablement_path(home: &Path) -> PathBuf {
    extensions_dir_path(home).join("extension-enablement.json")
}

fn load_qwen_store_state(home: &Path) -> Result<QwenStoreState> {
    let state_path = extension_store_state_path(home);
    let extensions = match read_optional_json_object(&state_path)? {
        None => Map::new(),
        Some(map) => match map.get("extensions") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(obj)) => {
                for (ext_id, val) in obj {
                    if !val.is_object() {
                        return Err(TackError::Config {
                            path: Some(state_path),
                            message: format!(
                                "`extensions.{ext_id}` in Qwen extension-store/state.json must be a JSON object"
                            ),
                        });
                    }
                }
                obj.clone()
            }
            Some(_) => {
                return Err(TackError::Config {
                    path: Some(state_path),
                    message:
                        "`extensions` in Qwen extension-store/state.json must be a JSON object"
                            .to_string(),
                });
            }
        },
    };
    let legacy_enablement =
        read_optional_json_object(&extension_enablement_path(home))?.unwrap_or_default();
    let (canonical_user_home, user_home_rule_candidates) = resolve_user_home_candidates(home);
    Ok(QwenStoreState {
        extensions,
        legacy_enablement,
        canonical_user_home,
        user_home_rule_candidates,
    })
}

fn resolve_user_home_candidates(qwen_home: &Path) -> (Option<String>, Vec<String>) {
    let user_home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            qwen_home
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
        });
    let Some(raw_home) = user_home else {
        return (None, Vec::new());
    };
    resolve_candidates_from_user_home(&raw_home)
}

fn resolve_candidates_from_user_home(raw_home: &Path) -> (Option<String>, Vec<String>) {
    let lexical = abs_env_path(raw_home).unwrap_or_else(|_| raw_home.to_path_buf());
    let canonical = std::fs::canonicalize(&lexical)
        .ok()
        .or_else(|| canonicalize_or_normalize(&lexical).ok())
        .unwrap_or_else(|| lexical.clone());

    let canonical_user_home = canonical.to_str().map(str::to_string);
    let mut candidates = Vec::with_capacity(2);
    if let Some(norm_lex) = normalize_rule_path(&lexical) {
        candidates.push(norm_lex);
    }
    if let Some(norm_canon) = normalize_rule_path(&canonical)
        && !candidates.contains(&norm_canon)
    {
        candidates.push(norm_canon);
    }
    (canonical_user_home, candidates)
}

fn normalize_rule_path(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let mut normalized = raw.replace('\\', "/");
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    Some(normalized)
}

fn match_override_rule(rule: &str, candidates: &[String]) -> Option<bool> {
    let (is_disable, glob) = match rule.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, rule),
    };
    if glob.is_empty() {
        return None;
    }
    if candidates
        .iter()
        .any(|candidate| qwen_glob_matches(glob, candidate))
    {
        Some(!is_disable)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
enum QwenGlobToken {
    Byte(u8),
    SlashStar,
    Star,
}

/// Match a Qwen `Override` glob pattern against a normalized rule path using the exact
/// `(\/?)\*` -> `($1.*)?` semantics of Qwen Code's `globToRegex`.
fn qwen_glob_matches(glob: &str, target: &str) -> bool {
    let gbytes = glob.as_bytes();
    let mut tokens = Vec::with_capacity(gbytes.len());
    let mut i = 0;
    while i < gbytes.len() {
        if gbytes[i] == b'/' && gbytes.get(i + 1) == Some(&b'*') {
            tokens.push(QwenGlobToken::SlashStar);
            i += 2;
        } else if gbytes[i] == b'*' {
            tokens.push(QwenGlobToken::Star);
            i += 1;
        } else {
            tokens.push(QwenGlobToken::Byte(gbytes[i]));
            i += 1;
        }
    }

    let tbytes = target.as_bytes();
    let n = tbytes.len();
    let mut reachable = vec![false; n + 1];
    reachable[0] = true;

    for token in tokens {
        let mut next = vec![false; n + 1];
        match token {
            QwenGlobToken::Byte(b) => {
                for j in 0..n {
                    if reachable[j] && tbytes[j] == b {
                        next[j + 1] = true;
                    }
                }
            }
            QwenGlobToken::Star => {
                let mut seen = false;
                for j in 0..=n {
                    if reachable[j] {
                        seen = true;
                    }
                    if seen {
                        next[j] = true;
                    }
                }
            }
            QwenGlobToken::SlashStar => {
                let mut slash_open = false;
                for j in 0..=n {
                    if reachable[j] {
                        next[j] = true;
                    }
                    if slash_open {
                        next[j] = true;
                    }
                    if j < n && reachable[j] && tbytes[j] == b'/' {
                        slash_open = true;
                    }
                }
            }
        }
        reachable = next;
    }

    reachable[n]
}

fn compute_qwen_extension_id(source: &str, plugin_name: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    match plugin_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pn) => {
            hasher.update(source.as_bytes());
            hasher.update(b":");
            hasher.update(pn.as_bytes());
        }
        None => {
            hasher.update(source.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>> {
    let rd = std::fs::read_dir(dir).map_err(|source| TackError::IoAt {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut out = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: dir.to_path_buf(),
            source,
        })?;
        out.push(entry.path());
    }
    out.sort();
    Ok(out)
}

fn list_extension_subdirs(home: &Path) -> Result<Vec<PathBuf>> {
    let dir = extensions_dir_path(home);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    Ok(read_dir_sorted(&dir)?
        .into_iter()
        .filter(|p| p.is_dir())
        .collect())
}

fn read_required_json_object(path: &Path) -> Result<Map<String, Value>> {
    let raw = std::fs::read_to_string(path).map_err(|source| TackError::IoAt {
        path: path.to_path_buf(),
        source,
    })?;
    let body = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let val: Value = serde_json::from_str(body).map_err(|err| TackError::Config {
        path: Some(path.to_path_buf()),
        message: format!("invalid JSON: {err}"),
    })?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(TackError::Config {
            path: Some(path.to_path_buf()),
            message: "expected top-level JSON object".to_string(),
        }),
    }
}

fn read_install_metadata(ext_dir: &Path) -> Result<Option<QwenInstallMetadata>> {
    let path = ext_dir.join(".qwen-extension-install.json");
    let Some(map) = read_optional_json_object(&path)? else {
        return Ok(None);
    };
    Ok(Some(QwenInstallMetadata {
        install_type: optional_nonempty_str(&map, "type"),
        source: optional_nonempty_str(&map, "source"),
        plugin_name: optional_nonempty_str(&map, "pluginName"),
        git_ref: optional_nonempty_str(&map, "ref")
            .or_else(|| optional_nonempty_str(&map, "releaseTag")),
        marketplace_config: map
            .get("marketplaceConfig")
            .and_then(Value::as_object)
            .cloned(),
    }))
}

fn read_manifest_name_optional(ext_dir: &Path) -> Result<Option<String>> {
    for rel in ["qwen-extension.json", "gemini-extension.json"] {
        let candidate = ext_dir.join(rel);
        let Ok(sym) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if sym.file_type().is_symlink() && !candidate.is_file() {
            continue;
        }
        if !candidate.is_file() {
            continue;
        }
        let Some(map) = read_optional_json_object(&candidate)? else {
            continue;
        };
        if let Some(name) = optional_nonempty_str(&map, "name") {
            validate_identifier(&name, "qwen manifest name")?;
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn read_installed_manifest_version(manifest_path: &Path) -> Result<Option<String>> {
    let sym = match std::fs::symlink_metadata(manifest_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(TackError::IoAt {
                path: manifest_path.to_path_buf(),
                source,
            });
        }
    };
    if sym.file_type().is_symlink() || !sym.is_file() {
        return Ok(None);
    }
    let Some(map) = read_optional_json_object(manifest_path)? else {
        return Ok(None);
    };
    Ok(optional_nonempty_str(&map, "version"))
}

fn scan_extension_dir(
    target_id: &str,
    ext_dir: &Path,
    dir_name: &str,
    linked_target: Option<&Path>,
    extensions_dir_norm: &Path,
    store_state: &QwenStoreState,
    state: &TackState,
) -> Result<ScannedPlugin> {
    let native_id = read_manifest_name_optional(ext_dir)?.unwrap_or_else(|| dir_name.to_string());
    let install_meta = read_install_metadata(ext_dir)?;
    let lookup = store_state.lookup(
        install_meta.as_ref().and_then(|m| m.source.as_deref()),
        install_meta.as_ref().and_then(|m| m.plugin_name.as_deref()),
        &native_id,
        Some(dir_name),
    );

    let origin = classify_qwen_origin(
        target_id,
        ext_dir,
        linked_target,
        extensions_dir_norm,
        &native_id,
        install_meta.as_ref(),
        lookup.ext_id.as_deref(),
        state,
    );

    Ok(ScannedPlugin {
        native_id: native_id.clone(),
        selector: native_id,
        enabled: lookup.enabled,
        origin,
        dir_basename: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn classify_qwen_origin(
    target_id: &str,
    ext_dir: &Path,
    linked_target: Option<&Path>,
    extensions_dir_norm: &Path,
    native_id: &str,
    install_meta: Option<&QwenInstallMetadata>,
    ext_id: Option<&str>,
    state: &TackState,
) -> ObservedOrigin {
    if let Some(id) = ext_id
        && let Some(records) = state.target_records(target_id)
        && records.values().any(|rec| {
            rec.mode == SyncMode::QwenLocalHybrid
                && rec.native_ids.qwen_extension_id.as_deref() == Some(id)
        })
    {
        return ObservedOrigin::HarnessLocal {
            reason: format!("tack-managed Qwen local-hybrid extension `{native_id}`"),
        };
    }

    if let Some(canon_link) = linked_target {
        if !canon_link.starts_with(extensions_dir_norm)
            && !is_tack_qwen_source_path(&canon_link.to_string_lossy())
        {
            return ObservedOrigin::LocalPath(canon_link.to_path_buf());
        }
        return ObservedOrigin::HarnessLocal {
            reason: format!(
                "Qwen symlinked extension `{native_id}` inside {}",
                canon_link.display()
            ),
        };
    }

    let Some(meta) = install_meta else {
        return ObservedOrigin::HarnessLocal {
            reason: format!(
                "Qwen extension `{native_id}` at {} without install metadata",
                ext_dir.display()
            ),
        };
    };

    let Some(src) = meta.source.as_deref() else {
        return ObservedOrigin::HarnessLocal {
            reason: format!("Qwen extension `{native_id}` missing install source"),
        };
    };

    if is_tack_qwen_source_path(src) {
        return ObservedOrigin::HarnessLocal {
            reason: format!("tack-managed Qwen source staging `{src}`"),
        };
    }

    let mp_name = meta
        .marketplace_config
        .as_ref()
        .and_then(|mc| mc.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let mp_subpath = meta.marketplace_config.as_ref().and_then(|mc| {
        let plugin_key = meta.plugin_name.as_deref().unwrap_or(native_id);
        let entry = mc
            .get("plugins")?
            .as_array()?
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(plugin_key))?;
        match entry.get("source")? {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Object(o) => o
                .get("path")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string()),
            _ => None,
        }
    });

    match meta.install_type.as_deref() {
        Some("local" | "link") => {
            let base = Path::new(src);
            if !base.is_absolute() {
                return ObservedOrigin::HarnessLocal {
                    reason: format!(
                        "Qwen local extension `{native_id}` uses non-absolute path `{src}`"
                    ),
                };
            }
            let resolved = match mp_subpath.as_deref() {
                Some(rel) => match safe_join_rel(base, rel) {
                    Some(joined) => joined,
                    None => {
                        return ObservedOrigin::HarnessLocal {
                            reason: format!(
                                "Qwen extension `{native_id}` has unsafe marketplace subpath `{rel}`"
                            ),
                        };
                    }
                },
                None => base.to_path_buf(),
            };
            if let Ok(canon) = std::fs::canonicalize(&resolved)
                && canon.is_dir()
                && !canon.starts_with(extensions_dir_norm)
                && !is_tack_qwen_source_path(&canon.to_string_lossy())
            {
                return ObservedOrigin::LocalPath(canon);
            }
            ObservedOrigin::HarnessLocal {
                reason: format!("Qwen local extension `{native_id}` at {src}"),
            }
        }
        Some("git" | "github" | "github-release" | "claude-marketplace")
            if looks_like_remote_git_url(src) || meta.install_type.as_deref() == Some("github") =>
        {
            let url = if meta.install_type.as_deref() == Some("github")
                && !looks_like_remote_git_url(src)
            {
                let stripped = src.trim().trim_end_matches('/').trim_end_matches(".git");
                format!("https://github.com/{stripped}.git")
            } else {
                src.to_string()
            };
            ObservedOrigin::GitUrl {
                url,
                rev: meta.git_ref.clone(),
                subpath: mp_subpath.as_deref().and_then(normalize_safe_subpath),
                marketplace: mp_name,
            }
        }
        _ if looks_like_remote_git_url(src) => ObservedOrigin::GitUrl {
            url: src.to_string(),
            rev: meta.git_ref.clone(),
            subpath: mp_subpath.as_deref().and_then(normalize_safe_subpath),
            marketplace: mp_name,
        },
        other => ObservedOrigin::HarnessLocal {
            reason: format!(
                "Qwen extension `{native_id}` (type `{}`)",
                other.unwrap_or("unknown")
            ),
        },
    }
}

fn find_installed_catalog_extension(
    home: &Path,
    selector: &str,
    state_native_id: Option<&str>,
) -> Result<Option<(PathBuf, String, Option<QwenInstallMetadata>)>> {
    let is_scoped_at_selector = !selector.starts_with('@') && !selector.contains("://");
    let (plugin_hint, mp_hint) = if is_scoped_at_selector {
        match split_optional_selector(selector) {
            Some((name, mp)) if !name.is_empty() && !mp.is_empty() => (name, Some(mp)),
            _ => (selector, None),
        }
    } else {
        (selector, None)
    };
    let is_bare_selector =
        !selector.contains('@') && !selector.contains("://") && !selector.contains(':');

    for ext_dir in list_extension_subdirs(home)? {
        let Some(dir_name) = ext_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let meta = read_install_metadata(&ext_dir)?;
        let manifest_name = read_manifest_name_optional(&ext_dir)?;
        let effective_name = manifest_name.as_deref().unwrap_or(dir_name);

        if !catalog_install_matches(
            selector,
            plugin_hint,
            mp_hint,
            is_bare_selector,
            state_native_id,
            effective_name,
            dir_name,
            meta.as_ref(),
        ) {
            continue;
        }

        validate_identifier(effective_name, "qwen catalog extension name")?;
        let owned_name = effective_name.to_string();
        return Ok(Some((ext_dir, owned_name, meta)));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn catalog_install_matches(
    selector: &str,
    plugin_hint: &str,
    mp_hint: Option<&str>,
    is_bare_selector: bool,
    state_native_id: Option<&str>,
    effective_name: &str,
    dir_name: &str,
    meta: Option<&QwenInstallMetadata>,
) -> bool {
    let name_matches = state_native_id.is_some_and(|sid| effective_name == sid || dir_name == sid)
        || effective_name == plugin_hint
        || dir_name == plugin_hint;

    let Some(m) = meta else {
        return is_bare_selector && name_matches;
    };

    if matches!(m.install_type.as_deref(), Some("local" | "link")) {
        return false;
    }
    if m.source.as_deref().is_some_and(is_tack_qwen_source_path) {
        return false;
    }

    let meta_mp = m
        .marketplace_config
        .as_ref()
        .and_then(|mc| mc.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let exact_source_match = m.source.as_deref().is_some_and(|src| {
        src == selector
            || m.plugin_name
                .as_deref()
                .is_some_and(|pn| format!("{src}:{pn}") == selector)
    });
    if exact_source_match {
        if let (Some(expected_mp), Some(actual_mp)) = (mp_hint, meta_mp) {
            return actual_mp == expected_mp;
        }
        return true;
    }

    if !name_matches {
        return false;
    }

    if let Some(pn) = m.plugin_name.as_deref()
        && pn != plugin_hint
        && state_native_id != Some(pn)
    {
        return false;
    }

    if is_bare_selector {
        if let Some(src) = m.source.as_deref()
            && !src.starts_with('@')
            && !src.contains("://")
            && let Some((src_name, _)) = split_optional_selector(src)
            && src_name != effective_name
            && src_name != dir_name
        {
            return false;
        }
        return true;
    }

    if let Some(expected_mp) = mp_hint {
        if meta_mp != Some(expected_mp) {
            return false;
        }
        if let Some(src) = m.source.as_deref()
            && !src.starts_with('@')
            && !src.contains("://")
            && let Some((src_name, src_mp)) = split_optional_selector(src)
            && (src_mp != expected_mp
                || (src_name != plugin_hint && state_native_id != Some(src_name)))
        {
            return false;
        }
        return true;
    }

    false
}

fn check_qwen_source_protection(
    home: &Path,
    ctx: &AdapterContext<'_>,
    canon_root: &Path,
) -> Result<()> {
    let extensions_dir = canonicalize_or_normalize(&extensions_dir_path(home))?;
    if canon_root.starts_with(&extensions_dir) || extensions_dir.starts_with(canon_root) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: extensions_dir,
        });
    }
    let qwen_sources_dir = canonicalize_or_normalize(&ctx.paths.qwen_sources_dir)?;
    if canon_root.starts_with(&qwen_sources_dir) || qwen_sources_dir.starts_with(canon_root) {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: qwen_sources_dir,
        });
    }
    if ctx.guard.is_inside_harness_managed(canon_root)? {
        return Err(TackError::SourceProtection {
            candidate: canon_root.to_path_buf(),
            protected: extensions_dir,
        });
    }
    Ok(())
}

fn serialize_pretty_json(value: &Value, path_hint: &Path) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|err| TackError::Config {
        path: Some(path_hint.to_path_buf()),
        message: format!("failed to serialize JSON: {err}"),
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn stage_qwen_source_dir(
    staged_source_dir: &Path,
    canon_root: &Path,
    manifest_bytes: &[u8],
    guard: &SourceProtection,
) -> Result<()> {
    let parent = staged_source_dir
        .parent()
        .ok_or_else(|| TackError::InvalidPath {
            path: staged_source_dir.to_path_buf(),
            reason: "Qwen source staging directory must have a parent".to_string(),
        })?;
    std::fs::create_dir_all(parent).map_err(|source| TackError::IoAt {
        path: parent.to_path_buf(),
        source,
    })?;

    let tmp_dir = TempDir::new_in(parent).map_err(|source| TackError::IoAt {
        path: parent.to_path_buf(),
        source,
    })?;
    copy_tree_real_excluding(canon_root, tmp_dir.path(), QWEN_SOURCE_ROOT_EXCLUDES)?;

    // Always materialize `qwen-extension.json` as a real regular file with translated/normalized content.
    let tmp_manifest = tmp_dir.path().join("qwen-extension.json");
    std::fs::write(&tmp_manifest, manifest_bytes).map_err(|source| TackError::IoAt {
        path: tmp_manifest.clone(),
        source,
    })?;
    std::fs::set_permissions(
        &tmp_manifest,
        Permissions::from_mode(DEFAULT_STAGED_FILE_MODE),
    )
    .map_err(|source| TackError::IoAt {
        path: tmp_manifest,
        source,
    })?;

    let new_digest = compute_tree_digest(tmp_dir.path())?;
    if staged_source_dir.is_dir()
        && let Ok(existing_digest) = compute_tree_digest(staged_source_dir)
        && existing_digest == new_digest
    {
        return Ok(());
    }

    remove_path_with_guard(staged_source_dir, guard)?;
    std::fs::rename(tmp_dir.path(), staged_source_dir).map_err(|source| TackError::IoAt {
        path: staged_source_dir.to_path_buf(),
        source,
    })?;
    let _ = tmp_dir.keep();
    Ok(())
}

fn sync_qwen_manifest_in_place(
    ctx: &mut AdapterContext<'_>,
    installed_manifest_path: &Path,
    expected_json: &Value,
    manifest_bytes: &[u8],
) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(installed_manifest_path) {
        if meta.file_type().is_symlink() {
            remove_entry_allow_external_symlink(installed_manifest_path, ctx.guard)?;
        } else if meta.is_file()
            && let Ok(raw) = std::fs::read(installed_manifest_path)
            && let Ok(existing_val) = serde_json::from_slice::<Value>(&raw)
            && &existing_val == expected_json
        {
            return Ok(());
        }
    }

    ctx.backups.atomic_write(
        installed_manifest_path,
        manifest_bytes,
        DEFAULT_STAGED_FILE_MODE,
    )?;
    Ok(())
}

fn sync_qwen_workflows_real(
    ext_dir: &Path,
    canon_root: &Path,
    guard: &SourceProtection,
) -> Result<()> {
    let src_workflows = canon_root.join("workflows");
    let dst_workflows = ext_dir.join("workflows");

    if !src_workflows.is_dir() {
        if std::fs::symlink_metadata(&dst_workflows).is_ok() {
            remove_entry_allow_external_symlink(&dst_workflows, guard)?;
        }
        return Ok(());
    }

    if let Ok(meta) = std::fs::symlink_metadata(&dst_workflows)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        remove_entry_allow_external_symlink(&dst_workflows, guard)?;
    }

    let tmp_dir = TempDir::new_in(ext_dir).map_err(|source| TackError::IoAt {
        path: ext_dir.to_path_buf(),
        source,
    })?;
    copy_tree_real_excluding(&src_workflows, tmp_dir.path(), &[])?;
    let new_digest = compute_tree_digest(tmp_dir.path())?;

    if dst_workflows.is_dir()
        && !dir_contains_symlink(&dst_workflows)?
        && let Ok(existing_digest) = compute_tree_digest(&dst_workflows)
        && existing_digest == new_digest
    {
        return Ok(());
    }

    remove_path_with_guard(&dst_workflows, guard)?;
    std::fs::rename(tmp_dir.path(), &dst_workflows).map_err(|source| TackError::IoAt {
        path: dst_workflows,
        source,
    })?;
    let _ = tmp_dir.keep();
    Ok(())
}

fn sync_qwen_runtime_symlinks(
    ext_dir: &Path,
    canon_root: &Path,
    guard: &SourceProtection,
) -> Result<()> {
    let mut active_runtime_names = BTreeSet::new();
    for src_entry in read_dir_sorted(canon_root)? {
        let name_os = src_entry
            .file_name()
            .ok_or_else(|| TackError::InvalidPath {
                path: src_entry.clone(),
                reason: "source entry missing file name".to_string(),
            })?;
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        if RUNTIME_EXCLUDED_TOP_LEVEL.contains(&name_str) {
            continue;
        }
        active_runtime_names.insert(name_str.to_string());

        let dst_entry = ext_dir.join(name_os);
        let already_live = std::fs::symlink_metadata(&dst_entry)
            .is_ok_and(|m| m.file_type().is_symlink())
            && std::fs::read_link(&dst_entry).is_ok_and(|target| target == src_entry);
        if !already_live {
            remove_entry_allow_external_symlink(&dst_entry, guard)?;
            std::os::unix::fs::symlink(&src_entry, &dst_entry).map_err(|source| {
                TackError::IoAt {
                    path: dst_entry,
                    source,
                }
            })?;
        }
    }

    for existing_entry in read_dir_sorted(ext_dir)? {
        let Some(name_str) = existing_entry.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if is_preserved_ext_entry(name_str) {
            continue;
        }
        if name_str == "plugin.json" || name_str == ".claude-plugin" {
            remove_entry_allow_external_symlink(&existing_entry, guard)?;
            continue;
        }
        let meta = match std::fs::symlink_metadata(&existing_entry) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(TackError::IoAt {
                    path: existing_entry,
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() && !active_runtime_names.contains(name_str) {
            remove_entry_allow_external_symlink(&existing_entry, guard)?;
        }
    }

    Ok(())
}

fn is_preserved_ext_entry(name: &str) -> bool {
    matches!(
        name,
        "qwen-extension.json"
            | "gemini-extension.json"
            | ".qwen-extension-install.json"
            | "workflows"
            | ".DS_Store"
    )
}

fn check_runtime_symlinks_status(ext_dir: &Path, canon_root: &Path) -> Result<Option<String>> {
    let mut expected_names = BTreeSet::new();
    for src_entry in read_dir_sorted(canon_root)? {
        let Some(name_str) = src_entry.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if RUNTIME_EXCLUDED_TOP_LEVEL.contains(&name_str) {
            continue;
        }
        expected_names.insert(name_str.to_string());

        let link_path = ext_dir.join(name_str);
        match std::fs::symlink_metadata(&link_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(format!(
                    "missing Qwen runtime symlink {}",
                    link_path.display()
                )));
            }
            Err(source) => {
                return Err(TackError::IoAt {
                    path: link_path,
                    source,
                });
            }
            Ok(meta) if !meta.file_type().is_symlink() => {
                return Ok(Some(format!(
                    "Qwen runtime entry {} is not a symlink",
                    link_path.display()
                )));
            }
            Ok(_) => {
                let Ok(canon_link) = std::fs::canonicalize(&link_path) else {
                    if std::fs::symlink_metadata(&src_entry).is_ok()
                        && std::fs::metadata(&src_entry).is_err()
                        && std::fs::read_link(&link_path).ok().as_ref() == Some(&src_entry)
                    {
                        continue;
                    }
                    return Ok(Some(format!(
                        "broken Qwen runtime symlink at {}",
                        link_path.display()
                    )));
                };
                let Ok(canon_expected) = std::fs::canonicalize(&src_entry) else {
                    return Ok(Some(format!(
                        "Qwen runtime symlink {} target {} does not resolve",
                        link_path.display(),
                        src_entry.display()
                    )));
                };
                if canon_link != canon_expected {
                    return Ok(Some(format!(
                        "Qwen runtime symlink {} points to {} instead of {}",
                        link_path.display(),
                        canon_link.display(),
                        canon_expected.display()
                    )));
                }
            }
        }
    }

    for existing_entry in read_dir_sorted(ext_dir)? {
        let Some(name_str) = existing_entry.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if is_preserved_ext_entry(name_str) {
            continue;
        }
        let meta = match std::fs::symlink_metadata(&existing_entry) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(TackError::IoAt {
                    path: existing_entry,
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() && !expected_names.contains(name_str) {
            return Ok(Some(format!(
                "stale Qwen runtime symlink at {}",
                existing_entry.display()
            )));
        }
    }

    Ok(None)
}

fn dir_contains_symlink(dir: &Path) -> Result<bool> {
    for entry_path in read_dir_sorted(dir)? {
        let meta = std::fs::symlink_metadata(&entry_path).map_err(|source| TackError::IoAt {
            path: entry_path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        if meta.is_dir() && dir_contains_symlink(&entry_path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_qwen_local_install(ext_dir: &Path, staged_source_dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(ext_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            TackError::State {
                message: format!(
                    "Qwen CLI did not create extension directory at {}",
                    ext_dir.display()
                ),
            }
        } else {
            TackError::IoAt {
                path: ext_dir.to_path_buf(),
                source: err,
            }
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(TackError::State {
            message: format!(
                "Qwen extension at {} must be a directory, not a symlink",
                ext_dir.display()
            ),
        });
    }

    let install_path = ext_dir.join(".qwen-extension-install.json");
    let install_meta = read_install_metadata(ext_dir)?.ok_or_else(|| TackError::State {
        message: format!(
            "Qwen CLI did not record install metadata at {}",
            install_path.display()
        ),
    })?;
    if install_meta.install_type.as_deref() != Some("local") {
        return Err(TackError::State {
            message: format!(
                "Qwen install metadata at {} has unexpected type {:?}",
                install_path.display(),
                install_meta.install_type
            ),
        });
    }
    let Some(recorded_source) = install_meta.source.as_deref() else {
        return Err(TackError::State {
            message: format!(
                "Qwen install metadata at {} is missing `source`",
                install_path.display()
            ),
        });
    };
    if !paths_match_norm(Path::new(recorded_source), staged_source_dir) {
        return Err(TackError::State {
            message: format!(
                "Qwen install metadata at {} points to `{recorded_source}` instead of {}",
                install_path.display(),
                staged_source_dir.display()
            ),
        });
    }
    Ok(())
}

fn warn_if_workspace_overrides(
    ctx: &mut AdapterContext<'_>,
    store_state: &QwenStoreState,
    store_path: &Path,
    install_meta: Option<&QwenInstallMetadata>,
    native_name: &str,
) {
    let lookup = store_state.lookup(
        install_meta.and_then(|m| m.source.as_deref()),
        install_meta.and_then(|m| m.plugin_name.as_deref()),
        native_name,
        Some(native_name),
    );
    if lookup.has_workspace_overrides {
        let src_desc = install_meta
            .and_then(|m| m.source.as_deref())
            .unwrap_or("<unknown>");
        ctx.state.push_warning(format!(
            "migrating legacy Qwen extension `{native_name}` (from `{src_desc}`) drops custom workspaceOverrides recorded in {}",
            store_path.display()
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn install_local_qwen_from_staged(
    ctx: &mut AdapterContext<'_>,
    home: &Path,
    qwen_env: &[(String, PathBuf)],
    ext_dir: &Path,
    staged_source_dir: &Path,
    staged_source_str: &str,
    canon_root: &Path,
    native_name: &str,
    enabled: bool,
) -> Result<()> {
    run_qwen_install_local(ctx, qwen_env, staged_source_str)?;
    verify_qwen_local_install(ext_dir, staged_source_dir)?;
    sync_qwen_workflows_real(ext_dir, canon_root, ctx.guard)?;
    sync_qwen_runtime_symlinks(ext_dir, canon_root, ctx.guard)?;
    let post_store = load_qwen_store_state(home)?;
    let post_install = read_install_metadata(ext_dir)?;
    let lookup = post_store.lookup(
        post_install.as_ref().and_then(|m| m.source.as_deref()),
        post_install.as_ref().and_then(|m| m.plugin_name.as_deref()),
        native_name,
        Some(native_name),
    );
    if lookup.enabled != enabled {
        run_qwen_set_enabled(ctx, qwen_env, native_name, enabled)?;
    }
    Ok(())
}

fn run_qwen_install_local(
    ctx: &AdapterContext<'_>,
    qwen_env: &[(String, PathBuf)],
    staged_source_str: &str,
) -> Result<()> {
    run_qwen_cli(
        ctx,
        qwen_env,
        &[
            "extensions",
            "install",
            "--scope",
            "user",
            staged_source_str,
            "--consent",
        ],
        None,
    )
}

fn run_qwen_update(
    ctx: &AdapterContext<'_>,
    qwen_env: &[(String, PathBuf)],
    native_name: &str,
) -> Result<()> {
    run_qwen_cli(
        ctx,
        qwen_env,
        &["extensions", "update", native_name],
        Some(b"y\n".to_vec()),
    )
}

fn run_qwen_set_enabled(
    ctx: &AdapterContext<'_>,
    qwen_env: &[(String, PathBuf)],
    native_name: &str,
    enabled: bool,
) -> Result<()> {
    let subcmd = if enabled { "enable" } else { "disable" };
    run_qwen_cli(
        ctx,
        qwen_env,
        &["extensions", subcmd, "--scope", "user", native_name],
        None,
    )
}

fn run_qwen_uninstall(
    ctx: &AdapterContext<'_>,
    qwen_env: &[(String, PathBuf)],
    native_name: &str,
) -> Result<()> {
    run_qwen_cli(
        ctx,
        qwen_env,
        &["extensions", "uninstall", native_name],
        None,
    )
}

fn run_qwen_cli(
    ctx: &AdapterContext<'_>,
    qwen_env: &[(String, PathBuf)],
    args: &[&str],
    stdin: Option<Vec<u8>>,
) -> Result<()> {
    let output = ctx.runner.run(
        &CommandSpec {
            program: "qwen".to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            env: qwen_env.to_vec(),
            stdin,
        },
        &ctx.paths.empty_cwd,
    )?;
    if !output.success {
        return Err(TackError::CommandFailed {
            program: "qwen".to_string(),
            message: format!(
                "`qwen {}` failed (exit {:?}): {}",
                args.join(" "),
                output.status_code,
                output.stderr.trim()
            ),
        });
    }
    Ok(())
}

fn path_utf8(path: &Path, label: &str) -> Result<String> {
    path.to_str()
        .ok_or_else(|| TackError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{label} path must be valid UTF-8"),
        })
        .map(str::to_string)
}

fn paths_match_norm(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (canonicalize_or_normalize(a), canonicalize_or_normalize(b)),
        (Ok(ca), Ok(cb)) if ca == cb
    )
}

fn is_tack_qwen_source_path(raw: &str) -> bool {
    let p = Path::new(raw);
    p.parent().is_some_and(|parent| {
        parent.file_name().is_some_and(|n| n == "qwen-sources")
            && parent
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "tack")
    })
}

fn is_expected_qwen_source_for_tack_id(raw: &str, tack_id: &str, plugin_root: &Path) -> bool {
    let p = Path::new(raw);
    if paths_match_norm(p, plugin_root) {
        return false;
    }
    is_tack_qwen_source_path(raw) && p.file_name().is_some_and(|n| n == tack_id)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qwen_glob_matches_slash_star_and_boundaries() {
        assert!(qwen_glob_matches("/*", "/home/alice/"));
        assert!(qwen_glob_matches("/*", "/"));
        assert!(qwen_glob_matches("/home/alice/*", "/home/alice/"));
        assert!(qwen_glob_matches("/home/alice/*", "/home/alice/sub/dir/"));
        assert!(!qwen_glob_matches("/home/alice/*", "/home/alice-other/"));
        assert!(!qwen_glob_matches("/home/alice/sub/*", "/home/alice/"));
        assert!(qwen_glob_matches("/home/alice/", "/home/alice/"));
        assert!(!qwen_glob_matches("/home/alice/", "/home/alice/sub/"));
        assert!(qwen_glob_matches("/a/*/b", "/a/b"));
        assert!(qwen_glob_matches("/a/*/b", "/a/x/y/b"));
        assert!(!qwen_glob_matches("/a/*/b", "/ab"));
        assert!(!qwen_glob_matches("/a/*/b", "/ax/b"));
    }

    #[test]
    fn normalize_rule_path_preserves_root_and_adds_slashes() {
        assert_eq!(normalize_rule_path(Path::new("/")).as_deref(), Some("/"));
        assert_eq!(
            normalize_rule_path(Path::new("/home/alice")).as_deref(),
            Some("/home/alice/")
        );
        assert_eq!(
            normalize_rule_path(Path::new("/home/alice/")).as_deref(),
            Some("/home/alice/")
        );
    }

    #[test]
    fn qwen_store_state_handles_version_slot_case_insensitive_symlink_home_and_corrupt_enablement()
    {
        // 1. versionSlot entries are always user-disabled even if defaultActivation is "enabled".
        let mut extensions = Map::new();
        extensions.insert(
            "slot-id".to_string(),
            serde_json::json!({
                "name": "MyExt",
                "versionSlot": "1.0.0",
                "defaultActivation": "enabled",
                "workspaceOverrides": {}
            }),
        );
        extensions.insert(
            "case-id".to_string(),
            serde_json::json!({
                "name": "MixedCase",
                "defaultActivation": "enabled",
                "workspaceOverrides": {},
                "legacyPathRules": ["!/home/alice/*"]
            }),
        );
        let store = QwenStoreState {
            extensions,
            legacy_enablement: serde_json::json!({
                "LegacyOnly": { "overrides": ["!/home/alice/*"] }
            })
            .as_object()
            .unwrap()
            .clone(),
            canonical_user_home: Some("/home/alice".to_string()),
            user_home_rule_candidates: vec!["/home/alice/".to_string()],
        };
        assert!(!store.lookup(None, None, "MyExt", None).enabled);
        assert!(!store.lookup(None, None, "mixedcase", None).enabled);
        assert!(!store.lookup(None, None, "legacyonly", None).enabled);

        // 2. Symlinked home produces both lexical and canonical rule candidates.
        let tmp = tempfile::tempdir().unwrap();
        let real_home = tmp.path().join("real-home");
        let link_home = tmp.path().join("link-home");
        std::fs::create_dir_all(&real_home).unwrap();
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();
        let (canon_str, candidates) = resolve_candidates_from_user_home(&link_home);
        let expected_canon = std::fs::canonicalize(&real_home).unwrap();
        assert_eq!(canon_str.as_deref(), expected_canon.to_str());
        assert!(candidates.contains(&normalize_rule_path(&link_home).unwrap()));
        assert!(candidates.contains(&normalize_rule_path(&expected_canon).unwrap()));

        // 3. Corrupt `extensions/extension-enablement.json` returns a path-annotated Config error.
        let qwen_home = tmp.path().join("qwen-home");
        let enablement_path = extension_enablement_path(&qwen_home);
        std::fs::create_dir_all(enablement_path.parent().unwrap()).unwrap();
        std::fs::write(&enablement_path, "{not-valid-json").unwrap();
        let err = load_qwen_store_state(&qwen_home).unwrap_err();
        match err {
            TackError::Config { path, .. } => assert_eq!(path, Some(enablement_path)),
            other => {
                panic!("expected Config error for corrupt extension-enablement.json, got {other:?}")
            }
        }
    }
}
