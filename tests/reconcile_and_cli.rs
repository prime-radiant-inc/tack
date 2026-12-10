mod common;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use common::{RecordingRunner, TestEnv};
use tack::Result;
use tack::adapters::TargetStatus;
use tack::config::{ConfigDoc, PluginSpec, TargetKind};
use tack::fs_atomic::CommandOutput;
use tack::reconcile::{
    ActionKind, AdapterRegistry, CellStatus, ConflictResolution, NonInteractivePromptIo,
    OrphanResolution, ProgressReporter, PromptIo, ReconcileContext, SyncOptions, SyncReport,
    bootstrap_init, bootstrap_init_with_progress, bootstrap_init_with_template,
    bootstrap_init_with_template_and_progress, collect_status, collect_status_with_progress,
    reconcile_sync, reconcile_sync_with_progress,
};
use tack::state::{Disposition, PendingOp, PluginRecord, SyncMode, TackState};

#[derive(Default)]
struct ScriptedPromptIo {
    ambiguous_choice: Option<Option<PathBuf>>,
    catalog_confirm: Option<BTreeMap<TargetKind, String>>,
    conflict_resolution: Option<ConflictResolution>,
    orphan_resolution: Option<OrphanResolution>,
    bootstrap_confirm: Option<bool>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl PromptIo for ScriptedPromptIo {
    fn choose_ambiguous_checkout(
        &mut self,
        plugin_name: &str,
        candidates: &[PathBuf],
        remote_url: Option<&str>,
    ) -> Result<Option<PathBuf>> {
        self.calls.lock().unwrap().push(format!(
            "ambiguous:{plugin_name}:{}:{}",
            candidates.len(),
            remote_url.unwrap_or("")
        ));
        Ok(match &self.ambiguous_choice {
            Some(choice) => choice.clone(),
            None => Some(candidates[0].clone()),
        })
    }

    fn confirm_catalog_equivalents(
        &mut self,
        plugin_name: &str,
        proposed: &BTreeMap<TargetKind, String>,
    ) -> Result<BTreeMap<TargetKind, String>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("catalog:{plugin_name}:{}", proposed.len()));
        Ok(self
            .catalog_confirm
            .clone()
            .unwrap_or_else(|| proposed.clone()))
    }

    fn resolve_single_target_conflict(
        &mut self,
        plugin_name: &str,
        target_id: &str,
        was_disabled: bool,
    ) -> Result<ConflictResolution> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("conflict:{plugin_name}:{target_id}:{was_disabled}"));
        Ok(self.conflict_resolution.unwrap_or(ConflictResolution::Skip))
    }

    fn resolve_manual_toml_orphan(
        &mut self,
        plugin_name: &str,
        targets: &[String],
    ) -> Result<OrphanResolution> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("orphan:{plugin_name}:{}", targets.join(",")));
        Ok(self
            .orphan_resolution
            .unwrap_or(OrphanResolution::RetainUnmanaged))
    }

    fn confirm_bootstrap(&mut self, _proposed_toml: &str) -> Result<bool> {
        self.calls.lock().unwrap().push("bootstrap".to_string());
        Ok(self.bootstrap_confirm.unwrap_or(true))
    }
}

struct PanickingPromptIo;

impl PromptIo for PanickingPromptIo {
    fn choose_ambiguous_checkout(
        &mut self,
        plugin_name: &str,
        _candidates: &[PathBuf],
        _remote_url: Option<&str>,
    ) -> Result<Option<PathBuf>> {
        panic!("unexpected choose_ambiguous_checkout prompt for {plugin_name}");
    }

    fn confirm_catalog_equivalents(
        &mut self,
        plugin_name: &str,
        _proposed: &BTreeMap<TargetKind, String>,
    ) -> Result<BTreeMap<TargetKind, String>> {
        panic!("unexpected confirm_catalog_equivalents prompt for {plugin_name}");
    }

    fn resolve_single_target_conflict(
        &mut self,
        plugin_name: &str,
        target_id: &str,
        _was_disabled: bool,
    ) -> Result<ConflictResolution> {
        panic!("unexpected resolve_single_target_conflict prompt for {plugin_name} on {target_id}");
    }

    fn resolve_manual_toml_orphan(
        &mut self,
        plugin_name: &str,
        _targets: &[String],
    ) -> Result<OrphanResolution> {
        panic!("unexpected resolve_manual_toml_orphan prompt for {plugin_name}");
    }

    fn confirm_bootstrap(&mut self, _proposed_toml: &str) -> Result<bool> {
        panic!("unexpected confirm_bootstrap prompt");
    }
}

fn read_or_empty_json_map(path: &Path) -> Map<String, Value> {
    match std::fs::read_to_string(path) {
        Ok(raw) if !raw.trim().is_empty() => serde_json::from_str::<Value>(&raw)
            .expect("valid json")
            .as_object()
            .cloned()
            .unwrap_or_default(),
        _ => Map::new(),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create dir");
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(name);
        let meta = std::fs::symlink_metadata(&src_path).expect("stat");
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).expect("copy file");
        }
    }
}

fn qwen_ext_id(source: &str, plugin_name: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    match plugin_name {
        Some(pn) if !pn.is_empty() => {
            hasher.update(format!("{source}:{pn}").as_bytes());
        }
        _ => {
            hasher.update(source.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn make_multi_harness_runner(env: &TestEnv) -> RecordingRunner {
    let empty_cwd = env.paths.empty_cwd.clone();

    RecordingRunner::with_handler(move |spec, neutral_cwd| {
        assert_eq!(neutral_cwd, empty_cwd);
        let env_map: HashMap<String, PathBuf> = spec.env.iter().cloned().collect();
        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();

        match spec.program.as_str() {
            "claude" => {
                let claude_home = env_map
                    .get("CLAUDE_CONFIG_DIR")
                    .expect("CLAUDE_CONFIG_DIR must be set")
                    .clone();
                let known_path = claude_home.join("plugins/known_marketplaces.json");
                let installed_path = claude_home.join("plugins/installed_plugins.json");
                let settings_path = claude_home.join("settings.json");

                match args.as_slice() {
                    [
                        "plugin",
                        "marketplace",
                        "add",
                        "--scope",
                        "user",
                        raw_source,
                    ] => {
                        let source_path = PathBuf::from(raw_source);
                        let mp_json_path = source_path.join(".claude-plugin/marketplace.json");
                        let mp_json: Value = serde_json::from_str(
                            &std::fs::read_to_string(&mp_json_path).expect("read marketplace.json"),
                        )
                        .expect("parse marketplace.json");
                        let mp_name = mp_json["name"]
                            .as_str()
                            .expect("marketplace name")
                            .to_string();

                        let mut known = read_or_empty_json_map(&known_path);
                        known.insert(
                            mp_name.clone(),
                            serde_json::json!({
                                "source": {
                                    "source": "directory",
                                    "path": raw_source,
                                },
                                "installLocation": raw_source,
                                "lastUpdated": "2026-12-10T00:00:00.000Z"
                            }),
                        );
                        std::fs::create_dir_all(known_path.parent().unwrap()).unwrap();
                        std::fs::write(&known_path, serde_json::to_string_pretty(&known).unwrap())
                            .unwrap();

                        let mut settings = read_or_empty_json_map(&settings_path);
                        let extra = settings
                            .entry("extraKnownMarketplaces")
                            .or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                            .unwrap();
                        extra.insert(
                            mp_name,
                            serde_json::json!({
                                "source": {
                                    "source": "directory",
                                    "path": raw_source,
                                }
                            }),
                        );
                        std::fs::write(
                            &settings_path,
                            serde_json::to_string_pretty(&settings).unwrap(),
                        )
                        .unwrap();
                        std::fs::set_permissions(
                            &settings_path,
                            std::fs::Permissions::from_mode(0o600),
                        )
                        .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: "added marketplace".into(),
                            stderr: String::new(),
                        })
                    }
                    [
                        "plugin",
                        "marketplace",
                        "remove",
                        "--scope",
                        "user",
                        mp_name,
                    ] => {
                        let mut known = read_or_empty_json_map(&known_path);
                        known.remove(*mp_name);
                        if known_path.exists() {
                            std::fs::write(
                                &known_path,
                                serde_json::to_string_pretty(&known).unwrap(),
                            )
                            .unwrap();
                        }
                        if settings_path.exists() {
                            let mut settings = read_or_empty_json_map(&settings_path);
                            if let Some(extra) = settings
                                .get_mut("extraKnownMarketplaces")
                                .and_then(Value::as_object_mut)
                            {
                                extra.remove(*mp_name);
                            }
                            std::fs::write(
                                &settings_path,
                                serde_json::to_string_pretty(&settings).unwrap(),
                            )
                            .unwrap();
                        }
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("removed marketplace {mp_name}"),
                            stderr: String::new(),
                        })
                    }
                    ["plugin", "install", "--scope", "user", selector] => {
                        let (plugin_name, mp_name) =
                            selector.rsplit_once('@').expect("selector <plugin>@<mp>");
                        let known = read_or_empty_json_map(&known_path);
                        let cache_dir = claude_home
                            .join("plugins/cache")
                            .join(mp_name)
                            .join(plugin_name)
                            .join("1.0.0");
                        if let Some(mp_entry) = known.get(mp_name).and_then(Value::as_object)
                            && mp_entry
                                .get("source")
                                .and_then(|s| s.get("source"))
                                .and_then(Value::as_str)
                                == Some("directory")
                            && let Some(mp_path) = mp_entry
                                .get("source")
                                .and_then(|s| s.get("path"))
                                .and_then(Value::as_str)
                        {
                            let mp_json_path =
                                Path::new(mp_path).join(".claude-plugin/marketplace.json");
                            let mp_json: Value = serde_json::from_str(
                                &std::fs::read_to_string(&mp_json_path).expect("marketplace.json"),
                            )
                            .unwrap();
                            let rel_src = mp_json["plugins"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .find(|p| p["name"].as_str() == Some(plugin_name))
                                .and_then(|p| p["source"].as_str())
                                .unwrap_or("./");
                            let src_dir = Path::new(mp_path).join(rel_src);
                            if cache_dir.exists() {
                                std::fs::remove_dir_all(&cache_dir).unwrap();
                            }
                            copy_dir_recursive(&src_dir, &cache_dir);
                        } else {
                            std::fs::create_dir_all(&cache_dir).unwrap();
                        }

                        let mut installed = read_or_empty_json_map(&installed_path);
                        if !installed.contains_key("version") {
                            installed.insert("version".to_string(), serde_json::json!(2));
                        }
                        let plugins_obj = installed
                            .entry("plugins")
                            .or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                            .unwrap();
                        let entries = plugins_obj
                            .entry((*selector).to_string())
                            .or_insert_with(|| serde_json::json!([]))
                            .as_array_mut()
                            .unwrap();
                        entries.retain(|e| e.get("scope").and_then(Value::as_str) != Some("user"));
                        entries.push(serde_json::json!({
                            "scope": "user",
                            "installPath": cache_dir,
                            "version": "1.0.0"
                        }));
                        std::fs::create_dir_all(installed_path.parent().unwrap()).unwrap();
                        std::fs::write(
                            &installed_path,
                            serde_json::to_string_pretty(&installed).unwrap(),
                        )
                        .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("installed {selector}"),
                            stderr: String::new(),
                        })
                    }
                    [
                        "plugin",
                        "uninstall",
                        "--scope",
                        "user",
                        "--keep-data",
                        selector,
                    ] => {
                        let mut installed = read_or_empty_json_map(&installed_path);
                        if let Some(plugins_obj) =
                            installed.get_mut("plugins").and_then(Value::as_object_mut)
                        {
                            plugins_obj.remove(*selector);
                        }
                        if installed_path.exists() {
                            std::fs::write(
                                &installed_path,
                                serde_json::to_string_pretty(&installed).unwrap(),
                            )
                            .unwrap();
                        }
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("uninstalled {selector}"),
                            stderr: String::new(),
                        })
                    }
                    other => panic!("unexpected claude args: {other:?}"),
                }
            }
            "codex" => {
                let codex_home = env_map
                    .get("CODEX_HOME")
                    .expect("CODEX_HOME must be set")
                    .clone();
                let cfg_path = codex_home.join("config.toml");
                match args.as_slice() {
                    ["plugin", "add", selector] => {
                        let (plugin_name, mp_name) =
                            selector.rsplit_once('@').expect("selector <plugin>@<mp>");
                        let raw_cfg = std::fs::read_to_string(&cfg_path).unwrap_or_default();
                        let mut doc: toml_edit::DocumentMut = raw_cfg.parse().unwrap_or_default();

                        if let Some(mp_tbl) = doc
                            .get("marketplaces")
                            .and_then(toml_edit::Item::as_table_like)
                            .and_then(|t| t.get(mp_name))
                            .and_then(toml_edit::Item::as_table_like)
                            && mp_tbl.get("source_type").and_then(toml_edit::Item::as_str)
                                == Some("local")
                            && let Some(mp_src) =
                                mp_tbl.get("source").and_then(toml_edit::Item::as_str)
                        {
                            let staged_plugin = Path::new(mp_src).join("plugin");
                            let cache_ver = codex_home
                                .join("plugins/cache")
                                .join(mp_name)
                                .join(plugin_name)
                                .join("1.0.0");
                            if cache_ver.exists() {
                                std::fs::remove_dir_all(&cache_ver).unwrap();
                            }
                            copy_dir_recursive(&staged_plugin, &cache_ver);
                        }

                        if doc.get("plugins").is_none() {
                            let mut tbl = toml_edit::Table::new();
                            tbl.set_implicit(true);
                            doc.insert("plugins", toml_edit::Item::Table(tbl));
                        }
                        let plugins_tbl = doc
                            .get_mut("plugins")
                            .and_then(toml_edit::Item::as_table_like_mut)
                            .unwrap();
                        let mut entry = toml_edit::Table::new();
                        entry.insert("enabled", toml_edit::value(true));
                        plugins_tbl.insert(selector, toml_edit::Item::Table(entry));
                        std::fs::create_dir_all(&codex_home).unwrap();
                        std::fs::write(&cfg_path, doc.to_string()).unwrap();

                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("added {selector}"),
                            stderr: String::new(),
                        })
                    }
                    other => panic!("unexpected codex args: {other:?}"),
                }
            }
            "qwen" => {
                let qwen_home = env_map
                    .get("QWEN_HOME")
                    .expect("QWEN_HOME must be set")
                    .clone();
                let extensions_dir = qwen_home.join("extensions");
                let state_path = qwen_home.join("extension-store/state.json");

                match args.as_slice() {
                    [
                        "extensions",
                        "install",
                        "--scope",
                        "user",
                        src_raw,
                        "--consent",
                    ] => {
                        let src_path = Path::new(src_raw);
                        let (ext_name, ext_id) = if src_path.is_dir() {
                            let manifest: Value = serde_json::from_str(
                                &std::fs::read_to_string(src_path.join("qwen-extension.json"))
                                    .unwrap(),
                            )
                            .unwrap();
                            let name = manifest["name"].as_str().unwrap().to_string();
                            let dst_dir = extensions_dir.join(&name);
                            if dst_dir.exists() {
                                std::fs::remove_dir_all(&dst_dir).unwrap();
                            }
                            copy_dir_recursive(src_path, &dst_dir);
                            std::fs::write(
                                dst_dir.join(".qwen-extension-install.json"),
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "source": src_raw,
                                    "type": "local"
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                            (name, qwen_ext_id(src_raw, None))
                        } else {
                            let name = src_raw
                                .rsplit_once('@')
                                .map(|(n, _)| n)
                                .unwrap_or(src_raw)
                                .to_string();
                            let dst_dir = extensions_dir.join(&name);
                            std::fs::create_dir_all(&dst_dir).unwrap();
                            std::fs::write(
                                dst_dir.join("qwen-extension.json"),
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "name": name,
                                    "version": "1.0.0"
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                            std::fs::write(
                                dst_dir.join(".qwen-extension-install.json"),
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "source": src_raw,
                                    "type": "marketplace"
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                            (name, qwen_ext_id(src_raw, None))
                        };

                        let mut store = read_or_empty_json_map(&state_path);
                        let exts = store
                            .entry("extensions")
                            .or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                            .unwrap();
                        exts.insert(
                            ext_id,
                            serde_json::json!({
                                "name": ext_name,
                                "defaultActivation": "enabled",
                                "workspaceOverrides": {}
                            }),
                        );
                        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
                        std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap())
                            .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("installed {ext_name}"),
                            stderr: String::new(),
                        })
                    }
                    ["extensions", "update", name] => {
                        assert_eq!(spec.stdin.as_deref(), Some(b"y\n".as_slice()));
                        let dst_dir = extensions_dir.join(name);
                        let meta: Value = serde_json::from_str(
                            &std::fs::read_to_string(dst_dir.join(".qwen-extension-install.json"))
                                .unwrap(),
                        )
                        .unwrap();
                        let src_raw = meta["source"].as_str().unwrap();
                        let install_bytes =
                            std::fs::read(dst_dir.join(".qwen-extension-install.json")).unwrap();
                        std::fs::remove_dir_all(&dst_dir).unwrap();
                        copy_dir_recursive(Path::new(src_raw), &dst_dir);
                        std::fs::write(dst_dir.join(".qwen-extension-install.json"), install_bytes)
                            .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("updated {name}"),
                            stderr: String::new(),
                        })
                    }
                    [
                        "extensions",
                        action @ ("enable" | "disable"),
                        "--scope",
                        "user",
                        name,
                    ] => {
                        let activation = if *action == "enable" {
                            "enabled"
                        } else {
                            "disabled"
                        };
                        let mut store = read_or_empty_json_map(&state_path);
                        let exts = store
                            .entry("extensions")
                            .or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                            .unwrap();
                        for (_, val) in exts.iter_mut() {
                            if val.get("name").and_then(Value::as_str) == Some(*name)
                                && let Some(obj) = val.as_object_mut()
                            {
                                obj.insert(
                                    "defaultActivation".to_string(),
                                    Value::String(activation.to_string()),
                                );
                            }
                        }
                        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
                        std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap())
                            .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("{action}d {name}"),
                            stderr: String::new(),
                        })
                    }
                    ["extensions", "uninstall", name] => {
                        let dst_dir = extensions_dir.join(name);
                        if let Ok(meta) = std::fs::symlink_metadata(&dst_dir) {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                std::fs::remove_file(&dst_dir).unwrap();
                            } else {
                                std::fs::remove_dir_all(&dst_dir).unwrap();
                            }
                        }
                        if state_path.exists() {
                            let mut store = read_or_empty_json_map(&state_path);
                            if let Some(exts) =
                                store.get_mut("extensions").and_then(Value::as_object_mut)
                            {
                                exts.retain(|_, v| {
                                    v.get("name").and_then(Value::as_str) != Some(*name)
                                });
                            }
                            std::fs::write(
                                &state_path,
                                serde_json::to_string_pretty(&store).unwrap(),
                            )
                            .unwrap();
                        }
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("uninstalled {name}"),
                            stderr: String::new(),
                        })
                    }
                    other => panic!("unexpected qwen args: {other:?}"),
                }
            }
            "agy" => {
                let fake_home = env_map
                    .get("HOME")
                    .expect("HOME must be set for agy")
                    .clone();
                let agy_home = fake_home.join(".gemini");
                match args.as_slice() {
                    ["plugin", "install", selector] => {
                        let (name, mp) = selector
                            .split_once('@')
                            .map(|(n, m)| (n, Some(m)))
                            .unwrap_or((*selector, None));
                        let snap_dir = agy_home.join("config/plugins").join(name);
                        std::fs::create_dir_all(&snap_dir).unwrap();
                        std::fs::write(
                            snap_dir.join("plugin.json"),
                            serde_json::to_string_pretty(&serde_json::json!({
                                "name": name,
                                "marketplace": mp,
                            }))
                            .unwrap(),
                        )
                        .unwrap();
                        Ok(CommandOutput {
                            success: true,
                            status_code: Some(0),
                            stdout: format!("installed {selector}"),
                            stderr: String::new(),
                        })
                    }
                    other => panic!("unexpected agy args: {other:?}"),
                }
            }
            other => panic!("unexpected program: {other}"),
        }
    })
}

fn init_all_default_targets(env: &TestEnv) {
    env.init_agy();
    std::fs::create_dir_all(env.claude_home().join("plugins")).unwrap();
    std::fs::create_dir_all(env.claude_work_home().join("plugins")).unwrap();
    std::fs::create_dir_all(env.codex_home()).unwrap();
    std::fs::create_dir_all(env.codex_second_home()).unwrap();
    env.init_kimi();
    std::fs::create_dir_all(env.qwen_home().join("extensions")).unwrap();
}

fn init_git_repo(dir: &Path, remote_url: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.email", "test@example.com"]);
    run_git(dir, &["config", "user.name", "Tack Test"]);
    if let Some(url) = remote_url {
        run_git(dir, &["remote", "add", "origin", url]);
    }
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "init"]);
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn create_portable_git_plugin(
    env: &TestEnv,
    rel_path: &str,
    name: &str,
    remote_url: Option<&str>,
    codex_case_a: bool,
) -> PathBuf {
    let root = env.home.join(rel_path);
    env.write_file(
        root.join(".antigravity-plugin/plugin.json"),
        &format!(r#"{{"name": "{name}"}}"#),
    );
    env.write_file(
        root.join(".claude-plugin/plugin.json"),
        &format!(r#"{{"name": "{name}", "version": "1.0.0"}}"#),
    );
    env.write_file(
        root.join(".claude-plugin/marketplace.json"),
        &format!(
            r#"{{"name": "{name}-local", "plugins": [{{"name": "{name}", "source": "./"}}]}}"#
        ),
    );
    env.write_file(
        root.join(".kimi-plugin/plugin.json"),
        &format!(r#"{{"name": "{name}", "version": "1.0.0"}}"#),
    );
    env.write_file(
        root.join("qwen-extension.json"),
        &format!(r#"{{"name": "{name}", "version": "1.0.0"}}"#),
    );
    env.write_file(
        root.join(format!("skills/{name}/SKILL.md")),
        &format!("# {name}\n"),
    );

    if codex_case_a {
        env.write_file(
            root.join(".codex-plugin/plugin.json"),
            &format!(r#"{{"name": "{name}", "version": "1.0.0", "hooks": {{}}}}"#),
        );
    } else {
        env.write_file(
            root.join(".codex-plugin/plugin.json"),
            &format!(r#"{{"name": "{name}", "version": "1.0.0", "hooks": "./hooks/hooks.json"}}"#),
        );
        env.write_file(root.join("hooks/hooks.json"), r#"{"hooks": []}"#);
    }

    init_git_repo(&root, remote_url);
    std::fs::canonicalize(&root).unwrap()
}

fn write_base_config(env: &TestEnv, extra_plugins: &str) {
    let toml = format!(
        r#"version = 1
local_search_roots = ["~/projects", "~/projects"]

[targets.agy]
kind = "agy"
home = "~/.gemini"
role = "primary"

[targets.claude]
kind = "claude"
home = "~/.claude"
role = "primary"

[targets.claude-work]
kind = "claude"
home = "~/.claude-work"
role = "secondary"
allow_plugins = ["superpowers"]

[targets.codex]
kind = "codex"
home = "~/.codex"
role = "primary"

[targets.kimi]
kind = "kimi"
home = "~/.kimi-code"
role = "primary"

[targets.qwen]
kind = "qwen"
home = "~/.qwen"
role = "primary"
{extra_plugins}
"#
    );
    env.write_file(&env.paths.config_path, &toml);
}

fn install_claude_user_plugin(
    claude_home: &Path,
    selector: &str,
    mp_name: &str,
    mp_source_json: Value,
    install_location: Option<&Path>,
    enabled: bool,
) {
    let mut known = read_or_empty_json_map(&claude_home.join("plugins/known_marketplaces.json"));
    let mut mp_entry = serde_json::Map::new();
    mp_entry.insert("source".to_string(), mp_source_json);
    if let Some(loc) = install_location {
        mp_entry.insert(
            "installLocation".to_string(),
            Value::String(loc.to_string_lossy().into_owned()),
        );
    }
    known.insert(mp_name.to_string(), Value::Object(mp_entry));
    std::fs::create_dir_all(claude_home.join("plugins")).unwrap();
    std::fs::write(
        claude_home.join("plugins/known_marketplaces.json"),
        serde_json::to_string_pretty(&known).unwrap(),
    )
    .unwrap();

    let mut installed = read_or_empty_json_map(&claude_home.join("plugins/installed_plugins.json"));
    if !installed.contains_key("version") {
        installed.insert("version".to_string(), serde_json::json!(2));
    }
    let plugins_obj = installed
        .entry("plugins")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .unwrap();
    plugins_obj.insert(
        selector.to_string(),
        serde_json::json!([
            {
                "scope": "user",
                "installPath": claude_home.join("plugins/cache").join(mp_name),
                "version": "1.0.0"
            }
        ]),
    );
    std::fs::write(
        claude_home.join("plugins/installed_plugins.json"),
        serde_json::to_string_pretty(&installed).unwrap(),
    )
    .unwrap();

    let mut settings = read_or_empty_json_map(&claude_home.join("settings.json"));
    let ep = settings
        .entry("enabledPlugins")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .unwrap();
    ep.insert(selector.to_string(), Value::Bool(enabled));
    std::fs::write(
        claude_home.join("settings.json"),
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();
}

fn default_registries() -> AdapterRegistry {
    AdapterRegistry::with_kimi_process_detector(Box::new(|_| false))
}

#[test]
fn test_outbound_adoption_fans_out_primary_install_respects_secondary_allowlist_and_adopts_on_disabled_to_enabled()
 {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    let devkit_root = create_portable_git_plugin(
        &env,
        "projects/devkit",
        "devkit",
        Some("https://github.com/example/devkit.git"),
        true,
    );
    let starter_root = create_portable_git_plugin(
        &env,
        "projects/starter",
        "starter",
        Some("https://github.com/example/starter.git"),
        true,
    );

    write_base_config(&env, "");

    // Install both `starter` (Disabled) and `devkit` (Enabled) natively in primary `claude`.
    install_claude_user_plugin(
        &env.claude_home(),
        "starter@starter-local",
        "starter-local",
        serde_json::json!({"source": "directory", "path": starter_root}),
        Some(&starter_root),
        false,
    );
    install_claude_user_plugin(
        &env.claude_home(),
        "devkit@devkit-local",
        "devkit-local",
        serde_json::json!({"source": "directory", "path": devkit_root}),
        Some(&devkit_root),
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };
    let mut prompt = NonInteractivePromptIo;

    let report1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut prompt,
    )
    .expect("first reconcile_sync succeeds");
    assert!(!report1.has_errors(), "unexpected errors: {report1:?}");

    let cfg1 = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(
        cfg1.parsed().plugins.contains_key("devkit"),
        "devkit must be adopted into tack.toml"
    );
    assert!(
        !cfg1.parsed().plugins.contains_key("starter"),
        "disabled starter must NOT be adopted into tack.toml yet"
    );
    assert_eq!(
        cfg1.parsed().plugins["devkit"],
        PluginSpec::Source {
            path: Some("~/projects/devkit".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        }
    );

    let state1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state1.record("claude", "starter").map(|r| r.disposition),
        Some(Disposition::IgnoredDisabled)
    );
    for primary in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            state1.record(primary, "devkit").map(|r| r.disposition),
            Some(Disposition::ManagedActive),
            "devkit must be ManagedActive on {primary}"
        );
    }
    assert!(
        state1.record("claude-work", "devkit").is_none(),
        "secondary claude-work allowlist must skip devkit"
    );
    assert!(
        env.codex_home().join("skills/devkit").is_symlink(),
        "codex must wire devkit Case A skill link"
    );
    assert!(
        !env.claude_work_home()
            .join("plugins/installed_plugins.json")
            .exists(),
        "claude-work must not receive devkit"
    );

    // Flip `starter` from Disabled -> Enabled in `claude` settings.json.
    let settings_path = env.claude_home().join("settings.json");
    let mut settings = read_or_empty_json_map(&settings_path);
    settings["enabledPlugins"]["starter@starter-local"] = Value::Bool(true);
    std::fs::write(
        &settings_path,
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let report2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut prompt,
    )
    .expect("second reconcile_sync succeeds");
    assert!(!report2.has_errors(), "unexpected errors: {report2:?}");

    let cfg2 = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(
        cfg2.parsed().plugins.contains_key("starter"),
        "enabling IgnoredDisabled plugin on primary must adopt it"
    );
    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for primary in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            state2.record(primary, "starter").map(|r| r.disposition),
            Some(Disposition::ManagedActive),
            "starter must transition to ManagedActive on {primary}"
        );
    }
    assert!(state2.record("claude-work", "starter").is_none());
}

#[test]
fn test_dry_run_performs_zero_writes_clones_or_cli_calls_across_all_five_phases() {
    let env = TestEnv::new();
    init_all_default_targets(&env);
    write_base_config(&env, "");
    let initial_toml = std::fs::read(&env.paths.config_path).unwrap();

    // Install a third-party git plugin on `claude` that does not exist in `local_search_roots`.
    install_claude_user_plugin(
        &env.claude_home(),
        "episodic-memory@third-party-mp",
        "third-party-mp",
        serde_json::json!({
            "source": "url",
            "url": "https://github.com/obra/episodic-memory.git"
        }),
        None,
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };
    let mut prompt = PanickingPromptIo;

    let report = reconcile_sync(
        &ctx,
        &SyncOptions {
            dry_run: true,
            non_interactive: false,
            ..Default::default()
        },
        &mut prompt,
    )
    .expect("dry_run reconcile_sync succeeds");

    assert!(report.dry_run);
    assert!(!report.config_saved);
    assert!(
        report.actions.iter().any(|a| {
            !a.applied
                && a.kind == ActionKind::AdoptGitPendingClone
                && a.description
                    .contains("(pending clone of https://github.com/obra/episodic-memory.git)")
        }),
        "expected pending clone description in actions: {:?}",
        report.actions
    );
    assert_eq!(
        std::fs::read(&env.paths.config_path).unwrap(),
        initial_toml,
        "tack.toml must be completely untouched in --dry-run"
    );
    assert!(
        !env.paths.state_path.exists(),
        "state.json must not be created in --dry-run"
    );
    assert!(
        !env.paths.backups_dir.exists(),
        "backups directory must not be created in --dry-run"
    );
    assert!(
        !env.paths.repos_dir.exists(),
        "repos directory must not be created or cloned in --dry-run"
    );
    assert!(
        !env.paths.worktrees_dir.exists(),
        "worktrees directory must not be created in --dry-run"
    );
    assert!(
        runner.calls().is_empty(),
        "CommandRunner must record 0 calls in --dry-run, got {:?}",
        runner.calls()
    );
}

#[test]
fn test_manual_toml_removal_and_keep_on_do_not_zombie_or_readopt() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    let superpowers_root =
        create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    let devkit_root = create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    let _ = (&superpowers_root, &devkit_root);

    write_base_config(
        &env,
        r#"
[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true

[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };
    let mut prompt = ScriptedPromptIo::default();

    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut prompt,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    assert!(env.codex_home().join("skills/devkit").is_symlink());
    assert!(env.codex_home().join("skills/superpowers").is_symlink());

    // 1. Manually delete [plugins.devkit] from tack.toml -> orphan prompt -> UnwireManaged.
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(doc.remove_plugin("devkit").unwrap());
    let mut backups = env.backup_session();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let mut orphan_prompt = ScriptedPromptIo {
        orphan_resolution: Some(OrphanResolution::UnwireManaged),
        ..Default::default()
    };
    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut orphan_prompt).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    assert!(
        orphan_prompt
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("orphan:devkit:")),
        "expected resolve_manual_toml_orphan call: {:?}",
        orphan_prompt.calls
    );
    assert!(
        std::fs::symlink_metadata(env.codex_home().join("skills/devkit")).is_err(),
        "devkit must be unwired from codex"
    );
    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for t in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert!(
            state2.record(t, "devkit").is_none(),
            "devkit state record must be removed on {t}"
        );
    }

    // Subsequent sync must not re-adopt devkit.
    let r2b = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r2b.has_errors(), "{r2b:?}");
    assert!(
        !ConfigDoc::load(&env.paths.config_path)
            .unwrap()
            .parsed()
            .plugins
            .contains_key("devkit")
    );

    // 2. Simulate `tack rm superpowers --keep-on kimi`: remove from tack.toml, unwire non-kimi,
    //    and mark (kimi, superpowers) RetainedUnmanaged.
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.remove_plugin("superpowers").unwrap();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let mut state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let mut sp_prompt = ScriptedPromptIo {
        orphan_resolution: Some(OrphanResolution::UnwireManaged),
        ..Default::default()
    };
    // First mark kimi as RetainedUnmanaged (as `tack rm --keep-on kimi` does) and unwire others via sync or directly:
    let kimi_rec = state.record("kimi", "superpowers").unwrap().clone();
    state
        .checkpoint_record(
            &env.paths.state_path,
            "kimi",
            "superpowers",
            Some(PluginRecord {
                disposition: Disposition::RetainedUnmanaged,
                owned_by_tack: false,
                mode: SyncMode::Unmanaged,
                native_ids: kimi_rec.native_ids,
                source_digest: None,
                installed_digest: None,
            }),
        )
        .unwrap();

    let r3 = reconcile_sync(&ctx, &SyncOptions::default(), &mut sp_prompt).unwrap();
    assert!(!r3.has_errors(), "{r3:?}");

    // Next sync must NOT re-adopt superpowers from kimi, while kimi keeps superpowers in installed.json!
    let r4 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r4.has_errors(), "{r4:?}");
    assert!(
        !ConfigDoc::load(&env.paths.config_path)
            .unwrap()
            .parsed()
            .plugins
            .contains_key("superpowers"),
        "RetainedUnmanaged (kimi, superpowers) must never be re-adopted"
    );
    let kimi_installed = env.read_json(env.kimi_home().join("plugins/installed.json"));
    assert!(
        kimi_installed["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == "superpowers"),
        "kimi must retain superpowers untouched"
    );

    // 3. Re-add superpowers to tack.toml, sync, then remove `.codex-plugin/plugin.json` -> SuspendedUnsupported -> restore -> ManagedActive.
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.upsert_plugin(
        "superpowers",
        &PluginSpec::Source {
            path: Some("~/projects/superpowers".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        },
    )
    .unwrap();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let r5 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r5.has_errors(), "{r5:?}");
    assert!(env.codex_home().join("skills/superpowers").is_symlink());

    // Remove .codex-plugin/plugin.json (like switching to a branch without Codex manifest).
    std::fs::remove_dir_all(superpowers_root.join(".codex-plugin")).unwrap();
    let r6 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r6.has_errors(), "{r6:?}");
    let state6 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state6.record("codex", "superpowers").map(|r| r.disposition),
        Some(Disposition::SuspendedUnsupported)
    );
    assert!(
        std::fs::symlink_metadata(env.codex_home().join("skills/superpowers")).is_err(),
        "SuspendedUnsupported must unwire <CODEX_HOME>/skills/superpowers"
    );
    assert_eq!(
        state6.record("agy", "superpowers").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );

    // Restore .codex-plugin/plugin.json -> automatically re-wires back to ManagedActive!
    env.write_file(
        superpowers_root.join(".codex-plugin/plugin.json"),
        r#"{"name": "superpowers", "version": "1.0.0", "hooks": {}}"#,
    );
    let r7 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r7.has_errors(), "{r7:?}");
    let state7 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state7.record("codex", "superpowers").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );
    assert!(env.codex_home().join("skills/superpowers").is_symlink());
}

#[test]
fn test_catalog_to_source_migration_unwires_prior_catalog_selectors_and_corrupt_target_does_not_halt_healthy_targets()
 {
    test_sync_continues_healthy_targets_when_one_target_config_is_corrupt();
}

#[test]
fn test_sync_continues_healthy_targets_when_one_target_config_is_corrupt() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/issue-cli", "issue-cli", None, true);

    write_base_config(
        &env,
        r#"
[plugins.linear]
kind = "catalog"
enabled = true

[plugins.linear.catalog]
claude = "linear@claude-plugins-official"
codex = "linear@openai-curated"
agy = "linear@antigravity-plugins-partners"
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Initial catalog sync.
    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    let state1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state1.record("claude", "linear").unwrap().mode,
        SyncMode::Catalog
    );
    assert_eq!(
        state1.record("codex", "linear").unwrap().mode,
        SyncMode::Catalog
    );
    assert_eq!(
        state1.record("agy", "linear").unwrap().mode,
        SyncMode::Catalog
    );

    // 2. Migrate [plugins.linear] from `catalog` to `source` (`~/projects/issue-cli`).
    runner.clear();
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.upsert_plugin(
        "linear",
        &PluginSpec::Source {
            path: Some("~/projects/issue-cli".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        },
    )
    .unwrap();
    let mut backups = env.backup_session();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let r2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r2.has_errors(), "{r2:?}");

    // Verify Claude ran `--keep-data` uninstall for the old catalog selector before wiring issue-cli.
    let calls = runner.calls();
    assert!(
        calls.iter().any(|c| {
            c.spec.program == "claude"
                && c.spec.args
                    == vec![
                        "plugin",
                        "uninstall",
                        "--scope",
                        "user",
                        "--keep-data",
                        "linear@claude-plugins-official",
                    ]
        }),
        "expected claude --keep-data uninstall of linear@claude-plugins-official in {calls:?}"
    );
    assert!(
        !env.agy_home().join("config/plugins/linear").exists(),
        "prior agy catalog snapshot must be unwired"
    );

    // Next sync must have zero Phase 3 collision!
    let r3 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r3.has_errors(), "{r3:?}");
    assert_eq!(
        ConfigDoc::load(&env.paths.config_path)
            .unwrap()
            .parsed()
            .plugins
            .len(),
        1
    );

    // 3. Corrupt `~/.kimi-code/plugins/installed.json`, add a new plugin `devkit`, and sync:
    //    `kimi` must record a per-target error while `agy` and `codex` still converge and checkpoint!
    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    env.write_file(
        env.kimi_home().join("plugins/installed.json"),
        "{corrupt json",
    );
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.upsert_plugin(
        "devkit",
        &PluginSpec::Source {
            path: Some("~/projects/devkit".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        },
    )
    .unwrap();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let r4 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(r4.has_errors());
    assert!(
        r4.target_errors.contains_key("kimi"),
        "kimi error must be recorded in target_errors: {:?}",
        r4.target_errors
    );
    let state4 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state4.record("agy", "devkit").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );
    assert_eq!(
        state4.record("codex", "devkit").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );
    assert!(env.codex_home().join("skills/devkit").is_symlink());
}

#[test]
fn test_bootstrap_init_keeps_secondary_allowlist_marks_extras_retained_unmanaged_and_supports_dry_run()
 {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    let superpowers_root = create_portable_git_plugin(
        &env,
        "projects/superpowers",
        "superpowers",
        Some("https://github.com/obra/superpowers.git"),
        true,
    );
    let ops_root = create_portable_git_plugin(
        &env,
        "projects/acme-ops",
        "acme-ops",
        Some("https://github.com/acme-corp/acme-ops.git"),
        false,
    );

    // Pre-install `superpowers` on primary `claude`.
    install_claude_user_plugin(
        &env.claude_home(),
        "superpowers@superpowers-local",
        "superpowers-local",
        serde_json::json!({"source": "directory", "path": superpowers_root}),
        Some(&superpowers_root),
        true,
    );
    // Pre-install `superpowers` AND `acme-ops` AND `deck-hooks-agents-codex@custom-local` on secondary `codex-second`.
    env.write_file(
        env.codex_second_home().join("config.toml"),
        r#"[marketplaces.custom-local]
source_type = "local"
source = "/tmp/nowhere"

[marketplaces.acme]
source_type = "git"
source = "https://github.com/acme-corp/marketplace.git"

[plugins."superpowers@acme"]
enabled = true

[plugins."acme-ops@acme"]
enabled = true

[plugins."deck-hooks-agents-codex@custom-local"]
enabled = true
"#,
    );
    // Also pre-install an extra plugin on `claude-work`.
    install_claude_user_plugin(
        &env.claude_work_home(),
        "acme-ops@acme",
        "acme",
        serde_json::json!({"source": "directory", "path": ops_root}),
        Some(&ops_root),
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let secondary_template = r#"version = 1
local_search_roots = ["~/projects"]

[ignore]
plugins = []

[ignore.targets]

[targets.agy]
kind = "agy"
home = "~/.gemini"
role = "primary"

[targets.claude]
kind = "claude"
home = "~/.claude"
role = "primary"

[targets.claude-work]
kind = "claude"
home = "~/.claude-work"
role = "secondary"
allow_plugins = ["superpowers"]

[targets.codex]
kind = "codex"
home = "~/.codex"
role = "primary"

[targets.codex-second]
kind = "codex"
home = "~/.codex-second"
role = "secondary"
allow_plugins = ["superpowers"]

[targets.kimi]
kind = "kimi"
home = "~/.kimi-code"
role = "primary"

[targets.qwen]
kind = "qwen"
home = "~/.qwen"
role = "primary"
"#;

    // 1. Dry-run bootstrap performs zero writes and returns proposed TOML.
    let dry_report = bootstrap_init_with_template(
        &ctx,
        &SyncOptions {
            dry_run: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
        secondary_template,
    )
    .unwrap();
    assert!(!dry_report.config_saved);
    assert!(dry_report.proposed_toml.is_some());
    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());
    assert!(!env.paths.backups_dir.exists());

    // 2. Declining confirm_bootstrap writes nothing.
    let mut decline_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(false),
        ..Default::default()
    };
    let declined = bootstrap_init_with_template(
        &ctx,
        &SyncOptions::default(),
        &mut decline_prompt,
        secondary_template,
    )
    .unwrap();
    assert!(!declined.config_saved);
    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());

    // 3. Accepting confirm_bootstrap writes tack.toml & baseline state.json.
    let mut accept_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(true),
        ..Default::default()
    };
    let accepted = bootstrap_init_with_template(
        &ctx,
        &SyncOptions::default(),
        &mut accept_prompt,
        secondary_template,
    )
    .unwrap();
    assert!(accepted.config_saved);
    assert!(env.paths.config_path.exists());
    assert!(env.paths.state_path.exists());

    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert_eq!(
        cfg.parsed().targets["claude-work"].allow_plugins,
        vec!["superpowers"]
    );
    assert_eq!(
        cfg.parsed().targets["codex-second"].allow_plugins,
        vec!["superpowers"]
    );
    assert!(cfg.parsed().plugins.contains_key("superpowers"));
    assert!(
        !cfg.parsed().plugins.contains_key("acme-ops"),
        "secondary installs must NOT be adopted into tack.toml"
    );

    let state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let codex_second_recs = state.target_records("codex-second").unwrap();
    assert_eq!(
        codex_second_recs["acme-ops"].disposition,
        Disposition::RetainedUnmanaged
    );
    assert!(!codex_second_recs["acme-ops"].owned_by_tack);
    assert_eq!(
        codex_second_recs["deck-hooks-agents-codex"].disposition,
        Disposition::RetainedUnmanaged
    );
    let claude_work_recs = state.target_records("claude-work").unwrap();
    assert_eq!(
        claude_work_recs["acme-ops"].disposition,
        Disposition::RetainedUnmanaged
    );
    assert!(
        !codex_second_recs.contains_key("superpowers"),
        "allowlisted `superpowers` must not be marked RetainedUnmanaged"
    );
}

#[test]
fn test_unreadable_plugin_root_records_error_without_unwiring_targets() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    let sp_root =
        create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    write_base_config(
        &env,
        r#"
[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    assert!(env.codex_home().join("skills/superpowers").is_symlink());

    // Simulate unmounted/deleted source checkout directory.
    std::fs::remove_dir_all(&sp_root).unwrap();

    let r2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(r2.has_errors());
    assert!(
        r2.plugin_errors.contains_key("superpowers"),
        "missing plugin_root must record a per-plugin error: {:?}",
        r2.plugin_errors
    );
    // Targets must NOT be unwired or transitioned to SuspendedUnsupported!
    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for t in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            state2.record(t, "superpowers").map(|r| r.disposition),
            Some(Disposition::ManagedActive),
            "target {t} must remain ManagedActive when plugin_root is unreadable"
        );
    }
    assert!(
        std::fs::symlink_metadata(env.codex_home().join("skills/superpowers")).is_ok(),
        "codex skill link must NOT be deleted when plugin_root is unreadable"
    );
}

#[test]
fn test_target_filter_restricts_phase5_and_blocks_cross_target_deletions() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    write_base_config(
        &env,
        r#"
[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Sync ONLY `codex` using `filter_targets`.
    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            filter_targets: vec!["codex".to_string()],
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    let state1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state1.record("codex", "superpowers").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );
    for untouched in ["agy", "claude", "kimi", "qwen"] {
        assert!(
            state1.record(untouched, "superpowers").is_none(),
            "non-filtered target {untouched} must remain untouched"
        );
    }

    // 2. Sync all targets so claude + codex are both ManagedActive.
    let r2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r2.has_errors(), "{r2:?}");

    // 3. Remove codex skill symlink and try conflict returning RemoveEverywhere while `--target codex` is active:
    //    must refuse cross-target deletion!
    std::fs::remove_file(env.codex_home().join("skills/superpowers")).unwrap();
    let mut remove_prompt = ScriptedPromptIo {
        conflict_resolution: Some(ConflictResolution::RemoveEverywhere),
        ..Default::default()
    };
    let r3 = reconcile_sync(
        &ctx,
        &SyncOptions {
            filter_targets: vec!["codex".to_string()],
            ..Default::default()
        },
        &mut remove_prompt,
    )
    .unwrap();
    assert!(
        !r3.warnings.is_empty(),
        "expected warning when RemoveEverywhere is blocked by --target filter"
    );
    let cfg3 = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(
        cfg3.parsed().plugins.contains_key("superpowers"),
        "tack.toml must not delete superpowers under --target filter"
    );
    let state3 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state3
            .record("claude", "superpowers")
            .map(|r| r.disposition),
        Some(Disposition::ManagedActive),
        "claude must never be deleted when --target codex is set"
    );
}

#[test]
fn test_collect_status_reports_matrix_excluded_error_and_pending_op_recovery() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    create_portable_git_plugin(&env, "projects/hookplugin", "hookplugin", None, false);
    write_base_config(
        &env,
        r#"
[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true

[plugins.hookplugin]
kind = "source"
path = "~/projects/hookplugin"
enabled = true
exclude_targets = ["qwen"]
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");

    // Inject an interrupted PendingOp and corrupt `kimi` installed.json.
    let mut state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    state
        .begin_op(
            &env.paths.state_path,
            PendingOp {
                target_id: "codex".to_string(),
                plugin_key: "superpowers".to_string(),
                action: "wire_source".to_string(),
                started_at: "2026-12-10T00:00:00Z".to_string(),
            },
        )
        .unwrap();
    env.write_file(env.kimi_home().join("plugins/installed.json"), "{bad");

    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    let matrix = collect_status(&ctx, cfg.parsed(), &state, &[], &[]).unwrap();

    // Must serialize cleanly for `tack status --json`.
    let json = serde_json::to_value(&matrix).expect("StatusMatrix must serialize");
    assert!(json["rows"].as_array().unwrap().len() == 2);
    assert!(
        matrix
            .warnings
            .iter()
            .any(|w| w.contains("pending") || w.contains("incomplete")),
        "expected PendingOp warning in {:?}",
        matrix.warnings
    );

    let hook_row = matrix
        .rows
        .iter()
        .find(|r| r.tack_id == "hookplugin")
        .unwrap();
    assert_eq!(hook_row.cells["qwen"], CellStatus::Excluded);
    assert_eq!(hook_row.cells["codex"], CellStatus::HookApprovalNeeded);
    assert!(matches!(hook_row.cells["kimi"], CellStatus::Error(_)));

    let sp_row = matrix
        .rows
        .iter()
        .find(|r| r.tack_id == "superpowers")
        .unwrap();
    assert!(matches!(sp_row.cells["codex"], CellStatus::Live(_)));
    assert!(matches!(sp_row.cells["claude-work"], CellStatus::Live(_)));

    // Fix kimi and run reconcile_sync -> PendingOp on converged `(codex, superpowers)` must be recovered & cleared!
    std::fs::remove_file(env.kimi_home().join("plugins/installed.json")).unwrap();
    let r2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert!(
        state2.pending_ops().is_empty(),
        "recovered PendingOp must be cleared after sync: {:?}",
        state2.pending_ops()
    );
    // Also sanity check TargetStatus alignment
    let _ = TargetStatus::StagedCurrent;
}

#[test]
fn test_single_target_conflict_resolutions_and_non_interactive_safety() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();

    // 1. Delete codex skill symlink -> non-interactive warns and does NOT mass-delete other targets or restore without flag.
    std::fs::remove_file(env.codex_home().join("skills/devkit")).unwrap();
    let r_ni = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r_ni.warnings.is_empty());
    assert!(std::fs::symlink_metadata(env.codex_home().join("skills/devkit")).is_err());
    let state_ni = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state_ni.record("claude", "devkit").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );

    // 2. `--restore-missing` restores codex without prompting!
    let r_restore = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            restore_missing: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r_restore.has_errors(), "{r_restore:?}");
    assert!(env.codex_home().join("skills/devkit").is_symlink());

    // 3. Disable natively in claude -> interactive `DisableEverywhere` updates tack.toml & disables all targets.
    let settings_path = env.claude_home().join("settings.json");
    let mut settings = read_or_empty_json_map(&settings_path);
    settings["enabledPlugins"]["devkit@devkit-local"] = Value::Bool(false);
    std::fs::write(
        &settings_path,
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let mut disable_prompt = ScriptedPromptIo {
        conflict_resolution: Some(ConflictResolution::DisableEverywhere),
        ..Default::default()
    };
    let r_dis = reconcile_sync(&ctx, &SyncOptions::default(), &mut disable_prompt).unwrap();
    assert!(!r_dis.has_errors(), "{r_dis:?}");
    assert!(
        disable_prompt
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "conflict:devkit:claude:true")
    );
    let cfg_dis = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(!cfg_dis.parsed().plugins["devkit"].is_enabled());
    let state_dis = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for t in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            state_dis.record(t, "devkit").map(|r| r.disposition),
            Some(Disposition::ManagedDisabled),
            "devkit must be ManagedDisabled on {t}"
        );
    }

    // 4. Re-enable in tack.toml -> Codex Case A re-wires cleanly via wire_source (not set_enabled)!
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.set_plugin_enabled("devkit", true).unwrap();
    let mut backups = env.backup_session();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let r_reenable = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r_reenable.has_errors(), "{r_reenable:?}");
    assert!(env.codex_home().join("skills/devkit").is_symlink());

    // 5. Delete codex link -> interactive `ExcludeTarget` adds `codex` to `exclude_targets` and unwires codex.
    std::fs::remove_file(env.codex_home().join("skills/devkit")).unwrap();
    let mut exclude_prompt = ScriptedPromptIo {
        conflict_resolution: Some(ConflictResolution::ExcludeTarget),
        ..Default::default()
    };
    let r_excl = reconcile_sync(&ctx, &SyncOptions::default(), &mut exclude_prompt).unwrap();
    assert!(!r_excl.has_errors(), "{r_excl:?}");
    let cfg_excl = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert_eq!(
        cfg_excl.parsed().plugins["devkit"].exclude_targets(),
        &["codex".to_string()]
    );
    let state_excl = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert!(state_excl.record("codex", "devkit").is_none());
    assert_eq!(
        state_excl.record("claude", "devkit").map(|r| r.disposition),
        Some(Disposition::ManagedActive)
    );
}

#[test]
fn test_harness_managed_path_never_adopted_in_phase3_and_ambiguous_checkout_handling() {
    let env = TestEnv::new();
    init_all_default_targets(&env);
    write_base_config(&env, "");

    // Place a local directory inside `~/.claude/plugins/internal-only` and wire it as a Claude directory marketplace.
    let inside_claude = create_portable_git_plugin(
        &env,
        ".claude/plugins/internal-only",
        "internal-only",
        None,
        true,
    );
    install_claude_user_plugin(
        &env.claude_home(),
        "internal-only@internal-only-local",
        "internal-only-local",
        serde_json::json!({"source": "directory", "path": inside_claude}),
        Some(&inside_claude),
        true,
    );

    // Also install a plugin on `claude` from an uncloned remote URL where TWO local clones share the name `ambig`.
    let _ambig_a = create_portable_git_plugin(
        &env,
        "projects/ambig-a",
        "ambig",
        Some("https://github.com/org-a/ambig.git"),
        true,
    );
    let ambig_b = create_portable_git_plugin(
        &env,
        "projects/ambig-b",
        "ambig",
        Some("https://github.com/org-b/ambig.git"),
        true,
    );
    install_claude_user_plugin(
        &env.claude_home(),
        "ambig@mp",
        "mp",
        serde_json::json!({"source": "url", "url": "https://github.com/org-other/ambig.git"}),
        None,
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // In `--non-interactive`, ambiguous checkout fails cleanly with candidate list, while harness-managed is never adopted.
    let err = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut NonInteractivePromptIo,
    )
    .expect_err("ambiguous checkout must fail in --non-interactive");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("ambig-a") && err_msg.contains("ambig-b"),
        "expected candidate paths in error: {err_msg}"
    );

    // Interactive prompt picks `ambig_b`; `internal-only` stays RetainedUnmanaged and never enters tack.toml!
    let mut prompt = ScriptedPromptIo {
        ambiguous_choice: Some(Some(ambig_b)),
        ..Default::default()
    };
    let report = reconcile_sync(&ctx, &SyncOptions::default(), &mut prompt).unwrap();
    assert!(!report.has_errors(), "{report:?}");

    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(
        !cfg.parsed().plugins.contains_key("internal-only"),
        "plugin inside harness-managed dir must never be adopted"
    );
    assert_eq!(
        cfg.parsed().plugins["ambig"],
        PluginSpec::Source {
            path: Some("~/projects/ambig-b".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        }
    );
    let state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state
            .record("claude", "internal-only")
            .map(|r| r.disposition),
        Some(Disposition::RetainedUnmanaged)
    );
}

#[test]
fn test_official_catalog_outbound_adoption_interactive_and_non_interactive_and_kimi_catalog_does_not_block_source()
 {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    // Non-interactive official catalog adoption records ONLY the observed target selector
    // and warns about pending equivalents without guessing cross-vendor URLs.
    write_base_config(&env, "");
    install_claude_user_plugin(
        &env.claude_home(),
        "linear@claude-plugins-official",
        "claude-plugins-official",
        serde_json::json!({"source": "github", "repo": "anthropics/claude-plugins-official"}),
        None,
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let r_ni = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r_ni.has_errors(), "{r_ni:?}");
    assert!(
        r_ni.warnings.iter().any(|w| w.contains("pending")),
        "expected pending curated equivalents warning: {:?}",
        r_ni.warnings
    );
    let cfg_ni = ConfigDoc::load(&env.paths.config_path).unwrap();
    match &cfg_ni.parsed().plugins["linear"] {
        PluginSpec::Catalog { catalog, .. } => {
            assert_eq!(
                catalog.get(&TargetKind::Claude).map(String::as_str),
                Some("linear@claude-plugins-official")
            );
            assert!(
                !catalog.contains_key(&TargetKind::Codex),
                "non-interactive mode must not auto-populate unconfirmed cross-vendor selectors"
            );
        }
        other => panic!("expected Catalog spec, got {other:?}"),
    }

    // Interactive adoption of `slack@claude-plugins-official` confirms curated equivalents
    // and fans out to claude, codex, and agy.
    install_claude_user_plugin(
        &env.claude_home(),
        "slack@claude-plugins-official",
        "claude-plugins-official",
        serde_json::json!({"source": "github", "repo": "anthropics/claude-plugins-official"}),
        None,
        true,
    );
    let mut cat_prompt = ScriptedPromptIo::default();
    let r_tty = reconcile_sync(&ctx, &SyncOptions::default(), &mut cat_prompt).unwrap();
    assert!(!r_tty.has_errors(), "{r_tty:?}");
    assert!(
        cat_prompt
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("catalog:slack:")),
        "expected confirm_catalog_equivalents prompt: {:?}",
        cat_prompt.calls
    );
    let state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state.record("claude", "slack").unwrap().mode,
        SyncMode::Catalog
    );
    assert_eq!(
        state.record("codex", "slack").unwrap().mode,
        SyncMode::Catalog
    );
    assert!(
        state.record("agy", "slack").is_none(),
        "slack has no Antigravity partner catalog entry"
    );

    // Kimi catalog error for one plugin must NOT prevent a healthy Source plugin from wiring on Kimi.
    create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    write_base_config(
        &env,
        r#"
[plugins.linear]
kind = "catalog"
enabled = true

[plugins.linear.catalog]
kimi = "linear@official"

[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true
"#,
    );
    let r_mixed = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(r_mixed.has_errors());
    assert!(r_mixed.target_errors.contains_key("kimi"));
    let state_mixed =
        TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        state_mixed
            .record("kimi", "superpowers")
            .map(|r| r.disposition),
        Some(Disposition::ManagedActive),
        "Kimi catalog error on `linear` must not block `superpowers` on Kimi"
    );
}

#[test]
fn test_first_reconcile_sync_without_config_bootstraps_and_fans_out_and_home_repoint_rebootstraps()
{
    let env = TestEnv::new();
    init_all_default_targets(&env);

    let sp_root =
        create_portable_git_plugin(&env, "projects/superpowers", "superpowers", None, true);
    install_claude_user_plugin(
        &env.claude_home(),
        "superpowers@superpowers-local",
        "superpowers-local",
        serde_json::json!({"source": "directory", "path": sp_root}),
        Some(&sp_root),
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Dry-run reconcile_sync without tack.toml performs zero writes and returns proposed_toml + fan-out plan.
    let dry = reconcile_sync(
        &ctx,
        &SyncOptions {
            dry_run: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(dry.proposed_toml.is_some());
    assert!(!dry.config_saved);
    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());
    assert!(runner.calls().is_empty());
    assert!(
        dry.actions
            .iter()
            .any(|a| a.phase == 5 && a.target_id.as_deref() == Some("codex"))
    );

    // 2. Real first reconcile_sync without tack.toml bootstraps AND fans out to all targets.
    let mut boot_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(true),
        ..Default::default()
    };
    let r1 = reconcile_sync(&ctx, &SyncOptions::default(), &mut boot_prompt).unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    assert!(r1.config_saved);
    assert!(env.paths.config_path.exists());
    assert!(env.codex_home().join("skills/superpowers").is_symlink());
    assert!(env.qwen_home().join("extensions/superpowers").is_dir());

    // 3. Repointing `codex` home to `~/.codex-alt` triggers clean target baseline re-bootstrap
    //    without raising a false single-target removal conflict!
    let alt_codex = env.home.join(".codex-alt");
    std::fs::create_dir_all(&alt_codex).unwrap();
    let raw_cfg = std::fs::read_to_string(&env.paths.config_path).unwrap();
    let updated_cfg = raw_cfg.replace("home = \"~/.codex\"", "home = \"~/.codex-alt\"");
    std::fs::write(&env.paths.config_path, updated_cfg).unwrap();

    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    assert!(
        r2.actions
            .iter()
            .any(|a| a.kind == ActionKind::RebootstrapTargetBaseline
                && a.target_id.as_deref() == Some("codex")),
        "expected RebootstrapTargetBaseline action: {:?}",
        r2.actions
    );
    assert!(alt_codex.join("skills/superpowers").is_symlink());
}

#[test]
fn test_disable_everywhere_prompts_only_once_across_multiple_missing_or_disabled_targets() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");

    // Disable natively in BOTH `claude` AND `kimi` AND remove symlink in `codex` (3 primary targets affected).
    let settings_path = env.claude_home().join("settings.json");
    let mut settings = read_or_empty_json_map(&settings_path);
    settings["enabledPlugins"]["devkit@devkit-local"] = Value::Bool(false);
    std::fs::write(
        &settings_path,
        serde_json::to_string_pretty(&settings).unwrap(),
    )
    .unwrap();

    let kimi_path = env.kimi_home().join("plugins/installed.json");
    let mut kimi_json = read_or_empty_json_map(&kimi_path);
    for item in kimi_json["plugins"].as_array_mut().unwrap() {
        if item["id"] == "devkit" {
            item["enabled"] = Value::Bool(false);
        }
    }
    std::fs::write(
        &kimi_path,
        serde_json::to_string_pretty(&kimi_json).unwrap(),
    )
    .unwrap();

    std::fs::remove_file(env.codex_home().join("skills/devkit")).unwrap();

    let mut prompt = ScriptedPromptIo {
        conflict_resolution: Some(ConflictResolution::DisableEverywhere),
        ..Default::default()
    };
    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut prompt).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");

    let conflict_calls: Vec<String> = prompt
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("conflict:devkit:"))
        .cloned()
        .collect();
    assert_eq!(
        conflict_calls.len(),
        1,
        "DisableEverywhere must prompt exactly once even when 3 targets changed: {conflict_calls:?}"
    );

    let cfg2 = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(!cfg2.parsed().plugins["devkit"].is_enabled());
    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for primary in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            state2.record(primary, "devkit").map(|r| r.disposition),
            Some(Disposition::ManagedDisabled),
            "devkit must be ManagedDisabled on {primary}"
        );
    }
    assert!(std::fs::symlink_metadata(env.codex_home().join("skills/devkit")).is_err());
}

#[test]
fn test_declined_bootstrap_and_invalid_filter_leave_zero_files_or_git_clones() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    // Create an upstream git repo OUTSIDE local_search_roots so it requires a real git clone.
    let upstream_src =
        create_portable_git_plugin(&env, "upstream-remote/remotepkg", "remotepkg", None, true);
    let upstream_bare = env.tempdir.path().join("remotepkg-bare.git");
    let out = Command::new("git")
        .args([
            "clone",
            "--bare",
            upstream_src.to_str().unwrap(),
            upstream_bare.to_str().unwrap(),
        ])
        .output()
        .expect("create bare upstream");
    assert!(out.status.success());
    let file_url = format!("file://{}", upstream_bare.display());

    install_claude_user_plugin(
        &env.claude_home(),
        "remotepkg@third-party-mp",
        "third-party-mp",
        serde_json::json!({"source": "url", "url": file_url}),
        None,
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Invalid --target filter on uninitialized setup must fail BEFORE writing or cloning anything.
    let err_sync = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            filter_targets: vec!["nonexistent".to_string()],
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .expect_err("invalid --target on uninitialized setup must fail");
    assert!(err_sync.to_string().contains("nonexistent"));

    let err_init = bootstrap_init(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            filter_targets: vec!["nonexistent".to_string()],
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .expect_err("invalid --target in bootstrap_init must fail");
    assert!(err_init.to_string().contains("nonexistent"));

    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());
    assert!(!env.paths.backups_dir.exists());
    assert!(!env.paths.repos_dir.exists());
    assert!(!env.paths.worktrees_dir.exists());
    assert!(runner.calls().is_empty());

    // 2. Declining confirm_bootstrap (`false`) on both bootstrap_init and reconcile_sync
    //    must leave ZERO files/dirs created (no tack.toml, state.json, backups/, repos/, worktrees/).
    let mut decline_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(false),
        ..Default::default()
    };
    let declined_init = bootstrap_init(&ctx, &SyncOptions::default(), &mut decline_prompt).unwrap();
    assert!(!declined_init.config_saved);
    assert!(declined_init.proposed_toml.is_some());
    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());
    assert!(!env.paths.backups_dir.exists());
    assert!(!env.paths.repos_dir.exists());
    assert!(!env.paths.worktrees_dir.exists());
    assert!(runner.calls().is_empty());

    let declined_sync = reconcile_sync(&ctx, &SyncOptions::default(), &mut decline_prompt).unwrap();
    assert!(!declined_sync.config_saved);
    assert!(!env.paths.config_path.exists());
    assert!(!env.paths.state_path.exists());
    assert!(!env.paths.backups_dir.exists());
    assert!(!env.paths.repos_dir.exists());
    assert!(!env.paths.worktrees_dir.exists());
    assert!(runner.calls().is_empty());

    // 3. Accepting confirm_bootstrap (`true`) proceeds to clone, save tack.toml/state.json, and wire targets.
    let mut accept_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(true),
        ..Default::default()
    };
    let accepted = reconcile_sync(&ctx, &SyncOptions::default(), &mut accept_prompt).unwrap();
    assert!(!accepted.has_errors(), "{accepted:?}");
    assert!(accepted.config_saved);
    assert!(env.paths.config_path.exists());
    assert!(env.paths.state_path.exists());
    assert!(env.paths.repos_dir.exists());
    assert!(env.paths.worktrees_dir.exists());
    assert!(env.codex_home().join("skills/remotepkg").is_symlink());
}

struct CliTestHarness {
    env: TestEnv,
    bin_dir: PathBuf,
    path_env: String,
    kimi_running: bool,
}

impl CliTestHarness {
    fn new() -> Self {
        let env = TestEnv::new();
        init_all_default_targets(&env);
        let bin_dir = env.tempdir.path().join("fake-bin");
        std::fs::create_dir_all(&bin_dir).expect("create fake bin dir");
        Self::write_shims(&bin_dir);
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let path_env = format!("{}:{orig_path}", bin_dir.display());
        Self {
            env,
            bin_dir,
            path_env,
            kimi_running: false,
        }
    }

    fn write_shims(bin_dir: &Path) {
        let write_exec = |name: &str, script: &str| {
            let path = bin_dir.join(name);
            std::fs::write(&path, script).expect("write shim");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod shim");
        };

        write_exec(
            "claude",
            r#"#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path

home = Path(os.environ["CLAUDE_CONFIG_DIR"])
known_path = home / "plugins" / "known_marketplaces.json"
installed_path = home / "plugins" / "installed_plugins.json"
settings_path = home / "settings.json"

def load_json(p):
    if p.exists() and p.read_text().strip():
        return json.loads(p.read_text())
    return {}

def save_json(p, data, mode=None):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n")
    if mode is not None:
        os.chmod(p, mode)

args = sys.argv[1:]
if args[:4] == ["plugin", "marketplace", "add", "--scope"] and args[4] == "user" and len(args) == 6:
    src = Path(args[5])
    mp_json = json.loads((src / ".claude-plugin" / "marketplace.json").read_text())
    mp_name = mp_json["name"]
    known = load_json(known_path)
    known[mp_name] = {
        "source": {"source": "directory", "path": args[5]},
        "installLocation": args[5],
        "lastUpdated": "2026-12-10T00:00:00.000Z",
    }
    save_json(known_path, known)
    settings = load_json(settings_path)
    settings.setdefault("extraKnownMarketplaces", {})[mp_name] = {
        "source": {"source": "directory", "path": args[5]}
    }
    save_json(settings_path, settings, 0o600)
elif args[:4] == ["plugin", "marketplace", "remove", "--scope"] and args[4] == "user" and len(args) == 6:
    mp_name = args[5]
    known = load_json(known_path)
    known.pop(mp_name, None)
    if known_path.exists():
        save_json(known_path, known)
    if settings_path.exists():
        settings = load_json(settings_path)
        settings.get("extraKnownMarketplaces", {}).pop(mp_name, None)
        save_json(settings_path, settings, 0o600)
elif args[:3] == ["plugin", "install", "--scope"] and args[3] == "user" and len(args) == 5:
    sel = args[4]
    plugin_name, mp_name = sel.rsplit("@", 1)
    known = load_json(known_path)
    cache_dir = home / "plugins" / "cache" / mp_name / plugin_name / "1.0.0"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)
    mp_entry = known.get(mp_name, {})
    src_info = mp_entry.get("source", {})
    if src_info.get("source") == "directory" and "path" in src_info:
        mp_path = Path(src_info["path"])
        mp_json = json.loads((mp_path / ".claude-plugin" / "marketplace.json").read_text())
        rel = "./"
        for p in mp_json.get("plugins", []):
            if p.get("name") == plugin_name and isinstance(p.get("source"), str):
                rel = p["source"]
                break
        shutil.copytree(mp_path / rel, cache_dir, symlinks=True)
    else:
        cache_dir.mkdir(parents=True, exist_ok=True)
    installed = load_json(installed_path)
    installed.setdefault("version", 2)
    plugins = installed.setdefault("plugins", {})
    entries = [e for e in plugins.get(sel, []) if e.get("scope") != "user"]
    entries.append({"scope": "user", "installPath": str(cache_dir), "version": "1.0.0"})
    plugins[sel] = entries
    save_json(installed_path, installed)
elif args[:4] == ["plugin", "uninstall", "--scope", "user"] and args[4] == "--keep-data" and len(args) == 6:
    sel = args[5]
    installed = load_json(installed_path)
    installed.get("plugins", {}).pop(sel, None)
    if installed_path.exists():
        save_json(installed_path, installed)
else:
    sys.stderr.write(f"unexpected claude args: {args}\n")
    sys.exit(2)
"#,
        );

        write_exec(
            "codex",
            r#"#!/usr/bin/env python3
import os, re, shutil, sys, tomllib
from pathlib import Path

home = Path(os.environ["CODEX_HOME"])
cfg_path = home / "config.toml"
args = sys.argv[1:]
if len(args) == 3 and args[:2] == ["plugin", "add"]:
    sel = args[2]
    plugin_name, mp_name = sel.rsplit("@", 1)
    raw = cfg_path.read_text() if cfg_path.exists() else ""
    parsed = tomllib.loads(raw) if raw.strip() else {}
    mp_tbl = parsed.get("marketplaces", {}).get(mp_name, {})
    if mp_tbl.get("source_type") == "local" and "source" in mp_tbl:
        staged_plugin = Path(mp_tbl["source"]) / "plugin"
        cache_ver = home / "plugins" / "cache" / mp_name / plugin_name / "1.0.0"
        if cache_ver.exists():
            shutil.rmtree(cache_ver)
        shutil.copytree(staged_plugin, cache_ver, symlinks=False)
    header = f'[plugins."{sel}"]'
    if header in raw:
        raw = re.sub(
            re.escape(header) + r'[^\[]*',
            f'{header}\nenabled = true\n\n',
            raw,
            count=1,
        )
    else:
        if raw and not raw.endswith("\n"):
            raw += "\n"
        raw += f'\n{header}\nenabled = true\n'
    home.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(raw)
else:
    sys.stderr.write(f"unexpected codex args: {args}\n")
    sys.exit(2)
"#,
        );

        write_exec(
            "qwen",
            r#"#!/usr/bin/env python3
import hashlib, json, os, shutil, sys
from pathlib import Path

home = Path(os.environ["QWEN_HOME"])
ext_root = home / "extensions"
state_path = home / "extension-store" / "state.json"

def load_json(p):
    if p.exists() and p.read_text().strip():
        return json.loads(p.read_text())
    return {}

def save_json(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n")

def ext_id(src):
    return hashlib.sha256(src.encode()).hexdigest()

args = sys.argv[1:]
if len(args) == 6 and args[:4] == ["extensions", "install", "--scope", "user"] and args[5] == "--consent":
    src_raw = args[4]
    src_path = Path(src_raw)
    if src_path.is_dir():
        manifest = json.loads((src_path / "qwen-extension.json").read_text())
        name = manifest["name"]
        dst = ext_root / name
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src_path, dst, symlinks=True)
        save_json(dst / ".qwen-extension-install.json", {"source": src_raw, "type": "local"})
    else:
        name = src_raw.rsplit("@", 1)[0]
        dst = ext_root / name
        dst.mkdir(parents=True, exist_ok=True)
        save_json(dst / "qwen-extension.json", {"name": name, "version": "1.0.0"})
        save_json(dst / ".qwen-extension-install.json", {"source": src_raw, "type": "marketplace"})
    store = load_json(state_path)
    store.setdefault("extensions", {})[ext_id(src_raw)] = {
        "name": name,
        "defaultActivation": "enabled",
        "workspaceOverrides": {},
    }
    save_json(state_path, store)
elif len(args) == 3 and args[:2] == ["extensions", "update"]:
    if sys.stdin.read() != "y\n":
        sys.stderr.write("expected y\\n on stdin\n")
        sys.exit(3)
    name = args[2]
    dst = ext_root / name
    meta = json.loads((dst / ".qwen-extension-install.json").read_text())
    src_path = Path(meta["source"])
    install_bytes = (dst / ".qwen-extension-install.json").read_bytes()
    shutil.rmtree(dst)
    shutil.copytree(src_path, dst, symlinks=True)
    (dst / ".qwen-extension-install.json").write_bytes(install_bytes)
elif len(args) == 5 and args[0] == "extensions" and args[1] in ("enable", "disable") and args[2:4] == ["--scope", "user"]:
    act = "enabled" if args[1] == "enable" else "disabled"
    name = args[4]
    store = load_json(state_path)
    for v in store.get("extensions", {}).values():
        if isinstance(v, dict) and v.get("name") == name:
            v["defaultActivation"] = act
    save_json(state_path, store)
elif len(args) == 3 and args[:2] == ["extensions", "uninstall"]:
    name = args[2]
    dst = ext_root / name
    if dst.is_symlink() or dst.is_file():
        dst.unlink()
    elif dst.exists():
        shutil.rmtree(dst)
    if state_path.exists():
        store = load_json(state_path)
        exts = store.get("extensions", {})
        for k in [k for k, v in exts.items() if isinstance(v, dict) and v.get("name") == name]:
            exts.pop(k, None)
        save_json(state_path, store)
else:
    sys.stderr.write(f"unexpected qwen args: {args}\n")
    sys.exit(2)
"#,
        );

        write_exec(
            "agy",
            r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

home = Path(os.environ["HOME"])
args = sys.argv[1:]
if len(args) == 3 and args[:2] == ["plugin", "install"]:
    sel = args[2]
    name, mp = sel.split("@", 1) if "@" in sel else (sel, None)
    snap = home / ".gemini" / "config" / "plugins" / name
    snap.mkdir(parents=True, exist_ok=True)
    (snap / "plugin.json").write_text(json.dumps({"name": name, "marketplace": mp}, indent=2) + "\n")
else:
    sys.stderr.write(f"unexpected agy args: {args}\n")
    sys.exit(2)
"#,
        );

        write_exec(
            "evener",
            r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

xdg = Path(os.environ["XDG_CONFIG_HOME"])
plugins_dir = xdg / "evener" / "plugins"
installed_path = plugins_dir / "installed_plugins.json"

def load_json(p):
    if p.exists() and p.read_text().strip():
        return json.loads(p.read_text())
    return {}

def save_json(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n")

args = sys.argv[1:]
if len(args) == 4 and args[:3] == ["plugin", "install", "--yes"]:
    sel = args[3]
    plugin_name, mp_name = sel.rsplit("@", 1)
    cache_dir = plugins_dir / "cache" / mp_name / plugin_name / "1.0.0"
    cache_dir.mkdir(parents=True, exist_ok=True)
    installed = load_json(installed_path)
    installed["version"] = 2
    plugins = installed.setdefault("plugins", {})
    plugins[sel] = [{
        "installPath": str(cache_dir),
        "version": "1.0.0",
        "installedAt": "2026-12-10T00:00:00.000Z",
        "lastUpdated": "2026-12-10T00:00:00.000Z",
        "enabled": True,
    }]
    save_json(installed_path, installed)
else:
    sys.stderr.write(f"unexpected evener args: {args}\n")
    sys.exit(2)
"#,
        );

        write_exec(
            "pgrep",
            r#"#!/usr/bin/env python3
import os, sys
if os.environ.get("TACK_TEST_KIMI_RUNNING") == "1" and "kimi" in sys.argv[1:]:
    sys.exit(0)
sys.exit(1)
"#,
        );
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.run_with_env_and_stdin(args, &[], None)
    }

    fn run_with_stdin(&self, args: &[&str], stdin_bytes: Option<&[u8]>) -> std::process::Output {
        self.run_with_env_and_stdin(args, &[], stdin_bytes)
    }

    fn run_with_env(
        &self,
        args: &[&str],
        extra_env: &[(&str, Option<&str>)],
    ) -> std::process::Output {
        self.run_with_env_and_stdin(args, extra_env, None)
    }

    fn run_with_env_and_stdin(
        &self,
        args: &[&str],
        extra_env: &[(&str, Option<&str>)],
        stdin_bytes: Option<&[u8]>,
    ) -> std::process::Output {
        use std::io::Write;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tack"));
        cmd.args(args)
            .env("HOME", &self.env.home)
            .env("TACK_CONFIG", &self.env.paths.config_path)
            .env("TACK_STATE", &self.env.paths.state_path)
            .env("PATH", &self.path_env)
            .env(
                "TACK_TEST_KIMI_RUNNING",
                if self.kimi_running { "1" } else { "0" },
            );
        for (key, val) in extra_env {
            match val {
                Some(v) => {
                    cmd.env(key, v);
                }
                None => {
                    cmd.env_remove(key);
                }
            }
        }
        if stdin_bytes.is_some() {
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().expect("spawn tack binary");
            if let Some(bytes) = stdin_bytes
                && let Some(mut stdin) = child.stdin.take()
            {
                let _ = stdin.write_all(bytes);
            }
            child.wait_with_output().expect("wait tack binary")
        } else {
            cmd.stdin(std::process::Stdio::null());
            cmd.output().expect("spawn tack binary")
        }
    }
}

#[test]
fn test_cli_init_add_status_json_rm_keep_on_update_and_doctor_prune() {
    let mut h = CliTestHarness::new();

    // 1. `tack init --dry-run` exits 0 without creating `tack.toml`, `state.json`, `tack.lock`, or `backups/`.
    let init_dry = h.run(&["init", "--dry-run"]);
    assert!(
        init_dry.status.success(),
        "init --dry-run failed: {}",
        String::from_utf8_lossy(&init_dry.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_dry.stdout);
    assert!(init_stdout.contains("[targets.agy]"), "{init_stdout}");
    assert!(!h.env.paths.config_path.exists());
    assert!(!h.env.paths.state_path.exists());
    assert!(!h.env.paths.lock_path.exists());
    assert!(!h.env.paths.backups_dir.exists());
    assert!(!h.env.paths.empty_cwd.exists());

    // 2. `tack add` rejects a local path inside a harness-managed directory BEFORE mutating `tack.toml`.
    let inside_claude = create_portable_git_plugin(
        &h.env,
        ".claude/plugins/forbidden-local",
        "forbidden-local",
        None,
        true,
    );
    let bad_add = h.run(&["add", inside_claude.to_str().unwrap()]);
    assert!(
        !bad_add.status.success(),
        "add inside harness-managed dir must fail"
    );
    assert!(
        !h.env.paths.config_path.exists(),
        "rejected add must not create tack.toml"
    );

    // 3. `tack add ~/projects/superpowers` creates `tack.toml`, wires all 5 primary targets,
    //    and `tack status --json` reports `live` across targets.
    create_portable_git_plugin(&h.env, "projects/superpowers", "superpowers", None, true);
    let add_sp = h.run(&["add", "~/projects/superpowers"]);
    assert!(
        add_sp.status.success(),
        "tack add superpowers failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&add_sp.stdout),
        String::from_utf8_lossy(&add_sp.stderr)
    );
    assert!(h.env.paths.config_path.exists());
    assert!(h.env.codex_home().join("skills/superpowers").is_symlink());

    // Verify `tack status --json` and plain `tack status` without `tack.lock` creation.
    std::fs::remove_file(&h.env.paths.lock_path).unwrap();
    let status_json_out = h.run(&["status", "--json"]);
    assert!(
        status_json_out.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&status_json_out.stderr)
    );
    assert!(
        !h.env.paths.lock_path.exists(),
        "read-only `tack status` must not recreate tack.lock"
    );
    let status_json: Value =
        serde_json::from_slice(&status_json_out.stdout).expect("valid status JSON");
    let sp_row = status_json["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tack_id"] == "superpowers")
        .expect("superpowers row");
    for target in ["agy", "claude", "codex", "kimi", "qwen"] {
        assert_eq!(
            sp_row["cells"][target]["status"], "live",
            "expected live for {target}: {sp_row}"
        );
    }

    // 4. `tack add --catalog linear` wires catalog targets and renders matrix symbols in plain `tack status`.
    let add_cat = h.run(&[
        "add",
        "--catalog",
        "linear",
        "--claude",
        "linear@claude-plugins-official",
        "--codex",
        "linear@openai-curated",
        "--agy",
        "linear@antigravity-plugins-partners",
    ]);
    assert!(
        add_cat.status.success(),
        "add --catalog linear failed: {}",
        String::from_utf8_lossy(&add_cat.stderr)
    );
    // Append an opt-in secondary profile so `- excluded` rendering is also exercised in plain `tack status`.
    {
        let mut raw = std::fs::read_to_string(&h.env.paths.config_path).unwrap();
        raw.push_str(
            "\n[targets.claude-work]\nkind = \"claude\"\nhome = \"~/.claude-work\"\nrole = \"secondary\"\nallow_plugins = [\"superpowers\"]\n",
        );
        std::fs::write(&h.env.paths.config_path, raw).unwrap();
    }
    let status_plain = h.run(&["status"]);
    assert!(status_plain.status.success());
    let plain_str = String::from_utf8_lossy(&status_plain.stdout);
    assert!(plain_str.contains("✔ live"), "{plain_str}");
    assert!(
        plain_str.contains("✔ catalog (linear@claude-plugins-official)"),
        "{plain_str}"
    );
    assert!(plain_str.contains("· unsupported"), "{plain_str}");
    assert!(plain_str.contains("- excluded"), "{plain_str}");

    // 5. `tack rm superpowers --keep-on kimi` unwires other targets, keeps Kimi intact,
    //    and subsequent `tack sync --non-interactive` leaves Kimi untouched without re-adopting!
    let bad_rm = h.run(&["rm", "superpowers", "--keep-on", "nonexistent-target"]);
    assert!(!bad_rm.status.success());
    let rm_sp = h.run(&["rm", "superpowers", "--keep-on", "kimi"]);
    assert!(
        rm_sp.status.success(),
        "tack rm superpowers --keep-on kimi failed: {}",
        String::from_utf8_lossy(&rm_sp.stderr)
    );
    assert!(std::fs::symlink_metadata(h.env.codex_home().join("skills/superpowers")).is_err());
    assert!(std::fs::symlink_metadata(h.env.qwen_home().join("extensions/superpowers")).is_err());
    let kimi_after_rm = h
        .env
        .read_json(h.env.kimi_home().join("plugins/installed.json"));
    assert!(
        kimi_after_rm["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == "superpowers")
    );
    let cfg_after_rm = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert!(!cfg_after_rm.parsed().plugins.contains_key("superpowers"));

    let sync_after_rm = h.run(&["sync", "--non-interactive"]);
    assert!(
        sync_after_rm.status.success(),
        "sync after rm --keep-on failed: {}",
        String::from_utf8_lossy(&sync_after_rm.stderr)
    );
    let cfg_after_sync = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert!(
        !cfg_after_sync.parsed().plugins.contains_key("superpowers"),
        "sync must NOT re-adopt superpowers kept on kimi"
    );

    // 6. Git `file://` plugins: default branch fast-forward + pinned tag via `tack update`.
    let live_work = create_portable_git_plugin(&h.env, "upstream/gitlive", "gitlive", None, false);
    std::fs::remove_file(live_work.join(".claude-plugin/marketplace.json")).unwrap();
    run_git(&live_work, &["add", "-A"]);
    run_git(
        &live_work,
        &["commit", "-m", "force staged claude fallback"],
    );
    let live_bare = h.env.tempdir.path().join("gitlive-bare.git");
    run_git(
        h.env.tempdir.path(),
        &[
            "clone",
            "--bare",
            live_work.to_str().unwrap(),
            live_bare.to_str().unwrap(),
        ],
    );
    let live_url = format!("file://{}", live_bare.display());

    let pin_work =
        create_portable_git_plugin(&h.env, "upstream/gitpinned", "gitpinned", None, true);
    run_git(&pin_work, &["tag", "v1.0.0"]);
    let pin_bare = h.env.tempdir.path().join("gitpinned-bare.git");
    run_git(
        h.env.tempdir.path(),
        &[
            "clone",
            "--bare",
            pin_work.to_str().unwrap(),
            pin_bare.to_str().unwrap(),
        ],
    );
    let pin_url = format!("file://{}", pin_bare.display());

    let add_live = h.run(&["add", &live_url]);
    assert!(
        add_live.status.success(),
        "add gitlive failed: {}",
        String::from_utf8_lossy(&add_live.stderr)
    );
    let add_pin = h.run(&["add", &pin_url, "--ref", "v1.0.0"]);
    assert!(
        add_pin.status.success(),
        "add gitpinned failed: {}",
        String::from_utf8_lossy(&add_pin.stderr)
    );

    // Verify `tack status --json` shows `staged-current` on Claude and `hook-approval-needed` on Codex for gitlive.
    let status_git: Value = serde_json::from_slice(&h.run(&["status", "--json"]).stdout).unwrap();
    let live_row = status_git["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tack_id"] == "gitlive")
        .unwrap();
    assert_eq!(live_row["cells"]["claude"]["status"], "staged-current");
    assert_eq!(live_row["cells"]["codex"]["status"], "hook-approval-needed");
    assert_eq!(live_row["cells"]["qwen"]["status"], "live");

    // Push a new version bump commit to both upstream bare repos (v1.0.0 tag remains at old commit).
    h.env.write_file(
        live_work.join("qwen-extension.json"),
        r#"{"name": "gitlive", "version": "1.1.0"}"#,
    );
    h.env.write_file(
        live_work.join(".codex-plugin/plugin.json"),
        r#"{"name": "gitlive", "version": "1.1.0", "hooks": "./hooks/hooks.json"}"#,
    );
    h.env.write_file(
        live_work.join(".claude-plugin/plugin.json"),
        r#"{"name": "gitlive", "version": "1.1.0"}"#,
    );
    run_git(&live_work, &["add", "."]);
    run_git(&live_work, &["commit", "-m", "bump 1.1.0"]);
    run_git(
        &live_work,
        &["push", live_bare.to_str().unwrap(), "HEAD:main"],
    );

    h.env.write_file(
        pin_work.join("qwen-extension.json"),
        r#"{"name": "gitpinned", "version": "2.0.0"}"#,
    );
    run_git(&pin_work, &["add", "."]);
    run_git(&pin_work, &["commit", "-m", "bump 2.0.0"]);
    run_git(
        &pin_work,
        &["push", pin_bare.to_str().unwrap(), "HEAD:main"],
    );

    let update_out = h.run(&["update"]);
    assert!(
        update_out.status.success(),
        "tack update failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&update_out.stdout),
        String::from_utf8_lossy(&update_out.stderr)
    );
    let upd_stdout = String::from_utf8_lossy(&update_out.stdout);
    assert!(upd_stdout.contains("gitlive"), "{upd_stdout}");
    assert!(upd_stdout.contains("gitpinned"), "{upd_stdout}");
    let qwen_live_manifest = h.env.read_json(
        h.env
            .qwen_home()
            .join("extensions/gitlive/qwen-extension.json"),
    );
    assert_eq!(qwen_live_manifest["version"], "1.1.0");
    let claude_live_manifest = h.env.read_json(
        h.env
            .paths
            .claude_mp_dir
            .join("tack-gitlive/plugin/.claude-plugin/plugin.json"),
    );
    assert_eq!(claude_live_manifest["version"], "1.1.0");
    let qwen_pin_manifest = h.env.read_json(
        h.env
            .qwen_home()
            .join("extensions/gitpinned/qwen-extension.json"),
    );
    assert_eq!(qwen_pin_manifest["version"], "1.0.0");

    // 7. `tack doctor` (read-only) vs `tack doctor --prune` (Kimi running vs idle, backups > 20, unreferenced worktree).
    let orphan_kimi_managed = h.env.kimi_home().join("plugins/managed/orphaned-snap");
    std::fs::create_dir_all(&orphan_kimi_managed).unwrap();
    h.env
        .write_file(orphan_kimi_managed.join("marker.txt"), "stale");

    // Ensure > 20 backup dirs exist.
    for i in 1..=25 {
        let dir = h
            .env
            .paths
            .backups_dir
            .join(format!("20250101T0000{i:02}Z"));
        std::fs::create_dir_all(&dir).unwrap();
    }
    let stale_wt = h
        .env
        .paths
        .worktrees_dir
        .join("github.com/stale/repo/default");
    std::fs::create_dir_all(stale_wt.join(".git")).unwrap();

    // Read-only `doctor` must NOT prune anything and must NOT recreate `tack.lock`.
    std::fs::remove_file(&h.env.paths.lock_path).unwrap();
    let doc_ro = h.run(&["doctor"]);
    assert!(
        doc_ro.status.success(),
        "tack doctor failed: {}",
        String::from_utf8_lossy(&doc_ro.stderr)
    );
    assert!(!h.env.paths.lock_path.exists());
    assert!(orphan_kimi_managed.exists());
    assert!(stale_wt.exists());
    assert!(std::fs::read_dir(&h.env.paths.backups_dir).unwrap().count() >= 25);

    // While Kimi is running, `doctor --prune` must NOT delete Kimi's `managed/orphaned-snap`.
    h.kimi_running = true;
    let doc_prune_running = h.run(&["doctor", "--prune"]);
    assert!(doc_prune_running.status.success());
    assert!(
        orphan_kimi_managed.exists(),
        "doctor --prune must not delete Kimi managed/ while kimi process is running"
    );

    // When Kimi is closed, `doctor --prune` cleans `managed/`, prunes stale worktree, and trims backups to <= 20.
    h.kimi_running = false;
    let doc_prune = h.run(&["doctor", "--prune"]);
    assert!(
        doc_prune.status.success(),
        "doctor --prune failed: {}",
        String::from_utf8_lossy(&doc_prune.stderr)
    );
    assert!(!orphan_kimi_managed.exists());
    assert!(!stale_wt.exists());
    let backup_count = std::fs::read_dir(&h.env.paths.backups_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .count();
    assert!(
        backup_count <= 20,
        "expected <= 20 backup dirs after prune, got {backup_count}"
    );
    assert!(
        !h.env.paths.backups_dir.join("20250101T000001Z").exists(),
        "oldest backup should be pruned first"
    );

    // 8. Concurrent `TackLock` contention rejects mutating commands while read-only commands still succeed.
    let lock = tack::fs_atomic::TackLock::acquire_exclusive(&h.env.paths.lock_path).unwrap();
    for mutating in [
        &["sync", "--non-interactive"][..],
        &["rm", "gitpinned"][..],
        &["update"][..],
        &["doctor", "--prune"][..],
    ] {
        let out = h.run(mutating);
        assert!(
            !out.status.success(),
            "mutating command {:?} must reject concurrent lock",
            mutating
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("lock already held"),
            "expected lock error for {:?}, got: {stderr}",
            mutating
        );
    }
    for read_only in [
        &["status", "--json"][..],
        &["doctor"][..],
        &["sync", "--dry-run"][..],
    ] {
        let out = h.run(read_only);
        assert!(
            out.status.success(),
            "read-only command {:?} must succeed while lock is held: {}",
            read_only,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    drop(lock);
}

#[test]
fn test_cli_dry_run_init_prompts_add_options_status_filters_and_backup_retention() {
    let h = CliTestHarness::new();
    let _ = &h.bin_dir;

    // 1. `tack init` on empty stdin errors cleanly on EOF without creating files or hanging.
    let eof_init = h.run(&["init"]);
    assert!(!eof_init.status.success());
    assert!(!h.env.paths.config_path.exists());
    assert!(!h.env.paths.state_path.exists());

    // 2. `tack init` with "n\n" declines cleanly and leaves zero config/state/backups.
    let decline_init = h.run_with_stdin(&["init"], Some(b"n\n"));
    assert!(decline_init.status.success());
    assert!(!h.env.paths.config_path.exists());
    assert!(!h.env.paths.state_path.exists());
    assert!(!h.env.paths.backups_dir.exists());

    // 3. `tack init --non-interactive` bootstraps `tack.toml` and `state.json`.
    let init_ok = h.run(&["init", "--non-interactive"]);
    assert!(
        init_ok.status.success(),
        "init --non-interactive failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );
    assert!(h.env.paths.config_path.exists());
    assert!(h.env.paths.state_path.exists());

    // 4. `tack add` with `--as`, `--subpath`, `--disabled`, and `--no-sync` writes tack.toml without wiring targets.
    let mono = create_portable_git_plugin(
        &h.env,
        "projects/monorepo/packages/subpkg",
        "subpkg",
        None,
        true,
    );
    let _ = mono;
    let mono_root = h.env.home.join("projects/monorepo");
    let add_sub = h.run(&[
        "add",
        mono_root.to_str().unwrap(),
        "--subpath",
        "packages/subpkg",
        "--as",
        "custom-sub",
        "--disabled",
        "--no-sync",
    ]);
    assert!(
        add_sub.status.success(),
        "add --subpath --as --disabled --no-sync failed: {}",
        String::from_utf8_lossy(&add_sub.stderr)
    );
    let cfg = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert_eq!(
        cfg.parsed().plugins["custom-sub"],
        PluginSpec::Source {
            path: Some("~/projects/monorepo".to_string()),
            git: None,
            rev: None,
            subpath: Some("packages/subpkg".to_string()),
            enabled: false,
            exclude_targets: Vec::new(),
        }
    );
    assert!(
        std::fs::symlink_metadata(h.env.codex_home().join("skills/subpkg")).is_err(),
        "--no-sync must not wire targets"
    );

    // 5. `tack sync --dry-run` performs zero writes and leaves lock/backups untouched.
    std::fs::remove_file(&h.env.paths.lock_path).unwrap();
    let dry_sync = h.run(&["sync", "--dry-run"]);
    assert!(dry_sync.status.success());
    assert!(!h.env.paths.lock_path.exists());
    assert!(std::fs::symlink_metadata(h.env.codex_home().join("skills/subpkg")).is_err());

    // 6. `tack add --no-prefer-local` preserves git URL even when a local checkout with matching origin exists.
    let remote_bare = h.env.tempdir.path().join("prefer-test-bare.git");
    let remote_src =
        create_portable_git_plugin(&h.env, "upstream/prefer-test", "prefer-test", None, true);
    run_git(
        h.env.tempdir.path(),
        &[
            "clone",
            "--bare",
            remote_src.to_str().unwrap(),
            remote_bare.to_str().unwrap(),
        ],
    );
    let remote_url = format!("file://{}", remote_bare.display());
    create_portable_git_plugin(
        &h.env,
        "projects/prefer-test",
        "prefer-test",
        Some(&remote_url),
        true,
    );
    let add_npl = h.run(&["add", &remote_url, "--no-prefer-local"]);
    assert!(
        add_npl.status.success(),
        "add --no-prefer-local failed: {}",
        String::from_utf8_lossy(&add_npl.stderr)
    );
    let cfg_npl = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    match &cfg_npl.parsed().plugins["prefer-test"] {
        PluginSpec::Source { path, git, .. } => {
            assert!(path.is_none());
            assert_eq!(git.as_deref(), Some(remote_url.as_str()));
        }
        other => panic!("expected git source, got {other:?}"),
    }

    // 7. `tack status --plugin prefer-test --target codex --json` filters rows and cells.
    let filtered_out = h.run(&[
        "status",
        "--plugin",
        "prefer-test",
        "--target",
        "codex",
        "--json",
    ]);
    assert!(filtered_out.status.success());
    let filtered_json: Value = serde_json::from_slice(&filtered_out.stdout).unwrap();
    let rows = filtered_json["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["tack_id"], "prefer-test");
    assert_eq!(rows[0]["cells"].as_object().unwrap().len(), 1);
    assert_eq!(rows[0]["cells"]["codex"]["status"], "live");

    // 8. Mutating `tack sync --non-interactive` prunes excess backup directories beyond newest 20.
    for i in 1..=24 {
        std::fs::create_dir_all(
            h.env
                .paths
                .backups_dir
                .join(format!("20240101T0000{i:02}Z")),
        )
        .unwrap();
    }
    let sync_prune = h.run(&["sync", "--non-interactive"]);
    assert!(
        sync_prune.status.success(),
        "sync --non-interactive failed: {}",
        String::from_utf8_lossy(&sync_prune.stderr)
    );
    let remaining_backups = std::fs::read_dir(&h.env.paths.backups_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .count();
    assert!(
        remaining_backups <= 20,
        "mutating sync must prune backups to <= 20, got {remaining_backups}"
    );
    assert!(!h.env.paths.backups_dir.join("20240101T000001Z").exists());
}

#[test]
fn test_cli_rm_keep_on_and_doctor_prune_preserve_retained_git_worktree() {
    let h = CliTestHarness::new();
    let _ = &h.bin_dir;

    // Create a file:// git repo with a subpath plugin so subpath -> worktree root mapping is verified.
    let mono_sub = create_portable_git_plugin(
        &h.env,
        "upstream/keep-mono/packages/subpkg",
        "subpkg",
        None,
        true,
    );
    // Remove inner `.git` created by helper so the outer monorepo tracks `packages/subpkg/` as real files.
    std::fs::remove_dir_all(mono_sub.join(".git")).unwrap();
    let mono_repo = h.env.home.join("upstream/keep-mono");
    run_git(&mono_repo, &["init", "-b", "main"]);
    run_git(&mono_repo, &["config", "user.email", "test@example.com"]);
    run_git(&mono_repo, &["config", "user.name", "Tack Test"]);
    run_git(&mono_repo, &["add", "."]);
    run_git(&mono_repo, &["commit", "-m", "mono init"]);

    let bare = h.env.tempdir.path().join("keep-mono-bare.git");
    run_git(
        h.env.tempdir.path(),
        &[
            "clone",
            "--bare",
            mono_repo.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    let url = format!("file://{}", bare.display());

    let add_out = h.run(&["add", &url, "--subpath", "packages/subpkg"]);
    assert!(
        add_out.status.success(),
        "add subpath git failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    let git_store = tack::git_store::GitStore::new(
        h.env.paths.repos_dir.clone(),
        h.env.paths.worktrees_dir.clone(),
        true,
    );
    let wt_root = git_store
        .existing_worktree_path(&url, None)
        .unwrap()
        .expect("worktree cloned");
    assert!(
        wt_root
            .join("packages/subpkg/.kimi-plugin/plugin.json")
            .is_file()
    );
    let kimi_before = h
        .env
        .read_json(h.env.kimi_home().join("plugins/installed.json"));
    assert!(
        kimi_before["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == "subpkg"),
        "kimi must be wired before rm --keep-on"
    );

    // 1. `tack rm subpkg --keep-on kimi` must NOT delete the worktree referenced by Kimi's installed.json.
    let rm_out = h.run(&["rm", "subpkg", "--keep-on", "kimi"]);
    assert!(
        rm_out.status.success(),
        "rm --keep-on kimi failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    assert!(
        wt_root.is_dir(),
        "worktree {} must survive `tack rm --keep-on kimi`",
        wt_root.display()
    );
    let kimi_json = h
        .env
        .read_json(h.env.kimi_home().join("plugins/installed.json"));
    let kimi_root = kimi_json["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "subpkg")
        .and_then(|e| e["root"].as_str())
        .expect("kimi entry kept");
    assert!(
        Path::new(kimi_root).is_dir(),
        "kimi retained root {kimi_root} must remain valid"
    );

    // 2. Subsequent `tack doctor --prune` must STILL preserve the worktree while Kimi points to it.
    let doc_keep = h.run(&["doctor", "--prune"]);
    assert!(
        doc_keep.status.success(),
        "doctor --prune failed: {}",
        String::from_utf8_lossy(&doc_keep.stderr)
    );
    assert!(
        wt_root.is_dir(),
        "doctor --prune must NOT delete worktree still referenced by retained Kimi install"
    );

    // 3. Once Kimi no longer points to the worktree, `tack doctor --prune` prunes it cleanly.
    h.env.write_file(
        h.env.kimi_home().join("plugins/installed.json"),
        r#"{"version": 1, "plugins": []}"#,
    );
    let doc_prune = h.run(&["doctor", "--prune"]);
    assert!(
        doc_prune.status.success(),
        "doctor --prune after clearing kimi failed: {}",
        String::from_utf8_lossy(&doc_prune.stderr)
    );
    assert!(
        !wt_root.exists(),
        "doctor --prune should remove unreferenced worktree once Kimi no longer points to it"
    );
}

#[test]
fn test_cli_rm_keep_on_preserves_state_when_other_target_unwire_fails() {
    let h = CliTestHarness::new();
    let _ = &h.bin_dir;

    create_portable_git_plugin(&h.env, "projects/superpowers", "superpowers", None, true);
    let add_out = h.run(&["add", "~/projects/superpowers"]);
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // Corrupt Claude's installed_plugins.json so `claude` unwire fails mid-rm.
    let claude_installed = h.env.claude_home().join("plugins/installed_plugins.json");
    let orig_claude_installed = std::fs::read_to_string(&claude_installed).unwrap();
    h.env.write_file(&claude_installed, "{corrupt json");

    let rm_fail = h.run(&["rm", "superpowers", "--keep-on", "kimi"]);
    assert!(
        !rm_fail.status.success(),
        "rm must fail when claude unwire fails"
    );

    // Config must still have [plugins.superpowers], and Kimi's state.json record must remain ManagedActive + owned_by_tack=true!
    let cfg = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert!(
        cfg.parsed().plugins.contains_key("superpowers"),
        "failed rm must keep [plugins.superpowers] in tack.toml"
    );
    let state = TackState::load_or_new(&h.env.paths.state_path, &h.env.paths.config_path).unwrap();
    let kimi_rec = state
        .record("kimi", "superpowers")
        .expect("kimi record must still exist");
    assert_eq!(
        kimi_rec.disposition,
        Disposition::ManagedActive,
        "failed rm must NOT prematurely mark --keep-on target RetainedUnmanaged"
    );
    assert!(
        kimi_rec.owned_by_tack,
        "failed rm must preserve owned_by_tack = true on --keep-on target"
    );

    // After repairing Claude's file, retrying `tack rm superpowers --keep-on kimi` succeeds cleanly.
    h.env.write_file(&claude_installed, &orig_claude_installed);
    let rm_ok = h.run(&["rm", "superpowers", "--keep-on", "kimi"]);
    assert!(
        rm_ok.status.success(),
        "retried rm failed: {}",
        String::from_utf8_lossy(&rm_ok.stderr)
    );
    let state_after =
        TackState::load_or_new(&h.env.paths.state_path, &h.env.paths.config_path).unwrap();
    let kimi_after = state_after.record("kimi", "superpowers").unwrap();
    assert_eq!(kimi_after.disposition, Disposition::RetainedUnmanaged);
    assert!(!kimi_after.owned_by_tack);
}

#[test]
fn test_cli_doctor_continues_worktree_and_backup_checks_on_corrupt_kimi() {
    let h = CliTestHarness::new();
    let _ = &h.bin_dir;

    create_portable_git_plugin(&h.env, "projects/superpowers", "superpowers", None, true);
    let add_out = h.run(&["add", "~/projects/superpowers"]);
    assert!(add_out.status.success());

    // Save valid Kimi installed.json, then corrupt it, create an unreferenced worktree, and create >20 backup dirs.
    let kimi_installed_path = h.env.kimi_home().join("plugins/installed.json");
    let orig_kimi_installed = std::fs::read_to_string(&kimi_installed_path).unwrap();
    h.env.write_file(&kimi_installed_path, "{bad");
    let stale_wt = h
        .env
        .paths
        .worktrees_dir
        .join("github.com/corrupt-test/repo/default");
    std::fs::create_dir_all(stale_wt.join(".git")).unwrap();
    for i in 1..=25 {
        std::fs::create_dir_all(
            h.env
                .paths
                .backups_dir
                .join(format!("20240201T0000{i:02}Z")),
        )
        .unwrap();
    }

    // 1. Read-only `tack doctor`: exits non-zero reporting Kimi error AND still reports stale worktree + excess backups.
    let doc_ro = h.run(&["doctor"]);
    assert!(
        !doc_ro.status.success(),
        "doctor must exit non-zero on corrupt Kimi installed.json"
    );
    let ro_stdout = String::from_utf8_lossy(&doc_ro.stdout);
    let ro_stderr = String::from_utf8_lossy(&doc_ro.stderr);
    assert!(
        ro_stderr.contains("kimi"),
        "expected kimi error: {ro_stderr}"
    );
    assert!(
        ro_stdout.contains("unreferenced git worktree"),
        "doctor must still report worktrees: {ro_stdout}"
    );
    assert!(
        ro_stdout.contains("exceed retention limit 20"),
        "doctor must still report excess backups: {ro_stdout}"
    );
    assert!(stale_wt.exists());

    // 2. `tack doctor --prune` with corrupt Kimi: exits non-zero, skips destructive git worktree pruning
    //    (failing closed so a hidden retained reference cannot be deleted), AND still prunes excess backups.
    let doc_prune = h.run(&["doctor", "--prune"]);
    assert!(
        !doc_prune.status.success(),
        "doctor --prune must exit non-zero on corrupt Kimi installed.json"
    );
    let prune_stdout = String::from_utf8_lossy(&doc_prune.stdout);
    let prune_stderr = String::from_utf8_lossy(&doc_prune.stderr);
    assert!(
        prune_stderr.contains("kimi"),
        "expected kimi error in stderr: {prune_stderr}"
    );
    assert!(
        prune_stdout.contains("skipped pruning due to target inspection error"),
        "expected worktree prune skip notice: {prune_stdout}"
    );
    assert!(
        stale_wt.exists(),
        "doctor --prune must fail closed and NOT prune worktrees while a target failed inspection"
    );
    let remaining_backups = std::fs::read_dir(&h.env.paths.backups_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(
        remaining_backups, 20,
        "doctor --prune must still prune excess backups to 20, got {remaining_backups}"
    );

    // 3. Once Kimi installed.json is repaired, `tack doctor --prune` exits 0 and prunes the unreferenced worktree.
    h.env.write_file(&kimi_installed_path, &orig_kimi_installed);
    let doc_repaired = h.run(&["doctor", "--prune"]);
    assert!(
        doc_repaired.status.success(),
        "doctor --prune after repairing kimi failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_repaired.stdout),
        String::from_utf8_lossy(&doc_repaired.stderr)
    );
    assert!(
        !stale_wt.exists(),
        "doctor --prune must remove unreferenced worktree once all targets inspect cleanly"
    );
}

#[test]
fn test_claude_direct_marketplace_preserves_owned_by_tack_across_edits_and_unwires() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    // Create a DirectDirectory Claude plugin whose marketplace name does NOT start with `tack-`.
    let repo = env.home.join("projects/devkit");
    env.write_file(
        repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"devkit","version":"1.0.0"}"#,
    );
    env.write_file(
        repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"devkit","owner":{"name":"tack"},"plugins":[{"name":"devkit","source":"./"}]}"#,
    );
    env.write_file(repo.join("skills/devkit/SKILL.md"), "# v1\n");
    init_git_repo(&repo, None);

    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Initial sync registers `devkit` marketplace with `owned_by_tack: true`.
    let r1 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    let s1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        s1.marketplace("claude", "devkit").map(|m| m.owned_by_tack),
        Some(true)
    );

    // 2. Edit a file inside the repo (changing tree_digest) and re-sync.
    env.write_file(repo.join("skills/devkit/SKILL.md"), "# v2 edited\n");
    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    let s2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert_eq!(
        s2.marketplace("claude", "devkit").map(|m| m.owned_by_tack),
        Some(true),
        "owned_by_tack must remain true after editing a DirectDirectory plugin"
    );

    // 3. Remove `devkit` from tack.toml and re-sync -> unwires and removes `devkit` marketplace cleanly.
    write_base_config(&env, "");
    let mut unwire_prompt = ScriptedPromptIo {
        orphan_resolution: Some(OrphanResolution::UnwireManaged),
        ..Default::default()
    };
    let r3 = reconcile_sync(&ctx, &SyncOptions::default(), &mut unwire_prompt).unwrap();
    assert!(!r3.has_errors(), "{r3:?}");
    let known = read_or_empty_json_map(&env.claude_home().join("plugins/known_marketplaces.json"));
    assert!(
        !known.contains_key("devkit"),
        "expected tack-owned DirectDirectory marketplace `devkit` to be removed on unwire: {known:?}"
    );
}

#[test]
fn test_staged_claude_and_codex_rebootstrap_converges_installed_digest_and_marketplace_source() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    // Plugin without marketplace.json -> ClaudeStagedLocal, and Case B Codex (hooks: "./hooks/hooks.json") +
    // a Case B Codex plugin without hooks (`.mcp.json`) so both StagedCurrent and HookApprovalNeeded are exercised.
    let nohook_repo = env.home.join("projects/staged-nohook");
    env.write_file(
        nohook_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"staged-nohook","version":"1.0.0"}"#,
    );
    env.write_file(
        nohook_repo.join(".codex-plugin/plugin.json"),
        r#"{"name":"staged-nohook","version":"1.0.0","skills":"./skills/"}"#,
    );
    env.write_file(
        nohook_repo.join(".mcp.json"),
        r#"{"mcpServers":{"demo":{"command":"echo"}}}"#,
    );
    env.write_file(nohook_repo.join("skills/a/SKILL.md"), "# Skill A\n");
    init_git_repo(&nohook_repo, None);

    let hook_repo = env.home.join("projects/staged-hook");
    env.write_file(
        hook_repo.join(".codex-plugin/plugin.json"),
        r#"{"name":"staged-hook","version":"1.0.0","hooks":"./hooks/hooks.json"}"#,
    );
    env.write_file(
        hook_repo.join("hooks/hooks.json"),
        r#"{"hooks":{"UserPromptSubmit":[{"matcher":"","hooks":[{"type":"command","command":"echo hi"}]}]}}"#,
    );
    init_git_repo(&hook_repo, None);

    write_base_config(
        &env,
        r#"
[plugins.staged-nohook]
kind = "source"
path = "~/projects/staged-nohook"
enabled = true

[plugins.staged-hook]
kind = "source"
path = "~/projects/staged-hook"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Initial sync -> both staged plugins wired cleanly.
    let r1 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r1.has_errors(), "{r1:?}");
    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    let s1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let m1 = collect_status(&ctx, cfg.parsed(), &s1, &[], &[]).unwrap();
    let nohook_row1 = m1
        .rows
        .iter()
        .find(|r| r.tack_id == "staged-nohook")
        .unwrap();
    let hook_row1 = m1.rows.iter().find(|r| r.tack_id == "staged-hook").unwrap();
    assert_eq!(nohook_row1.cells["claude"], CellStatus::StagedCurrent);
    assert_eq!(nohook_row1.cells["codex"], CellStatus::StagedCurrent);
    assert_eq!(hook_row1.cells["codex"], CellStatus::HookApprovalNeeded);

    // 2. Simulate state loss / target rebootstrap by deleting state.json.
    std::fs::remove_file(&env.paths.state_path).unwrap();

    // 3. Re-sync converges installed_digest and marketplace sources cleanly.
    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    let s2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();

    let claude_rec = s2.record("claude", "staged-nohook").unwrap();
    assert!(claude_rec.installed_digest.is_some());
    assert_eq!(
        s2.marketplace("claude", "tack-staged-nohook")
            .map(|m| m.source.clone()),
        Some(
            env.paths
                .claude_mp_dir
                .join("tack-staged-nohook")
                .to_string_lossy()
                .into_owned()
        )
    );

    let codex_nohook_rec = s2.record("codex", "staged-nohook").unwrap();
    assert!(codex_nohook_rec.installed_digest.is_some());
    assert_eq!(
        s2.marketplace("codex", "tack-staged-nohook")
            .map(|m| m.source.clone()),
        Some(
            env.paths
                .codex_mp_dir
                .join("tack-staged-nohook")
                .to_string_lossy()
                .into_owned()
        )
    );

    let codex_hook_rec = s2.record("codex", "staged-hook").unwrap();
    assert!(codex_hook_rec.installed_digest.is_some());
    assert_eq!(
        s2.marketplace("codex", "tack-staged-hook")
            .map(|m| m.source.clone()),
        Some(
            env.paths
                .codex_mp_dir
                .join("tack-staged-hook")
                .to_string_lossy()
                .into_owned()
        )
    );

    // 4. Subsequent collect_status stays StagedCurrent / HookApprovalNeeded (never CacheStale or SnapshotDrift!).
    let m2 = collect_status(&ctx, cfg.parsed(), &s2, &[], &[]).unwrap();
    let nohook_row2 = m2
        .rows
        .iter()
        .find(|r| r.tack_id == "staged-nohook")
        .unwrap();
    let hook_row2 = m2.rows.iter().find(|r| r.tack_id == "staged-hook").unwrap();
    assert_eq!(nohook_row2.cells["claude"], CellStatus::StagedCurrent);
    assert_eq!(nohook_row2.cells["codex"], CellStatus::StagedCurrent);
    assert_eq!(hook_row2.cells["codex"], CellStatus::HookApprovalNeeded);

    // 5. Third reconcile_sync is an idempotent no-op.
    let r3 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r3.has_errors(), "{r3:?}");
    assert!(r3.actions.is_empty(), "expected no-op sync, got {r3:?}");
}

#[test]
fn test_interrupted_wire_and_disable_pending_ops_recover_without_spurious_conflict_prompts() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/alpha", "alpha", None, true);
    write_base_config(
        &env,
        r#"
[plugins.alpha]
kind = "source"
path = "~/projects/alpha"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let r1 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r1.has_errors(), "{r1:?}");

    // 1. Simulate interrupted `wire_source` on `codex` (skill symlink missing while state still ManagedActive).
    std::fs::remove_file(env.codex_home().join("skills/alpha")).unwrap();
    let mut s = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    s.begin_op(
        &env.paths.state_path,
        PendingOp {
            target_id: "codex".to_string(),
            plugin_key: "alpha".to_string(),
            action: "wire_source".to_string(),
            started_at: "2026-12-10T00:00:00Z".to_string(),
        },
    )
    .unwrap();

    let r2 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r2.has_errors(), "{r2:?}");
    let s2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert!(s2.pending_ops().is_empty());
    assert!(
        std::fs::symlink_metadata(env.codex_home().join("skills/alpha"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 2. Simulate interrupted `disable` on `codex` (tack.toml enabled=false, symlink already removed,
    //    state still ManagedActive + PendingOp { action: "disable" }).
    write_base_config(
        &env,
        r#"
[plugins.alpha]
kind = "source"
path = "~/projects/alpha"
enabled = false
"#,
    );
    std::fs::remove_file(env.codex_home().join("skills/alpha")).unwrap();
    let mut s3 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    s3.begin_op(
        &env.paths.state_path,
        PendingOp {
            target_id: "codex".to_string(),
            plugin_key: "alpha".to_string(),
            action: "disable".to_string(),
            started_at: "2026-12-10T00:01:00Z".to_string(),
        },
    )
    .unwrap();

    let r3 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r3.has_errors(), "{r3:?}");
    let s4 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert!(s4.pending_ops().is_empty());
    assert_eq!(
        s4.record("codex", "alpha").map(|r| r.disposition),
        Some(Disposition::ManagedDisabled)
    );

    // 3. Simulate interrupted `suspend_unsupported` on `codex` (state still ManagedActive, symlink removed).
    write_base_config(
        &env,
        r#"
[plugins.alpha]
kind = "source"
path = "~/projects/alpha"
enabled = true
"#,
    );
    let mut s5 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    s5.begin_op(
        &env.paths.state_path,
        PendingOp {
            target_id: "codex".to_string(),
            plugin_key: "alpha".to_string(),
            action: "suspend_unsupported".to_string(),
            started_at: "2026-12-10T00:02:00Z".to_string(),
        },
    )
    .unwrap();
    let r4 = reconcile_sync(&ctx, &SyncOptions::default(), &mut PanickingPromptIo).unwrap();
    assert!(!r4.has_errors(), "{r4:?}");
    let s6 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    assert!(s6.pending_ops().is_empty());
}

#[test]
fn test_ambiguous_checkout_prompt_can_fall_back_to_remote_git_url() {
    let env = TestEnv::new();
    init_all_default_targets(&env);
    write_base_config(&env, "");

    // Local private fork shares manifest name `superpowers` but has a different git origin.
    let _local_fork = create_portable_git_plugin(
        &env,
        "projects/superpowers-fork",
        "superpowers",
        Some("https://github.com/me/superpowers-fork.git"),
        true,
    );

    // Pre-seed canonical bare repo for `https://github.com/obra/superpowers.git` from a local upstream repo
    // so `reconcile_sync` can adopt and clone it offline when the user declines local checkouts.
    let upstream =
        create_portable_git_plugin(&env, "upstream-obra/superpowers", "superpowers", None, true);
    let bare_repo = env.paths.repos_dir.join("github.com/obra/superpowers.git");
    std::fs::create_dir_all(bare_repo.parent().unwrap()).unwrap();
    let file_url = format!("file://{}", upstream.display());
    run_git(
        bare_repo.parent().unwrap(),
        &["clone", "--bare", &file_url, bare_repo.to_str().unwrap()],
    );

    install_claude_user_plugin(
        &env.claude_home(),
        "superpowers@obra-mp",
        "obra-mp",
        serde_json::json!({"source": "url", "url": "https://github.com/obra/superpowers.git"}),
        None,
        true,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // Prompt returns `Ok(None)` (meaning `[0] Use remote git URL instead`).
    let mut prompt = ScriptedPromptIo {
        ambiguous_choice: Some(None),
        ..Default::default()
    };
    let report = reconcile_sync(&ctx, &SyncOptions::default(), &mut prompt).unwrap();
    assert!(!report.has_errors(), "{report:?}");

    let calls = prompt.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|c| c == "ambiguous:superpowers:1:https://github.com/obra/superpowers.git"),
        "expected choose_ambiguous_checkout with remote_url, got {calls:?}"
    );

    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert_eq!(
        cfg.parsed().plugins.get("superpowers"),
        Some(&PluginSpec::Source {
            path: None,
            git: Some("https://github.com/obra/superpowers.git".to_string()),
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        })
    );
}

#[test]
fn test_non_interactive_bootstrap_merges_official_catalog_installs_across_targets() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    install_claude_user_plugin(
        &env.claude_home(),
        "linear@claude-plugins-official",
        "claude-plugins-official",
        serde_json::json!({"source": "url", "url": "https://github.com/anthropics/claude-plugins-official.git"}),
        None,
        true,
    );
    std::fs::write(
        env.codex_home().join("config.toml"),
        "[plugins.\"linear@openai-curated\"]\nenabled = true\n",
    )
    .unwrap();

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let mut prompt = PanickingPromptIo;
    let opts = SyncOptions {
        non_interactive: true,
        ..Default::default()
    };
    let report = bootstrap_init(&ctx, &opts, &mut prompt).unwrap();
    assert!(!report.has_errors(), "{report:?}");

    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(
        !cfg.parsed().plugins.contains_key("linear-2"),
        "must not split official catalog installs into duplicate linear-2: {:?}",
        cfg.parsed().plugins
    );
    let expected_catalog = BTreeMap::from([
        (
            TargetKind::Claude,
            "linear@claude-plugins-official".to_string(),
        ),
        (TargetKind::Codex, "linear@openai-curated".to_string()),
    ]);
    assert_eq!(
        cfg.parsed().plugins.get("linear"),
        Some(&PluginSpec::Catalog {
            enabled: true,
            catalog: expected_catalog,
            exclude_targets: Vec::new(),
        })
    );
}

#[test]
fn test_reconcile_clears_obsolete_pending_ops_when_unsupported_respecting_filters() {
    let env = TestEnv::new();
    init_all_default_targets(&env);

    create_portable_git_plugin(&env, "projects/other-plugin", "other-plugin", None, true);
    let claude_only_root = env.home.join("projects/claude-only");
    env.write_file(
        claude_only_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"claude-only","version":"1.0.0"}"#,
    );
    env.write_file(
        claude_only_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"claude-only-local","plugins":[{"name":"claude-only","source":"./"}]}"#,
    );

    write_base_config(
        &env,
        r#"
[plugins.github]
kind = "catalog"
enabled = true

[plugins.github.catalog]
claude = "github@claude-plugins-official"

[plugins.other-plugin]
kind = "source"
path = "~/projects/other-plugin"
enabled = true

[plugins.claude-only]
kind = "source"
path = "~/projects/claude-only"
enabled = true

[plugins.broken-source]
kind = "source"
path = "~/projects/does-not-exist"
enabled = true
"#,
    );

    let mut state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    for (plugin_key, action) in [
        ("github", "wire_catalog"),
        ("other-plugin", "wire_source"),
        ("claude-only", "wire_source"),
        ("broken-source", "wire_source"),
    ] {
        state
            .begin_op(
                &env.paths.state_path,
                PendingOp {
                    target_id: "agy".to_string(),
                    plugin_key: plugin_key.to_string(),
                    action: action.to_string(),
                    started_at: "2026-12-10T00:00:00Z".to_string(),
                },
            )
            .unwrap();
    }
    assert!(state.record("agy", "github").is_none());

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    // 1. Filtered sync (`--plugin github`): clears `(agy, github)` while leaving
    //    filtered-out `(agy, other-plugin)`, `(agy, claude-only)`, and `(agy, broken-source)`.
    let r1 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            filter_plugins: vec!["github".to_string()],
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(!r1.has_errors(), "{r1:?}");

    let state1 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let pending1: Vec<(&str, &str)> = state1
        .pending_ops()
        .iter()
        .map(|op| (op.target_id.as_str(), op.plugin_key.as_str()))
        .collect();
    assert!(
        !pending1.contains(&("agy", "github")),
        "obsolete Unsupported `(agy, github)` pending op must be cleared: {pending1:?}"
    );
    assert!(
        pending1.contains(&("agy", "other-plugin")),
        "filtered-out `(agy, other-plugin)` pending op must remain: {pending1:?}"
    );
    assert!(
        pending1.contains(&("agy", "claude-only")),
        "filtered-out `(agy, claude-only)` pending op must remain: {pending1:?}"
    );
    assert!(
        pending1.contains(&("agy", "broken-source")),
        "filtered-out `(agy, broken-source)` pending op must remain: {pending1:?}"
    );

    // 2. Unfiltered sync: clears healthy Unsupported `(agy, claude-only)` and converged `(agy, other-plugin)`,
    //    while keeping `(agy, broken-source)` whose plugin_root was unreadable.
    let r2 = reconcile_sync(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut PanickingPromptIo,
    )
    .unwrap();
    assert!(
        r2.plugin_errors.contains_key("broken-source"),
        "expected plugin_error for broken-source: {r2:?}"
    );

    let state2 = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let pending2: Vec<(&str, &str)> = state2
        .pending_ops()
        .iter()
        .map(|op| (op.target_id.as_str(), op.plugin_key.as_str()))
        .collect();
    assert_eq!(
        pending2,
        vec![("agy", "broken-source")],
        "expected only `(agy, broken-source)` to remain in pending_ops: {pending2:?}"
    );
}

#[test]
fn test_evener_end_to_end_cli_init_sync_add_rm_and_doctor() {
    let h = CliTestHarness::new();
    let evener_home = h.env.init_evener();

    // Pre-existing live in-place plugin (with local marketplace.json).
    let inplace_root =
        create_portable_git_plugin(&h.env, "projects/inplace-plug", "inplace-plug", None, true);
    h.env.write_file(
        evener_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "inplace-plug-local": {
                "source": { "source": "directory", "path": inplace_root },
                "installLocation": inplace_root,
                "lastUpdated": "2026-12-10T00:00:00.000Z"
            },
            "cached-mp": {
                "source": { "source": "url", "url": "https://github.com/example/cached-plug.git" },
                "installLocation": evener_home.join("plugins/marketplaces/cached-mp"),
                "lastUpdated": "2026-01-01T00:00:00.000Z"
            }
        }))
        .unwrap(),
    );

    // Pre-existing cached plugin (no local marketplace.json -> wrapper mode after sync).
    let cached_root = create_portable_git_plugin(
        &h.env,
        "projects/cached-plug",
        "cached-plug",
        Some("https://github.com/example/cached-plug.git"),
        true,
    );
    std::fs::remove_file(cached_root.join(".claude-plugin/marketplace.json")).unwrap();
    run_git(&cached_root, &["add", "-A"]);
    run_git(&cached_root, &["commit", "-m", "drop marketplace.json"]);

    let stale_cache_dir = evener_home.join("plugins/cache/cached-mp/cached-plug/1.0.0");
    std::fs::create_dir_all(&stale_cache_dir).unwrap();
    h.env.write_file(
        evener_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "plugins": {
                "inplace-plug@inplace-plug-local": [{
                    "installPath": inplace_root,
                    "version": "1.0.0",
                    "installedAt": "2026-12-10T00:00:00.000Z",
                    "lastUpdated": "2026-12-10T00:00:00.000Z",
                    "enabled": true,
                    "autoUpgrade": false,
                    "source": { "source": "directory", "path": "./", "rel": true }
                }],
                "cached-plug@cached-mp": [{
                    "installPath": stale_cache_dir,
                    "version": "1.0.0",
                    "installedAt": "2026-01-01T00:00:00.000Z",
                    "lastUpdated": "2026-01-01T00:00:00.000Z",
                    "enabled": true,
                    "autoUpgrade": true
                }]
            }
        }))
        .unwrap(),
    );

    // 1. `tack init --non-interactive` registers [targets.evener] and adopts both plugins.
    let init_out = h.run(&["init", "--non-interactive"]);
    assert!(
        init_out.status.success(),
        "tack init failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let cfg = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert_eq!(
        cfg.parsed().targets.get("evener").map(|t| t.kind),
        Some(TargetKind::Evener),
        "generated tack.toml must include [targets.evener]: {:?}",
        cfg.parsed().targets
    );
    assert!(cfg.parsed().plugins.contains_key("inplace-plug"));
    assert!(cfg.parsed().plugins.contains_key("cached-plug"));

    // 2. `tack sync --non-interactive` migrates `cached-plug` from cache to live in-place.
    let sync_out = h.run(&["sync", "--non-interactive"]);
    assert!(
        sync_out.status.success(),
        "tack sync failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&sync_out.stdout),
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let installed_after_sync = h
        .env
        .read_json(evener_home.join("plugins/installed_plugins.json"));
    let plugins_obj = installed_after_sync["plugins"].as_object().unwrap();
    assert!(!plugins_obj.contains_key("cached-plug@cached-mp"));
    let migrated = plugins_obj["cached-plug@tack-cached-plug"]
        .as_array()
        .unwrap()
        .first()
        .unwrap();
    assert_eq!(
        migrated["installPath"].as_str(),
        Some(cached_root.to_str().unwrap())
    );
    assert_eq!(migrated["autoUpgrade"].as_bool(), Some(false));
    assert_eq!(
        migrated["installedAt"].as_str(),
        Some("2026-01-01T00:00:00.000Z")
    );
    assert!(
        h.env
            .paths
            .evener_mp_dir
            .join("tack-cached-plug/.claude-plugin/marketplace.json")
            .is_file()
    );

    // 3. `tack add --catalog linear --evener linear@claude-plugins-official --non-interactive`
    let add_cat = h.run(&[
        "add",
        "--catalog",
        "linear",
        "--evener",
        "linear@claude-plugins-official",
        "--non-interactive",
    ]);
    assert!(
        add_cat.status.success(),
        "tack add --catalog --evener failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&add_cat.stdout),
        String::from_utf8_lossy(&add_cat.stderr)
    );

    // 4. `tack status --json` verifies `live` for source plugins and `catalog` for `linear` on `evener`.
    let status_out = h.run(&["status", "--json"]);
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let rows = status_json["rows"].as_array().unwrap();
    let find_cell = |id: &str| {
        rows.iter()
            .find(|r| r["tack_id"] == id)
            .unwrap_or_else(|| panic!("missing row for {id}"))["cells"]["evener"]
            .clone()
    };
    assert_eq!(find_cell("inplace-plug")["status"], "live");
    assert_eq!(find_cell("cached-plug")["status"], "live");
    assert_eq!(find_cell("linear")["status"], "catalog");
    assert_eq!(
        find_cell("linear")["detail"],
        "linear@claude-plugins-official"
    );

    // 5. `tack rm inplace-plug --keep-on evener --non-interactive` preserves Evener & marks retained_unmanaged.
    let rm_out = h.run(&[
        "rm",
        "inplace-plug",
        "--keep-on",
        "evener",
        "--non-interactive",
    ]);
    assert!(
        rm_out.status.success(),
        "tack rm --keep-on evener failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    let cfg_after_rm = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert!(!cfg_after_rm.parsed().plugins.contains_key("inplace-plug"));
    let installed_after_rm = h
        .env
        .read_json(evener_home.join("plugins/installed_plugins.json"));
    assert!(
        installed_after_rm["plugins"]
            .as_object()
            .unwrap()
            .contains_key("inplace-plug@inplace-plug-local")
    );
    let state_after_rm =
        TackState::load_or_new(&h.env.paths.state_path, &h.env.paths.config_path).unwrap();
    assert_eq!(
        state_after_rm
            .record("evener", "inplace-plug")
            .map(|r| r.disposition),
        Some(Disposition::RetainedUnmanaged)
    );

    let resync_out = h.run(&["sync", "--non-interactive"]);
    assert!(resync_out.status.success());
    let cfg_after_resync = ConfigDoc::load(&h.env.paths.config_path).unwrap();
    assert!(
        !cfg_after_resync
            .parsed()
            .plugins
            .contains_key("inplace-plug"),
        "retained_unmanaged plugin on evener must not be re-adopted"
    );

    // 6. Git-backed worktree wired live into Evener (retained via --keep-on) is preserved by `tack doctor --prune`.
    let git_work =
        create_portable_git_plugin(&h.env, "upstream/git-evener", "git-evener", None, true);
    let git_bare = h.env.tempdir.path().join("git-evener-bare.git");
    run_git(
        h.env.tempdir.path(),
        &[
            "clone",
            "--bare",
            git_work.to_str().unwrap(),
            git_bare.to_str().unwrap(),
        ],
    );
    let git_url = format!("file://{}", git_bare.display());
    let add_git = h.run(&["add", &git_url, "--non-interactive"]);
    assert!(
        add_git.status.success(),
        "tack add git-evener failed: {}",
        String::from_utf8_lossy(&add_git.stderr)
    );
    let rm_git = h.run(&[
        "rm",
        "git-evener",
        "--keep-on",
        "evener",
        "--non-interactive",
    ]);
    assert!(
        rm_git.status.success(),
        "tack rm git-evener --keep-on evener failed: {}",
        String::from_utf8_lossy(&rm_git.stderr)
    );
    let installed_before_doctor = h
        .env
        .read_json(evener_home.join("plugins/installed_plugins.json"));
    let evener_wt = PathBuf::from(
        installed_before_doctor["plugins"]["git-evener@git-evener-local"][0]["installPath"]
            .as_str()
            .expect("git-evener installPath in Evener"),
    );
    assert!(
        evener_wt.is_dir(),
        "expected live worktree at {evener_wt:?}"
    );

    let stale_wt = h
        .env
        .paths
        .worktrees_dir
        .join("github.com/stale/repo/default");
    std::fs::create_dir_all(stale_wt.join(".git")).unwrap();

    let doctor_out = h.run(&["doctor", "--prune"]);
    assert!(
        doctor_out.status.success(),
        "tack doctor --prune failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_stdout.contains("[ok] binary `evener`:"),
        "expected evener binary check in doctor output:\n{doctor_stdout}"
    );
    assert!(
        evener_wt.is_dir(),
        "tack doctor --prune must preserve git worktree wired live into Evener: {evener_wt:?}"
    );
    assert!(
        !stale_wt.exists(),
        "tack doctor --prune must remove unreferenced stale worktree"
    );
}

#[derive(Clone, Default)]
struct RecordingProgress {
    events: Arc<Mutex<Vec<String>>>,
}

impl RecordingProgress {
    fn with_log(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self { events }
    }
}

impl ProgressReporter for RecordingProgress {
    fn update(&mut self, message: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("update:{message}"));
    }

    fn pause(&mut self) {
        self.events.lock().unwrap().push("pause".to_string());
    }

    fn finish(&mut self) {
        self.events.lock().unwrap().push("finish".to_string());
    }
}

fn assert_pause_precedes(events: &[String], prompt_prefix: &str) {
    let positions: Vec<usize> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| ev.starts_with(prompt_prefix).then_some(idx))
        .collect();
    assert!(
        !positions.is_empty(),
        "expected prompt event `{prompt_prefix}` in {events:?}"
    );
    for idx in positions {
        assert!(
            idx > 0 && events[idx - 1] == "pause",
            "expected `pause` immediately before `{}` at index {idx}, events: {events:?}",
            events[idx]
        );
    }
}

#[test]
fn test_reconcile_and_status_emit_progress_counts_and_pause_before_prompts() {
    // 1. Bootstrap init emits progress, pauses immediately before confirm_bootstrap, and finishes.
    let boot_env = TestEnv::new();
    init_all_default_targets(&boot_env);
    let boot_plugin =
        create_portable_git_plugin(&boot_env, "projects/devkit", "devkit", None, true);
    install_claude_user_plugin(
        &boot_env.claude_home(),
        "devkit@devkit-local",
        "devkit-local",
        serde_json::json!({"source": "directory", "path": boot_plugin}),
        Some(&boot_plugin),
        true,
    );
    let boot_runner = make_multi_harness_runner(&boot_env);
    let boot_adapters = default_registries();
    let boot_ctx = ReconcileContext {
        user_home: &boot_env.home,
        paths: &boot_env.paths,
        runner: &boot_runner,
        adapters: &boot_adapters,
    };

    let boot_log = Arc::new(Mutex::new(Vec::new()));
    let mut boot_progress = RecordingProgress::with_log(Arc::clone(&boot_log));
    let mut boot_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(true),
        calls: Arc::clone(&boot_log),
        ..Default::default()
    };
    let boot_report = bootstrap_init_with_progress(
        &boot_ctx,
        &SyncOptions::default(),
        &mut boot_prompt,
        &mut boot_progress,
    )
    .expect("bootstrap_init_with_progress succeeds");
    assert!(!boot_report.has_errors(), "{boot_report:?}");
    assert!(boot_report.plugin_count >= 1);
    assert!(boot_report.target_count >= 1);
    let boot_events = boot_log.lock().unwrap().clone();
    assert!(
        boot_events
            .iter()
            .any(|e| e.starts_with("update:Scanning targets")),
        "expected Scanning targets update: {boot_events:?}"
    );
    assert_pause_precedes(&boot_events, "bootstrap");
    assert_eq!(boot_events.last().map(String::as_str), Some("finish"));

    // 2. Interactive reconcile_sync_with_progress emits Scanning, Checking source plugins,
    //    Converging targets, finish, and accurate plugin/target counts.
    let env = TestEnv::new();
    init_all_default_targets(&env);
    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let sync_log = Arc::new(Mutex::new(Vec::new()));
    let mut sync_progress = RecordingProgress::with_log(Arc::clone(&sync_log));
    let mut sync_prompt = ScriptedPromptIo {
        calls: Arc::clone(&sync_log),
        ..Default::default()
    };
    let report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut sync_prompt,
        &mut sync_progress,
    )
    .expect("reconcile_sync_with_progress succeeds");
    assert!(!report.has_errors(), "{report:?}");
    assert_eq!(report.plugin_count, 1);
    assert_eq!(report.target_count, 6);

    let sync_events = sync_log.lock().unwrap().clone();
    let scan_idx = sync_events
        .iter()
        .position(|e| e.starts_with("update:Scanning targets"))
        .expect("expected Scanning targets update");
    let source_idx = sync_events
        .iter()
        .position(|e| e.starts_with("update:Checking source plugins"))
        .expect("expected Checking source plugins update");
    let converge_idx = sync_events
        .iter()
        .position(|e| e.starts_with("update:Converging targets"))
        .expect("expected Converging targets update");
    assert!(scan_idx < source_idx && source_idx < converge_idx);
    assert_eq!(sync_events.last().map(String::as_str), Some("finish"));

    // 3. Interactive single-target conflict prompt is strictly preceded by `pause`.
    std::fs::remove_file(env.codex_home().join("skills/devkit")).unwrap();
    let conflict_log = Arc::new(Mutex::new(Vec::new()));
    let mut conflict_progress = RecordingProgress::with_log(Arc::clone(&conflict_log));
    let mut conflict_prompt = ScriptedPromptIo {
        conflict_resolution: Some(ConflictResolution::RestoreToTarget),
        calls: Arc::clone(&conflict_log),
        ..Default::default()
    };
    let conflict_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut conflict_prompt,
        &mut conflict_progress,
    )
    .expect("conflict reconcile succeeds");
    assert!(!conflict_report.has_errors(), "{conflict_report:?}");
    let conflict_events = conflict_log.lock().unwrap().clone();
    assert_pause_precedes(&conflict_events, "conflict:devkit:codex:false");
    assert_eq!(conflict_events.last().map(String::as_str), Some("finish"));

    // 4. collect_status_with_progress emits Checking status and finish.
    let cfg = ConfigDoc::load(&env.paths.config_path).unwrap();
    let state = TackState::load_or_new(&env.paths.state_path, &env.paths.config_path).unwrap();
    let status_log = Arc::new(Mutex::new(Vec::new()));
    let mut status_progress = RecordingProgress::with_log(Arc::clone(&status_log));
    let matrix =
        collect_status_with_progress(&ctx, cfg.parsed(), &state, &[], &[], &mut status_progress)
            .expect("collect_status_with_progress succeeds");
    assert_eq!(matrix.rows.len(), 1);
    let status_events = status_log.lock().unwrap().clone();
    assert!(
        status_events
            .iter()
            .any(|e| e.starts_with("update:Checking status")),
        "expected Checking status update: {status_events:?}"
    );
    assert_eq!(status_events.last().map(String::as_str), Some("finish"));
}

#[test]
fn test_reconcile_and_status_emit_progress_all_prompts_filters_and_serde() {
    // 1. SyncReport deserializes legacy JSON missing plugin_count/target_count as 0.
    let legacy: SyncReport = serde_json::from_str(
        r#"{
            "dry_run": false,
            "config_saved": false,
            "actions": [],
            "target_errors": {},
            "plugin_errors": {},
            "warnings": []
        }"#,
    )
    .expect("deserialize legacy SyncReport");
    assert_eq!(legacy.plugin_count, 0);
    assert_eq!(legacy.target_count, 0);

    // 2. bootstrap_init_with_template_and_progress and declined reconcile_sync_with_progress
    //    both pause before confirm_bootstrap, populate counts, and finish cleanly.
    let env = TestEnv::new();
    init_all_default_targets(&env);
    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    let runner = make_multi_harness_runner(&env);
    let adapters = default_registries();
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let template = r#"version = 1
local_search_roots = ["~/projects"]

[targets.claude]
kind = "claude"
home = "~/.claude"
role = "primary"

[targets.codex]
kind = "codex"
home = "~/.codex"
role = "primary"

[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#;
    let tpl_log = Arc::new(Mutex::new(Vec::new()));
    let mut tpl_progress = RecordingProgress::with_log(Arc::clone(&tpl_log));
    let mut decline_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(false),
        calls: Arc::clone(&tpl_log),
        ..Default::default()
    };
    let declined_tpl = bootstrap_init_with_template_and_progress(
        &ctx,
        &SyncOptions::default(),
        &mut decline_prompt,
        template,
        &mut tpl_progress,
    )
    .expect("declined template bootstrap returns Ok");
    assert_eq!(declined_tpl.plugin_count, 1);
    assert_eq!(declined_tpl.target_count, 2);
    let tpl_events = tpl_log.lock().unwrap().clone();
    assert_pause_precedes(&tpl_events, "bootstrap");
    assert_eq!(tpl_events.last().map(String::as_str), Some("finish"));

    let declined_sync_log = Arc::new(Mutex::new(Vec::new()));
    let mut declined_sync_progress = RecordingProgress::with_log(Arc::clone(&declined_sync_log));
    let mut declined_sync_prompt = ScriptedPromptIo {
        bootstrap_confirm: Some(false),
        calls: Arc::clone(&declined_sync_log),
        ..Default::default()
    };
    let declined_sync = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut declined_sync_prompt,
        &mut declined_sync_progress,
    )
    .expect("declined reconcile_sync bootstrap returns Ok");
    assert_eq!(declined_sync.target_count, 6);
    let declined_sync_events = declined_sync_log.lock().unwrap().clone();
    assert_pause_precedes(&declined_sync_events, "bootstrap");
    assert_eq!(
        declined_sync_events.last().map(String::as_str),
        Some("finish")
    );

    // 3. Remaining interactive prompts: ambiguous checkout, catalog equivalents, manual TOML orphan.
    let ambig_a = create_portable_git_plugin(
        &env,
        "projects/ambig-a",
        "ambig",
        Some("https://github.com/org-a/ambig.git"),
        true,
    );
    let _ambig_b = create_portable_git_plugin(
        &env,
        "projects/ambig-b",
        "ambig",
        Some("https://github.com/org-b/ambig.git"),
        true,
    );
    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );
    install_claude_user_plugin(
        &env.claude_home(),
        "ambig@mp",
        "mp",
        serde_json::json!({"source": "url", "url": "https://github.com/org-other/ambig.git"}),
        None,
        true,
    );
    install_claude_user_plugin(
        &env.claude_home(),
        "slack@claude-plugins-official",
        "claude-plugins-official",
        serde_json::json!({"source": "github", "repo": "anthropics/claude-plugins-official"}),
        None,
        true,
    );

    let adopt_log = Arc::new(Mutex::new(Vec::new()));
    let mut adopt_progress = RecordingProgress::with_log(Arc::clone(&adopt_log));
    let mut adopt_prompt = ScriptedPromptIo {
        ambiguous_choice: Some(Some(ambig_a)),
        calls: Arc::clone(&adopt_log),
        ..Default::default()
    };
    let adopt_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut adopt_prompt,
        &mut adopt_progress,
    )
    .expect("interactive adoption succeeds");
    assert!(!adopt_report.has_errors(), "{adopt_report:?}");
    assert_eq!(adopt_report.plugin_count, 3);
    assert_eq!(adopt_report.target_count, 6);
    let adopt_events = adopt_log.lock().unwrap().clone();
    assert_pause_precedes(&adopt_events, "ambiguous:ambig:");
    assert_pause_precedes(&adopt_events, "catalog:slack:");
    assert_eq!(adopt_events.last().map(String::as_str), Some("finish"));

    // Filter counts reflect --plugin and --target filters.
    let filtered_log = Arc::new(Mutex::new(Vec::new()));
    let mut filtered_progress = RecordingProgress::with_log(Arc::clone(&filtered_log));
    let filtered_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            filter_plugins: vec!["devkit".to_string()],
            filter_targets: vec!["claude".to_string(), "codex".to_string()],
            ..Default::default()
        },
        &mut NonInteractivePromptIo,
        &mut filtered_progress,
    )
    .expect("filtered sync succeeds");
    assert_eq!(filtered_report.plugin_count, 1);
    assert_eq!(filtered_report.target_count, 2);

    // Manual TOML orphan prompt is preceded by `pause`.
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(doc.remove_plugin("devkit").unwrap());
    let mut backups = env.backup_session();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let orphan_log = Arc::new(Mutex::new(Vec::new()));
    let mut orphan_progress = RecordingProgress::with_log(Arc::clone(&orphan_log));
    let mut orphan_prompt = ScriptedPromptIo {
        orphan_resolution: Some(OrphanResolution::UnwireManaged),
        calls: Arc::clone(&orphan_log),
        ..Default::default()
    };
    let orphan_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut orphan_prompt,
        &mut orphan_progress,
    )
    .expect("orphan resolution succeeds");
    assert!(!orphan_report.has_errors(), "{orphan_report:?}");
    assert_eq!(orphan_report.plugin_count, 2);
    let orphan_events = orphan_log.lock().unwrap().clone();
    assert_pause_precedes(&orphan_events, "orphan:devkit:");
    assert_eq!(orphan_events.last().map(String::as_str), Some("finish"));
}

#[test]
fn test_cli_sync_output_up_to_date_with_warnings_and_clean_non_tty() {
    let h = CliTestHarness::new();
    create_portable_git_plugin(&h.env, "projects/hookplug", "hookplug", None, false);

    let init_out = h.run(&["init", "--non-interactive"]);
    assert!(
        init_out.status.success(),
        "tack init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let add_out = h.run(&["add", "~/projects/hookplug", "--non-interactive"]);
    assert!(
        add_out.status.success(),
        "tack add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    for extra_env in [[("NO_COLOR", Some("1"))], [("NO_COLOR", None)]] {
        let sync_out = h.run_with_env(&["sync", "--non-interactive"], &extra_env);
        assert!(
            sync_out.status.success(),
            "tack sync failed ({extra_env:?}): {}",
            String::from_utf8_lossy(&sync_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&sync_out.stdout);
        let stderr = String::from_utf8_lossy(&sync_out.stderr);
        assert!(
            stdout.contains("everything up to date") && stdout.contains("across"),
            "expected up-to-date summary with counts ({extra_env:?}), got stdout={stdout:?}"
        );
        assert!(
            stdout.contains("ℹ Notes:")
                && stdout.contains("codex: approve hooks for `hookplug` in Codex TUI"),
            "expected grouped hook approval note on stdout ({extra_env:?}), got stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("\x1b[") && !stdout.contains('\r'),
            "piped stdout must contain zero ANSI/CR noise ({extra_env:?}): {stdout:?}"
        );
        assert!(
            !stderr.contains("Warnings:") && !stderr.contains("approve hooks"),
            "hook approval follow-up should not appear as a warning on stderr ({extra_env:?}), got stderr={stderr:?}"
        );
        assert!(
            !stderr.contains("\x1b[") && !stderr.contains('\r'),
            "piped stderr must contain zero ANSI/CR noise ({extra_env:?}): {stderr:?}"
        );
    }

    let status_json_out = h.run(&["status", "--json"]);
    assert!(
        status_json_out.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&status_json_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&status_json_out.stdout)
        .expect("status --json must emit valid JSON");
    assert_eq!(parsed["rows"][0]["tack_id"], "hookplug");
    assert!(
        parsed["notices"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|n| n
                .as_str()
                .is_some_and(|s| s.contains("codex: approve hooks for `hookplug` in Codex TUI")))),
        "expected hook approval in status --json notices: {parsed}"
    );
    assert!(
        parsed["warnings"]
            .as_array()
            .is_some_and(|arr| arr.iter().all(|w| !w
                .as_str()
                .is_some_and(|s| s.contains("approve hooks") || s.contains("hook approval")))),
        "hook approval must not appear in status --json warnings: {parsed}"
    );
    let status_stderr = String::from_utf8_lossy(&status_json_out.stderr);
    assert!(
        !status_stderr.contains("\x1b[") && !status_stderr.contains('\r'),
        "status --json stderr must contain zero spinner/ANSI noise: {status_stderr:?}"
    );

    let status_plain_out = h.run(&["status"]);
    assert!(status_plain_out.status.success());
    let plain_stdout = String::from_utf8_lossy(&status_plain_out.stdout);
    let plain_stderr = String::from_utf8_lossy(&status_plain_out.stderr);
    assert!(
        plain_stdout.contains("ℹ Notes:")
            && plain_stdout.contains("codex: approve hooks for `hookplug` in Codex TUI"),
        "expected hook approval under Notes in plain status stdout: {plain_stdout:?}"
    );
    assert!(
        !plain_stdout.contains("\x1b[") && !plain_stdout.contains('\r'),
        "piped status stdout must contain zero ANSI/CR noise: {plain_stdout:?}"
    );
    assert!(
        !plain_stderr.contains("\x1b[") && !plain_stderr.contains('\r'),
        "piped status stderr must contain zero ANSI/CR noise: {plain_stderr:?}"
    );

    let doctor_out = h.run(&["doctor"]);
    assert!(doctor_out.status.success());
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_stdout.contains("[info] codex: approve hooks for `hookplug` in Codex TUI"),
        "expected [info] hook approval note in doctor output: {doctor_stdout:?}"
    );
    assert!(
        !doctor_stdout.contains("[warn] hook approval needed"),
        "doctor should report hook approval as [info], not [warn]: {doctor_stdout:?}"
    );

    // Seed non-empty Claude plugin data directory so `tack rm` drains adapter notice cleanly to stdout.
    h.env.write_file(
        h.env
            .claude_home()
            .join("plugins/data/hookplug-hookplug-local/cache.db"),
        "nonempty-data",
    );
    let rm_out = h.run(&["rm", "hookplug", "--non-interactive"]);
    assert!(
        rm_out.status.success(),
        "tack rm failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    let rm_stdout = String::from_utf8_lossy(&rm_out.stdout);
    let rm_stderr = String::from_utf8_lossy(&rm_out.stderr);
    assert!(
        rm_stdout.contains("note: preserving non-empty Claude plugin data directory"),
        "expected cmd_rm to print adapter notice as note on stdout, got stdout={rm_stdout:?} stderr={rm_stderr:?}"
    );
    assert!(
        !rm_stderr.contains("warning: preserving non-empty")
            && !rm_stdout.contains("tack: notice:"),
        "expected clean note without warning/tack prefix: stdout={rm_stdout:?} stderr={rm_stderr:?}"
    );
}

#[test]
fn test_reconcile_sync_drains_kimi_running_notice_and_emits_clone_progress() {
    // 1. Kimi running-process notices emitted during wire/set_enabled/unwire land in report.warnings.
    let env = TestEnv::new();
    init_all_default_targets(&env);
    create_portable_git_plugin(&env, "projects/devkit", "devkit", None, true);
    write_base_config(
        &env,
        r#"
[plugins.devkit]
kind = "source"
path = "~/projects/devkit"
enabled = true
"#,
    );

    let runner = make_multi_harness_runner(&env);
    let adapters = AdapterRegistry::with_kimi_process_detector(Box::new(|_| true));
    let ctx = ReconcileContext {
        user_home: &env.home,
        paths: &env.paths,
        runner: &runner,
        adapters: &adapters,
    };

    let wire_log = Arc::new(Mutex::new(Vec::new()));
    let mut wire_progress = RecordingProgress::with_log(Arc::clone(&wire_log));
    let wire_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut NonInteractivePromptIo,
        &mut wire_progress,
    )
    .expect("kimi-running wire sync succeeds");
    assert!(!wire_report.has_errors(), "{wire_report:?}");
    assert!(
        wire_report
            .notices
            .iter()
            .any(|n| n.contains("Kimi Code is running for") && !n.starts_with("tack: notice:")),
        "expected Kimi running-process notice in report.notices, got: {:?}",
        wire_report.notices
    );
    assert!(
        wire_report.warnings.is_empty(),
        "expected Kimi notice not to populate report.warnings: {:?}",
        wire_report.warnings
    );

    // Disable devkit -> set_enabled while Kimi is running also emits notice into report.notices.
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    doc.set_plugin_enabled("devkit", false).unwrap();
    let mut backups = env.backup_session();
    doc.save(&mut backups, &env.paths.config_path).unwrap();

    let disable_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions {
            non_interactive: true,
            ..Default::default()
        },
        &mut NonInteractivePromptIo,
        &mut RecordingProgress::default(),
    )
    .expect("kimi-running disable sync succeeds");
    assert!(!disable_report.has_errors(), "{disable_report:?}");
    assert!(
        disable_report
            .notices
            .iter()
            .any(|n| n.contains("Kimi Code is running for") && !n.starts_with("tack: notice:")),
        "expected Kimi running-process notice on disable in report.notices, got: {:?}",
        disable_report.notices
    );
    assert!(
        disable_report.warnings.is_empty(),
        "expected disable notices not to populate report.warnings: {:?}",
        disable_report.warnings
    );

    // Remove devkit from tack.toml -> orphan unwire while Kimi is running also drains notice,
    // and notices emitted before an Err outcome (failing Claude uninstall) are still preserved.
    env.write_file(
        env.claude_home()
            .join("plugins/data/devkit-devkit-local/cache.db"),
        "nonempty-data",
    );
    runner.set_handler(|spec, _cwd| {
        if spec.program == "claude"
            && spec.args.first().map(String::as_str) == Some("plugin")
            && spec.args.get(1).map(String::as_str) == Some("uninstall")
        {
            return Ok(CommandOutput {
                success: false,
                status_code: Some(1),
                stdout: String::new(),
                stderr: "simulated claude uninstall failure".to_string(),
            });
        }
        Ok(CommandOutput {
            success: true,
            status_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let mut doc = ConfigDoc::load(&env.paths.config_path).unwrap();
    assert!(doc.remove_plugin("devkit").unwrap());
    doc.save(&mut backups, &env.paths.config_path).unwrap();
    let mut orphan_prompt = ScriptedPromptIo {
        orphan_resolution: Some(OrphanResolution::UnwireManaged),
        ..Default::default()
    };
    let unwire_report = reconcile_sync_with_progress(
        &ctx,
        &SyncOptions::default(),
        &mut orphan_prompt,
        &mut RecordingProgress::default(),
    )
    .expect("kimi-running orphan unwire sync returns report");
    assert!(
        unwire_report.target_errors.contains_key("claude"),
        "expected claude target error from simulated uninstall failure: {unwire_report:?}"
    );
    assert!(
        unwire_report
            .notices
            .iter()
            .any(|n| n.contains("Kimi Code is running for") && !n.starts_with("tack: notice:")),
        "expected Kimi running-process notice on unwire in report.notices, got: {:?}",
        unwire_report.notices
    );
    assert!(
        unwire_report.notices.iter().any(|n| n
            .contains("preserving non-empty Claude plugin data directory")
            && !n.starts_with("tack: notice:")),
        "expected Claude notice emitted before Err to survive in report.notices, got: {:?}",
        unwire_report.notices
    );
    assert!(
        unwire_report.warnings.is_empty(),
        "expected adapter notices not to populate report.warnings: {:?}",
        unwire_report.warnings
    );

    // 2. Phase 3 git adoption resumes progress with `Cloning <native_id>...` before cloning.
    let clone_env = TestEnv::new();
    init_all_default_targets(&clone_env);
    create_portable_git_plugin(
        &clone_env,
        "projects/remoteplug-local",
        "remoteplug",
        Some("https://github.com/org-local/remoteplug.git"),
        true,
    );
    let upstream = create_portable_git_plugin(
        &clone_env,
        "upstream-org/remoteplug",
        "remoteplug",
        None,
        true,
    );
    let bare_repo = clone_env
        .paths
        .repos_dir
        .join("github.com/org-other/remoteplug.git");
    std::fs::create_dir_all(bare_repo.parent().unwrap()).unwrap();
    let file_url = format!("file://{}", upstream.display());
    run_git(
        bare_repo.parent().unwrap(),
        &["clone", "--bare", &file_url, bare_repo.to_str().unwrap()],
    );
    write_base_config(&clone_env, "");
    install_claude_user_plugin(
        &clone_env.claude_home(),
        "remoteplug@mp",
        "mp",
        serde_json::json!({"source": "url", "url": "https://github.com/org-other/remoteplug.git"}),
        None,
        true,
    );
    let clone_runner = make_multi_harness_runner(&clone_env);
    let clone_adapters = default_registries();
    let clone_ctx = ReconcileContext {
        user_home: &clone_env.home,
        paths: &clone_env.paths,
        runner: &clone_runner,
        adapters: &clone_adapters,
    };
    let clone_log = Arc::new(Mutex::new(Vec::new()));
    let mut clone_progress = RecordingProgress::with_log(Arc::clone(&clone_log));
    let mut clone_prompt = ScriptedPromptIo {
        ambiguous_choice: Some(None),
        calls: Arc::clone(&clone_log),
        ..Default::default()
    };
    let clone_report = reconcile_sync_with_progress(
        &clone_ctx,
        &SyncOptions::default(),
        &mut clone_prompt,
        &mut clone_progress,
    )
    .expect("remote git adoption with progress succeeds");
    assert!(!clone_report.has_errors(), "{clone_report:?}");
    let clone_events = clone_log.lock().unwrap().clone();
    let ambig_idx = clone_events
        .iter()
        .position(|e| e.starts_with("ambiguous:remoteplug:"))
        .expect("expected ambiguous prompt event");
    let clone_idx = clone_events
        .iter()
        .position(|e| e == "update:Cloning remoteplug...")
        .expect("expected Cloning remoteplug... progress update");
    assert!(
        clone_idx > ambig_idx,
        "expected Cloning update after prompt pause/resume, got {clone_events:?}"
    );
}
