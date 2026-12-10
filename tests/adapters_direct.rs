mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::json;
use tack::TackError;
use tack::adapters::agy::AgyAdapter;
use tack::adapters::kimi::KimiAdapter;
use tack::adapters::{AdapterContext, ObservedOrigin, TargetAdapter, TargetStatus};
use tack::config::{PluginSpec, TargetKind};
use tack::detect::detect_plugin;
use tack::fs_atomic::CommandOutput;
use tack::state::{Disposition, SyncMode};

use common::{RecordingRunner, TestEnv};

#[test]
fn test_agy_wires_expanded_abs_path_cleans_numeric_snapshot_preserves_0600_config_and_handles_default_disabled()
 {
    let env = TestEnv::new();
    let agy_home = env.init_agy();
    let config_dir = agy_home.join("config");

    // 1. Seed fake ~/.gemini/config with 0600 config.json containing userSettings,
    //    numeric snapshot dir ~/.gemini/config/plugins/12345/ with default-disabled manifest,
    //    and import_manifest.json listing "superpowers".
    let config_json_path = config_dir.join("config.json");
    env.write_file_mode(
        &config_json_path,
        r#"{"userSettings":{"theme":"monokai"}}"#,
        0o600,
    );

    let snapshot_dir = config_dir.join("plugins/12345");
    env.write_file(
        snapshot_dir.join(".antigravity-plugin/plugin.json"),
        r#"{"name":"superpowers","disabled":true}"#,
    );

    let import_manifest_path = config_dir.join("import_manifest.json");
    env.write_file(
        &import_manifest_path,
        r#"{"imports":[{"name":"superpowers","source":"antigravity"},{"name":"other-tool","source":"claude"}]}"#,
    );

    // Seed live source checkout ~/projects/superpowers with disabled: true in manifest.
    let superpowers_root = env.create_agy_plugin(
        "projects/superpowers",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"superpowers","disabled":true}"#,
    );
    let detected = detect_plugin(&superpowers_root).unwrap();
    let spec = PluginSpec::Source {
        path: Some("~/projects/superpowers".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = AgyAdapter;
    assert_eq!(adapter.kind(), TargetKind::Agy);
    assert!(adapter.is_initialized(&agy_home));

    let state = env.new_state();
    let scanned_before = adapter.scan("agy", &agy_home, &state).unwrap();
    assert_eq!(scanned_before.len(), 1);
    assert_eq!(scanned_before[0].native_id, "superpowers");
    assert_eq!(scanned_before[0].dir_basename.as_deref(), Some("12345"));
    assert!(!scanned_before[0].enabled);

    let status_before = adapter
        .status(
            "agy",
            &agy_home,
            "superpowers",
            &spec,
            Some(&detected),
            &state,
        )
        .unwrap();
    assert!(
        matches!(status_before, TargetStatus::SnapshotDrift(_)),
        "expected SnapshotDrift before wiring, got {status_before:?}"
    );

    // 2. Wire ~/projects/superpowers (enabled = true).
    let guard = env.source_protection(vec![superpowers_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut mut_state = env.new_state();

    let record = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "superpowers", &detected, true)
            .unwrap()
    };

    assert_eq!(record.disposition, Disposition::ManagedActive);
    assert!(record.owned_by_tack);
    assert_eq!(record.mode, SyncMode::LiveLink);
    assert_eq!(record.native_ids.plugin_id, "superpowers");
    assert_eq!(
        record.native_ids.dir_basename.as_deref(),
        Some("superpowers")
    );

    assert!(
        !snapshot_dir.exists(),
        "numeric snapshot directory 12345 must be deleted"
    );

    let import_json = env.read_json(&import_manifest_path);
    let imports = import_json["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0]["name"], "other-tool");

    let plugins_json = env.read_json(config_dir.join("plugins.json"));
    let entries = plugins_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry_path = entries[0]["path"].as_str().unwrap();
    assert!(
        !entry_path.contains("~/"),
        "plugins.json path must not use ~/"
    );
    assert_eq!(
        PathBuf::from(entry_path),
        superpowers_root.parent().unwrap()
    );
    assert_eq!(entries[0]["include_only"], json!(["superpowers"]));

    assert_eq!(env.file_mode(&config_json_path), 0o600);
    let cfg_json = env.read_json(&config_json_path);
    assert_eq!(cfg_json["userSettings"]["theme"], "monokai");
    assert_eq!(cfg_json["plugins"]["superpowers"]["enabled"], true);

    let status_after = adapter
        .status(
            "agy",
            &agy_home,
            "superpowers",
            &spec,
            Some(&detected),
            &mut_state,
        )
        .unwrap();
    assert_eq!(status_after, TargetStatus::Live(superpowers_root.clone()));

    let scanned_after = adapter.scan("agy", &agy_home, &mut_state).unwrap();
    assert_eq!(scanned_after.len(), 1);
    assert_eq!(scanned_after[0].native_id, "superpowers");
    assert!(scanned_after[0].enabled);
    assert_eq!(
        scanned_after[0].origin,
        ObservedOrigin::LocalPath(superpowers_root.clone())
    );

    // 3. Attempting to wire a plugin whose plugin_root IS ~/.gemini/config/plugins/vendored
    //    returns SourceProtection error without deleting vendored.
    let vendored_dir = config_dir.join("plugins/vendored");
    env.write_file(vendored_dir.join("plugin.json"), r#"{"name":"vendored"}"#);
    let vendored_canon = std::fs::canonicalize(&vendored_dir).unwrap();
    let vendored_detected = detect_plugin(&vendored_canon).unwrap();

    // Verify scan classifies vendored as HarnessLocal.
    let scanned_with_vendored = adapter.scan("agy", &agy_home, &mut_state).unwrap();
    let dealer_scan = scanned_with_vendored
        .iter()
        .find(|p| p.native_id == "vendored")
        .expect("vendored scanned");
    assert!(matches!(
        dealer_scan.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));

    let guard_with_vendored =
        env.source_protection(vec![superpowers_root.clone(), vendored_canon.clone()]);
    let err_with_protected = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard_with_vendored,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "agy",
                &agy_home,
                "vendored",
                &vendored_detected,
                true,
            )
            .unwrap_err()
    };
    assert!(
        matches!(err_with_protected, TackError::SourceProtection { .. }),
        "expected SourceProtection error, got {err_with_protected:?}"
    );
    assert!(
        vendored_dir.join("plugin.json").is_file(),
        "vendored must never be deleted"
    );

    // Even if vendored wasn't explicitly added to protected_roots, wiring from inside
    // <home>/config/plugins/ must still fail with SourceProtection without deleting it.
    let err_without_explicit_root = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "agy",
                &agy_home,
                "vendored",
                &vendored_detected,
                true,
            )
            .unwrap_err()
    };
    assert!(
        matches!(
            err_without_explicit_root,
            TackError::SourceProtection { .. }
        ),
        "expected SourceProtection error, got {err_without_explicit_root:?}"
    );
    assert!(vendored_dir.join("plugin.json").is_file());
}

#[test]
fn test_agy_rejects_dir_basename_collision_groups_shared_parent_and_unwires() {
    let env = TestEnv::new();
    let agy_home = env.init_agy();
    let config_dir = agy_home.join("config");
    let config_json_path = config_dir.join("config.json");
    env.write_file_mode(&config_json_path, r#"{"userSettings":{"k":1}}"#, 0o600);

    let zeta_root = env.create_agy_plugin(
        "projects/zeta",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"zeta-plugin"}"#,
    );
    let alpha_root = env.create_agy_plugin(
        "projects/alpha",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"alpha-plugin"}"#,
    );
    let other_alpha_root = env.create_agy_plugin(
        "other-root/alpha",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"alpha-other"}"#,
    );

    let zeta_det = detect_plugin(&zeta_root).unwrap();
    let alpha_det = detect_plugin(&alpha_root).unwrap();
    let other_alpha_det = detect_plugin(&other_alpha_root).unwrap();

    let adapter = AgyAdapter;
    let guard = env.source_protection(vec![
        zeta_root.clone(),
        alpha_root.clone(),
        other_alpha_root.clone(),
    ]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // Wire zeta then alpha sharing parent ~/projects -> single sorted include_only ["alpha", "zeta"].
    let zeta_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "zeta", &zeta_det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "agy", "zeta", Some(zeta_rec.clone()))
        .unwrap();

    let alpha_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "alpha", &alpha_det, true)
            .unwrap()
    };
    state
        .checkpoint_record(
            &env.paths.state_path,
            "agy",
            "alpha",
            Some(alpha_rec.clone()),
        )
        .unwrap();

    let plugins_json = env.read_json(config_dir.join("plugins.json"));
    let entries = plugins_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["include_only"], json!(["alpha", "zeta"]));

    // Wiring another plugin with the same dir_basename ("alpha") from ~/other-root must fail.
    let collision_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "agy",
                &agy_home,
                "alpha-other",
                &other_alpha_det,
                true,
            )
            .unwrap_err()
    };
    assert!(
        matches!(collision_err, TackError::Config { .. }),
        "expected Config collision error, got {collision_err:?}"
    );
    // plugins.json must remain intact with only ["alpha", "zeta"].
    assert_eq!(
        env.read_json(config_dir.join("plugins.json"))["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // set_enabled(false) on alpha updates config.json["plugins"]["alpha"]["enabled"] and keeps 0600.
    let disabled_alpha = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "agy", &agy_home, "alpha", &alpha_rec, false)
            .unwrap()
    };
    assert_eq!(disabled_alpha.disposition, Disposition::ManagedDisabled);
    assert_eq!(env.file_mode(&config_json_path), 0o600);
    let cfg = env.read_json(&config_json_path);
    assert_eq!(cfg["plugins"]["alpha"]["enabled"], false);
    assert_eq!(cfg["plugins"]["zeta"]["enabled"], true);

    let alpha_spec = PluginSpec::Source {
        path: Some("~/projects/alpha".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: false,
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "agy",
                &agy_home,
                "alpha",
                &alpha_spec,
                Some(&alpha_det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // Unwire alpha -> shared parent entry remains with include_only: ["zeta"].
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "agy", &agy_home, "alpha", &disabled_alpha)
            .unwrap();
    }
    let after_alpha_unwire = env.read_json(config_dir.join("plugins.json"));
    assert_eq!(
        after_alpha_unwire["entries"][0]["include_only"],
        json!(["zeta"])
    );
    let cfg_after_alpha = env.read_json(&config_json_path);
    assert!(cfg_after_alpha["plugins"].get("alpha").is_none());
    assert_eq!(cfg_after_alpha["plugins"]["zeta"]["enabled"], true);

    // Unwire zeta -> shared parent entry is completely removed from entries.
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "agy", &agy_home, "zeta", &zeta_rec)
            .unwrap();
    }
    let after_zeta_unwire = env.read_json(config_dir.join("plugins.json"));
    assert_eq!(after_zeta_unwire["entries"], json!([]));
    assert!(
        env.read_json(&config_json_path)["plugins"]
            .get("zeta")
            .is_none()
    );
}

#[test]
fn test_agy_wire_catalog_and_status_lifecycle() {
    let env = TestEnv::new();
    let agy_home = env.init_agy();
    let installed_dir = agy_home.join("config/plugins/999");

    let runner = RecordingRunner::with_handler({
        let installed_dir = installed_dir.clone();
        move |spec, _cwd| {
            assert_eq!(spec.program, "agy");
            assert_eq!(
                spec.args,
                vec!["plugin", "install", "linear@antigravity-plugins-partners"]
            );
            std::fs::create_dir_all(&installed_dir).unwrap();
            std::fs::write(
                installed_dir.join("plugin.json"),
                r#"{"name":"linear","disabled":true}"#,
            )
            .unwrap();
            Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "installed".to_string(),
                stderr: String::new(),
            })
        }
    });

    let adapter = AgyAdapter;
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let mut state = env.new_state();

    let rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "agy",
                &agy_home,
                "linear",
                "linear@antigravity-plugins-partners",
                true,
            )
            .unwrap()
    };

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].neutral_cwd, env.paths.empty_cwd);
    let canon_env_home = std::fs::canonicalize(&env.home).unwrap();
    assert!(
        calls[0]
            .spec
            .env
            .iter()
            .any(|(k, v)| k == "HOME" && v == &canon_env_home),
        "expected isolated HOME in CommandSpec env: {:?}",
        calls[0].spec.env
    );

    assert_eq!(rec.mode, SyncMode::Catalog);
    assert_eq!(rec.disposition, Disposition::ManagedActive);
    assert_eq!(rec.native_ids.dir_basename.as_deref(), Some("999"));

    let spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Agy,
            "linear@antigravity-plugins-partners".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("agy", &agy_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("linear@antigravity-plugins-partners".to_string())
    );

    // Unsupported when catalog lacks TargetKind::Agy.
    let no_agy_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Claude,
            "linear@claude-plugins-official".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("agy", &agy_home, "linear", &no_agy_spec, None, &state)
            .unwrap(),
        TargetStatus::Unsupported
    );

    // set_enabled(false) updates config.json and status reports Disabled.
    let disabled = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "agy", &agy_home, "linear", &rec, false)
            .unwrap()
    };
    assert_eq!(disabled.disposition, Disposition::ManagedDisabled);
    assert_eq!(
        adapter
            .status("agy", &agy_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );

    // Set enabled = false via wire_catalog when already installed -> does not re-run `agy`.
    runner.clear();
    let rec_disabled = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "agy",
                &agy_home,
                "linear",
                "linear@antigravity-plugins-partners",
                false,
            )
            .unwrap()
    };
    assert!(runner.calls().is_empty());
    assert_eq!(rec_disabled.disposition, Disposition::ManagedDisabled);
    assert_eq!(
        adapter
            .status("agy", &agy_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );

    // Unwire removes installed catalog directory and config.json entry.
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "agy", &agy_home, "linear", &disabled)
            .unwrap();
    }
    assert!(!installed_dir.exists());
    assert_eq!(
        adapter
            .status("agy", &agy_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Missing
    );

    // Non-`.gemini` target home must be rejected for wire_catalog without running `agy`.
    let custom_agy = env.home.join("custom-agy");
    std::fs::create_dir_all(&custom_agy).unwrap();
    runner.clear();
    let custom_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "agy-custom",
                &custom_agy,
                "linear",
                "linear@antigravity-plugins-partners",
                true,
            )
            .unwrap_err()
    };
    assert!(matches!(custom_err, TackError::Config { .. }));
    assert!(runner.calls().is_empty());
}

#[test]
fn test_kimi_patches_in_place_preserving_mcp_capabilities_and_defers_managed_delete_when_running() {
    let env = TestEnv::new();
    let kimi_home = env.init_kimi();
    let installed_json_path = kimi_home.join("plugins/installed.json");
    let managed_sp = kimi_home.join("plugins/managed/superpowers");
    let managed_ds = kimi_home.join("plugins/managed/kimi-datasource");
    env.write_file(
        managed_sp.join(".kimi-plugin/plugin.json"),
        r#"{"name":"superpowers"}"#,
    );
    env.write_file(
        managed_ds.join(".kimi-plugin/plugin.json"),
        r#"{"name":"kimi-datasource"}"#,
    );

    let initial_updated_at = "2026-06-02T12:00:00.000Z";
    env.write_file_mode(
        &installed_json_path,
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "extraTopKey": "preserve-me",
            "plugins": [
                {
                    "id": "superpowers",
                    "root": managed_sp,
                    "source": "local-path",
                    "enabled": true,
                    "installedAt": "2026-06-01T00:00:00.000Z",
                    "updatedAt": initial_updated_at,
                    "originalSource": managed_sp,
                    "origin": "custom",
                    "catalogId": "cat-sp",
                    "marketplaceSource": "mp-sp",
                    "capabilities": {
                        "mcpServers": {
                            "foo": { "enabled": false }
                        }
                    },
                    "unknownPluginField": { "keep": 42 }
                },
                {
                    "id": "kimi-datasource",
                    "root": managed_ds,
                    "source": "zip-url",
                    "enabled": true,
                    "installedAt": "2026-06-01T00:00:00.000Z",
                    "updatedAt": "2026-07-27T22:34:19.821Z",
                    "originalSource": "https://code.kimi.com/kimi-code/plugins/official/kimi-datasource.zip"
                }
            ]
        }))
        .unwrap(),
        0o600,
    );

    let sp_root = env.create_kimi_plugin(
        "projects/superpowers",
        r#"{"name":"SuperPowers","version":"7.1.0"}"#,
    );
    let sp_det = detect_plugin(&sp_root).unwrap();
    let sp_spec = PluginSpec::Source {
        path: Some("~/projects/superpowers".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let running = Rc::new(Cell::new(true));
    let adapter = KimiAdapter::with_process_detector({
        let running = Rc::clone(&running);
        Box::new(move |_home| running.get())
    });
    assert_eq!(adapter.kind(), TargetKind::Kimi);

    let state = env.new_state();
    // scan() classifies kimi-datasource and managed-only local-path superpowers as HarnessLocal (never LocalPath inside <home>/plugins/).
    let scanned = adapter.scan("kimi", &kimi_home, &state).unwrap();
    let ds = scanned
        .iter()
        .find(|p| p.native_id == "kimi-datasource")
        .expect("kimi-datasource scanned");
    assert!(matches!(ds.origin, ObservedOrigin::HarnessLocal { .. }));
    let sp_scan = scanned
        .iter()
        .find(|p| p.native_id == "superpowers")
        .expect("superpowers scanned");
    assert!(
        matches!(sp_scan.origin, ObservedOrigin::HarnessLocal { .. }),
        "managed-only local-path must not be emitted as LocalPath: {:?}",
        sp_scan.origin
    );

    // Before live-wiring, status() detects SnapshotDrift because root points into managed/.
    let before_status = adapter
        .status(
            "kimi",
            &kimi_home,
            "sp-alias",
            &sp_spec,
            Some(&sp_det),
            &state,
        )
        .unwrap();
    assert!(matches!(before_status, TargetStatus::SnapshotDrift(_)));

    // Wire with tack_id = "sp-alias" while is_kimi_running = true.
    let guard = env.source_protection(vec![sp_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut mut_state = env.new_state();

    let rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "kimi", &kimi_home, "sp-alias", &sp_det, true)
            .unwrap()
    };

    assert_eq!(rec.disposition, Disposition::ManagedActive);
    assert_eq!(rec.mode, SyncMode::LiveLink);
    assert_eq!(rec.native_ids.plugin_id, "superpowers");

    assert_eq!(env.file_mode(&installed_json_path), 0o600);
    let patched = env.read_json(&installed_json_path);
    assert_eq!(patched["extraTopKey"], "preserve-me");
    let plugins = patched["plugins"].as_array().unwrap();
    assert_eq!(plugins.len(), 2);

    let sp_entry = plugins.iter().find(|p| p["id"] == "superpowers").unwrap();
    assert_eq!(sp_entry["root"], sp_root.to_str().unwrap());
    assert_eq!(sp_entry["originalSource"], sp_root.to_str().unwrap());
    assert_eq!(sp_entry["source"], "local-path");
    assert_eq!(sp_entry["enabled"], true);
    assert_eq!(sp_entry["installedAt"], "2026-06-01T00:00:00.000Z");
    assert_ne!(sp_entry["updatedAt"], initial_updated_at);
    let updated_at_after_first = sp_entry["updatedAt"].as_str().unwrap().to_string();
    assert_eq!(
        sp_entry["capabilities"]["mcpServers"]["foo"]["enabled"],
        false
    );
    assert_eq!(sp_entry["origin"], "custom");
    assert_eq!(sp_entry["catalogId"], "cat-sp");
    assert_eq!(sp_entry["marketplaceSource"], "mp-sp");
    assert_eq!(sp_entry["unknownPluginField"]["keep"], 42);

    // Running-process safety: managed/superpowers must still exist on disk while kimi is running.
    assert!(managed_sp.exists());

    // Calling wire_source again with identical state must NOT bump updatedAt.
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "kimi", &kimi_home, "sp-alias", &sp_det, true)
            .unwrap();
    }
    let after_noop = env.read_json(&installed_json_path);
    let sp_after_noop = after_noop["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "superpowers")
        .unwrap();
    assert_eq!(sp_after_noop["updatedAt"], updated_at_after_first);

    // prune_orphaned_managed while running = true deletes nothing.
    let pruned_while_running = adapter.prune_orphaned_managed(&kimi_home, &guard).unwrap();
    assert!(pruned_while_running.is_empty());
    assert!(managed_sp.exists());
    assert!(managed_ds.exists());

    // Once running = false, prune_orphaned_managed deletes managed/superpowers but preserves managed/kimi-datasource.
    running.set(false);
    let pruned = adapter.prune_orphaned_managed(&kimi_home, &guard).unwrap();
    assert_eq!(pruned, vec![managed_sp.clone()]);
    assert!(!managed_sp.exists());
    assert!(managed_ds.exists());

    assert_eq!(
        adapter
            .status(
                "kimi",
                &kimi_home,
                "sp-alias",
                &sp_spec,
                Some(&sp_det),
                &mut_state
            )
            .unwrap(),
        TargetStatus::Live(sp_root)
    );
}

#[test]
fn test_agy_and_kimi_handle_empty_zero_byte_json_and_uninitialized_target_home() {
    let env = TestEnv::new();
    let agy_home = env.agy_home();
    let kimi_home = env.kimi_home();

    let agy = AgyAdapter;
    let kimi = KimiAdapter::with_process_detector(Box::new(|_| false));

    let agy_plugin = env.create_agy_plugin(
        "projects/alpha",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"alpha"}"#,
    );
    let kimi_plugin = env.create_kimi_plugin("projects/beta", r#"{"name":"beta"}"#);
    let agy_det = detect_plugin(&agy_plugin).unwrap();
    let kimi_det = detect_plugin(&kimi_plugin).unwrap();
    let source_spec = PluginSpec::Source {
        path: Some("~/projects/alpha".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let state = env.new_state();
    let guard = env.source_protection(vec![agy_plugin.clone(), kimi_plugin.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut mut_state = env.new_state();

    // 1. Absent target homes -> is_initialized() == false, scan() == [], status() == Uninitialized, zero dirs created.
    assert!(!agy.is_initialized(&agy_home));
    assert!(!kimi.is_initialized(&kimi_home));
    assert!(agy.scan("agy", &agy_home, &state).unwrap().is_empty());
    assert!(kimi.scan("kimi", &kimi_home, &state).unwrap().is_empty());
    assert_eq!(
        agy.status(
            "agy",
            &agy_home,
            "alpha",
            &source_spec,
            Some(&agy_det),
            &state
        )
        .unwrap(),
        TargetStatus::Uninitialized
    );
    assert_eq!(
        kimi.status(
            "kimi",
            &kimi_home,
            "beta",
            &source_spec,
            Some(&kimi_det),
            &state
        )
        .unwrap(),
        TargetStatus::Uninitialized
    );

    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        assert!(
            agy.wire_source(&mut ctx, "agy", &agy_home, "alpha", &agy_det, true)
                .is_err()
        );
        assert!(
            kimi.wire_source(&mut ctx, "kimi", &kimi_home, "beta", &kimi_det, true)
                .is_err()
        );
    }
    assert!(!agy_home.exists(), "must not create ghost agy home");
    assert!(!kimi_home.exists(), "must not create ghost kimi home");

    // 2a. Bare existing target homes (no config/ or plugins/ subdirs yet): scan/status must NOT create subdirs.
    std::fs::create_dir_all(&agy_home).unwrap();
    std::fs::create_dir_all(&kimi_home).unwrap();
    assert!(agy.is_initialized(&agy_home));
    assert!(kimi.is_initialized(&kimi_home));
    assert!(agy.scan("agy", &agy_home, &state).unwrap().is_empty());
    assert!(kimi.scan("kimi", &kimi_home, &state).unwrap().is_empty());
    assert_eq!(
        agy.status(
            "agy",
            &agy_home,
            "alpha",
            &source_spec,
            Some(&agy_det),
            &state
        )
        .unwrap(),
        TargetStatus::Missing
    );
    assert_eq!(
        kimi.status(
            "kimi",
            &kimi_home,
            "beta",
            &source_spec,
            Some(&kimi_det),
            &state
        )
        .unwrap(),
        TargetStatus::Missing
    );
    assert!(!agy_home.join("config").exists());
    assert!(!kimi_home.join("plugins").exists());

    // 2b. Existing target homes with 0-byte JSON files -> scan() returns empty, wire_source writes valid JSON.
    env.init_agy();
    env.init_kimi();
    env.write_file(agy_home.join("config/plugins.json"), "");
    env.write_file(agy_home.join("config/import_manifest.json"), "");
    env.write_file_mode(agy_home.join("config/config.json"), "", 0o600);
    env.write_file_mode(kimi_home.join("plugins/installed.json"), "", 0o600);

    assert!(agy.is_initialized(&agy_home));
    assert!(kimi.is_initialized(&kimi_home));
    assert!(agy.scan("agy", &agy_home, &state).unwrap().is_empty());
    assert!(kimi.scan("kimi", &kimi_home, &state).unwrap().is_empty());
    assert_eq!(
        agy.status(
            "agy",
            &agy_home,
            "alpha",
            &source_spec,
            Some(&agy_det),
            &state
        )
        .unwrap(),
        TargetStatus::Missing
    );
    assert_eq!(
        kimi.status(
            "kimi",
            &kimi_home,
            "beta",
            &source_spec,
            Some(&kimi_det),
            &state
        )
        .unwrap(),
        TargetStatus::Missing
    );

    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut mut_state,
            non_interactive: true,
        };
        agy.wire_source(&mut ctx, "agy", &agy_home, "alpha", &agy_det, true)
            .unwrap();
        kimi.wire_source(&mut ctx, "kimi", &kimi_home, "beta", &kimi_det, true)
            .unwrap();
    }

    assert_eq!(
        env.read_json(agy_home.join("config/plugins.json"))["entries"][0]["include_only"],
        json!(["alpha"])
    );
    assert_eq!(
        env.read_json(agy_home.join("config/config.json"))["plugins"]["alpha"]["enabled"],
        true
    );
    assert_eq!(env.file_mode(agy_home.join("config/config.json")), 0o600);

    let kimi_installed = env.read_json(kimi_home.join("plugins/installed.json"));
    assert_eq!(kimi_installed["plugins"][0]["id"], "beta");
    assert_eq!(kimi_installed["plugins"][0]["origin"], "custom");
    assert_eq!(
        env.file_mode(kimi_home.join("plugins/installed.json")),
        0o600
    );

    // 3. Corrupt JSON fails cleanly with path-annotated TackError::Config.
    let bad_kimi_path = kimi_home.join("plugins/installed.json");
    env.write_file(&bad_kimi_path, "{ not valid json");
    let kimi_err = kimi.scan("kimi", &kimi_home, &state).unwrap_err();
    assert!(
        matches!(kimi_err, TackError::Config { path: Some(ref p), .. } if p == &bad_kimi_path),
        "expected path-annotated Config error, got {kimi_err:?}"
    );
}

#[test]
fn test_kimi_new_entry_set_enabled_unwire_and_catalog_behavior() {
    let env = TestEnv::new();
    let kimi_home = env.init_kimi();
    let beta_root = env.create_kimi_plugin("projects/beta", r#"{"name":"beta","version":"1.0.0"}"#);
    let beta_det = detect_plugin(&beta_root).unwrap();
    let no_kimi_root = env.create_agy_plugin(
        "projects/agy-only",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"agy-only"}"#,
    );
    let no_kimi_det = detect_plugin(&no_kimi_root).unwrap();

    let adapter = KimiAdapter::with_process_detector(Box::new(|_| false));
    let guard = env.source_protection(vec![beta_root.clone(), no_kimi_root]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    let source_spec = PluginSpec::Source {
        path: Some("~/projects/beta".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "kimi",
                &kimi_home,
                "agy-only",
                &source_spec,
                Some(&no_kimi_det),
                &state
            )
            .unwrap(),
        TargetStatus::Unsupported
    );

    // Wire new plugin when installed.json does not exist yet -> creates installed.json (0600) with origin="custom".
    let rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "kimi", &kimi_home, "beta", &beta_det, true)
            .unwrap()
    };
    assert_eq!(
        env.file_mode(kimi_home.join("plugins/installed.json")),
        0o600
    );

    // Disable via set_enabled -> status() becomes Disabled.
    let disabled = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "kimi", &kimi_home, "beta", &rec, false)
            .unwrap()
    };
    assert_eq!(disabled.disposition, Disposition::ManagedDisabled);
    assert_eq!(
        adapter
            .status(
                "kimi",
                &kimi_home,
                "beta",
                &source_spec,
                Some(&beta_det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // Unwire removes entry from installed.json and deletes managed/beta if present and kimi not running.
    let managed_beta = kimi_home.join("plugins/managed/beta");
    env.write_file(
        managed_beta.join(".kimi-plugin/plugin.json"),
        r#"{"name":"beta"}"#,
    );
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "kimi", &kimi_home, "beta", &disabled)
            .unwrap();
    }
    assert!(!managed_beta.exists());
    assert_eq!(
        env.read_json(kimi_home.join("plugins/installed.json"))["plugins"],
        json!([])
    );

    // Catalog lacking Kimi -> Unsupported; catalog present in installed.json -> wire_catalog toggles enabled; absent -> error.
    let cat_missing_kimi = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Agy,
            "linear@antigravity-plugins-partners".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "kimi",
                &kimi_home,
                "linear",
                &cat_missing_kimi,
                None,
                &state
            )
            .unwrap(),
        TargetStatus::Unsupported
    );

    let err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "kimi",
                &kimi_home,
                "linear",
                "https://code.kimi.com/kimi-code/plugins/official/linear.zip",
                true,
            )
            .unwrap_err()
    };
    assert!(matches!(err, TackError::Config { .. }));

    // When catalog entry already exists in installed.json, wire_catalog toggles enabled and status reports Catalog/Disabled.
    let official_url = "https://code.kimi.com/kimi-code/plugins/official/kimi-datasource.zip";
    env.write_file_mode(
        kimi_home.join("plugins/installed.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "plugins": [{
                "id": "kimi-datasource",
                "root": kimi_home.join("plugins/managed/kimi-datasource"),
                "source": "zip-url",
                "enabled": false,
                "originalSource": official_url
            }]
        }))
        .unwrap(),
        0o600,
    );
    let cat_kimi_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(TargetKind::Kimi, official_url.to_string())]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("kimi", &kimi_home, "ds", &cat_kimi_spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );
    let cat_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(&mut ctx, "kimi", &kimi_home, "ds", official_url, true)
            .unwrap()
    };
    assert_eq!(cat_rec.mode, SyncMode::Catalog);
    assert_eq!(cat_rec.disposition, Disposition::ManagedActive);
    assert_eq!(
        adapter
            .status("kimi", &kimi_home, "ds", &cat_kimi_spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog(official_url.to_string())
    );
}

#[test]
fn test_kimi_source_protection_origin_classification_and_identifier_validation() {
    use tack::state::{NativeIds, PluginRecord};

    let env = TestEnv::new();
    let kimi_home = env.init_kimi();
    let agy_home = env.init_agy();

    // 1. scan() never emits <kimi_home>/plugins/... as LocalPath and falls through to GitUrl / HarnessLocal.
    let managed_local = kimi_home.join("plugins/managed/local-only");
    let managed_git = kimi_home.join("plugins/managed/git-backed");
    env.write_file(
        managed_local.join(".kimi-plugin/plugin.json"),
        r#"{"name":"local-only"}"#,
    );
    env.write_file(
        managed_git.join(".kimi-plugin/plugin.json"),
        r#"{"name":"git-backed"}"#,
    );
    let installed_path = kimi_home.join("plugins/installed.json");
    let seeded_installed = json!({
        "version": 1,
        "plugins": [
            {
                "id": "local-only",
                "root": managed_local,
                "source": "local-path",
                "enabled": true,
                "originalSource": managed_local
            },
            {
                "id": "git-backed",
                "root": managed_git,
                "source": "local-path",
                "enabled": true,
                "originalSource": "https://github.com/obra/superpowers.git"
            }
        ]
    });
    env.write_file_mode(
        &installed_path,
        &serde_json::to_string_pretty(&seeded_installed).unwrap(),
        0o600,
    );

    let adapter = KimiAdapter::with_process_detector(Box::new(|_| false));
    let mut state = env.new_state();
    let scanned = adapter.scan("kimi", &kimi_home, &state).unwrap();
    let local_only = scanned
        .iter()
        .find(|p| p.native_id == "local-only")
        .unwrap();
    assert!(matches!(
        local_only.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));
    let git_backed = scanned
        .iter()
        .find(|p| p.native_id == "git-backed")
        .unwrap();
    assert_eq!(
        git_backed.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/obra/superpowers.git".to_string(),
            rev: None,
            subpath: None,
            marketplace: None,
        }
    );

    // 2. wire_source rejects plugin_root inside <kimi_home>/plugins/ and inside another harness managed dir
    //    with SourceProtection without mutating installed.json or deleting anything.
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();

    let local_only_det = detect_plugin(&managed_local).unwrap();
    let agy_managed = agy_home.join("config/plugins/vendored");
    env.write_file(
        agy_managed.join(".kimi-plugin/plugin.json"),
        r#"{"name":"vendored"}"#,
    );
    let agy_managed_det = detect_plugin(&agy_managed).unwrap();

    for (tack_id, det) in [
        ("local-only", &local_only_det),
        ("vendored", &agy_managed_det),
    ] {
        let err = {
            let mut ctx = AdapterContext {
                paths: &env.paths,
                guard: &guard,
                backups: &mut backups,
                runner: &runner,
                state: &mut state,
                non_interactive: true,
            };
            adapter
                .wire_source(&mut ctx, "kimi", &kimi_home, tack_id, det, true)
                .unwrap_err()
        };
        assert!(
            matches!(err, TackError::SourceProtection { .. }),
            "expected SourceProtection for {tack_id}, got {err:?}"
        );
    }
    assert!(managed_local.join(".kimi-plugin/plugin.json").is_file());
    assert!(agy_managed.join(".kimi-plugin/plugin.json").is_file());
    assert_eq!(env.read_json(&installed_path), seeded_installed);

    // 3. Identifier validation rejects traversal/separators in unwire, set_enabled, scan, and wire_catalog.
    let sentinel_outside = kimi_home.join("plugins/sentinel");
    env.write_file(sentinel_outside.join("keep.txt"), "do not touch");

    for bad_id in [
        "../sentinel",
        "foo/bar",
        "https://example.com/a.zip",
        "..",
        "",
    ] {
        let bad_record = PluginRecord {
            disposition: Disposition::ManagedActive,
            owned_by_tack: true,
            mode: SyncMode::LiveLink,
            native_ids: NativeIds {
                plugin_id: bad_id.to_string(),
                marketplace_id: None,
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: None,
            installed_digest: None,
        };
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let unwire_err = adapter
            .unwire(&mut ctx, "kimi", &kimi_home, "bad", &bad_record)
            .unwrap_err();
        assert!(
            matches!(unwire_err, TackError::InvalidIdentifier { .. }),
            "expected InvalidIdentifier on unwire({bad_id:?}), got {unwire_err:?}"
        );
        let enable_err = adapter
            .set_enabled(&mut ctx, "kimi", &kimi_home, "bad", &bad_record, false)
            .unwrap_err();
        assert!(
            matches!(enable_err, TackError::InvalidIdentifier { .. }),
            "expected InvalidIdentifier on set_enabled({bad_id:?}), got {enable_err:?}"
        );
    }
    assert!(sentinel_outside.join("keep.txt").is_file());

    // wire_catalog rejects URL-matched entry with missing or malformed `id`, and scan rejects malformed `id`.
    let bad_url = "https://code.kimi.com/kimi-code/plugins/official/missing-id.zip";
    env.write_file_mode(
        &installed_path,
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "plugins": [
                {
                    "source": "zip-url",
                    "enabled": true,
                    "originalSource": bad_url
                }
            ]
        }))
        .unwrap(),
        0o600,
    );
    let missing_id_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(&mut ctx, "kimi", &kimi_home, "ds", bad_url, true)
            .unwrap_err()
    };
    assert!(matches!(missing_id_err, TackError::Config { .. }));

    env.write_file_mode(
        &installed_path,
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "plugins": [
                {
                    "id": "../escape",
                    "source": "zip-url",
                    "enabled": true,
                    "originalSource": bad_url
                }
            ]
        }))
        .unwrap(),
        0o600,
    );
    assert!(matches!(
        adapter.scan("kimi", &kimi_home, &state).unwrap_err(),
        TackError::InvalidIdentifier { .. }
    ));
    let invalid_id_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(&mut ctx, "kimi", &kimi_home, "ds", bad_url, true)
            .unwrap_err()
    };
    assert!(matches!(
        invalid_id_err,
        TackError::InvalidIdentifier { .. }
    ));
}

#[test]
fn test_agy_allows_relocating_owned_plugin_and_blocks_collision_with_disabled_plugin() {
    let env = TestEnv::new();
    let agy_home = env.init_agy();
    let config_dir = agy_home.join("config");

    let old_foo = env.create_agy_plugin(
        "projects/foo",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"foo"}"#,
    );
    let new_foo = env.create_agy_plugin(
        "projects/foo",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"foo"}"#,
    );
    let clone_foo = env.create_agy_plugin(
        "other/foo",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"foo"}"#,
    );

    let old_det = detect_plugin(&old_foo).unwrap();
    let new_det = detect_plugin(&new_foo).unwrap();
    let clone_det = detect_plugin(&clone_foo).unwrap();

    let adapter = AgyAdapter;
    let guard = env.source_protection(vec![old_foo.clone(), new_foo.clone(), clone_foo.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // 1. Wire `foo` from ~/projects/foo -> active.
    let rec1 = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "foo", &old_det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "agy", "foo", Some(rec1))
        .unwrap();

    // 2. Relocate same `tack_id` ("foo") to ~/projects/foo -> succeeds and migrates plugins.json off ~/projects!
    let rec2 = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "foo", &new_det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "agy", "foo", Some(rec2.clone()))
        .unwrap();

    let plugins_json = env.read_json(config_dir.join("plugins.json"));
    let entries = plugins_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["path"].as_str(),
        Some(new_foo.parent().unwrap().to_str().unwrap())
    );
    assert_eq!(entries[0]["include_only"], json!(["foo"]));

    // 3. Disable `foo` -> ManagedDisabled in state.json.
    let disabled_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "agy", &agy_home, "foo", &rec2, false)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "agy", "foo", Some(disabled_rec))
        .unwrap();

    // 4. Attempting to wire a distinct `tack_id` ("foo-clone") sharing `dir_basename` ("foo") must fail!
    let err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "foo-clone", &clone_det, true)
            .unwrap_err()
    };
    assert!(
        matches!(err, TackError::Config { .. }),
        "expected collision error against disabled distinct plugin, got {err:?}"
    );
    let plugins_after = env.read_json(config_dir.join("plugins.json"));
    assert_eq!(plugins_after, plugins_json);
    assert_eq!(
        env.read_json(config_dir.join("config.json"))["plugins"]["foo"]["enabled"],
        false
    );

    // 5. Unmanaged broad `include_only: null` active plugin under a different parent still collides.
    let unmanaged_parent = env.home.join("unmanaged-broad");
    let _unmanaged_foo = env.create_agy_plugin(
        "unmanaged-broad/foo",
        ".antigravity-plugin/plugin.json",
        r#"{"name":"foo"}"#,
    );
    let mut active_state = env.new_state();
    // Re-enable in config.json for unmanaged active collision check without state ownership.
    env.write_file_mode(
        config_dir.join("config.json"),
        r#"{"plugins":{"foo":{"enabled":true}}}"#,
        0o600,
    );
    env.write_file(
        config_dir.join("plugins.json"),
        &serde_json::to_string_pretty(&json!({
            "entries": [{
                "path": unmanaged_parent
            }]
        }))
        .unwrap(),
    );
    let unmanaged_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut active_state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "agy", &agy_home, "foo", &new_det, true)
            .unwrap_err()
    };
    assert!(
        matches!(unmanaged_err, TackError::Config { .. }),
        "expected collision error against unmanaged active entry, got {unmanaged_err:?}"
    );
}

#[test]
fn test_direct_adapters_reject_dash_prefixed_catalog_selectors() {
    let env = TestEnv::new();
    let agy_home = env.init_agy();
    let kimi_home = env.init_kimi();
    env.write_file_mode(
        kimi_home.join("plugins/installed.json"),
        r#"{"version":1,"plugins":[]}"#,
        0o600,
    );

    let agy = AgyAdapter;
    let kimi = KimiAdapter::with_process_detector(Box::new(|_| false));
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    for bad in ["-evil", "--flag", "--install@mp", " -leading-space"] {
        let agy_spec = PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(TargetKind::Agy, bad.to_string())]),
            exclude_targets: Vec::new(),
        };
        assert!(
            agy.status("agy", &agy_home, "bad", &agy_spec, None, &state)
                .is_err(),
            "agy status must reject {bad:?}"
        );
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(
            agy.wire_catalog(&mut ctx, "agy", &agy_home, "bad", bad, true)
                .is_err(),
            "agy wire_catalog must reject {bad:?}"
        );

        let kimi_spec = PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(TargetKind::Kimi, bad.to_string())]),
            exclude_targets: Vec::new(),
        };
        assert!(
            kimi.status("kimi", &kimi_home, "bad", &kimi_spec, None, &state)
                .is_err(),
            "kimi status must reject {bad:?}"
        );
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(
            kimi.wire_catalog(&mut ctx, "kimi", &kimi_home, "bad", bad, true)
                .is_err(),
            "kimi wire_catalog must reject {bad:?}"
        );
    }
    assert!(runner.calls().is_empty());
}
