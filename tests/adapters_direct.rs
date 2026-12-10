mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::json;
use tack::TackError;
use tack::adapters::agy::AgyAdapter;
use tack::adapters::evener::EvenerAdapter;
use tack::adapters::kimi::KimiAdapter;
use tack::adapters::{AdapterContext, ObservedOrigin, TargetAdapter, TargetStatus};
use tack::config::{PluginSpec, TargetKind};
use tack::detect::detect_plugin;
use tack::fs_atomic::{CommandOutput, TackLock};
use tack::state::{Disposition, NativeIds, PluginRecord, SyncMode};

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

#[test]
fn test_evener_uninitialized_and_empty_json() {
    let env = TestEnv::new();
    let uninit_home = env.evener_home();

    let plugin_root = env.home.join("projects/alpha");
    env.write_file(
        plugin_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"alpha","version":"1.0.0"}"#,
    );
    let plugin_root = std::fs::canonicalize(&plugin_root).unwrap();
    let det = detect_plugin(&plugin_root).unwrap();
    let spec = PluginSpec::Source {
        path: Some("~/projects/alpha".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = EvenerAdapter;
    assert_eq!(adapter.kind(), TargetKind::Evener);

    let guard = env.source_protection(vec![plugin_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // 1. Missing ~/.config/evener -> uninitialized, pure read-only, wire_source fails without creating dir.
    assert!(!adapter.is_initialized(&uninit_home));
    assert!(
        adapter
            .scan("evener", &uninit_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status("evener", &uninit_home, "alpha", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Uninitialized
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
        assert!(
            adapter
                .wire_source(&mut ctx, "evener", &uninit_home, "alpha", &det, true)
                .is_err()
        );
    }
    assert!(!uninit_home.exists());

    // 2. Bare existing ~/.config/evener (without plugins/) -> initialized, scan/status do not create plugins/ or .lock.
    std::fs::create_dir_all(&uninit_home).unwrap();
    assert!(adapter.is_initialized(&uninit_home));
    assert!(
        adapter
            .scan("evener", &uninit_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status("evener", &uninit_home, "alpha", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Missing
    );
    assert!(!uninit_home.join("plugins").exists());

    // 3. Initialized dir with 0-byte installed_plugins.json and known_marketplaces.json -> scans [] and reports Missing.
    let evener_home = env.init_evener();
    let installed_path = evener_home.join("plugins/installed_plugins.json");
    let known_path = evener_home.join("plugins/known_marketplaces.json");
    env.write_file(&installed_path, "");
    env.write_file(&known_path, "");
    assert!(
        adapter
            .scan("evener", &evener_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status("evener", &evener_home, "alpha", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Missing
    );
    assert!(!evener_home.join("plugins/.lock").exists());

    // 4. Unsupported schema version or corrupt JSON fails cleanly with path-annotated TackError::Config.
    env.write_file(&installed_path, r#"{"version":3,"plugins":{}}"#);
    let ver_err = adapter.scan("evener", &evener_home, &state).unwrap_err();
    assert!(
        matches!(ver_err, TackError::Config { path: Some(ref p), .. } if p == &installed_path),
        "expected path-annotated Config error for version 3, got {ver_err:?}"
    );

    env.write_file(&installed_path, "{broken");
    let json_err = adapter.scan("evener", &evener_home, &state).unwrap_err();
    assert!(
        matches!(json_err, TackError::Config { path: Some(ref p), .. } if p == &installed_path),
        "expected path-annotated Config error for corrupt JSON, got {json_err:?}"
    );
}

#[test]
fn test_evener_scan_classifies_in_place_catalog_git_and_harness_local() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();

    let in_place_dir = env.home.join("projects/in-place-plugin");
    env.write_file(
        in_place_dir.join(".claude-plugin/plugin.json"),
        r#"{"name":"in-place-plugin"}"#,
    );
    let in_place_canon = std::fs::canonicalize(&in_place_dir).unwrap();

    env.write_file(
        evener_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&json!({
            "in-place-mp": {
                "source": { "source": "directory", "path": in_place_canon },
                "installLocation": in_place_canon,
                "lastUpdated": "2026-12-10T00:00:00.000Z"
            },
            "claude-plugins-official": {
                "source": { "source": "github", "repo": "anthropics/claude-plugins-official" },
                "installLocation": evener_home.join("plugins/marketplaces/claude-plugins-official"),
                "lastUpdated": "2026-12-10T00:00:00.000Z"
            },
            "git-mp": {
                "source": { "source": "github", "repo": "acme/marketplace", "ref": "release" },
                "installLocation": evener_home.join("plugins/marketplaces/git-mp"),
                "lastUpdated": "2026-12-10T00:00:00.000Z"
            }
        }))
        .unwrap(),
    );

    env.write_file(
        evener_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "plugins": {
                "in-place-plugin@in-place-mp": [{
                    "installPath": in_place_canon,
                    "version": "1.0.0",
                    "enabled": true,
                    "autoUpgrade": false,
                    "source": { "source": "directory", "path": "./", "rel": true }
                }],
                "linear@claude-plugins-official": [{
                    "installPath": evener_home.join("plugins/cache/claude-plugins-official/linear/1.0.0"),
                    "version": "1.0.0",
                    "enabled": true,
                    "autoUpgrade": true
                }],
                "gh-plugin@my-gh": [{
                    "installPath": evener_home.join("plugins/cache/my-gh/gh-plugin/1.2.0"),
                    "version": "1.2.0",
                    "enabled": true,
                    "source": { "source": "github", "repo": "acme/gh-plugin", "ref": "v1.2.0" }
                }],
                "url-plugin@my-url": [{
                    "installPath": evener_home.join("plugins/cache/my-url/url-plugin/0.5.0"),
                    "version": "0.5.0",
                    "enabled": true,
                    "source": { "source": "url", "url": "https://git.example.com/acme/url-plugin.git", "ref": "main" }
                }],
                "subdir-plugin@my-sub": [{
                    "installPath": evener_home.join("plugins/cache/my-sub/subdir-plugin/0.1.0"),
                    "version": "0.1.0",
                    "enabled": true,
                    "source": {
                        "source": "git-subdir",
                        "url": "https://github.com/acme/monorepo.git",
                        "path": "plugins/subdir",
                        "ref": "dev"
                    }
                }],
                "rel-git@git-mp": [{
                    "installPath": evener_home.join("plugins/cache/git-mp/rel-git/2.0.0"),
                    "version": "2.0.0",
                    "enabled": true,
                    "source": { "source": "directory", "path": "./plugins/rel-git", "rel": true }
                }],
                "orphan@missing-mp": [{
                    "installPath": evener_home.join("plugins/cache/missing-mp/orphan/1.0.0"),
                    "version": "1.0.0",
                    "enabled": true
                }],
                "alpha@beta@custom-mp": [{
                    "installPath": evener_home.join("plugins/cache/custom-mp/alpha-beta/1.0.0"),
                    "version": "1.0.0",
                    "enabled": false
                }]
            }
        }))
        .unwrap(),
    );

    let adapter = EvenerAdapter;
    let state = env.new_state();
    let scanned = adapter.scan("evener", &evener_home, &state).unwrap();
    assert_eq!(scanned.len(), 8);

    let by_sel = |sel: &str| scanned.iter().find(|p| p.selector == sel).unwrap();

    let in_place = by_sel("in-place-plugin@in-place-mp");
    assert_eq!(in_place.native_id, "in-place-plugin");
    assert!(in_place.enabled);
    assert_eq!(in_place.origin, ObservedOrigin::LocalPath(in_place_canon));

    let linear = by_sel("linear@claude-plugins-official");
    assert_eq!(linear.native_id, "linear");
    assert!(linear.enabled);
    assert_eq!(
        linear.origin,
        ObservedOrigin::OfficialCatalog {
            marketplace: "claude-plugins-official".to_string(),
            selector: "linear@claude-plugins-official".to_string(),
        }
    );

    let gh = by_sel("gh-plugin@my-gh");
    assert_eq!(
        gh.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/acme/gh-plugin.git".to_string(),
            rev: Some("v1.2.0".to_string()),
            subpath: None,
            marketplace: Some("my-gh".to_string()),
        }
    );

    let url = by_sel("url-plugin@my-url");
    assert_eq!(
        url.origin,
        ObservedOrigin::GitUrl {
            url: "https://git.example.com/acme/url-plugin.git".to_string(),
            rev: Some("main".to_string()),
            subpath: None,
            marketplace: Some("my-url".to_string()),
        }
    );

    let subdir = by_sel("subdir-plugin@my-sub");
    assert_eq!(
        subdir.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/acme/monorepo.git".to_string(),
            rev: Some("dev".to_string()),
            subpath: Some("plugins/subdir".to_string()),
            marketplace: Some("my-sub".to_string()),
        }
    );

    let rel_git = by_sel("rel-git@git-mp");
    assert_eq!(
        rel_git.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/acme/marketplace.git".to_string(),
            rev: Some("release".to_string()),
            subpath: Some("plugins/rel-git".to_string()),
            marketplace: Some("git-mp".to_string()),
        }
    );

    let orphan = by_sel("orphan@missing-mp");
    assert!(matches!(orphan.origin, ObservedOrigin::HarnessLocal { .. }));

    // Last-`@` splitting and `enabled: false`
    let multi_at = by_sel("alpha@beta@custom-mp");
    assert_eq!(multi_at.native_id, "alpha@beta");
    assert!(!multi_at.enabled);
    assert!(matches!(
        multi_at.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));
}

#[test]
fn test_evener_wire_source_direct_directory_and_wrapper_fallback() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();
    let adapter = EvenerAdapter;

    // 1. DirectDirectory: plugin with clean .claude-plugin/marketplace.json ("name": "acme-dev", "source": "./")
    let direct_root = env.home.join("projects/my-tool");
    env.write_file(
        direct_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool","version":"1.0.0"}"#,
    );
    env.write_file(
        direct_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"acme-dev","owner":{"name":"Acme"},"plugins":[{"name":"my-tool","source":"./"}]}"#,
    );
    let direct_root = std::fs::canonicalize(&direct_root).unwrap();
    let direct_det = detect_plugin(&direct_root).unwrap();
    let direct_spec = PluginSpec::Source {
        path: Some("~/projects/my-tool".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    // 2. WrapperDirectory: plugin without marketplace.json
    let no_mp_root = env.home.join("projects/no-mp-tool");
    env.write_file(
        no_mp_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"no-mp-tool","version":"2.1.0"}"#,
    );
    let no_mp_root = std::fs::canonicalize(&no_mp_root).unwrap();
    let no_mp_det = detect_plugin(&no_mp_root).unwrap();
    let no_mp_spec = PluginSpec::Source {
        path: Some("~/projects/no-mp-tool".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    // 3. WrapperDirectory: codex-only plugin with only .codex-plugin/plugin.json and no version
    let codex_only_root = env.home.join("projects/codex-only");
    env.write_file(
        codex_only_root.join(".codex-plugin/plugin.json"),
        r#"{"name":"codex-only"}"#,
    );
    let codex_only_root = std::fs::canonicalize(&codex_only_root).unwrap();
    let codex_only_det = detect_plugin(&codex_only_root).unwrap();
    let codex_only_spec = PluginSpec::Source {
        path: Some("~/projects/codex-only".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    // 4. Colliding marketplace name ("acme-dev" already points to direct_root) and tack-prefixed local marketplace
    let colliding_root = env.home.join("projects/colliding-tool");
    env.write_file(
        colliding_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"colliding-tool","version":"0.2.0"}"#,
    );
    env.write_file(
        colliding_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"acme-dev","plugins":[{"name":"colliding-tool","source":"./"}]}"#,
    );
    let colliding_root = std::fs::canonicalize(&colliding_root).unwrap();
    let colliding_det = detect_plugin(&colliding_root).unwrap();

    let tack_named_root = env.home.join("projects/tack-named");
    env.write_file(
        tack_named_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"tack-named","version":"0.3.0"}"#,
    );
    env.write_file(
        tack_named_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"tack-reserved","plugins":[{"name":"tack-named","source":"./"}]}"#,
    );
    let tack_named_root = std::fs::canonicalize(&tack_named_root).unwrap();
    let tack_named_det = detect_plugin(&tack_named_root).unwrap();

    let guard = env.source_protection(vec![
        direct_root.clone(),
        no_mp_root.clone(),
        codex_only_root.clone(),
        colliding_root.clone(),
        tack_named_root.clone(),
    ]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // Wire DirectDirectory
    let direct_rec = {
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
                "evener",
                &evener_home,
                "my-tool",
                &direct_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(direct_rec.mode, SyncMode::LiveLink);
    assert!(direct_rec.owned_by_tack);
    assert_eq!(direct_rec.native_ids.plugin_id, "my-tool");
    assert_eq!(
        direct_rec.native_ids.marketplace_id.as_deref(),
        Some("acme-dev")
    );

    let known = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    assert_eq!(
        known["acme-dev"]["source"],
        json!({ "source": "directory", "path": direct_root })
    );
    assert_eq!(known["acme-dev"]["installLocation"], json!(direct_root));

    let installed = env.read_json(evener_home.join("plugins/installed_plugins.json"));
    assert_eq!(installed["version"], 2);
    let direct_entry = &installed["plugins"]["my-tool@acme-dev"][0];
    assert_eq!(direct_entry["installPath"], json!(direct_root));
    assert_eq!(direct_entry["version"], "1.0.0");
    assert_eq!(direct_entry["autoUpgrade"], false);
    assert_eq!(direct_entry["enabled"], true);
    assert_eq!(
        direct_entry["source"],
        json!({ "source": "directory", "path": "./", "rel": true })
    );
    assert_eq!(
        env.file_mode(evener_home.join("plugins/installed_plugins.json")),
        0o644
    );
    assert_eq!(
        env.file_mode(evener_home.join("plugins/known_marketplaces.json")),
        0o644
    );
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "my-tool",
                &direct_spec,
                Some(&direct_det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(direct_root.clone())
    );

    // Wire WrapperDirectory (no marketplace.json) and WrapperDirectory (codex-only, alias tack_id)
    let no_mp_rec = {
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
                "evener",
                &evener_home,
                "no-mp-alias",
                &no_mp_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(
        no_mp_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-no-mp-alias")
    );
    let wrapper_mp_path = env
        .paths
        .evener_mp_dir
        .join("tack-no-mp-alias/.claude-plugin/marketplace.json");
    assert_eq!(env.file_mode(&wrapper_mp_path), 0o644);
    let wrapper_mp_json = env.read_json(&wrapper_mp_path);
    assert_eq!(wrapper_mp_json["name"], "tack-no-mp-alias");
    assert_eq!(wrapper_mp_json["owner"]["name"], "tack");
    assert_eq!(
        wrapper_mp_json["plugins"][0],
        json!({
            "name": "no-mp-tool",
            "source": { "source": "directory", "path": no_mp_root }
        })
    );
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "no-mp-alias",
                &no_mp_spec,
                Some(&no_mp_det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(no_mp_root.clone())
    );

    let codex_rec = {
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
                "evener",
                &evener_home,
                "codex-only",
                &codex_only_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(
        codex_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-codex-only")
    );
    let installed = env.read_json(evener_home.join("plugins/installed_plugins.json"));
    let codex_entry = &installed["plugins"]["codex-only@tack-codex-only"][0];
    assert_eq!(codex_entry["installPath"], json!(codex_only_root));
    assert_eq!(codex_entry["version"], "unknown");
    assert_eq!(codex_entry["autoUpgrade"], false);
    assert_eq!(
        codex_entry["source"],
        json!({ "source": "directory", "path": codex_only_root })
    );
    let known = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    assert_eq!(
        std::fs::canonicalize(
            known["tack-codex-only"]["installLocation"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        std::fs::canonicalize(env.paths.evener_mp_dir.join("tack-codex-only")).unwrap()
    );
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "codex-only",
                &codex_only_spec,
                Some(&codex_only_det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(codex_only_root)
    );

    // Wire colliding marketplace ("acme-dev" already taken by direct_root) -> falls back to tack-colliding-tool without overwriting acme-dev
    let colliding_rec = {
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
                "evener",
                &evener_home,
                "colliding-tool",
                &colliding_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(
        colliding_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-colliding-tool")
    );
    let known_after_collision = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    assert_eq!(
        known_after_collision["acme-dev"]["installLocation"],
        json!(direct_root)
    );

    // Wire repo whose local_marketplace_name starts with "tack-" -> falls back to tack-tack-named
    let tack_named_rec = {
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
                "evener",
                &evener_home,
                "tack-named",
                &tack_named_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(
        tack_named_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-tack-named")
    );
    assert!(
        env.read_json(evener_home.join("plugins/known_marketplaces.json"))
            .get("tack-reserved")
            .is_none()
    );

    assert!(
        runner.calls().is_empty(),
        "Evener source wiring must never invoke subprocesses"
    );
}

#[test]
fn test_evener_wire_source_migrates_cached_install_and_syncs_version_and_autoupgrade() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();

    let cache_dir = evener_home.join("plugins/cache/superpowers-marketplace/superpowers/1.0.0");
    env.write_file(cache_dir.join("cached-sentinel.txt"), "keep-cache");
    let store_format_path = evener_home.join("plugins/store-format.json");
    let store_format_body = r#"{"version":1,"managed_content":"clean"}"#;
    env.write_file(&store_format_path, store_format_body);

    let initial_installed_at = "2026-01-01T00:00:00Z";
    env.write_file(
        evener_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&json!({
            "superpowers-marketplace": {
                "source": { "source": "github", "repo": "obra/superpowers-marketplace" },
                "installLocation": evener_home.join("plugins/marketplaces/superpowers-marketplace"),
                "lastUpdated": "2026-01-01T00:00:00Z"
            }
        }))
        .unwrap(),
    );
    env.write_file(
        evener_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&json!({
            "version": 1,
            "plugins": {
                "superpowers@superpowers-marketplace": [{
                    "installPath": cache_dir,
                    "version": "1.0.0",
                    "gitCommitSha": "deadbeef",
                    "installedAt": initial_installed_at,
                    "lastUpdated": "2026-01-01T00:00:00Z",
                    "enabled": true,
                    "autoUpgrade": true,
                    "source": { "source": "directory", "path": "./", "rel": true }
                }]
            }
        }))
        .unwrap(),
    );

    let sp_root = env.home.join("projects/superpowers");
    env.write_file(
        sp_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"superpowers","version":"1.0.0"}"#,
    );
    let sp_root = std::fs::canonicalize(&sp_root).unwrap();
    let sp_det_v1 = detect_plugin(&sp_root).unwrap();
    let sp_spec = PluginSpec::Source {
        path: Some("~/projects/superpowers".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = EvenerAdapter;
    let guard = env.source_protection(vec![sp_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // 1. Pre-existing cached install -> SnapshotDrift
    let status_before = adapter
        .status(
            "evener",
            &evener_home,
            "superpowers",
            &sp_spec,
            Some(&sp_det_v1),
            &state,
        )
        .unwrap();
    assert!(
        matches!(status_before, TargetStatus::SnapshotDrift(_)),
        "expected SnapshotDrift for cached install, got {status_before:?}"
    );

    // 2. wire_source migrates to live in-place selector, removes old selector, preserves installedAt,
    //    forces autoUpgrade: false, preserves user-owned superpowers-marketplace, and leaves cache/ + store-format.json intact.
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
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "superpowers",
                &sp_det_v1,
                true,
            )
            .unwrap();
    }

    let installed_after = env.read_json(evener_home.join("plugins/installed_plugins.json"));
    assert_eq!(installed_after["version"], 2);
    assert!(
        installed_after["plugins"]
            .get("superpowers@superpowers-marketplace")
            .is_none()
    );
    let migrated_entry = &installed_after["plugins"]["superpowers@tack-superpowers"][0];
    assert_eq!(migrated_entry["installPath"], json!(sp_root));
    assert_eq!(migrated_entry["version"], "1.0.0");
    assert_eq!(migrated_entry["installedAt"], initial_installed_at);
    assert_eq!(migrated_entry["autoUpgrade"], false);
    assert_eq!(migrated_entry["enabled"], true);

    let known_after = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    assert!(known_after.get("superpowers-marketplace").is_some());
    assert!(known_after.get("tack-superpowers").is_some());
    assert!(cache_dir.join("cached-sentinel.txt").is_file());
    assert_eq!(
        std::fs::read_to_string(&store_format_path).unwrap(),
        store_format_body
    );
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v1),
                &state
            )
            .unwrap(),
        TargetStatus::Live(sp_root.clone())
    );

    // 3. Flipping autoUpgrade to true on disk triggers SnapshotDrift, and re-wiring restores false.
    let mut patched = installed_after.clone();
    patched["plugins"]["superpowers@tack-superpowers"][0]["autoUpgrade"] = json!(true);
    env.write_file(
        evener_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&patched).unwrap(),
    );
    assert!(matches!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v1),
                &state
            )
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));

    // 4. Bumping version in plugin.json from 1.0.0 to 1.1.0 makes status return SnapshotDrift; re-wiring syncs to 1.1.0 -> Live.
    env.write_file(
        sp_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"superpowers","version":"1.1.0"}"#,
    );
    let sp_det_v2 = detect_plugin(&sp_root).unwrap();
    assert!(matches!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));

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
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "superpowers",
                &sp_det_v2,
                true,
            )
            .unwrap();
    }
    let installed_v2 = env.read_json(evener_home.join("plugins/installed_plugins.json"));
    assert_eq!(
        installed_v2["plugins"]["superpowers@tack-superpowers"][0]["version"],
        "1.1.0"
    );
    assert_eq!(
        installed_v2["plugins"]["superpowers@tack-superpowers"][0]["autoUpgrade"],
        false
    );
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::Live(sp_root.clone())
    );

    // 5. Tampering with wrapper marketplace.json triggers SnapshotDrift; re-wiring heals it.
    let wrapper_mp_json = env
        .paths
        .evener_mp_dir
        .join("tack-superpowers/.claude-plugin/marketplace.json");
    env.write_file(&wrapper_mp_json, "{not-valid-json");
    assert!(matches!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));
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
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "superpowers",
                &sp_det_v2,
                true,
            )
            .unwrap();
    }
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "superpowers",
                &sp_spec,
                Some(&sp_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::Live(sp_root)
    );
}

#[test]
fn test_evener_wire_source_respects_store_flock_contention() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let evener_home = env.init_evener();
    let lock_path = evener_home.join("plugins/.lock");
    let known_path = evener_home.join("plugins/known_marketplaces.json");

    let plugin_root = env.home.join("projects/flock-plugin");
    env.write_file(
        plugin_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"flock-plugin","version":"1.0.0"}"#,
    );
    let plugin_root = std::fs::canonicalize(&plugin_root).unwrap();
    let det = detect_plugin(&plugin_root).unwrap();

    let (tx, rx) = mpsc::channel();
    let lock_path_bg = lock_path.clone();
    let known_path_bg = known_path.clone();

    let handle = std::thread::spawn(move || {
        let _lock = TackLock::acquire_exclusive(&lock_path_bg).expect("acquire bg lock");
        tx.send(()).expect("signal lock acquired");
        std::thread::sleep(Duration::from_millis(150));
        let sentinel = serde_json::to_string_pretty(&json!({
            "concurrent-sentinel": {
                "source": { "source": "github", "repo": "acme/sentinel" },
                "installLocation": "/tmp/sentinel",
                "lastUpdated": "2026-12-10T00:00:00.000Z"
            }
        }))
        .unwrap();
        std::fs::write(&known_path_bg, sentinel).expect("write sentinel under lock");
    });

    rx.recv().expect("wait for bg thread to acquire lock");
    let started = Instant::now();

    let adapter = EvenerAdapter;
    let guard = env.source_protection(vec![plugin_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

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
            .wire_source(&mut ctx, "evener", &evener_home, "flock-plugin", &det, true)
            .unwrap();
    }
    let elapsed = started.elapsed();
    handle.join().expect("join bg thread");

    assert!(
        elapsed >= Duration::from_millis(80),
        "wire_source did not wait for plugins/.lock contention (elapsed={elapsed:?})"
    );

    let known = env.read_json(&known_path);
    assert!(
        known.get("concurrent-sentinel").is_some(),
        "sentinel marketplace written by lock holder was lost: {known}"
    );
    assert!(
        known.get("tack-flock-plugin").is_some(),
        "tack wrapper marketplace missing after concurrent wire_source: {known}"
    );
}

#[test]
fn test_evener_set_enabled_and_unwire_preserve_fields_and_cache() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();
    let adapter = EvenerAdapter;

    // 1. Seed symlinked installed_plugins.json (mode 0600) with a catalog entry containing rich metadata.
    let dotfiles_installed = env.home.join("dotfiles/installed_plugins.json");
    let initial_last_updated = "2026-01-01T00:00:00.000Z";
    let cache_file =
        evener_home.join("plugins/cache/claude-plugins-official/linear/1.0.0/keep.txt");
    env.write_file(&cache_file, "keep-catalog-cache");
    env.write_file_mode(
        &dotfiles_installed,
        &serde_json::to_string_pretty(&json!({
            "version": 2,
            "plugins": {
                "linear@claude-plugins-official": [{
                    "installPath": evener_home.join("plugins/cache/claude-plugins-official/linear/1.0.0"),
                    "version": "1.0.0",
                    "gitCommitSha": "abc123def",
                    "installedAt": "2026-01-01T00:00:00.000Z",
                    "lastUpdated": initial_last_updated,
                    "enabled": true,
                    "autoUpgrade": true,
                    "source": { "source": "github", "repo": "anthropics/claude-plugins-official" },
                    "note": "keep-user-note"
                }]
            }
        }))
        .unwrap(),
        0o600,
    );
    let installed_link = evener_home.join("plugins/installed_plugins.json");
    std::os::unix::fs::symlink(&dotfiles_installed, &installed_link).unwrap();

    let cat_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::Catalog,
        native_ids: NativeIds {
            plugin_id: "linear".to_string(),
            marketplace_id: Some("claude-plugins-official".to_string()),
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };

    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // Disable then re-enable catalog entry via set_enabled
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
            .set_enabled(&mut ctx, "evener", &evener_home, "linear", &cat_rec, false)
            .unwrap()
    };
    assert_eq!(disabled.disposition, Disposition::ManagedDisabled);
    assert!(
        std::fs::symlink_metadata(&installed_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(env.file_mode(&dotfiles_installed), 0o600);

    let after_disable = env.read_json(&dotfiles_installed);
    let entry_disabled = &after_disable["plugins"]["linear@claude-plugins-official"][0];
    assert_eq!(entry_disabled["enabled"], false);
    assert_eq!(entry_disabled["autoUpgrade"], true);
    assert_eq!(entry_disabled["installedAt"], "2026-01-01T00:00:00.000Z");
    assert_eq!(entry_disabled["gitCommitSha"], "abc123def");
    assert_eq!(
        entry_disabled["source"],
        json!({ "source": "github", "repo": "anthropics/claude-plugins-official" })
    );
    assert_eq!(entry_disabled["note"], "keep-user-note");
    assert_ne!(entry_disabled["lastUpdated"], initial_last_updated);

    let reenabled = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "evener", &evener_home, "linear", &disabled, true)
            .unwrap()
    };
    assert_eq!(reenabled.disposition, Disposition::ManagedActive);
    let after_enable = env.read_json(&dotfiles_installed);
    let entry_enabled = &after_enable["plugins"]["linear@claude-plugins-official"][0];
    assert_eq!(entry_enabled["enabled"], true);
    assert_eq!(entry_enabled["autoUpgrade"], true);
    assert_eq!(entry_enabled["note"], "keep-user-note");

    // 2. unwire wrapper source removes selector + wrapper dir + tack marketplace, preserves plugin_root and cache/
    let wrap_root = env.home.join("projects/wrap-plugin");
    env.write_file(
        wrap_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"wrap-plugin","version":"1.0.0"}"#,
    );
    let wrap_root = std::fs::canonicalize(&wrap_root).unwrap();
    let wrap_det = detect_plugin(&wrap_root).unwrap();

    // Also test a DirectDirectory marketplace that user pre-owned ("user-mp") and another that user later repointed ("repointed-mp").
    let user_root = env.home.join("projects/user-plugin");
    env.write_file(
        user_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"user-plugin","version":"1.0.0"}"#,
    );
    env.write_file(
        user_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"user-mp","plugins":[{"name":"user-plugin","source":"./"}]}"#,
    );
    let user_root = std::fs::canonicalize(&user_root).unwrap();
    let user_det = detect_plugin(&user_root).unwrap();

    let repointed_root = env.home.join("projects/repointed-plugin");
    env.write_file(
        repointed_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"repointed-plugin","version":"1.0.0"}"#,
    );
    env.write_file(
        repointed_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"repointed-mp","plugins":[{"name":"repointed-plugin","source":"./"}]}"#,
    );
    let repointed_root = std::fs::canonicalize(&repointed_root).unwrap();
    let repointed_det = detect_plugin(&repointed_root).unwrap();

    // Pre-seed user-mp in known_marketplaces.json BEFORE wiring user-plugin so user-mp is user-owned!
    env.write_file(
        evener_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&json!({
            "user-mp": {
                "source": { "source": "directory", "path": user_root },
                "installLocation": user_root,
                "lastUpdated": "2026-01-01T00:00:00.000Z"
            }
        }))
        .unwrap(),
    );

    let guard = env.source_protection(vec![
        wrap_root.clone(),
        user_root.clone(),
        repointed_root.clone(),
    ]);

    let (wrap_rec, user_rec, repointed_rec) = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let w = adapter
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "wrap-plugin",
                &wrap_det,
                true,
            )
            .unwrap();
        let u = adapter
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "user-plugin",
                &user_det,
                true,
            )
            .unwrap();
        let r = adapter
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                "repointed-plugin",
                &repointed_det,
                true,
            )
            .unwrap();
        (w, u, r)
    };
    assert!(
        !state
            .marketplace("evener", "user-mp")
            .unwrap()
            .owned_by_tack
    );
    assert!(
        state
            .marketplace("evener", "repointed-mp")
            .unwrap()
            .owned_by_tack
    );

    // User manually repoints repointed-mp in known_marketplaces.json to another path
    let other_dir = env.home.join("projects/elsewhere");
    std::fs::create_dir_all(&other_dir).unwrap();
    let mut km = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    km["repointed-mp"] = json!({
        "source": { "source": "directory", "path": other_dir },
        "installLocation": other_dir
    });
    env.write_file(
        evener_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&km).unwrap(),
    );

    // Unwire all three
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
            .unwire(&mut ctx, "evener", &evener_home, "wrap-plugin", &wrap_rec)
            .unwrap();
        adapter
            .unwire(&mut ctx, "evener", &evener_home, "user-plugin", &user_rec)
            .unwrap();
        adapter
            .unwire(
                &mut ctx,
                "evener",
                &evener_home,
                "repointed-plugin",
                &repointed_rec,
            )
            .unwrap();
    }

    assert!(
        !env.paths.evener_mp_dir.join("tack-wrap-plugin").exists(),
        "wrapper marketplace dir must be removed on unwire"
    );
    assert!(wrap_root.join(".claude-plugin/plugin.json").is_file());
    assert!(user_root.join(".claude-plugin/plugin.json").is_file());
    assert!(repointed_root.join(".claude-plugin/plugin.json").is_file());
    assert!(cache_file.is_file());

    let installed_final = env.read_json(&dotfiles_installed);
    assert!(
        installed_final["plugins"]
            .get("wrap-plugin@tack-wrap-plugin")
            .is_none()
    );
    assert!(
        installed_final["plugins"]
            .get("user-plugin@user-mp")
            .is_none()
    );
    assert!(
        installed_final["plugins"]
            .get("repointed-plugin@repointed-mp")
            .is_none()
    );

    let known_final = env.read_json(evener_home.join("plugins/known_marketplaces.json"));
    assert!(known_final.get("tack-wrap-plugin").is_none());
    assert!(
        known_final.get("user-mp").is_some(),
        "user-owned marketplace must not be removed"
    );
    assert!(
        known_final.get("repointed-mp").is_some(),
        "user-repointed marketplace must not be removed"
    );
}

#[test]
fn test_evener_wire_catalog_uses_xdg_config_home_and_rejects_non_evener_home() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();
    let expected_xdg_config_home = evener_home.parent().unwrap().to_path_buf();
    let lock_path = evener_home.join("plugins/.lock");

    let runner = RecordingRunner::with_handler({
        let expected_xdg = expected_xdg_config_home.clone();
        let lock_path = lock_path.clone();
        move |spec, neutral_cwd| {
            assert_eq!(spec.program, "evener");
            assert_eq!(
                spec.args,
                vec![
                    "plugin",
                    "install",
                    "--yes",
                    "linear@claude-plugins-official"
                ]
            );
            assert_eq!(
                spec.env,
                vec![("XDG_CONFIG_HOME".to_string(), expected_xdg.clone())]
            );

            // Prove tack does NOT hold plugins/.lock while spawning `evener` (otherwise evener would deadlock).
            let lock = TackLock::try_acquire_exclusive(&lock_path)
                .expect("tack must not hold plugins/.lock while spawning evener CLI");
            drop(lock);

            let target_plugins_dir = spec
                .env
                .iter()
                .find(|(k, _)| k == "XDG_CONFIG_HOME")
                .unwrap()
                .1
                .join("evener/plugins");
            std::fs::create_dir_all(&target_plugins_dir).unwrap();
            std::fs::write(
                target_plugins_dir.join("installed_plugins.json"),
                serde_json::to_string_pretty(&json!({
                    "version": 2,
                    "plugins": {
                        "linear@claude-plugins-official": [{
                            "installPath": target_plugins_dir.join("cache/claude-plugins-official/linear/1.0.0"),
                            "version": "1.0.0",
                            "installedAt": "2026-12-10T00:00:00.000Z",
                            "lastUpdated": "2026-12-10T00:00:00.000Z",
                            "enabled": true,
                            "autoUpgrade": true
                        }]
                    }
                }))
                .unwrap(),
            )
            .unwrap();
            let _ = neutral_cwd;
            Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "installed".to_string(),
                stderr: String::new(),
            })
        }
    });

    let adapter = EvenerAdapter;
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let mut state = env.new_state();

    // 1. Install catalog plugin with enabled = false -> runs evener with XDG_CONFIG_HOME, then toggles enabled = false under lock.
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
                "evener",
                &evener_home,
                "linear",
                "linear@claude-plugins-official",
                false,
            )
            .unwrap()
    };

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].neutral_cwd, env.paths.empty_cwd);
    assert_eq!(
        calls[0].spec.env,
        vec![("XDG_CONFIG_HOME".to_string(), expected_xdg_config_home)]
    );
    assert_eq!(rec.mode, SyncMode::Catalog);
    assert_eq!(rec.disposition, Disposition::ManagedDisabled);
    assert_eq!(rec.native_ids.plugin_id, "linear");
    assert_eq!(
        rec.native_ids.marketplace_id.as_deref(),
        Some("claude-plugins-official")
    );
    assert!(
        !state
            .marketplace("evener", "claude-plugins-official")
            .unwrap()
            .owned_by_tack
    );

    let spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Evener,
            "linear@claude-plugins-official".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("evener", &evener_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );

    // Re-enable via wire_catalog -> already installed, does NOT spawn `evener` again, status returns Catalog(...)
    runner.clear();
    let rec_enabled = {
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
                "evener",
                &evener_home,
                "linear",
                "linear@claude-plugins-official",
                true,
            )
            .unwrap()
    };
    assert!(runner.calls().is_empty());
    assert_eq!(rec_enabled.disposition, Disposition::ManagedActive);
    assert_eq!(
        adapter
            .status("evener", &evener_home, "linear", &spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("linear@claude-plugins-official".to_string())
    );

    // Unsupported when catalog lacks TargetKind::Evener
    let no_evener_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Claude,
            "linear@claude-plugins-official".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "evener",
                &evener_home,
                "linear",
                &no_evener_spec,
                None,
                &state
            )
            .unwrap(),
        TargetStatus::Unsupported
    );

    // 2. Custom home not ending in `/evener` rejects wire_catalog with TackError::Config without spawning `evener`,
    //    whereas wire_source succeeds on that exact custom home path.
    let custom_home = env.home.join(".evener-custom");
    std::fs::create_dir_all(custom_home.join("plugins")).unwrap();
    runner.clear();

    let custom_cat_err = {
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
                "evener-custom",
                &custom_home,
                "linear",
                "linear@claude-plugins-official",
                true,
            )
            .unwrap_err()
    };
    assert!(
        matches!(custom_cat_err, TackError::Config { .. }),
        "expected TackError::Config for non-/evener home, got {custom_cat_err:?}"
    );
    assert!(runner.calls().is_empty());

    let src_root = env.home.join("projects/custom-src");
    env.write_file(
        src_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"custom-src","version":"1.0.0"}"#,
    );
    let src_root = std::fs::canonicalize(&src_root).unwrap();
    let src_det = detect_plugin(&src_root).unwrap();
    let custom_guard = env.source_protection(vec![src_root.clone()]);
    let custom_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &custom_guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "evener-custom",
                &custom_home,
                "custom-src",
                &src_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(custom_rec.mode, SyncMode::LiveLink);
    assert!(custom_home.join("plugins/installed_plugins.json").is_file());

    // 3. Invalid / dash-prefixed / reserved marketplace catalog selectors are rejected without spawning `evener`.
    runner.clear();
    for bad_sel in ["-evil", "--install@mp", "linear@.staging", "linear@.old"] {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(
            adapter
                .wire_catalog(&mut ctx, "evener", &evener_home, "bad", bad_sel, true)
                .is_err(),
            "wire_catalog must reject {bad_sel:?}"
        );
    }
    assert!(runner.calls().is_empty());
}

#[test]
fn test_evener_source_protection_and_identifier_validation() {
    let env = TestEnv::new();
    let evener_home = env.init_evener();
    let adapter = EvenerAdapter;

    let inside_plugins = evener_home.join("plugins/cache/local-evil");
    env.write_file(
        inside_plugins.join(".claude-plugin/plugin.json"),
        r#"{"name":"local-evil"}"#,
    );
    let inside_plugins_det = detect_plugin(&inside_plugins).unwrap();

    let inside_wrapper = env.paths.evener_mp_dir.join("tack-evil/plugin");
    env.write_file(
        inside_wrapper.join(".claude-plugin/plugin.json"),
        r#"{"name":"wrapper-evil"}"#,
    );
    let inside_wrapper_det = detect_plugin(&inside_wrapper).unwrap();

    let safe_root = env.home.join("projects/safe-plugin");
    env.write_file(
        safe_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"safe-plugin","version":"1.0.0"}"#,
    );
    let safe_root = std::fs::canonicalize(&safe_root).unwrap();
    let safe_det = detect_plugin(&safe_root).unwrap();

    let guard = env.source_protection(vec![safe_root]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    for (tack_id, det) in [
        ("local-evil", &inside_plugins_det),
        ("wrapper-evil", &inside_wrapper_det),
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
                .wire_source(&mut ctx, "evener", &evener_home, tack_id, det, true)
                .unwrap_err()
        };
        assert!(
            matches!(err, TackError::SourceProtection { .. }),
            "expected SourceProtection for {tack_id}, got {err:?}"
        );
    }
    assert!(inside_plugins.join(".claude-plugin/plugin.json").is_file());
    assert!(inside_wrapper.join(".claude-plugin/plugin.json").is_file());

    // Invalid tack_ids (`../bad`, `bad@id`, `-flag`, `.`) rejected cleanly.
    for bad_tack_id in ["../bad", "bad@id", "-flag", "."] {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let wire_err = adapter
            .wire_source(
                &mut ctx,
                "evener",
                &evener_home,
                bad_tack_id,
                &safe_det,
                true,
            )
            .unwrap_err();
        assert!(
            matches!(wire_err, TackError::InvalidIdentifier { .. }),
            "expected InvalidIdentifier for tack_id {bad_tack_id:?}, got {wire_err:?}"
        );
    }

    // Invalid native_ids / marketplace names rejected on set_enabled and unwire.
    for bad_mp in [".staging", ".old", "foo@bar", "../escape"] {
        let bad_rec = PluginRecord {
            disposition: Disposition::ManagedActive,
            owned_by_tack: true,
            mode: SyncMode::LiveLink,
            native_ids: NativeIds {
                plugin_id: "safe-plugin".to_string(),
                marketplace_id: Some(bad_mp.to_string()),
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
        assert!(
            matches!(
                adapter
                    .set_enabled(
                        &mut ctx,
                        "evener",
                        &evener_home,
                        "safe-plugin",
                        &bad_rec,
                        false
                    )
                    .unwrap_err(),
                TackError::InvalidIdentifier { .. }
            ),
            "set_enabled must reject marketplace {bad_mp:?}"
        );
        assert!(
            matches!(
                adapter
                    .unwire(&mut ctx, "evener", &evener_home, "safe-plugin", &bad_rec)
                    .unwrap_err(),
                TackError::InvalidIdentifier { .. }
            ),
            "unwire must reject marketplace {bad_mp:?}"
        );
    }
}
