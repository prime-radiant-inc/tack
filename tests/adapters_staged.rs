mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tack::TackError;
use tack::adapters::claude::ClaudeAdapter;
use tack::adapters::codex::CodexAdapter;
use tack::adapters::qwen::QwenAdapter;
use tack::adapters::{AdapterContext, ObservedOrigin, TargetAdapter, TargetStatus};
use tack::config::{PluginSpec, TargetKind};
use tack::detect::{CodexMode, detect_plugin};
use tack::fs_atomic::{CommandOutput, CommandRunner};
use tack::state::{Disposition, NativeIds, PluginRecord, SyncMode};

use common::{RecordingRunner, TestEnv};

fn init_codex_home(env: &TestEnv) -> PathBuf {
    let dir = env.codex_home();
    std::fs::create_dir_all(&dir).expect("create fake codex home");
    dir
}

fn copy_dir_recursive_for_fake_codex(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create fake cache dst dir");
    for entry_res in std::fs::read_dir(src).expect("read staged plugin dir") {
        let entry = entry_res.expect("read entry");
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&src_path).expect("stat src");
        if meta.is_dir() {
            copy_dir_recursive_for_fake_codex(&src_path, &dst_path);
        } else if meta.is_file() {
            std::fs::copy(&src_path, &dst_path).expect("copy staged file to cache");
            let mode = meta.permissions().mode() & 0o777;
            std::fs::set_permissions(&dst_path, std::fs::Permissions::from_mode(mode))
                .expect("preserve mode in fake cache");
        }
    }
}

fn create_codex_case_a_plugin(env: &TestEnv, rel_path: &str, manifest_json: &str) -> PathBuf {
    let root = env.home.join(rel_path);
    env.write_file(root.join(".codex-plugin/plugin.json"), manifest_json);
    env.write_file(
        root.join("skills/build/SKILL.md"),
        "---\nname: build\ndescription: Build skill\n---\n",
    );
    std::fs::canonicalize(&root).expect("canonicalize plugin dir")
}

fn create_codex_case_b_plugin(
    env: &TestEnv,
    rel_path: &str,
    manifest_json: &str,
    with_hooks: bool,
) -> PathBuf {
    let root = env.home.join(rel_path);
    env.write_file(root.join(".codex-plugin/plugin.json"), manifest_json);
    env.write_file(
        root.join("skills/ops/SKILL.md"),
        "---\nname: ops\ndescription: Ops skill\n---\n",
    );
    env.write_file_mode(root.join("scripts/check.sh"), "#!/bin/sh\necho ok\n", 0o755);
    if with_hooks {
        env.write_file(
            root.join("hooks/hooks.json"),
            r#"{"hooks":{"UserPromptSubmit":[{"matcher":"","hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/scripts/check.sh"}]}]}}"#,
        );
    } else {
        env.write_file(
            root.join(".mcp.json"),
            r#"{"mcpServers":{"demo":{"command":"echo","args":["hi"]}}}"#,
        );
    }
    std::fs::canonicalize(&root).expect("canonicalize plugin dir")
}

fn make_case_b_runner(
    env: &TestEnv,
    codex_home: &Path,
    expected_selector: &str,
    mp_name: &str,
    native_name: &str,
    version: &str,
) -> RecordingRunner {
    let expected_selector = expected_selector.to_string();
    let mp_name = mp_name.to_string();
    let native_name = native_name.to_string();
    let version = version.to_string();
    let codex_home = codex_home.to_path_buf();
    let empty_cwd = env.paths.empty_cwd.clone();
    let mp_dir = env.paths.codex_mp_dir.join(&mp_name);

    RecordingRunner::with_handler(move |spec, neutral_cwd| {
        assert_eq!(spec.program, "codex");
        assert_eq!(spec.args, vec!["plugin", "add", expected_selector.as_str()]);
        assert_eq!(neutral_cwd, empty_cwd);
        assert!(
            spec.env
                .iter()
                .any(|(k, v)| k == "CODEX_HOME" && v == &codex_home),
            "expected CODEX_HOME={} in {:?}",
            codex_home.display(),
            spec.env
        );

        let config_raw = std::fs::read_to_string(codex_home.join("config.toml"))
            .expect("config.toml must already register tack marketplace before `codex plugin add`");
        let parsed_cfg: toml_edit::DocumentMut = config_raw.parse().expect("valid config.toml");
        assert!(
            parsed_cfg
                .get("marketplaces")
                .and_then(|m| m.get(&mp_name))
                .is_some(),
            "marketplace {mp_name} must exist in config.toml before codex plugin add"
        );

        let staged_plugin = mp_dir.join("plugin");
        let cache_dst = codex_home
            .join("plugins/cache")
            .join(&mp_name)
            .join(&native_name)
            .join(&version);
        copy_dir_recursive_for_fake_codex(&staged_plugin, &cache_dst);

        let mut doc = parsed_cfg;
        if doc.get("plugins").is_none() {
            let mut tbl = toml_edit::Table::new();
            tbl.set_implicit(true);
            doc.insert("plugins", toml_edit::Item::Table(tbl));
        }
        let mut p_tbl = toml_edit::Table::new();
        p_tbl.insert("enabled", toml_edit::value(true));
        doc["plugins"][&expected_selector] = toml_edit::Item::Table(p_tbl);
        std::fs::write(codex_home.join("config.toml"), doc.to_string()).expect("write config.toml");

        Ok(CommandOutput {
            success: true,
            status_code: Some(0),
            stdout: format!("Installed {expected_selector}"),
            stderr: String::new(),
        })
    })
}

#[test]
fn test_codex_case_a_creates_native_name_skill_symlink_and_tracks_managed_disabled() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    // Repo dir is `superpowers-cloud-build`, `.codex-plugin/plugin.json` has `"name": "cloud-build"`, `"hooks": {}`.
    let repo_root = create_codex_case_a_plugin(
        &env,
        "projects/superpowers-cloud-build",
        r#"{"name":"cloud-build","version":"0.9.0","hooks":{}}"#,
    );
    let detected = detect_plugin(&repo_root).unwrap();
    assert_eq!(
        detected.codex.as_ref().unwrap().mode,
        CodexMode::SkillsLink {
            skills_rel: PathBuf::from("skills")
        }
    );

    let spec = PluginSpec::Source {
        path: Some("~/projects/superpowers-cloud-build".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = CodexAdapter;
    assert_eq!(adapter.kind(), TargetKind::Codex);
    assert!(adapter.is_initialized(&codex_home));

    let guard = env.source_protection(vec![repo_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // `wire_source(..., tack_id = "my-cloud", enabled = true)` creates `<CODEX_HOME>/skills/cloud-build -> <repo>/skills`
    // (using native_name, NOT tack_id or dir basename!).
    let record = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "my-cloud", &detected, true)
            .unwrap()
    };

    assert!(runner.calls().is_empty(), "Case A should not spawn codex");
    assert_eq!(record.disposition, Disposition::ManagedActive);
    assert!(record.owned_by_tack);
    assert_eq!(record.mode, SyncMode::CodexSkillsLink);
    assert_eq!(record.native_ids.plugin_id, "cloud-build");
    assert_eq!(record.native_ids.marketplace_id, None);
    assert_eq!(
        record.source_digest.as_deref(),
        Some(detected.tree_digest.as_str())
    );

    let skill_link = codex_home.join("skills/cloud-build");
    assert!(
        std::fs::symlink_metadata(&skill_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!codex_home.join("skills/my-cloud").exists());
    assert!(!codex_home.join("skills/superpowers-cloud-build").exists());
    assert_eq!(
        std::fs::canonicalize(&skill_link).unwrap(),
        std::fs::canonicalize(repo_root.join("skills")).unwrap()
    );

    state
        .checkpoint_record(
            &env.paths.state_path,
            "codex",
            "my-cloud",
            Some(record.clone()),
        )
        .unwrap();

    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "my-cloud",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Live(repo_root.clone())
    );

    let scanned = adapter.scan("codex", &codex_home, &state).unwrap();
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].native_id, "cloud-build");
    assert!(scanned[0].enabled);
    assert_eq!(
        scanned[0].origin,
        ObservedOrigin::LocalPath(repo_root.clone())
    );

    // `set_enabled(..., false)` removes `<CODEX_HOME>/skills/cloud-build` and returns `Disposition::ManagedDisabled`,
    // and `status()` returns `TargetStatus::Disabled`.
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
            .set_enabled(&mut ctx, "codex", &codex_home, "my-cloud", &record, false)
            .unwrap()
    };
    assert_eq!(disabled.disposition, Disposition::ManagedDisabled);
    assert!(
        std::fs::symlink_metadata(&skill_link).is_err(),
        "Case A disable must remove skill symlink"
    );
    assert!(
        repo_root.join("skills/build/SKILL.md").is_file(),
        "source repo skills must remain intact"
    );

    state
        .checkpoint_record(
            &env.paths.state_path,
            "codex",
            "my-cloud",
            Some(disabled.clone()),
        )
        .unwrap();

    let disabled_spec = PluginSpec::Source {
        path: Some("~/projects/superpowers-cloud-build".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: false,
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "my-cloud",
                &disabled_spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // Re-enabling via wire_source(..., enabled = true) restores the live symlink.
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
            .wire_source(&mut ctx, "codex", &codex_home, "my-cloud", &detected, true)
            .unwrap()
    };
    assert_eq!(reenabled.disposition, Disposition::ManagedActive);
    assert!(
        std::fs::symlink_metadata(&skill_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "my-cloud",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Live(repo_root)
    );
}

#[test]
fn test_codex_case_b_stages_isolated_tack_marketplace_preserves_user_acme_and_checks_hook_trust() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);
    let config_toml_path = codex_home.join("config.toml");

    let initial_config = r#"# Top-level Codex user config
model = "gpt-6.2-sol"

[features]
hooks = true
plugin_hooks = false

# Existing user git marketplace that tack must never touch
[marketplaces.acme]
source_type = "git"
source = "git@github.com:acme-corp/internal-agent-plugin-marketplace.git"
ref = "main"
"#;
    env.write_file_mode(&config_toml_path, initial_config, 0o600);

    let repo_root = create_codex_case_b_plugin(
        &env,
        "projects/acme-plugin-ops",
        r#"{"name":"acme-ops","version":"3.1.1","hooks":"./hooks/hooks.json"}"#,
        true,
    );
    // Add .git and .worktrees inside repo_root to ensure staging excludes them.
    env.write_file(repo_root.join(".git/HEAD"), "ref: refs/heads/main\n");
    env.write_file(repo_root.join(".worktrees/scratch/file.txt"), "ignore me\n");

    let detected = detect_plugin(&repo_root).unwrap();
    assert_eq!(
        detected.codex.as_ref().unwrap().mode,
        CodexMode::StagedPlugin
    );

    let spec = PluginSpec::Source {
        path: Some("~/projects/acme-plugin-ops".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = CodexAdapter;
    let guard = env.source_protection(vec![repo_root.clone()]);
    let mut backups = env.backup_session();
    let runner = make_case_b_runner(
        &env,
        &codex_home,
        "acme-ops@tack-acme-ops",
        "tack-acme-ops",
        "acme-ops",
        "3.1.1",
    );
    let mut state = env.new_state();

    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Missing
    );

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
            .wire_source(&mut ctx, "codex", &codex_home, "acme-ops", &detected, true)
            .unwrap()
    };

    assert_eq!(runner.calls().len(), 1);
    assert_eq!(rec.disposition, Disposition::ManagedActive);
    assert!(rec.owned_by_tack);
    assert_eq!(rec.mode, SyncMode::CodexStagedLocal);
    assert_eq!(rec.native_ids.plugin_id, "acme-ops");
    assert_eq!(
        rec.native_ids.marketplace_id.as_deref(),
        Some("tack-acme-ops")
    );
    assert_eq!(
        rec.source_digest.as_deref(),
        Some(detected.tree_digest.as_str())
    );
    assert_eq!(rec.installed_digest, rec.source_digest);

    state
        .checkpoint_record(
            &env.paths.state_path,
            "codex",
            "acme-ops",
            Some(rec.clone()),
        )
        .unwrap();

    // Verify `[marketplaces.acme]` git entry, comments, and mode 0600 are preserved.
    assert_eq!(env.file_mode(&config_toml_path), 0o600);
    let rendered_cfg = std::fs::read_to_string(&config_toml_path).unwrap();
    assert!(rendered_cfg.contains("# Top-level Codex user config"));
    assert!(rendered_cfg.contains("# Existing user git marketplace that tack must never touch"));
    let parsed_cfg: toml_edit::DocumentMut = rendered_cfg.parse().unwrap();
    assert_eq!(
        parsed_cfg["marketplaces"]["acme"]["source_type"].as_str(),
        Some("git")
    );
    assert_eq!(
        parsed_cfg["marketplaces"]["acme"]["source"].as_str(),
        Some("git@github.com:acme-corp/internal-agent-plugin-marketplace.git")
    );
    assert_eq!(
        parsed_cfg["marketplaces"]["acme"]["ref"].as_str(),
        Some("main")
    );
    assert_eq!(
        parsed_cfg["marketplaces"]["tack-acme-ops"]["source_type"].as_str(),
        Some("local")
    );
    assert_eq!(
        parsed_cfg["plugins"]["acme-ops@tack-acme-ops"]["enabled"].as_bool(),
        Some(true)
    );

    // Verify staged marketplace.json and non-symlinked plugin copy (excluding .git and .worktrees).
    let mp_root = env.paths.codex_mp_dir.join("tack-acme-ops");
    let mp_json: Value = env.read_json(mp_root.join(".agents/plugins/marketplace.json"));
    assert_eq!(mp_json["name"], "tack-acme-ops");
    assert_eq!(mp_json["plugins"][0]["name"], "acme-ops");
    assert_eq!(mp_json["plugins"][0]["source"]["source"], "local");
    assert_eq!(mp_json["plugins"][0]["source"]["path"], "./plugin");
    assert!(!mp_root.join("plugin/.git").exists());
    assert!(!mp_root.join("plugin/.worktrees").exists());
    assert!(mp_root.join("plugin/scripts/check.sh").is_file());
    assert_ne!(
        std::fs::metadata(mp_root.join("plugin/scripts/check.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o111,
        0
    );

    // Verify hook-trust checks:
    // 1. plugin_hooks = false -> HookApprovalNeeded
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::HookApprovalNeeded
    );

    // 2. plugin_hooks = true without matching [hooks.state] / .hook-trust -> still HookApprovalNeeded
    let mut cfg_doc: toml_edit::DocumentMut = std::fs::read_to_string(&config_toml_path)
        .unwrap()
        .parse()
        .unwrap();
    cfg_doc["features"]["plugin_hooks"] = toml_edit::value(true);
    // Seed an unrelated .hook-trust file to make sure it does NOT falsely approve this plugin.
    env.write_file(
        codex_home.join(".hook-trust/unrelated-hash"),
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );
    env.write_file_mode(&config_toml_path, &cfg_doc.to_string(), 0o600);
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::HookApprovalNeeded
    );

    // 3. Matching [hooks.state."acme-ops@tack-acme-ops:..."] -> StagedCurrent!
    let mut hook_entry = toml_edit::Table::new();
    hook_entry.insert("enabled", toml_edit::value(true));
    hook_entry.insert("trusted_hash", toml_edit::value("sha256:deadbeef"));
    let mut hooks_state = toml_edit::Table::new();
    hooks_state.insert(
        "acme-ops@tack-acme-ops:hooks/hooks.json:user_prompt_submit:0:0",
        toml_edit::Item::Table(hook_entry),
    );
    let mut hooks_tbl = toml_edit::Table::new();
    hooks_tbl.set_implicit(true);
    hooks_tbl.insert("state", toml_edit::Item::Table(hooks_state));
    cfg_doc.insert("hooks", toml_edit::Item::Table(hooks_tbl));
    env.write_file_mode(&config_toml_path, &cfg_doc.to_string(), 0o600);

    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // Verify `.hook-trust` entry fallback also works when `[hooks.state]` is absent.
    cfg_doc.remove("hooks");
    env.write_file_mode(&config_toml_path, &cfg_doc.to_string(), 0o600);
    let selector_hash = hex::encode(Sha256::digest(b"acme-ops@tack-acme-ops"));
    env.write_file(
        codex_home.join(".hook-trust").join(selector_hash),
        "sha256:approved",
    );
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // Editing a file in the cached directory triggers CacheStale.
    let cached_skill =
        codex_home.join("plugins/cache/tack-acme-ops/acme-ops/3.1.1/skills/ops/SKILL.md");
    env.write_file(&cached_skill, "tampered cache\n");
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );

    // Editing source repo triggers CacheStale and re-wiring refreshes cache to StagedCurrent.
    env.write_file(
        repo_root.join("skills/ops/SKILL.md"),
        "---\nname: ops\ndescription: Updated Ops skill\n---\n",
    );
    let detected_v2 = detect_plugin(&repo_root).unwrap();
    assert_ne!(detected_v2.tree_digest, detected.tree_digest);
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected_v2),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );

    runner.clear();
    let rec_v2 = {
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
                "codex",
                &codex_home,
                "acme-ops",
                &detected_v2,
                true,
            )
            .unwrap()
    };
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(
        rec_v2.installed_digest.as_deref(),
        Some(detected_v2.tree_digest.as_str())
    );
    state
        .checkpoint_record(
            &env.paths.state_path,
            "codex",
            "acme-ops",
            Some(rec_v2.clone()),
        )
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected_v2),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // set_enabled(false) updates config.toml while keeping mode 0600 and user acme marketplace.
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
            .set_enabled(&mut ctx, "codex", &codex_home, "acme-ops", &rec_v2, false)
            .unwrap()
    };
    assert_eq!(disabled.disposition, Disposition::ManagedDisabled);
    assert_eq!(env.file_mode(&config_toml_path), 0o600);
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "acme-ops",
                &spec,
                Some(&detected_v2),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // Unwire cleans tack-acme-ops marketplace, cache, and staged dir while preserving user acme.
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
            .unwire(&mut ctx, "codex", &codex_home, "acme-ops", &disabled)
            .unwrap();
    }
    let after_unwire: toml_edit::DocumentMut = std::fs::read_to_string(&config_toml_path)
        .unwrap()
        .parse()
        .unwrap();
    assert!(after_unwire["marketplaces"].get("acme").is_some());
    assert!(after_unwire["marketplaces"].get("tack-acme-ops").is_none());
    assert!(
        after_unwire
            .get("plugins")
            .and_then(|p| p.get("acme-ops@tack-acme-ops"))
            .is_none()
    );
    assert!(!codex_home.join("plugins/cache/tack-acme-ops").exists());
    assert!(!mp_root.exists());
    assert!(state.marketplace("codex", "tack-acme-ops").is_none());
}

#[test]
fn test_codex_scan_and_unwire_handles_dangling_skill_symlink_and_ignores_bundled_and_remote_apps() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    // Dangling `<CODEX_HOME>/skills/old-plugin -> /nonexistent`
    std::fs::create_dir_all(codex_home.join("skills/.system/helper")).unwrap();
    env.write_file(
        codex_home.join("skills/.system/helper/SKILL.md"),
        "---\nname: helper\n---\n",
    );
    let dangling_link = codex_home.join("skills/old-plugin");
    std::os::unix::fs::symlink("/nonexistent/tack-missing-plugin/skills", &dangling_link).unwrap();

    // `openai-curated-remote/linear` + `[apps.asdk_...]` + ignored bundled/runtime + official catalog + git marketplace
    env.write_file(
        codex_home
            .join("plugins/cache/openai-curated-remote/linear/.codex-remote-plugin-install.json"),
        r#"{"schema_version":1,"remote_plugin_id":"plugin_asdk_app_123"}"#,
    );
    env.write_file_mode(
        codex_home.join("config.toml"),
        r#"[plugins."browser@openai-bundled"]
enabled = true

[plugins."pdf@openai-primary-runtime"]
enabled = true

[plugins."linear@openai-curated"]
enabled = true

[plugins."acme-ops@acme"]
enabled = true

[plugins."deck-hooks-agents-codex@custom-local"]
enabled = true

[marketplaces.acme]
source_type = "git"
source = "git@github.com:acme-corp/internal-agent-plugin-marketplace.git"
ref = "main"

[apps.asdk_app_69a089a326dc8191b32a3f2553f5be2c]
enabled = true
"#,
        0o600,
    );

    let adapter = CodexAdapter;
    let mut state = env.new_state();
    let scanned = adapter.scan("codex", &codex_home, &state).unwrap();

    assert!(
        !scanned
            .iter()
            .any(|p| p.native_id == "browser" || p.native_id == "pdf" || p.native_id == ".system"),
        "bundled/runtime/system entries must be ignored, got {scanned:?}"
    );

    let remote_linear = scanned
        .iter()
        .find(|p| p.selector == "linear@openai-curated-remote")
        .expect("openai-curated-remote/linear scanned");
    assert!(matches!(
        remote_linear.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));

    let app_entry = scanned
        .iter()
        .find(|p| p.native_id == "asdk_app_69a089a326dc8191b32a3f2553f5be2c")
        .expect("[apps.asdk_...] scanned");
    assert!(matches!(
        app_entry.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));

    let custom_local = scanned
        .iter()
        .find(|p| p.selector == "deck-hooks-agents-codex@custom-local")
        .expect("custom-local scanned");
    assert!(matches!(
        custom_local.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));

    let curated_linear = scanned
        .iter()
        .find(|p| p.selector == "linear@openai-curated")
        .expect("openai-curated linear scanned");
    assert_eq!(
        curated_linear.origin,
        ObservedOrigin::OfficialCatalog {
            marketplace: "openai-curated".to_string(),
            selector: "linear@openai-curated".to_string(),
        }
    );

    let git_ops = scanned
        .iter()
        .find(|p| p.selector == "acme-ops@acme")
        .expect("acme-ops scanned");
    assert_eq!(
        git_ops.origin,
        ObservedOrigin::GitUrl {
            url: "git@github.com:acme-corp/internal-agent-plugin-marketplace.git".to_string(),
            rev: Some("main".to_string()),
            subpath: None,
            marketplace: Some("acme".to_string()),
        }
    );

    // Dangling symlink is cleanly removed by `unwire()`
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let dangling_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::CodexSkillsLink,
        native_ids: NativeIds {
            plugin_id: "old-plugin".to_string(),
            marketplace_id: None,
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };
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
            .unwire(&mut ctx, "codex", &codex_home, "old-plugin", &dangling_rec)
            .unwrap();
    }
    assert!(
        std::fs::symlink_metadata(&dangling_link).is_err(),
        "dangling skill symlink must be cleanly removed by unwire()"
    );
}

#[test]
fn test_codex_catalog_no_hook_case_b_uninitialized_corrupt_and_safety_guards() {
    let env = TestEnv::new();
    let adapter = CodexAdapter;
    let uninit_home = env.codex_home();

    // 1. Uninitialized <CODEX_HOME>: zero ghost directories created.
    let mcp_repo = create_codex_case_b_plugin(
        &env,
        "projects/mcp-only",
        r#"{"name":"mcp-only","version":"1.0.0","hooks":{}}"#,
        false,
    );
    let mcp_det = detect_plugin(&mcp_repo).unwrap();
    assert_eq!(
        mcp_det.codex.as_ref().unwrap().mode,
        CodexMode::StagedPlugin
    );

    let mcp_spec = PluginSpec::Source {
        path: Some("~/projects/mcp-only".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };
    let mut state = env.new_state();
    let guard = env.source_protection(vec![mcp_repo.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();

    assert!(!adapter.is_initialized(&uninit_home));
    assert!(
        adapter
            .scan("codex", &uninit_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status(
                "codex",
                &uninit_home,
                "mcp-only",
                &mcp_spec,
                Some(&mcp_det),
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
            state: &mut state,
            non_interactive: true,
        };
        assert!(
            adapter
                .wire_source(&mut ctx, "codex", &uninit_home, "mcp-only", &mcp_det, true)
                .is_err()
        );
    }
    assert!(!uninit_home.exists());

    // 2. Initialize <CODEX_HOME>; Case B plugin with NO hooks returns StagedCurrent even when plugin_hooks=false.
    let codex_home = init_codex_home(&env);
    let mcp_runner = make_case_b_runner(
        &env,
        &codex_home,
        "mcp-only@tack-mcp-only",
        "tack-mcp-only",
        "mcp-only",
        "1.0.0",
    );
    let mcp_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &mcp_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "mcp-only", &mcp_det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "codex", "mcp-only", Some(mcp_rec))
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "codex",
                &codex_home,
                "mcp-only",
                &mcp_spec,
                Some(&mcp_det),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // 3. wire_catalog, Catalog status, set_enabled, and unwire (never removing openai-curated).
    let cat_runner = RecordingRunner::with_handler({
        let codex_home = codex_home.clone();
        let empty_cwd = env.paths.empty_cwd.clone();
        move |spec, cwd| {
            assert_eq!(spec.program, "codex");
            assert_eq!(spec.args, vec!["plugin", "add", "linear@openai-curated"]);
            assert_eq!(cwd, empty_cwd);
            assert!(
                spec.env
                    .iter()
                    .any(|(k, v)| k == "CODEX_HOME" && v == &codex_home)
            );
            std::fs::create_dir_all(codex_home.join("plugins/cache/openai-curated/linear/1.0.0"))
                .unwrap();
            Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "added".to_string(),
                stderr: String::new(),
            })
        }
    });
    let cat_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &cat_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "codex",
                &codex_home,
                "linear",
                "linear@openai-curated",
                true,
            )
            .unwrap()
    };
    assert_eq!(cat_rec.mode, SyncMode::Catalog);
    assert_eq!(cat_rec.disposition, Disposition::ManagedActive);

    let cat_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(TargetKind::Codex, "linear@openai-curated".to_string())]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("codex", &codex_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("linear@openai-curated".to_string())
    );

    let no_codex_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Claude,
            "linear@claude-plugins-official".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("codex", &codex_home, "linear", &no_codex_spec, None, &state)
            .unwrap(),
        TargetStatus::Unsupported
    );

    let cat_disabled = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &cat_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "codex", &codex_home, "linear", &cat_rec, false)
            .unwrap()
    };
    assert_eq!(cat_disabled.disposition, Disposition::ManagedDisabled);
    assert_eq!(
        adapter
            .status("codex", &codex_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );

    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &cat_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "codex", &codex_home, "linear", &cat_disabled)
            .unwrap();
    }
    assert_eq!(
        adapter
            .status("codex", &codex_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Missing
    );
    assert!(
        !codex_home
            .join("plugins/cache/openai-curated/linear")
            .exists()
    );

    // 4. SourceProtection rejects plugin_root inside <CODEX_HOME>/skills/ or <CODEX_HOME>/plugins/
    let inside_skills = codex_home.join("skills/local-plugin");
    env.write_file(
        inside_skills.join(".codex-plugin/plugin.json"),
        r#"{"name":"local-plugin","hooks":{}}"#,
    );
    env.write_file(
        inside_skills.join("skills/s/SKILL.md"),
        "---\nname: s\n---\n",
    );
    let inside_det = detect_plugin(&inside_skills).unwrap();
    let sp_err = {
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
                "codex",
                &codex_home,
                "local-plugin",
                &inside_det,
                true,
            )
            .unwrap_err()
    };
    assert!(matches!(sp_err, TackError::SourceProtection { .. }));
    assert!(inside_skills.join(".codex-plugin/plugin.json").is_file());

    // 5. validate_identifier rejects traversal in tack_id / record native_ids
    let bad_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::CodexSkillsLink,
        native_ids: NativeIds {
            plugin_id: "../escape".to_string(),
            marketplace_id: None,
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(matches!(
            adapter
                .unwire(&mut ctx, "codex", &codex_home, "bad", &bad_rec)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
        assert!(matches!(
            adapter
                .wire_source(&mut ctx, "codex", &codex_home, "../bad", &mcp_det, true)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
    }

    // 6. Corrupt config.toml returns path-annotated TackError::Config.
    let cfg_path = codex_home.join("config.toml");
    env.write_file(&cfg_path, "[plugins\nbroken = [");
    let cfg_err = adapter.scan("codex", &codex_home, &state).unwrap_err();
    assert!(
        matches!(cfg_err, TackError::Config { path: Some(ref p), .. } if p == &cfg_path),
        "expected path-annotated Config error, got {cfg_err:?}"
    );
}

#[test]
fn test_codex_case_transitions_symlinked_config_digest_verification_and_local_mp_scan() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    // 1. Symlinked config.toml preserves symlink, mode 0600, and creates backup on Case B write.
    let real_cfg = env.home.join("dotfiles/codex-config.toml");
    env.write_file_mode(&real_cfg, "# dotfiles codex config\n", 0o600);
    let cfg_link = codex_home.join("config.toml");
    std::os::unix::fs::symlink(&real_cfg, &cfg_link).unwrap();

    // Start plugin as Case A (hooks: {}) with direct root skills ("skills": ".")
    let repo_root = env.home.join("projects/morph-plugin");
    env.write_file(
        repo_root.join(".codex-plugin/plugin.json"),
        r#"{"name":"morph","version":"1.0.0","skills":".","hooks":{}}"#,
    );
    env.write_file(
        repo_root.join("SKILL.md"),
        "---\nname: morph\ndescription: Morph\n---\n",
    );
    let repo_root = std::fs::canonicalize(&repo_root).unwrap();
    let det_a = detect_plugin(&repo_root).unwrap();
    assert_eq!(
        det_a.codex.as_ref().unwrap().mode,
        CodexMode::SkillsLink {
            skills_rel: PathBuf::from(".")
        }
    );

    let adapter = CodexAdapter;
    let guard = env.source_protection(vec![repo_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    let rec_a = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_a, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "codex", "morph", Some(rec_a))
        .unwrap();
    let skill_link = codex_home.join("skills/morph");
    assert_eq!(std::fs::canonicalize(&skill_link).unwrap(), repo_root);
    // scan() finds direct-skills plugin root accurately.
    let scanned_a = adapter.scan("codex", &codex_home, &state).unwrap();
    assert_eq!(scanned_a.len(), 1);
    assert_eq!(scanned_a[0].native_id, "morph");
    assert_eq!(
        scanned_a[0].origin,
        ObservedOrigin::LocalPath(repo_root.clone())
    );

    // 2. Transition Case A -> Case B when hooks/hooks.json is added.
    env.write_file(
        repo_root.join("hooks/hooks.json"),
        r#"{"hooks":{"SessionStart":[{"matcher":"","hooks":[{"type":"command","command":"echo hi"}]}]}}"#,
    );
    env.write_file(
        repo_root.join(".codex-plugin/plugin.json"),
        r#"{"name":"morph","version":"1.0.0","skills":"."}"#,
    );
    let det_b = detect_plugin(&repo_root).unwrap();
    assert_eq!(det_b.codex.as_ref().unwrap().mode, CodexMode::StagedPlugin);

    // First test tampered cache digest failure: codex exits 0 with modified cache file -> must fail cleanly.
    let bad_cache_runner = RecordingRunner::with_handler({
        let codex_home = codex_home.clone();
        let mp_dir = env.paths.codex_mp_dir.join("tack-morph");
        move |_spec, _cwd| {
            let cache_dst = codex_home.join("plugins/cache/tack-morph/morph/1.0.0");
            copy_dir_recursive_for_fake_codex(&mp_dir.join("plugin"), &cache_dst);
            std::fs::write(cache_dst.join("SKILL.md"), "TAMPERED").unwrap();
            Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    });
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &bad_cache_runner,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_b, true)
            .unwrap_err();
        assert!(
            matches!(err, TackError::State { .. }),
            "expected digest mismatch State error, got {err:?}"
        );
    }
    // Missing cache dir when codex exits 0 must also fail cleanly.
    let empty_runner = RecordingRunner::new();
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &empty_runner,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_b, true)
            .unwrap_err();
        assert!(matches!(err, TackError::State { .. }));
    }

    // Now succeed Case A -> Case B transition: removes Case A symlink, preserves config.toml symlink & 0600!
    let good_runner = make_case_b_runner(
        &env,
        &codex_home,
        "morph@tack-morph",
        "tack-morph",
        "morph",
        "1.0.0",
    );
    let rec_b = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &good_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_b, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "codex", "morph", Some(rec_b))
        .unwrap();
    assert!(std::fs::symlink_metadata(&skill_link).is_err());
    assert!(
        std::fs::symlink_metadata(&cfg_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "config.toml symlink must be preserved"
    );
    assert_eq!(env.file_mode(&real_cfg), 0o600);
    let real_cfg_text = std::fs::read_to_string(&real_cfg).unwrap();
    assert!(real_cfg_text.contains("# dotfiles codex config"));
    assert!(real_cfg_text.contains("[marketplaces.tack-morph]"));

    // 3. Transition Case B -> Case A when hooks are removed again.
    std::fs::remove_dir_all(repo_root.join("hooks")).unwrap();
    let det_back_to_a = detect_plugin(&repo_root).unwrap();
    assert_eq!(
        det_back_to_a.codex.as_ref().unwrap().mode,
        CodexMode::SkillsLink {
            skills_rel: PathBuf::from(".")
        }
    );
    let rec_a2 = {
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
                "codex",
                &codex_home,
                "morph",
                &det_back_to_a,
                true,
            )
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "codex", "morph", Some(rec_a2))
        .unwrap();

    assert_eq!(std::fs::canonicalize(&skill_link).unwrap(), repo_root);
    assert!(!codex_home.join("plugins/cache/tack-morph").exists());
    assert!(!env.paths.codex_mp_dir.join("tack-morph").exists());
    assert!(state.marketplace("codex", "tack-morph").is_none());
    let cfg_after_b_to_a: toml_edit::DocumentMut =
        std::fs::read_to_string(&real_cfg).unwrap().parse().unwrap();
    assert!(cfg_after_b_to_a.get("plugins").is_none());
    assert!(cfg_after_b_to_a.get("marketplaces").is_none());

    // 4. Non-tack local marketplace in config.toml scans as LocalPath, and bad selector ID fails scan().
    let local_mp_plugin = create_codex_case_a_plugin(
        &env,
        "projects/native-local",
        r#"{"name":"native-local","hooks":{}}"#,
    );
    env.write_file_mode(
        &real_cfg,
        &format!(
            r#"[plugins."native-local@user-local-mp"]
enabled = true

[marketplaces.user-local-mp]
source_type = "local"
source = "{}"
"#,
            local_mp_plugin.display()
        ),
        0o600,
    );
    let scanned_local = adapter.scan("codex", &codex_home, &state).unwrap();
    let local_entry = scanned_local
        .iter()
        .find(|p| p.selector == "native-local@user-local-mp")
        .unwrap();
    assert_eq!(
        local_entry.origin,
        ObservedOrigin::LocalPath(local_mp_plugin)
    );

    env.write_file_mode(
        &real_cfg,
        r#"[plugins."../escape@user-local-mp"]
enabled = true
"#,
        0o600,
    );
    assert!(matches!(
        adapter.scan("codex", &codex_home, &state).unwrap_err(),
        TackError::InvalidIdentifier { .. }
    ));
}

#[test]
fn test_codex_scan_validates_git_marketplace_subpath_and_ignores_url_sources() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    env.write_file(
        codex_home.join(".tmp/marketplaces/mixed-git/.agents/plugins/marketplace.json"),
        r#"{
  "name": "mixed-git",
  "plugins": [
    { "name": "url-plugin", "source": { "source": "url", "url": "https://github.com/org/repo.git" } },
    { "name": "str-url-plugin", "source": "https://github.com/org/other.git" },
    { "name": "scp-url-plugin", "source": "git@github.com:org/scp.git" },
    { "name": "traversal-plugin", "source": { "source": "local", "path": "../escape" } },
    { "name": "abs-plugin", "source": { "source": "local", "path": "/etc/passwd" } },
    { "name": "valid-plugin", "source": { "source": "local", "path": "./plugins/foo" } }
  ]
}"#,
    );

    env.write_file_mode(
        codex_home.join("config.toml"),
        r#"[plugins."url-plugin@mixed-git"]
enabled = true

[plugins."str-url-plugin@mixed-git"]
enabled = true

[plugins."scp-url-plugin@mixed-git"]
enabled = true

[plugins."traversal-plugin@mixed-git"]
enabled = true

[plugins."abs-plugin@mixed-git"]
enabled = true

[plugins."valid-plugin@mixed-git"]
enabled = true

[plugins."bad-sub@bad-cfg-mp"]
enabled = true

[plugins."bad-sparse@bad-sparse-mp"]
enabled = true

[marketplaces.mixed-git]
source_type = "git"
source = "https://github.com/org/mixed-mp.git"
ref = "main"

[marketplaces.bad-cfg-mp]
source_type = "git"
source = "https://github.com/org/bad-cfg.git"
subpath = "../evil"

[marketplaces.bad-sparse-mp]
source_type = "git"
source = "https://github.com/org/bad-sparse.git"
sparse = ["/abs/path"]
"#,
        0o600,
    );

    let adapter = CodexAdapter;
    let state = env.new_state();
    let scanned = adapter.scan("codex", &codex_home, &state).unwrap();

    for (sel, expected_subpath) in [
        ("url-plugin@mixed-git", None),
        ("str-url-plugin@mixed-git", None),
        ("scp-url-plugin@mixed-git", None),
        ("traversal-plugin@mixed-git", None),
        ("abs-plugin@mixed-git", None),
        ("valid-plugin@mixed-git", Some("plugins/foo".to_string())),
        ("bad-sub@bad-cfg-mp", None),
        ("bad-sparse@bad-sparse-mp", None),
    ] {
        let item = scanned
            .iter()
            .find(|p| p.selector == sel)
            .unwrap_or_else(|| panic!("missing scanned plugin {sel}"));
        match &item.origin {
            ObservedOrigin::GitUrl { subpath, .. } => {
                assert_eq!(subpath, &expected_subpath, "unexpected subpath for {sel}");
            }
            other => panic!("expected GitUrl for {sel}, got {other:?}"),
        }
    }
}

#[test]
fn test_codex_unwire_and_case_b_cleanup_preserve_state_marketplaces_if_config_write_fails() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    let dotfiles_dir = env.home.join("readonly-dotfiles");
    let real_cfg = dotfiles_dir.join("codex-config.toml");
    env.write_file_mode(&real_cfg, "# pinned dotfiles\n", 0o600);
    let cfg_link = codex_home.join("config.toml");
    std::os::unix::fs::symlink(&real_cfg, &cfg_link).unwrap();

    let repo_root = create_codex_case_b_plugin(
        &env,
        "projects/morph-case-b",
        r#"{"name":"morph","version":"1.0.0","hooks":"./hooks/hooks.json"}"#,
        true,
    );
    let det_b = detect_plugin(&repo_root).unwrap();

    let adapter = CodexAdapter;
    let guard = env.source_protection(vec![repo_root.clone()]);
    let mut backups = env.backup_session();
    let runner_b = make_case_b_runner(
        &env,
        &codex_home,
        "morph@tack-morph",
        "tack-morph",
        "morph",
        "1.0.0",
    );
    let mut state = env.new_state();

    let rec_b = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_b, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "codex", "morph", Some(rec_b.clone()))
        .unwrap();

    let cache_dir = codex_home.join("plugins/cache/tack-morph/morph");
    let staged_dir = env.paths.codex_mp_dir.join("tack-morph");
    assert!(cache_dir.is_dir());
    assert!(staged_dir.is_dir());
    assert!(state.marketplace("codex", "tack-morph").is_some());

    // Make dotfiles_dir read-only so config.toml atomic write fails during both unwire and Case B -> A cleanup.
    std::fs::set_permissions(&dotfiles_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let unwire_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "codex", &codex_home, "morph", &rec_b)
            .unwrap_err()
    };
    assert!(matches!(unwire_err, TackError::IoAt { .. }));
    assert!(
        state.marketplace("codex", "tack-morph").is_some(),
        "state.marketplaces must not be mutated when config.toml write fails in unwire()"
    );
    assert!(cache_dir.is_dir());
    assert!(staged_dir.is_dir());

    // Also test Case B -> Case A transition failing on config.toml write.
    std::fs::remove_dir_all(repo_root.join("hooks")).unwrap();
    env.write_file(
        repo_root.join(".codex-plugin/plugin.json"),
        r#"{"name":"morph","version":"1.0.0","hooks":{}}"#,
    );
    let det_a = detect_plugin(&repo_root).unwrap();
    assert!(matches!(
        det_a.codex.as_ref().unwrap().mode,
        CodexMode::SkillsLink { .. }
    ));

    let case_a_err = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_a, true)
            .unwrap_err()
    };
    assert!(matches!(case_a_err, TackError::IoAt { .. }));
    assert!(
        state.marketplace("codex", "tack-morph").is_some(),
        "state.marketplaces must not be mutated when config.toml write fails in Case B -> A cleanup"
    );
    assert!(cache_dir.is_dir());
    assert!(staged_dir.is_dir());
    assert!(
        std::fs::symlink_metadata(codex_home.join("skills/morph")).is_err(),
        "Case A skill symlink must not be created if Case B cleanup failed"
    );

    // Restore write permissions and verify clean Case B -> Case A transition succeeds via shared helper.
    std::fs::set_permissions(&dotfiles_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_a, true)
            .unwrap();
    }
    assert!(!cache_dir.exists());
    assert!(!staged_dir.exists());
    assert!(state.marketplace("codex", "tack-morph").is_none());
    assert!(
        std::fs::symlink_metadata(codex_home.join("skills/morph"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Also verify Case B unwire succeeds cleanly once permissions are writable again.
    let rec_b2 = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "codex", &codex_home, "morph", &det_b, true)
            .unwrap()
    };
    assert!(state.marketplace("codex", "tack-morph").is_some());
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner_b,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .unwire(&mut ctx, "codex", &codex_home, "morph", &rec_b2)
            .unwrap();
    }
    assert!(!cache_dir.exists());
    assert!(!staged_dir.exists());
    assert!(state.marketplace("codex", "tack-morph").is_none());
    let cfg_doc: toml_edit::DocumentMut =
        std::fs::read_to_string(&real_cfg).unwrap().parse().unwrap();
    assert!(cfg_doc.get("plugins").is_none());
    assert!(cfg_doc.get("marketplaces").is_none());
}

fn init_claude_home(env: &TestEnv) -> PathBuf {
    let dir = env.claude_home();
    std::fs::create_dir_all(dir.join("plugins")).expect("create fake claude home");
    dir
}

fn read_or_empty_json_map(path: &Path) -> serde_json::Map<String, Value> {
    match std::fs::read_to_string(path) {
        Ok(raw) if !raw.trim().is_empty() => serde_json::from_str::<Value>(&raw)
            .expect("valid json")
            .as_object()
            .cloned()
            .expect("json object"),
        _ => serde_json::Map::new(),
    }
}

fn make_fake_claude_runner(env: &TestEnv, claude_home: &Path) -> RecordingRunner {
    let claude_home = claude_home.to_path_buf();
    let empty_cwd = env.paths.empty_cwd.clone();

    RecordingRunner::with_handler(move |spec, neutral_cwd| {
        assert_eq!(spec.program, "claude");
        assert_eq!(neutral_cwd, empty_cwd);
        assert!(
            spec.env
                .iter()
                .any(|(k, v)| k == "CLAUDE_CONFIG_DIR" && v == &claude_home),
            "expected CLAUDE_CONFIG_DIR={} in {:?}",
            claude_home.display(),
            spec.env
        );

        let known_path = claude_home.join("plugins/known_marketplaces.json");
        let installed_path = claude_home.join("plugins/installed_plugins.json");
        let settings_path = claude_home.join("settings.json");

        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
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
                std::fs::write(&known_path, serde_json::to_string_pretty(&known).unwrap()).unwrap();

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
                std::fs::set_permissions(&settings_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();

                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "added marketplace".to_string(),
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
                    std::fs::write(&known_path, serde_json::to_string_pretty(&known).unwrap())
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
                let (plugin_name, mp_name) = selector
                    .rsplit_once('@')
                    .expect("selector must be <plugin>@<mp>");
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
                    let mp_json_path = Path::new(mp_path).join(".claude-plugin/marketplace.json");
                    let mp_json: Value = serde_json::from_str(
                        &std::fs::read_to_string(&mp_json_path).expect("read marketplace.json"),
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
                    copy_dir_recursive_for_fake_codex(&src_dir, &cache_dir);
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
                    "version": "1.0.0",
                    "installedAt": "2026-12-10T00:00:00.000Z",
                    "lastUpdated": "2026-12-10T00:00:00.000Z"
                }));
                std::fs::create_dir_all(installed_path.parent().unwrap()).unwrap();
                std::fs::write(
                    &installed_path,
                    serde_json::to_string_pretty(&installed).unwrap(),
                )
                .unwrap();

                let mut settings = read_or_empty_json_map(&settings_path);
                let enabled = settings
                    .entry("enabledPlugins")
                    .or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .unwrap();
                enabled.insert((*selector).to_string(), Value::Bool(true));
                std::fs::write(
                    &settings_path,
                    serde_json::to_string_pretty(&settings).unwrap(),
                )
                .unwrap();
                std::fs::set_permissions(&settings_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();

                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: format!("Installed {selector}"),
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
                    let mut remove_key = false;
                    if let Some(entries) =
                        plugins_obj.get_mut(*selector).and_then(Value::as_array_mut)
                    {
                        entries.retain(|e| e.get("scope").and_then(Value::as_str) != Some("user"));
                        remove_key = entries.is_empty();
                    }
                    if remove_key {
                        plugins_obj.remove(*selector);
                    }
                }
                std::fs::write(
                    &installed_path,
                    serde_json::to_string_pretty(&installed).unwrap(),
                )
                .unwrap();

                if settings_path.exists() {
                    let mut settings = read_or_empty_json_map(&settings_path);
                    if let Some(enabled) = settings
                        .get_mut("enabledPlugins")
                        .and_then(Value::as_object_mut)
                    {
                        enabled.remove(*selector);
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
                    stdout: format!("Uninstalled {selector}"),
                    stderr: String::new(),
                })
            }
            other => panic!("unexpected claude command args: {other:?}"),
        }
    })
}

#[test]
fn test_claude_direct_directory_mode_migrates_duplicate_with_keep_data_and_ignores_project_scope() {
    let env = TestEnv::new();
    let claude_home = init_claude_home(&env);

    // Seed <CLAUDE_HOME> with:
    // - devkit@acme-marketplace (scope: "user") + non-empty plugins/data/devkit-acme-marketplace/db.sqlite
    // - other@mp (scope: "project", projectPath: "/Users/example")
    // - symlinked settings.json (0600) with sibling keys
    let dotfiles_settings = env.home.join("dotfiles/claude-settings.json");
    env.write_file_mode(
        &dotfiles_settings,
        &serde_json::to_string_pretty(&serde_json::json!({
            "model": "fable",
            "enabledPlugins": {
                "devkit@acme-marketplace": true
            },
            "extraKnownMarketplaces": {
                "acme-marketplace": {
                    "source": {
                        "source": "github",
                        "repo": "acme-corp/acme-marketplace"
                    }
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    let settings_link = claude_home.join("settings.json");
    std::os::unix::fs::symlink(&dotfiles_settings, &settings_link).unwrap();

    env.write_file(
        claude_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "acme-marketplace": {
                "source": {
                    "source": "github",
                    "repo": "acme-corp/acme-marketplace"
                },
                "installLocation": claude_home.join("plugins/marketplaces/acme-marketplace")
            }
        }))
        .unwrap(),
    );
    env.write_file(
        claude_home.join("plugins/marketplaces/acme-marketplace/.claude-plugin/marketplace.json"),
        r#"{"name":"acme-marketplace","plugins":[{"name":"devkit","source":{"source":"url","url":"https://github.com/acme-corp/devkit.git"}}]}"#,
    );
    env.write_file(
        claude_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "plugins": {
                "devkit@acme-marketplace": [
                    {
                        "scope": "user",
                        "installPath": claude_home.join("plugins/cache/acme-marketplace/devkit/0.1.0"),
                        "version": "0.1.0"
                    }
                ],
                "other@mp": [
                    {
                        "scope": "project",
                        "installPath": claude_home.join("plugins/cache/mp/other/1.0.0"),
                        "version": "1.0.0",
                        "projectPath": "/Users/example"
                    }
                ]
            }
        }))
        .unwrap(),
    );
    let db_path = claude_home.join("plugins/data/devkit-acme-marketplace/db.sqlite");
    env.write_file(&db_path, "SQLite format 3\0important-plugin-data");

    // Local checkout ~/projects/devkit with self-marketplace pointing to "./"
    let devkit_root = env.home.join("projects/devkit");
    env.write_file(
        devkit_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"devkit","version":"0.1.0"}"#,
    );
    env.write_file(
        devkit_root.join(".claude-plugin/marketplace.json"),
        r#"{"name":"devkit","owner":{"name":"Jesse"},"plugins":[{"name":"devkit","source":"./"}]}"#,
    );
    env.write_file(
        devkit_root.join("skills/devkit/SKILL.md"),
        "---\nname: devkit\n---\n",
    );
    let devkit_root = std::fs::canonicalize(&devkit_root).unwrap();
    let detected = detect_plugin(&devkit_root).unwrap();
    assert_eq!(
        detected
            .claude
            .as_ref()
            .unwrap()
            .local_marketplace_name
            .as_deref(),
        Some("devkit")
    );

    let adapter = ClaudeAdapter;
    assert_eq!(adapter.kind(), TargetKind::Claude);
    assert!(adapter.is_initialized(&claude_home));

    let mut state = env.new_state();
    // scan() ignores `scope: "project"` (`other@mp`) and resolves `devkit@acme-marketplace`.
    let scanned_before = adapter.scan("claude", &claude_home, &state).unwrap();
    assert_eq!(scanned_before.len(), 1);
    assert_eq!(scanned_before[0].selector, "devkit@acme-marketplace");
    assert_eq!(
        scanned_before[0].origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/acme-corp/devkit.git".to_string(),
            rev: None,
            subpath: None,
            marketplace: Some("acme-marketplace".to_string()),
        }
    );

    let spec = PluginSpec::Source {
        path: Some("~/projects/devkit".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };
    let status_before = adapter
        .status(
            "claude",
            &claude_home,
            "devkit",
            &spec,
            Some(&detected),
            &state,
        )
        .unwrap();
    assert!(
        matches!(status_before, TargetStatus::SnapshotDrift(_)),
        "expected SnapshotDrift while old selector shadows devkit@devkit, got {status_before:?}"
    );

    // First verify safety: if `claude plugin install` fails, old selector is NOT uninstalled!
    let guard = env.source_protection(vec![devkit_root.clone()]);
    let mut backups = env.backup_session();
    let fail_install_runner = RecordingRunner::new();
    fail_install_runner.push_output(Ok(CommandOutput {
        success: true,
        status_code: Some(0),
        stdout: "added".to_string(),
        stderr: String::new(),
    }));
    fail_install_runner.push_output(Ok(CommandOutput {
        success: false,
        status_code: Some(1),
        stdout: String::new(),
        stderr: "simulated install failure".to_string(),
    }));
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fail_install_runner,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .wire_source(&mut ctx, "claude", &claude_home, "devkit", &detected, true)
            .unwrap_err();
        assert!(matches!(err, TackError::CommandFailed { .. }));
    }
    assert_eq!(fail_install_runner.calls().len(), 2);
    assert!(
        env.read_json(claude_home.join("plugins/installed_plugins.json"))["plugins"]
            .get("devkit@acme-marketplace")
            .is_some(),
        "old selector must remain if new install failed"
    );

    // Now wire with working fake claude runner.
    let runner = make_fake_claude_runner(&env, &claude_home);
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
            .wire_source(&mut ctx, "claude", &claude_home, "devkit", &detected, true)
            .unwrap()
    };

    assert_eq!(rec.disposition, Disposition::ManagedActive);
    assert!(rec.owned_by_tack);
    assert_eq!(rec.mode, SyncMode::LiveLink);
    assert_eq!(rec.native_ids.plugin_id, "devkit");
    assert_eq!(rec.native_ids.marketplace_id.as_deref(), Some("devkit"));

    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0].spec.args,
        vec![
            "plugin",
            "marketplace",
            "add",
            "--scope",
            "user",
            devkit_root.to_str().unwrap()
        ]
    );
    assert_eq!(
        calls[1].spec.args,
        vec!["plugin", "install", "--scope", "user", "devkit@devkit"]
    );
    assert_eq!(
        calls[2].spec.args,
        vec![
            "plugin",
            "uninstall",
            "--scope",
            "user",
            "--keep-data",
            "devkit@acme-marketplace"
        ]
    );

    // Persistent plugin data and `scope: "project"` entry must both survive intact!
    assert_eq!(
        std::fs::read_to_string(&db_path).unwrap(),
        "SQLite format 3\0important-plugin-data"
    );
    let installed_after = env.read_json(claude_home.join("plugins/installed_plugins.json"));
    assert!(
        installed_after["plugins"]
            .get("devkit@acme-marketplace")
            .is_none()
    );
    assert_eq!(
        installed_after["plugins"]["devkit@devkit"][0]["scope"],
        "user"
    );
    assert_eq!(
        installed_after["plugins"]["other@mp"][0]["scope"],
        "project"
    );
    assert_eq!(
        installed_after["plugins"]["other@mp"][0]["projectPath"],
        "/Users/example"
    );

    // Symlinked settings.json preserved with 0600, sibling keys, and enabledPlugins.
    assert!(
        std::fs::symlink_metadata(&settings_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(env.file_mode(&dotfiles_settings), 0o600);
    let settings_after = env.read_json(&dotfiles_settings);
    assert_eq!(settings_after["model"], "fable");
    assert_eq!(settings_after["enabledPlugins"]["devkit@devkit"], true);
    assert!(
        settings_after["extraKnownMarketplaces"]
            .get("acme-marketplace")
            .is_some(),
        "non-tack acme-marketplace must not be removed"
    );

    state
        .checkpoint_record(&env.paths.state_path, "claude", "devkit", Some(rec))
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "claude",
                &claude_home,
                "devkit",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Live(devkit_root.clone())
    );
    let scanned_after = adapter.scan("claude", &claude_home, &state).unwrap();
    assert_eq!(scanned_after.len(), 1);
    assert_eq!(scanned_after[0].selector, "devkit@devkit");
    assert_eq!(
        scanned_after[0].origin,
        ObservedOrigin::LocalPath(devkit_root)
    );
}

#[test]
fn test_claude_falls_back_to_staged_tack_marketplace_when_marketplace_json_missing_or_colliding() {
    let env = TestEnv::new();
    let claude_home = init_claude_home(&env);

    // 1. Repo `elements-of-style` has `.claude-plugin/plugin.json` only (no `marketplace.json`),
    //    plus `.git`, `.worktrees`, and an internal symlink `AGENTS.md -> CLAUDE.md`.
    let eos_root = env.home.join("projects/elements-of-style");
    env.write_file(
        eos_root.join(".claude-plugin/plugin.json"),
        r#"{"name":"elements-of-style","version":"1.0.0"}"#,
    );
    env.write_file(
        eos_root.join("skills/style/SKILL.md"),
        "---\nname: style\ndescription: v1\n---\n",
    );
    env.write_file(eos_root.join("CLAUDE.md"), "# Elements\n");
    std::os::unix::fs::symlink("CLAUDE.md", eos_root.join("AGENTS.md")).unwrap();
    env.write_file(eos_root.join(".git/HEAD"), "ref: refs/heads/main\n");
    env.write_file(eos_root.join(".worktrees/scratch/a.txt"), "skip");
    let eos_root = std::fs::canonicalize(&eos_root).unwrap();
    let eos_det = detect_plugin(&eos_root).unwrap();
    assert_eq!(
        eos_det.claude.as_ref().unwrap().local_marketplace_name,
        None
    );

    let eos_spec = PluginSpec::Source {
        path: Some("~/projects/elements-of-style".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = ClaudeAdapter;
    let guard = env.source_protection(vec![eos_root.clone()]);
    let mut backups = env.backup_session();
    let runner = make_fake_claude_runner(&env, &claude_home);
    let mut state = env.new_state();

    let eos_rec = {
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
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_det,
                true,
            )
            .unwrap()
    };

    assert_eq!(eos_rec.mode, SyncMode::ClaudeStagedLocal);
    assert_eq!(eos_rec.disposition, Disposition::ManagedActive);
    assert_eq!(eos_rec.native_ids.plugin_id, "elements-of-style");
    assert_eq!(
        eos_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-elements-of-style")
    );
    assert_eq!(
        eos_rec.source_digest.as_deref(),
        Some(eos_det.tree_digest.as_str())
    );
    assert!(eos_rec.installed_digest.is_some());

    // Verify staged real-file containment (zero symlinks, zero `..`, zero abs path, excluded .git/.worktrees).
    let mp_root = env.paths.claude_mp_dir.join("tack-elements-of-style");
    let staged_mp_json_raw =
        std::fs::read_to_string(mp_root.join(".claude-plugin/marketplace.json")).unwrap();
    assert!(!staged_mp_json_raw.contains(".."));
    let staged_mp_json = env.read_json(mp_root.join(".claude-plugin/marketplace.json"));
    assert_eq!(staged_mp_json["name"], "tack-elements-of-style");
    assert_eq!(staged_mp_json["plugins"][0]["name"], "elements-of-style");
    assert_eq!(staged_mp_json["plugins"][0]["source"], "./plugin");
    let staged_plugin = mp_root.join("plugin");
    assert!(!staged_plugin.join(".git").exists());
    assert!(!staged_plugin.join(".worktrees").exists());
    assert!(
        !std::fs::symlink_metadata(staged_plugin.join("AGENTS.md"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "staged AGENTS.md must be materialized as a real file"
    );
    // Recursively assert zero symlinks anywhere under the staged marketplace root.
    let mut stack = vec![mp_root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&p).unwrap();
            assert!(
                !meta.file_type().is_symlink(),
                "staged marketplace must contain zero symlinks: {}",
                p.display()
            );
            if meta.is_dir() {
                stack.push(p);
            }
        }
    }

    state
        .checkpoint_record(
            &env.paths.state_path,
            "claude",
            "elements-of-style",
            Some(eos_rec.clone()),
        )
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_spec,
                Some(&eos_det),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // Edit skill in <repo> -> status() reports CacheStale; re-wiring refreshes staged files & digests.
    env.write_file(
        eos_root.join("skills/style/SKILL.md"),
        "---\nname: style\ndescription: v2\n---\n",
    );
    let eos_det_v2 = detect_plugin(&eos_root).unwrap();
    assert_eq!(
        adapter
            .status(
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_spec,
                Some(&eos_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );

    runner.clear();
    let eos_rec_v2 = {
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
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_det_v2,
                true,
            )
            .unwrap()
    };
    assert_eq!(runner.calls().len(), 1); // Only `plugin install`, marketplace already registered
    assert_eq!(
        runner.calls()[0].spec.args,
        vec![
            "plugin",
            "install",
            "--scope",
            "user",
            "elements-of-style@tack-elements-of-style"
        ]
    );
    state
        .checkpoint_record(
            &env.paths.state_path,
            "claude",
            "elements-of-style",
            Some(eos_rec_v2.clone()),
        )
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_spec,
                Some(&eos_det_v2),
                &state
            )
            .unwrap(),
        TargetStatus::StagedCurrent
    );

    // 2. Collision fallback: repo declares `superpowers-dev` pointing to `./`, while
    //    known_marketplaces.json already maps `superpowers-dev` to a different directory.
    let other_dir = env.home.join("other-superpowers");
    std::fs::create_dir_all(&other_dir).unwrap();
    let mut known = read_or_empty_json_map(&claude_home.join("plugins/known_marketplaces.json"));
    known.insert(
        "superpowers-dev".to_string(),
        serde_json::json!({
            "source": {
                "source": "directory",
                "path": other_dir
            },
            "installLocation": other_dir
        }),
    );
    // Also seed shared non-tack marketplace `superpowers-marketplace` with sibling plugins.
    known.insert(
        "superpowers-marketplace".to_string(),
        serde_json::json!({
            "source": {
                "source": "github",
                "repo": "obra/superpowers-marketplace"
            },
            "installLocation": claude_home.join("plugins/marketplaces/superpowers-marketplace")
        }),
    );
    env.write_file(
        claude_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&known).unwrap(),
    );

    let colliding_repo = env.home.join("projects/colliding-sp");
    env.write_file(
        colliding_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"superpowers","version":"7.0.0"}"#,
    );
    env.write_file(
        colliding_repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"superpowers-dev","owner":{"name":"x"},"plugins":[{"name":"superpowers","source":"./"}]}"#,
    );
    let colliding_repo = std::fs::canonicalize(&colliding_repo).unwrap();
    let colliding_det = detect_plugin(&colliding_repo).unwrap();
    assert_eq!(
        colliding_det
            .claude
            .as_ref()
            .unwrap()
            .local_marketplace_name
            .as_deref(),
        Some("superpowers-dev")
    );

    let sp_rec = {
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
                "claude",
                &claude_home,
                "colliding-sp",
                &colliding_det,
                true,
            )
            .unwrap()
    };
    assert_eq!(sp_rec.mode, SyncMode::ClaudeStagedLocal);
    assert_eq!(
        sp_rec.native_ids.marketplace_id.as_deref(),
        Some("tack-colliding-sp")
    );
    // Existing colliding `superpowers-dev` remains pointing at `other_dir`.
    let known_after_collide = env.read_json(claude_home.join("plugins/known_marketplaces.json"));
    assert_eq!(
        known_after_collide["superpowers-dev"]["source"]["path"],
        other_dir.to_str().unwrap()
    );

    // 3. Unwire `elements-of-style` removes `tack-elements-of-style` from both known_marketplaces.json
    //    and settings.json["extraKnownMarketplaces"], plus staged dir and state marketplace entry.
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
            .unwire(
                &mut ctx,
                "claude",
                &claude_home,
                "elements-of-style",
                &eos_rec_v2,
            )
            .unwrap();
    }
    assert!(!mp_root.exists());
    assert!(
        state
            .marketplace("claude", "tack-elements-of-style")
            .is_none()
    );
    let known_after_unwire = env.read_json(claude_home.join("plugins/known_marketplaces.json"));
    assert!(known_after_unwire.get("tack-elements-of-style").is_none());
    let settings_after_unwire = env.read_json(claude_home.join("settings.json"));
    assert!(
        settings_after_unwire["extraKnownMarketplaces"]
            .get("tack-elements-of-style")
            .is_none()
    );

    // 4. Shared non-tack marketplace (`superpowers-marketplace`) with two sibling plugins:
    //    unwiring one (or even both) NEVER runs `marketplace remove` or deletes `superpowers-marketplace`.
    let mut settings_obj = read_or_empty_json_map(&claude_home.join("settings.json"));
    settings_obj
        .entry("extraKnownMarketplaces")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .unwrap()
        .insert(
            "superpowers-marketplace".to_string(),
            serde_json::json!({
                "source": {
                    "source": "github",
                    "repo": "obra/superpowers-marketplace"
                }
            }),
        );
    env.write_file_mode(
        claude_home.join("settings.json"),
        &serde_json::to_string_pretty(&settings_obj).unwrap(),
        0o600,
    );

    let chrome_rec = {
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
                "claude",
                &claude_home,
                "superpowers-chrome",
                "superpowers-chrome@superpowers-marketplace",
                true,
            )
            .unwrap()
    };
    let ep_rec = {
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
                "claude",
                &claude_home,
                "episodic-memory",
                "episodic-memory@superpowers-marketplace",
                true,
            )
            .unwrap()
    };
    runner.clear();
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
            .unwire(
                &mut ctx,
                "claude",
                &claude_home,
                "superpowers-chrome",
                &chrome_rec,
            )
            .unwrap();
    }
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(
        runner.calls()[0].spec.args,
        vec![
            "plugin",
            "uninstall",
            "--scope",
            "user",
            "--keep-data",
            "superpowers-chrome@superpowers-marketplace"
        ]
    );
    assert!(
        env.read_json(claude_home.join("plugins/known_marketplaces.json"))
            .get("superpowers-marketplace")
            .is_some()
    );
    assert!(
        env.read_json(claude_home.join("settings.json"))["extraKnownMarketplaces"]
            .get("superpowers-marketplace")
            .is_some()
    );
    assert!(
        env.read_json(claude_home.join("plugins/installed_plugins.json"))["plugins"]
            .get("episodic-memory@superpowers-marketplace")
            .is_some()
    );

    // Even after unwiring the second sibling, non-tack `superpowers-marketplace` stays intact.
    runner.clear();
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
            .unwire(&mut ctx, "claude", &claude_home, "episodic-memory", &ep_rec)
            .unwrap();
    }
    assert_eq!(runner.calls().len(), 1);
    assert!(
        env.read_json(claude_home.join("plugins/known_marketplaces.json"))
            .get("superpowers-marketplace")
            .is_some()
    );
    assert!(
        env.read_json(claude_home.join("settings.json"))["extraKnownMarketplaces"]
            .get("superpowers-marketplace")
            .is_some()
    );
}

#[test]
fn test_claude_catalog_set_enabled_scan_origins_uninitialized_zero_byte_and_safety() {
    let env = TestEnv::new();
    let adapter = ClaudeAdapter;
    let uninit_home = env.claude_home();

    let repo = env.home.join("projects/alpha");
    env.write_file(
        repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"alpha"}"#,
    );
    let repo = std::fs::canonicalize(&repo).unwrap();
    let det = detect_plugin(&repo).unwrap();
    let spec = PluginSpec::Source {
        path: Some("~/projects/alpha".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let guard = env.source_protection(vec![repo.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // 1. Uninitialized <CLAUDE_HOME>: zero ghost directories created.
    assert!(!adapter.is_initialized(&uninit_home));
    assert!(
        adapter
            .scan("claude", &uninit_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status("claude", &uninit_home, "alpha", &spec, Some(&det), &state)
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
                .wire_source(&mut ctx, "claude", &uninit_home, "alpha", &det, true)
                .is_err()
        );
    }
    assert!(!uninit_home.exists());

    // 2. Bare existing <CLAUDE_HOME> and 0-byte optional JSON files.
    let claude_home = init_claude_home(&env);
    env.write_file(claude_home.join("plugins/installed_plugins.json"), "");
    env.write_file(claude_home.join("plugins/known_marketplaces.json"), "");
    env.write_file_mode(claude_home.join("settings.json"), "", 0o600);
    assert!(
        adapter
            .scan("claude", &claude_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status("claude", &claude_home, "alpha", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Missing
    );

    // 3. scan() classifies official catalog, git marketplace with subpath validation,
    //    directory marketplace, and tack-* staged marketplace correctly.
    let dir_mp_plugin = env.home.join("projects/dir-plugin");
    env.write_file(
        dir_mp_plugin.join(".claude-plugin/plugin.json"),
        r#"{"name":"dir-plugin"}"#,
    );
    let dir_mp_plugin = std::fs::canonicalize(&dir_mp_plugin).unwrap();

    env.write_file(
        claude_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "claude-plugins-official": {
                "source": { "source": "github", "repo": "anthropics/claude-plugins-official" },
                "installLocation": claude_home.join("plugins/marketplaces/claude-plugins-official")
            },
            "nettools-plugins": {
                "source": { "source": "github", "repo": "example-org/nettools-mcp", "ref": "main" },
                "installLocation": claude_home.join("plugins/marketplaces/nettools-plugins")
            },
            "bad-mp": {
                "source": { "source": "url", "url": "https://github.com/org/bad-mp.git" },
                "installLocation": claude_home.join("plugins/marketplaces/bad-mp")
            },
            "dir-mp": {
                "source": { "source": "directory", "path": dir_mp_plugin },
                "installLocation": dir_mp_plugin
            },
            "tack-staged": {
                "source": { "source": "directory", "path": env.paths.claude_mp_dir.join("tack-staged") },
                "installLocation": env.paths.claude_mp_dir.join("tack-staged")
            }
        }))
        .unwrap(),
    );
    env.write_file(
        claude_home.join("plugins/marketplaces/nettools-plugins/.claude-plugin/marketplace.json"),
        r#"{"name":"nettools-plugins","plugins":[{"name":"nettools-network","source":"./plugins/nettools-network"}]}"#,
    );
    env.write_file(
        claude_home.join("plugins/marketplaces/bad-mp/.claude-plugin/marketplace.json"),
        r#"{"name":"bad-mp","plugins":[{"name":"bad-sub","source":"../escape"},{"name":"url-sub","source":"https://evil.example/a.git"}]}"#,
    );
    env.write_file_mode(
        claude_home.join("settings.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "enabledPlugins": {
                "linear@claude-plugins-official": true,
                "nettools-network@nettools-plugins": false
            }
        }))
        .unwrap(),
        0o600,
    );
    env.write_file(
        claude_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "plugins": {
                "linear@claude-plugins-official": [{"scope": "user"}],
                "nettools-network@nettools-plugins": [{"scope": "user"}],
                "bad-sub@bad-mp": [{"scope": "user"}],
                "url-sub@bad-mp": [{"scope": "user"}],
                "dir-plugin@dir-mp": [{"scope": "user"}],
                "staged-p@tack-staged": [{"scope": "user"}],
                "proj-only@dir-mp": [{"scope": "project", "projectPath": "/tmp/proj"}]
            }
        }))
        .unwrap(),
    );

    let scanned = adapter.scan("claude", &claude_home, &state).unwrap();
    assert!(!scanned.iter().any(|p| p.native_id == "proj-only"));

    let linear = scanned.iter().find(|p| p.native_id == "linear").unwrap();
    assert!(linear.enabled);
    assert_eq!(
        linear.origin,
        ObservedOrigin::OfficialCatalog {
            marketplace: "claude-plugins-official".to_string(),
            selector: "linear@claude-plugins-official".to_string(),
        }
    );

    let nettools = scanned
        .iter()
        .find(|p| p.native_id == "nettools-network")
        .unwrap();
    assert!(!nettools.enabled);
    assert_eq!(
        nettools.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/example-org/nettools-mcp.git".to_string(),
            rev: Some("main".to_string()),
            subpath: Some("plugins/nettools-network".to_string()),
            marketplace: Some("nettools-plugins".to_string()),
        }
    );

    let bad_sub = scanned.iter().find(|p| p.native_id == "bad-sub").unwrap();
    assert_eq!(
        bad_sub.origin,
        ObservedOrigin::GitUrl {
            url: "https://github.com/org/bad-mp.git".to_string(),
            rev: None,
            subpath: None,
            marketplace: Some("bad-mp".to_string()),
        }
    );

    let url_sub = scanned.iter().find(|p| p.native_id == "url-sub").unwrap();
    assert_eq!(
        url_sub.origin,
        ObservedOrigin::GitUrl {
            url: "https://evil.example/a.git".to_string(),
            rev: None,
            subpath: None,
            marketplace: Some("bad-mp".to_string()),
        }
    );

    let dir_p = scanned
        .iter()
        .find(|p| p.native_id == "dir-plugin")
        .unwrap();
    assert_eq!(dir_p.origin, ObservedOrigin::LocalPath(dir_mp_plugin));

    let staged_p = scanned.iter().find(|p| p.native_id == "staged-p").unwrap();
    assert!(matches!(
        staged_p.origin,
        ObservedOrigin::HarnessLocal { .. }
    ));

    // 4. wire_catalog, status(Catalog/Unsupported/Disabled), and set_enabled.
    let fake_runner = make_fake_claude_runner(&env, &claude_home);
    let cat_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_catalog(
                &mut ctx,
                "claude",
                &claude_home,
                "slack",
                "slack@claude-plugins-official",
                true,
            )
            .unwrap()
    };
    assert_eq!(cat_rec.mode, SyncMode::Catalog);
    assert_eq!(cat_rec.disposition, Disposition::ManagedActive);

    let slack_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(
            TargetKind::Claude,
            "slack@claude-plugins-official".to_string(),
        )]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("claude", &claude_home, "slack", &slack_spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("slack@claude-plugins-official".to_string())
    );
    let no_claude_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(TargetKind::Codex, "slack@openai-curated".to_string())]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status(
                "claude",
                &claude_home,
                "slack",
                &no_claude_spec,
                None,
                &state
            )
            .unwrap(),
        TargetStatus::Unsupported
    );

    let disabled_cat = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "claude", &claude_home, "slack", &cat_rec, false)
            .unwrap()
    };
    assert_eq!(disabled_cat.disposition, Disposition::ManagedDisabled);
    assert_eq!(
        env.read_json(claude_home.join("settings.json"))["enabledPlugins"]["slack@claude-plugins-official"],
        false
    );
    assert_eq!(env.file_mode(claude_home.join("settings.json")), 0o600);
    assert_eq!(
        adapter
            .status("claude", &claude_home, "slack", &slack_spec, None, &state)
            .unwrap(),
        TargetStatus::Disabled
    );

    // 5. SourceProtection rejects plugin_root inside <CLAUDE_HOME>/plugins/ and inside claude_mp_dir.
    let inside_plugins = claude_home.join("plugins/cache/local-evil");
    env.write_file(
        inside_plugins.join(".claude-plugin/plugin.json"),
        r#"{"name":"local-evil"}"#,
    );
    let inside_det = detect_plugin(&inside_plugins).unwrap();
    let inside_staged = env.paths.claude_mp_dir.join("tack-evil/plugin");
    env.write_file(
        inside_staged.join(".claude-plugin/plugin.json"),
        r#"{"name":"staged-evil"}"#,
    );
    let inside_staged_det = detect_plugin(&inside_staged).unwrap();
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(matches!(
            adapter
                .wire_source(&mut ctx, "claude", &claude_home, "evil", &inside_det, true)
                .unwrap_err(),
            TackError::SourceProtection { .. }
        ));
        assert!(matches!(
            adapter
                .wire_source(
                    &mut ctx,
                    "claude",
                    &claude_home,
                    "evil2",
                    &inside_staged_det,
                    true
                )
                .unwrap_err(),
            TackError::SourceProtection { .. }
        ));
    }
    assert!(inside_plugins.join(".claude-plugin/plugin.json").is_file());

    // 6. validate_identifier rejects traversal in tack_id and record native_ids; corrupt JSON fails with path.
    let bad_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::ClaudeStagedLocal,
        native_ids: NativeIds {
            plugin_id: "../escape".to_string(),
            marketplace_id: Some("tack-bad".to_string()),
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        assert!(matches!(
            adapter
                .unwire(&mut ctx, "claude", &claude_home, "bad", &bad_rec)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
        assert!(matches!(
            adapter
                .wire_source(&mut ctx, "claude", &claude_home, "../bad", &det, true)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
    }

    let settings_path = claude_home.join("settings.json");
    env.write_file(&settings_path, "{broken json");
    let cfg_err = adapter.scan("claude", &claude_home, &state).unwrap_err();
    assert!(
        matches!(cfg_err, TackError::Config { path: Some(ref p), .. } if p == &settings_path),
        "expected path-annotated Config error, got {cfg_err:?}"
    );
}

#[test]
fn test_claude_direct_unwire_preserves_preexisting_and_source_and_rolls_back_on_error() {
    let env = TestEnv::new();
    let claude_home = init_claude_home(&env);
    let adapter = ClaudeAdapter;

    // 1. Pre-existing user-owned direct marketplace `pre-mp` + tack-added direct marketplace `tack-owned-dir`.
    let pre_repo = env.home.join("projects/pre-plugin");
    env.write_file(
        pre_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"pre-plugin","version":"1.0.0"}"#,
    );
    env.write_file(
        pre_repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"pre-mp","owner":{"name":"user"},"plugins":[{"name":"pre-plugin","source":"./"}]}"#,
    );
    let pre_repo = std::fs::canonicalize(&pre_repo).unwrap();
    let pre_det = detect_plugin(&pre_repo).unwrap();

    let owned_repo = env.home.join("projects/owned-plugin");
    env.write_file(
        owned_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"owned-plugin","version":"1.0.0"}"#,
    );
    env.write_file(
        owned_repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"owned-mp","owner":{"name":"tack"},"plugins":[{"name":"owned-plugin","source":"./"}]}"#,
    );
    let owned_repo = std::fs::canonicalize(&owned_repo).unwrap();
    let owned_det = detect_plugin(&owned_repo).unwrap();

    // Seed pre-mp in known_marketplaces + installed_plugins before tack wires it.
    env.write_file(
        claude_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "pre-mp": {
                "source": { "source": "directory", "path": pre_repo },
                "installLocation": pre_repo
            }
        }))
        .unwrap(),
    );
    env.write_file(
        claude_home.join("plugins/installed_plugins.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "plugins": {
                "pre-plugin@pre-mp": [{ "scope": "user", "version": "1.0.0" }]
            }
        }))
        .unwrap(),
    );
    env.write_file_mode(
        claude_home.join("settings.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "enabledPlugins": { "pre-plugin@pre-mp": true },
            "extraKnownMarketplaces": {
                "pre-mp": { "source": { "source": "directory", "path": pre_repo } }
            }
        }))
        .unwrap(),
        0o600,
    );

    let guard = env.source_protection(vec![pre_repo.clone(), owned_repo.clone()]);
    let mut backups = env.backup_session();
    let runner = make_fake_claude_runner(&env, &claude_home);
    let mut state = env.new_state();

    // Wire pre-plugin (disabled via enabled=false) -> plugin record is owned_by_tack,
    // while pre-existing user marketplace pre-mp retains mp.owned_by_tack == false!
    let pre_rec = {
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
                "claude",
                &claude_home,
                "pre-plugin",
                &pre_det,
                false,
            )
            .unwrap()
    };
    assert!(runner.calls().is_empty());
    assert_eq!(pre_rec.disposition, Disposition::ManagedDisabled);
    assert!(pre_rec.owned_by_tack);
    assert_eq!(
        env.read_json(claude_home.join("settings.json"))["enabledPlugins"]["pre-plugin@pre-mp"],
        false
    );
    assert!(!state.marketplace("claude", "pre-mp").unwrap().owned_by_tack);

    // Wire owned-plugin -> owned_by_tack on owned-mp is true!
    let owned_rec = {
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
                "claude",
                &claude_home,
                "owned-plugin",
                &owned_det,
                true,
            )
            .unwrap()
    };
    assert!(owned_rec.owned_by_tack);
    assert!(
        state
            .marketplace("claude", "owned-mp")
            .unwrap()
            .owned_by_tack
    );

    // Unwire pre-plugin -> uninstalls plugin, keeps pre-mp in known_marketplaces and extraKnownMarketplaces!
    runner.clear();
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
            .unwire(&mut ctx, "claude", &claude_home, "pre-plugin", &pre_rec)
            .unwrap();
    }
    assert_eq!(runner.calls().len(), 1);
    assert!(
        env.read_json(claude_home.join("plugins/installed_plugins.json"))["plugins"]
            .get("pre-plugin@pre-mp")
            .is_none()
    );
    assert!(
        env.read_json(claude_home.join("settings.json"))["enabledPlugins"]
            .get("pre-plugin@pre-mp")
            .is_none()
    );
    assert!(
        env.read_json(claude_home.join("plugins/known_marketplaces.json"))
            .get("pre-mp")
            .is_some()
    );
    assert!(
        env.read_json(claude_home.join("settings.json"))["extraKnownMarketplaces"]
            .get("pre-mp")
            .is_some()
    );

    // If `marketplace remove` fails during unwire of owned-plugin, state.marketplace("claude", "owned-mp") is preserved!
    let fail_mp_remove = RecordingRunner::new();
    fail_mp_remove.push_output(Ok(CommandOutput {
        success: true,
        status_code: Some(0),
        stdout: "uninstalled".to_string(),
        stderr: String::new(),
    }));
    fail_mp_remove.push_output(Ok(CommandOutput {
        success: false,
        status_code: Some(1),
        stdout: String::new(),
        stderr: "marketplace remove failed".to_string(),
    }));
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fail_mp_remove,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .unwire(&mut ctx, "claude", &claude_home, "owned-plugin", &owned_rec)
            .unwrap_err();
        assert!(matches!(err, TackError::CommandFailed { .. }));
    }
    assert!(
        state.marketplace("claude", "owned-mp").is_some(),
        "state.marketplaces must not release owned-mp when marketplace remove fails"
    );

    // Succeeding unwire of owned-plugin removes owned-mp from config without touching owned_repo on disk!
    runner.clear();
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
            .unwire(&mut ctx, "claude", &claude_home, "owned-plugin", &owned_rec)
            .unwrap();
    }
    assert!(state.marketplace("claude", "owned-mp").is_none());
    assert!(
        env.read_json(claude_home.join("plugins/known_marketplaces.json"))
            .get("owned-mp")
            .is_none()
    );
    assert!(
        env.read_json(claude_home.join("settings.json"))["extraKnownMarketplaces"]
            .get("owned-mp")
            .is_none()
    );
    assert!(
        owned_repo.join(".claude-plugin/plugin.json").is_file(),
        "unwiring Direct Live Directory marketplace must NEVER delete source repo"
    );

    // 2. Staged -> Direct Live Directory transition cleans up tack-<tack_id> via --keep-data and marketplace remove.
    let morph_repo = env.home.join("projects/morph-claude");
    env.write_file(
        morph_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"morph","version":"1.0.0"}"#,
    );
    let morph_repo = std::fs::canonicalize(&morph_repo).unwrap();
    let morph_det_staged = detect_plugin(&morph_repo).unwrap();
    let morph_guard = env.source_protection(vec![morph_repo.clone()]);

    let morph_rec_staged = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &morph_guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "claude",
                &claude_home,
                "morph",
                &morph_det_staged,
                true,
            )
            .unwrap()
    };
    state
        .checkpoint_record(
            &env.paths.state_path,
            "claude",
            "morph",
            Some(morph_rec_staged),
        )
        .unwrap();
    assert!(env.paths.claude_mp_dir.join("tack-morph").is_dir());

    // Now add self-marketplace.json to morph_repo and re-wire.
    env.write_file(
        morph_repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"morph-dev","owner":{"name":"tack"},"plugins":[{"name":"morph","source":"./"}]}"#,
    );
    let morph_det_direct = detect_plugin(&morph_repo).unwrap();
    let morph_rec_direct = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &morph_guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "claude",
                &claude_home,
                "morph",
                &morph_det_direct,
                true,
            )
            .unwrap()
    };
    assert_eq!(morph_rec_direct.mode, SyncMode::LiveLink);
    assert_eq!(
        morph_rec_direct.native_ids.marketplace_id.as_deref(),
        Some("morph-dev")
    );
    assert!(!env.paths.claude_mp_dir.join("tack-morph").exists());
    assert!(state.marketplace("claude", "tack-morph").is_none());
    assert!(state.marketplace("claude", "morph-dev").is_some());
    assert!(
        env.read_json(claude_home.join("plugins/installed_plugins.json"))["plugins"]
            .get("morph@tack-morph")
            .is_none()
    );
    assert!(
        env.read_json(claude_home.join("plugins/installed_plugins.json"))["plugins"]
            .get("morph@morph-dev")
            .is_some()
    );

    // 3. If user repoints `morph-dev` in known_marketplaces.json to another path (collision),
    //    re-wiring falls back to `tack-morph` WITHOUT deleting user's repointed `morph-dev` marketplace.
    let repointed_dir = env.home.join("other-morph");
    std::fs::create_dir_all(&repointed_dir).unwrap();
    let mut known_map =
        read_or_empty_json_map(&claude_home.join("plugins/known_marketplaces.json"));
    known_map.insert(
        "morph-dev".to_string(),
        serde_json::json!({
            "source": { "source": "directory", "path": repointed_dir },
            "installLocation": repointed_dir
        }),
    );
    env.write_file(
        claude_home.join("plugins/known_marketplaces.json"),
        &serde_json::to_string_pretty(&known_map).unwrap(),
    );

    let morph_rec_fallback = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &morph_guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "claude",
                &claude_home,
                "morph",
                &morph_det_direct,
                true,
            )
            .unwrap()
    };
    assert_eq!(morph_rec_fallback.mode, SyncMode::ClaudeStagedLocal);
    assert_eq!(
        morph_rec_fallback.native_ids.marketplace_id.as_deref(),
        Some("tack-morph")
    );
    let known_after_repoint = env.read_json(claude_home.join("plugins/known_marketplaces.json"));
    assert_eq!(
        known_after_repoint["morph-dev"]["source"]["path"],
        repointed_dir.to_str().unwrap(),
        "repointed user marketplace must not be deleted during fallback"
    );
    assert!(known_after_repoint.get("tack-morph").is_some());
}

fn init_qwen_home(env: &TestEnv) -> PathBuf {
    let dir = env.qwen_home();
    std::fs::create_dir_all(dir.join("extensions")).expect("create fake qwen home");
    dir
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

fn make_fake_qwen_runner(env: &TestEnv, qwen_home: &Path) -> RecordingRunner {
    let qwen_home = qwen_home.to_path_buf();
    let empty_cwd = env.paths.empty_cwd.clone();

    RecordingRunner::with_handler(move |spec, neutral_cwd| {
        assert_eq!(spec.program, "qwen");
        assert_eq!(neutral_cwd, empty_cwd);
        assert!(
            spec.env
                .iter()
                .any(|(k, v)| k == "QWEN_HOME" && v == &qwen_home),
            "expected QWEN_HOME={} in {:?}",
            qwen_home.display(),
            spec.env
        );

        let extensions_dir = qwen_home.join("extensions");
        let state_path = qwen_home.join("extension-store/state.json");
        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();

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
                let (ext_name, ext_id, install_type) = if src_path.is_dir() {
                    let manifest_path = src_path.join("qwen-extension.json");
                    assert!(
                        std::fs::symlink_metadata(&manifest_path)
                            .expect("staged qwen-extension.json must exist")
                            .is_file(),
                        "staged qwen-extension.json must be a regular file"
                    );
                    assert!(
                        !src_path.join("plugin.json").exists(),
                        "staged qwen-sources must omit root plugin.json"
                    );
                    assert!(
                        !src_path.join(".claude-plugin").exists(),
                        "staged qwen-sources must omit .claude-plugin/"
                    );
                    let manifest: Value = serde_json::from_str(
                        &std::fs::read_to_string(&manifest_path).expect("read manifest"),
                    )
                    .expect("parse manifest");
                    let name = manifest["name"].as_str().expect("name").to_string();
                    let dst_dir = extensions_dir.join(&name);
                    if dst_dir.exists() {
                        std::fs::remove_dir_all(&dst_dir).unwrap();
                    }
                    copy_dir_recursive_for_fake_codex(src_path, &dst_dir);
                    std::fs::write(
                        dst_dir.join(".qwen-extension-install.json"),
                        serde_json::to_string_pretty(&serde_json::json!({
                            "source": src_raw,
                            "type": "local",
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    let id = qwen_ext_id(src_raw, None);
                    (name, id, "local")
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
                            "version": "1.0.0",
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    std::fs::write(
                        dst_dir.join(".qwen-extension-install.json"),
                        serde_json::to_string_pretty(&serde_json::json!({
                            "source": src_raw,
                            "type": "marketplace",
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    let id = qwen_ext_id(src_raw, None);
                    (name, id, "marketplace")
                };

                let _ = install_type;
                let mut store = read_or_empty_json_map(&state_path);
                if !store.contains_key("version") {
                    store.insert("version".to_string(), serde_json::json!(2));
                }
                let exts = store
                    .entry("extensions")
                    .or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .unwrap();
                exts.insert(
                    ext_id,
                    serde_json::json!({
                        "name": ext_name,
                        "artifactGeneration": 1,
                        "defaultActivation": "enabled",
                        "workspaceOverrides": {}
                    }),
                );
                std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
                std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
                std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();

                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: format!("Installed {ext_name}"),
                    stderr: String::new(),
                })
            }
            ["extensions", "update", name] => {
                assert_eq!(
                    spec.stdin.as_deref(),
                    Some(b"y\n".as_slice()),
                    "qwen extensions update must pipe `y\\n` on stdin"
                );
                let dst_dir = extensions_dir.join(name);
                let install_meta: Value = serde_json::from_str(
                    &std::fs::read_to_string(dst_dir.join(".qwen-extension-install.json"))
                        .expect("install metadata must exist before update"),
                )
                .unwrap();
                let src_raw = install_meta["source"].as_str().expect("source");
                let install_bytes =
                    std::fs::read(dst_dir.join(".qwen-extension-install.json")).unwrap();
                // Simulate Qwen's copy-on-update dereferencing any symlinks inside `<home>/extensions/<name>/`.
                std::fs::remove_dir_all(&dst_dir).unwrap();
                copy_dir_recursive_for_fake_codex(Path::new(src_raw), &dst_dir);
                std::fs::write(dst_dir.join(".qwen-extension-install.json"), install_bytes)
                    .unwrap();

                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: format!("Updated {name}"),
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
                let mut found = false;
                for (_, entry_val) in exts.iter_mut() {
                    if entry_val.get("name").and_then(Value::as_str) == Some(*name)
                        && let Some(obj) = entry_val.as_object_mut()
                    {
                        obj.insert(
                            "defaultActivation".to_string(),
                            Value::String(activation.to_string()),
                        );
                        found = true;
                    }
                }
                if !found {
                    let install_meta = read_or_empty_json_map(
                        &extensions_dir
                            .join(name)
                            .join(".qwen-extension-install.json"),
                    );
                    let src = install_meta
                        .get("source")
                        .and_then(Value::as_str)
                        .unwrap_or(*name);
                    let pn = install_meta.get("pluginName").and_then(Value::as_str);
                    exts.insert(
                        qwen_ext_id(src, pn),
                        serde_json::json!({
                            "name": name,
                            "artifactGeneration": 1,
                            "defaultActivation": activation,
                            "workspaceOverrides": {}
                        }),
                    );
                }
                std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
                std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
                std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))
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
                    if let Some(exts) = store.get_mut("extensions").and_then(Value::as_object_mut) {
                        exts.retain(|_, v| v.get("name").and_then(Value::as_str) != Some(*name));
                    }
                    std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap())
                        .unwrap();
                }

                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: format!("Uninstalled {name}"),
                    stderr: String::new(),
                })
            }
            other => panic!("unexpected qwen command args: {other:?}"),
        }
    })
}

fn create_qwen_devkit_repo(env: &TestEnv, rel_path: &str) -> PathBuf {
    let repo = env.home.join(rel_path);
    env.write_file(
        repo.join("plugin.json"),
        r#"{"name":"devkit","description":"Root Agent Plugins manifest"}"#,
    );
    env.write_file(
        repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"devkit","version":"0.1.0"}"#,
    );
    env.write_file(
        repo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"devkit","owner":{"name":"Jesse"},"plugins":[{"name":"devkit","source":"./"}]}"#,
    );
    env.write_file(
        repo.join("gemini-extension.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "devkit",
            "version": "0.1.0",
            "description": "Devkit extension",
            "contextFileName": "GEMINI.md",
            "mcpServers": {
                "ts": {
                    "command": "node",
                    "args": ["${extensionPath}/bin/devkit-repo"]
                }
            },
            "settings": [
                { "name": "Workspace", "envVar": "TS_WORKSPACE" }
            ]
        }))
        .unwrap(),
    );
    env.write_file(repo.join("GEMINI.md"), "# Devkit Context\n");
    env.write_file(
        repo.join("skills/writing-tools/SKILL.md"),
        "---\nname: writing-tools\ndescription: Devkit skill\n---\n",
    );
    env.write_file(
        repo.join("hooks/hooks.json"),
        r#"{"hooks":{"SessionStart":[{"matcher":"","hooks":[{"type":"command","command":"${CLAUDE_PLUGIN_ROOT}/bin/devkit-repo"}]}]}}"#,
    );
    env.write_file(repo.join("agents/devkit.md"), "# Devkit Agent\n");
    env.write_file_mode(
        repo.join("bin/devkit-repo"),
        "#!/bin/sh\necho devkit\n",
        0o755,
    );
    env.write_file(repo.join("references/reply-format.md"), "# Reply Format\n");
    env.write_file(repo.join("workflows/check.md"), "# Check Workflow\n");
    env.write_file(repo.join(".git/HEAD"), "ref: refs/heads/main\n");
    env.write_file(repo.join(".worktrees/scratch/note.txt"), "ignore me\n");
    env.write_file(repo.join(".DS_Store"), "finder junk");
    std::fs::canonicalize(&repo).expect("canonicalize devkit repo")
}

#[test]
fn test_qwen_strips_agent_plugins_hijack_symlinks_full_runtime_and_keeps_workflows_real() {
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);
    let repo = create_qwen_devkit_repo(&env, "projects/devkit");

    let detected = detect_plugin(&repo).unwrap();
    let qwen_det = detected.qwen.as_ref().expect("qwen support detected");
    assert_eq!(qwen_det.native_name, "devkit");
    assert!(qwen_det.has_workflows);

    let spec = PluginSpec::Source {
        path: Some("~/projects/devkit".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = QwenAdapter;
    assert_eq!(adapter.kind(), TargetKind::Qwen);
    assert!(adapter.is_initialized(&qwen_home));

    let guard = env.source_protection(vec![repo.clone()]);
    let mut backups = env.backup_session();
    let runner = make_fake_qwen_runner(&env, &qwen_home);
    let mut state = env.new_state();

    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "devkit", &spec, Some(&detected), &state)
            .unwrap(),
        TargetStatus::Missing
    );

    let record = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "devkit", &detected, true)
            .unwrap()
    };

    assert_eq!(record.disposition, Disposition::ManagedActive);
    assert!(record.owned_by_tack);
    assert_eq!(record.mode, SyncMode::QwenLocalHybrid);
    assert_eq!(record.native_ids.plugin_id, "devkit");

    // 1. `qwen-sources/devkit/` has regular-file `qwen-extension.json` (translated from `gemini-extension.json`)
    //    and omits BOTH `plugin.json` and `.claude-plugin/`, plus `.git/`, `.worktrees/`, `.DS_Store`.
    let staged_source = env.paths.qwen_sources_dir.join("devkit");
    let staged_manifest = staged_source.join("qwen-extension.json");
    let staged_meta = std::fs::symlink_metadata(&staged_manifest).unwrap();
    assert!(staged_meta.is_file() && !staged_meta.file_type().is_symlink());
    let staged_json = env.read_json(&staged_manifest);
    assert_eq!(staged_json["name"], "devkit");
    assert_eq!(staged_json["version"], "0.1.0");
    assert_eq!(staged_json["description"], "Devkit extension");
    assert_eq!(staged_json["contextFileName"], "GEMINI.md");
    assert_eq!(
        staged_json["mcpServers"]["ts"]["command"],
        Value::String("node".to_string())
    );
    assert!(staged_json["settings"].is_array());
    assert!(!staged_source.join("plugin.json").exists());
    assert!(!staged_source.join(".claude-plugin").exists());
    assert!(!staged_source.join(".git").exists());
    assert!(!staged_source.join(".worktrees").exists());
    assert!(!staged_source.join(".DS_Store").exists());

    // 2. Subprocess ran with `QWEN_HOME`, neutral CWD, and `--scope user <qwen-sources/devkit> --consent`.
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].spec.program, "qwen");
    assert_eq!(calls[0].neutral_cwd, env.paths.empty_cwd);
    assert_eq!(
        calls[0].spec.args,
        vec![
            "extensions",
            "install",
            "--scope",
            "user",
            staged_source.to_str().unwrap(),
            "--consent",
        ]
    );

    // 3. `.qwen-extension-install.json` `source` is NOT rewritten after install.
    let ext_dir = qwen_home.join("extensions/devkit");
    let install_json = env.read_json(ext_dir.join(".qwen-extension-install.json"));
    assert_eq!(install_json["type"], "local");
    assert_eq!(install_json["source"], staged_source.to_str().unwrap());
    let expected_ext_id = qwen_ext_id(staged_source.to_str().unwrap(), None);
    assert_eq!(
        record.native_ids.qwen_extension_id.as_deref(),
        Some(expected_ext_id.as_str())
    );
    assert_eq!(
        record.installed_digest.as_deref(),
        Some(qwen_det.manifest_and_workflows_digest.as_str())
    );

    // 4. Inside `<QWEN_HOME>/extensions/devkit/`, runtime entries are symlinks to `<repo>/...`,
    //    while `workflows/check.md` is a real regular file!
    for entry in [
        "skills",
        "hooks",
        "agents",
        "bin",
        "references",
        "GEMINI.md",
    ] {
        let link = ext_dir.join(entry);
        let meta = std::fs::symlink_metadata(&link).expect(entry);
        assert!(meta.file_type().is_symlink(), "{entry} must be a symlink");
        assert_eq!(
            std::fs::canonicalize(&link).unwrap(),
            std::fs::canonicalize(repo.join(entry)).unwrap(),
            "{entry} symlink must point to repo/{entry}"
        );
    }
    let wf_dir_meta = std::fs::symlink_metadata(ext_dir.join("workflows")).unwrap();
    assert!(wf_dir_meta.is_dir() && !wf_dir_meta.file_type().is_symlink());
    let wf_file_meta = std::fs::symlink_metadata(ext_dir.join("workflows/check.md")).unwrap();
    assert!(wf_file_meta.is_file() && !wf_file_meta.file_type().is_symlink());
    assert!(!ext_dir.join("plugin.json").exists());
    assert!(!ext_dir.join(".claude-plugin").exists());

    state
        .checkpoint_record(&env.paths.state_path, "qwen", "devkit", Some(record))
        .unwrap();
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "devkit", &spec, Some(&detected), &state)
            .unwrap(),
        TargetStatus::Live(repo.clone())
    );

    // Editing a live-symlinked skill file keeps `status()` Live (not CacheStale).
    env.write_file(
        repo.join("skills/writing-tools/SKILL.md"),
        "---\nname: writing-tools\ndescription: Live edited skill\n---\n",
    );
    let detected_after_skill_edit = detect_plugin(&repo).unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_after_skill_edit),
                &state
            )
            .unwrap(),
        TargetStatus::Live(repo)
    );
}

#[test]
fn test_qwen_refresh_pipes_yes_on_version_bump_updates_in_place_on_same_version_and_never_edits_state_json()
 {
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);
    let repo = create_qwen_devkit_repo(&env, "projects/devkit");
    let detected_v1 = detect_plugin(&repo).unwrap();

    let spec = PluginSpec::Source {
        path: Some("~/projects/devkit".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let adapter = QwenAdapter;
    let guard = env.source_protection(vec![repo.clone()]);
    let mut backups = env.backup_session();
    let runner = make_fake_qwen_runner(&env, &qwen_home);
    let mut state = env.new_state();

    let rec_v1 = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "devkit", &detected_v1, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "qwen", "devkit", Some(rec_v1))
        .unwrap();

    // Seed custom `workspaceOverrides` in `extension-store/state.json` to ensure refresh preserves it untouched.
    let store_state_path = qwen_home.join("extension-store/state.json");
    let staged_source = env.paths.qwen_sources_dir.join("devkit");
    let ext_id = qwen_ext_id(staged_source.to_str().unwrap(), None);
    env.write_file_mode(
        &store_state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 7,
            "extensions": {
                ext_id.clone(): {
                    "name": "devkit",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {
                        "/tmp/special-workspace": "disabled"
                    }
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    let store_bytes_before_refresh = std::fs::read(&store_state_path).unwrap();

    // 1. Same-version edit to `mcpServers` + `workflows/check.md` + adding `commands/run.md` and removing `references`:
    //    updates `<QWEN_HOME>/extensions/devkit/qwen-extension.json` atomically in place without `uninstall` or `update`.
    env.write_file(
        repo.join("gemini-extension.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "devkit",
            "version": "0.1.0",
            "description": "Devkit extension",
            "contextFileName": "GEMINI.md",
            "mcpServers": {
                "ts": {
                    "command": "node",
                    "args": ["${extensionPath}/bin/devkit-repo", "--fast"]
                }
            },
            "settings": [
                { "name": "Workspace", "envVar": "TS_WORKSPACE" }
            ]
        }))
        .unwrap(),
    );
    env.write_file(
        repo.join("workflows/check.md"),
        "# Updated Check Workflow\n",
    );
    env.write_file(repo.join("commands/run.md"), "# Run Command\n");
    std::fs::remove_dir_all(repo.join("references")).unwrap();

    let detected_same_ver = detect_plugin(&repo).unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_same_ver),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );

    runner.clear();
    let rec_same_ver = {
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
                "qwen",
                &qwen_home,
                "devkit",
                &detected_same_ver,
                true,
            )
            .unwrap()
    };
    assert!(
        runner.calls().is_empty(),
        "same-version update must happen in place without calling qwen CLI: {:?}",
        runner.calls()
    );
    assert_eq!(
        std::fs::read(&store_state_path).unwrap(),
        store_bytes_before_refresh,
        "extension-store/state.json must never be written directly by Rust"
    );

    let ext_dir = qwen_home.join("extensions/devkit");
    let updated_ext_manifest = env.read_json(ext_dir.join("qwen-extension.json"));
    assert_eq!(
        updated_ext_manifest["mcpServers"]["ts"]["args"],
        serde_json::json!(["${extensionPath}/bin/devkit-repo", "--fast"])
    );
    assert_eq!(
        std::fs::read_to_string(ext_dir.join("workflows/check.md")).unwrap(),
        "# Updated Check Workflow\n"
    );
    assert!(
        std::fs::symlink_metadata(ext_dir.join("workflows/check.md"))
            .unwrap()
            .is_file()
            && !std::fs::symlink_metadata(ext_dir.join("workflows/check.md"))
                .unwrap()
                .file_type()
                .is_symlink()
    );
    assert!(
        std::fs::symlink_metadata(ext_dir.join("commands"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::symlink_metadata(ext_dir.join("references")).is_err(),
        "stale symlink removed from repo must be cleaned up"
    );
    // BackupSession captured a snapshot of the previous `qwen-extension.json` before atomic rewrite.
    let backup_rel = std::fs::canonicalize(ext_dir.join("qwen-extension.json"))
        .unwrap()
        .strip_prefix("/")
        .unwrap()
        .to_path_buf();
    let backup_file = backups.session_dir().join(&backup_rel);
    assert!(
        backup_file.is_file(),
        "BackupSession must snapshot qwen-extension.json before in-place atomic update (checked {})",
        backup_file.display()
    );
    // `.qwen-extension-install.json` remained untouched.
    assert_eq!(
        env.read_json(ext_dir.join(".qwen-extension-install.json"))["source"],
        staged_source.to_str().unwrap()
    );

    state
        .checkpoint_record(&env.paths.state_path, "qwen", "devkit", Some(rec_same_ver))
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_same_ver),
                &state
            )
            .unwrap(),
        TargetStatus::Live(repo.clone())
    );

    // 2. Version bump `0.1.0 -> 0.2.0`: invokes `qwen extensions update devkit` with `stdin == Some(b"y\n")`,
    //    never invokes `uninstall`, and re-establishes live symlinks after `update` dereferences them.
    env.write_file(
        repo.join("gemini-extension.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "devkit",
            "version": "0.2.0",
            "description": "Devkit extension v2",
            "contextFileName": "GEMINI.md",
            "mcpServers": {
                "ts": {
                    "command": "node",
                    "args": ["${extensionPath}/bin/devkit-repo", "--v2"]
                }
            }
        }))
        .unwrap(),
    );
    let detected_v2 = detect_plugin(&repo).unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_v2),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );

    runner.clear();
    let rec_v2 = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "devkit", &detected_v2, true)
            .unwrap()
    };

    let update_calls = runner.calls();
    assert_eq!(update_calls.len(), 1);
    assert_eq!(
        update_calls[0].spec.args,
        vec!["extensions", "update", "devkit"]
    );
    assert_eq!(
        update_calls[0].spec.stdin.as_deref(),
        Some(b"y\n".as_slice())
    );
    assert!(
        !update_calls
            .iter()
            .any(|c| c.spec.args.iter().any(|a| a == "uninstall")),
        "version bump must never invoke uninstall"
    );
    assert_eq!(
        env.read_json(ext_dir.join("qwen-extension.json"))["version"],
        "0.2.0"
    );
    for entry in ["skills", "hooks", "agents", "bin", "commands", "GEMINI.md"] {
        assert!(
            std::fs::symlink_metadata(ext_dir.join(entry))
                .unwrap()
                .file_type()
                .is_symlink(),
            "{entry} must be re-symlinked after `qwen extensions update` dereferenced it"
        );
    }
    assert!(
        !std::fs::symlink_metadata(ext_dir.join("workflows"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // `extension-store/state.json` preserved untouched!
    assert_eq!(
        std::fs::read(&store_state_path).unwrap(),
        store_bytes_before_refresh
    );
    assert_eq!(
        rec_v2.installed_digest.as_deref(),
        Some(
            detected_v2
                .qwen
                .as_ref()
                .unwrap()
                .manifest_and_workflows_digest
                .as_str()
        )
    );
    state
        .checkpoint_record(&env.paths.state_path, "qwen", "devkit", Some(rec_v2))
        .unwrap();

    // 3. `scan()` reads `defaultActivation: "disabled"` from `extension-store/state.json` without ever writing it.
    env.write_file_mode(
        &store_state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 8,
            "extensions": {
                ext_id: {
                    "name": "devkit",
                    "artifactGeneration": 1,
                    "defaultActivation": "disabled",
                    "workspaceOverrides": {
                        "/tmp/special-workspace": "enabled"
                    }
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    let disabled_bytes = std::fs::read(&store_state_path).unwrap();

    let scanned = adapter.scan("qwen", &qwen_home, &state).unwrap();
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].native_id, "devkit");
    assert!(!scanned[0].enabled);
    assert!(
        matches!(scanned[0].origin, ObservedOrigin::HarnessLocal { .. }),
        "tack-managed qwen-sources staging must not be adopted as a user checkout: {:?}",
        scanned[0].origin
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_v2),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );
    assert_eq!(std::fs::read(&store_state_path).unwrap(), disabled_bytes);
    assert_eq!(env.file_mode(&store_state_path), 0o600);

    // 4. Removing `workflows/` on same version cleans up `<QWEN_HOME>/extensions/devkit/workflows/`.
    std::fs::remove_dir_all(repo.join("workflows")).unwrap();
    let detected_no_wf = detect_plugin(&repo).unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_no_wf),
                &state
            )
            .unwrap(),
        TargetStatus::CacheStale
    );
    runner.clear();
    let rec_no_wf = {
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
                "qwen",
                &qwen_home,
                "devkit",
                &detected_no_wf,
                false,
            )
            .unwrap()
    };
    assert!(runner.calls().is_empty());
    assert!(!ext_dir.join("workflows").exists());
    state
        .checkpoint_record(&env.paths.state_path, "qwen", "devkit", Some(rec_no_wf))
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "devkit",
                &spec,
                Some(&detected_no_wf),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );
}

#[test]
fn test_qwen_migration_set_enabled_unwire_catalog_and_tack_id_alias() {
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);
    let repo = create_qwen_devkit_repo(&env, "projects/devkit");
    let detected = detect_plugin(&repo).unwrap();

    // Seed a legacy git install in `<QWEN_HOME>/extensions/devkit` with `defaultActivation: "disabled"`
    // and custom `workspaceOverrides`.
    let legacy_ext_dir = qwen_home.join("extensions/devkit");
    env.write_file(
        legacy_ext_dir.join("qwen-extension.json"),
        r#"{"name":"devkit","version":"0.0.9"}"#,
    );
    let legacy_url = "https://github.com/acme-corp/devkit.git";
    env.write_file(
        legacy_ext_dir.join(".qwen-extension-install.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "source": legacy_url,
            "type": "git",
            "ref": "main"
        }))
        .unwrap(),
    );
    let legacy_ext_id = qwen_ext_id(legacy_url, None);
    let store_state_path = qwen_home.join("extension-store/state.json");
    env.write_file_mode(
        &store_state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 2,
            "extensions": {
                legacy_ext_id: {
                    "name": "devkit",
                    "artifactGeneration": 1,
                    "defaultActivation": "disabled",
                    "workspaceOverrides": {
                        "/tmp/work": "enabled"
                    }
                }
            }
        }))
        .unwrap(),
        0o600,
    );

    let adapter = QwenAdapter;
    let mut state = env.new_state();
    let scanned_legacy = adapter.scan("qwen", &qwen_home, &state).unwrap();
    assert_eq!(scanned_legacy.len(), 1);
    assert_eq!(scanned_legacy[0].native_id, "devkit");
    assert!(!scanned_legacy[0].enabled);
    assert_eq!(
        scanned_legacy[0].origin,
        ObservedOrigin::GitUrl {
            url: legacy_url.to_string(),
            rev: Some("main".to_string()),
            subpath: None,
            marketplace: None,
        }
    );

    let spec = PluginSpec::Source {
        path: Some("~/projects/devkit".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: false,
        exclude_targets: Vec::new(),
    };
    assert!(matches!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "my-devkit",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));

    // Migrate legacy git install using aliased `tack_id = "my-devkit"` and `enabled = false`.
    let guard = env.source_protection(vec![repo.clone()]);
    let mut backups = env.backup_session();
    let runner = make_fake_qwen_runner(&env, &qwen_home);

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
            .wire_source(&mut ctx, "qwen", &qwen_home, "my-devkit", &detected, false)
            .unwrap()
    };
    assert_eq!(rec.disposition, Disposition::ManagedDisabled);
    assert!(rec.owned_by_tack);
    assert_eq!(rec.mode, SyncMode::QwenLocalHybrid);
    assert_eq!(rec.native_ids.plugin_id, "devkit");

    let staged_alias_dir = env.paths.qwen_sources_dir.join("my-devkit");
    assert!(staged_alias_dir.join("qwen-extension.json").is_file());
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0].spec.args,
        vec!["extensions", "uninstall", "devkit"]
    );
    assert_eq!(
        calls[1].spec.args,
        vec![
            "extensions",
            "install",
            "--scope",
            "user",
            staged_alias_dir.to_str().unwrap(),
            "--consent",
        ]
    );
    assert_eq!(
        calls[2].spec.args,
        vec!["extensions", "disable", "--scope", "user", "devkit"]
    );

    state
        .checkpoint_record(
            &env.paths.state_path,
            "qwen",
            "my-devkit",
            Some(rec.clone()),
        )
        .unwrap();
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "my-devkit",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // `set_enabled(..., true)` invokes `qwen extensions enable --scope user devkit`.
    runner.clear();
    let enabled_rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .set_enabled(&mut ctx, "qwen", &qwen_home, "my-devkit", &rec, true)
            .unwrap()
    };
    assert_eq!(enabled_rec.disposition, Disposition::ManagedActive);
    assert_eq!(
        runner.calls()[0].spec.args,
        vec!["extensions", "enable", "--scope", "user", "devkit"]
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "my-devkit",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Live(repo.clone())
    );

    // `unwire()` invokes `qwen extensions uninstall devkit`, removes `qwen-sources/my-devkit/`,
    // and never touches `<repo>`.
    runner.clear();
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
            .unwire(&mut ctx, "qwen", &qwen_home, "my-devkit", &enabled_rec)
            .unwrap();
    }
    assert_eq!(
        runner.calls()[0].spec.args,
        vec!["extensions", "uninstall", "devkit"]
    );
    assert!(!legacy_ext_dir.exists());
    assert!(!staged_alias_dir.exists());
    assert!(repo.join("gemini-extension.json").is_file());
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "my-devkit",
                &spec,
                Some(&detected),
                &state
            )
            .unwrap(),
        TargetStatus::Missing
    );

    // `wire_catalog()` sets `owned_by_tack: true` and wires catalog extension cleanly.
    runner.clear();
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
            .wire_catalog(
                &mut ctx,
                "qwen",
                &qwen_home,
                "linear",
                "linear@qwen-curated",
                true,
            )
            .unwrap()
    };
    assert!(cat_rec.owned_by_tack);
    assert_eq!(cat_rec.mode, SyncMode::Catalog);
    assert_eq!(cat_rec.disposition, Disposition::ManagedActive);
    let cat_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(TargetKind::Qwen, "linear@qwen-curated".to_string())]),
        exclude_targets: Vec::new(),
    };
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("linear@qwen-curated".to_string())
    );
}

#[test]
fn test_qwen_status_drift_broken_symlinks_dangling_uninitialized_zero_byte_and_safety() {
    let env = TestEnv::new();
    let adapter = QwenAdapter;
    let uninit_home = env.qwen_home();

    let repo = env.home.join("projects/native-qwen");
    env.write_file(
        repo.join("qwen-extension.json"),
        r#"{"name":"native-qwen","version":"1.0.0","commands":["cmd"]}"#,
    );
    env.write_file(
        repo.join("skills/alpha/SKILL.md"),
        "---\nname: alpha\n---\n",
    );
    env.write_file(repo.join("workflows/flow.md"), "# Flow\n");
    let repo = std::fs::canonicalize(&repo).unwrap();
    let det = detect_plugin(&repo).unwrap();

    let spec = PluginSpec::Source {
        path: Some("~/projects/native-qwen".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let guard = env.source_protection(vec![repo.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    // 1. Uninitialized <QWEN_HOME>: zero ghost directories created.
    assert!(!adapter.is_initialized(&uninit_home));
    assert!(
        adapter
            .scan("qwen", &uninit_home, &state)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &uninit_home,
                "native-qwen",
                &spec,
                Some(&det),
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
            state: &mut state,
            non_interactive: true,
        };
        assert!(
            adapter
                .wire_source(&mut ctx, "qwen", &uninit_home, "native-qwen", &det, true)
                .is_err()
        );
    }
    assert!(!uninit_home.exists());

    // 2. Initialized home with 0-byte `extension-store/state.json` and non-extension regular file `extension-enablement.json`.
    let qwen_home = init_qwen_home(&env);
    env.write_file_mode(qwen_home.join("extension-store/state.json"), "", 0o600);
    env.write_file(qwen_home.join("extensions/extension-enablement.json"), "{}");
    assert!(adapter.scan("qwen", &qwen_home, &state).unwrap().is_empty());
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Missing
    );

    // 3. Dangling symlink at `<QWEN_HOME>/extensions/old-ext` does not crash `scan()` and `unwire()` cleans it up.
    let dangling_ext = qwen_home.join("extensions/old-ext");
    std::os::unix::fs::symlink("/nonexistent/qwen-ext", &dangling_ext).unwrap();
    let scanned_dangling = adapter.scan("qwen", &qwen_home, &state).unwrap();
    assert_eq!(scanned_dangling.len(), 1);
    assert_eq!(scanned_dangling[0].native_id, "old-ext");
    assert!(!scanned_dangling[0].enabled);
    assert!(matches!(
        scanned_dangling[0].origin,
        ObservedOrigin::HarnessLocal { .. }
    ));
    let dangling_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::QwenLocalHybrid,
        native_ids: NativeIds {
            plugin_id: "old-ext".to_string(),
            marketplace_id: None,
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };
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
            .unwire(&mut ctx, "qwen", &qwen_home, "old-ext", &dangling_rec)
            .unwrap();
    }
    assert!(std::fs::symlink_metadata(&dangling_ext).is_err());
    assert!(runner.calls().is_empty());

    // 4. Wire `native-qwen` and test `status()` broken-symlink & drift detection.
    let fake_runner = make_fake_qwen_runner(&env, &qwen_home);
    let rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "native-qwen", &det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "qwen", "native-qwen", Some(rec))
        .unwrap();
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Live(repo.clone())
    );
    // Native Qwen fields like `commands` are preserved in staged `qwen-sources/native-qwen/qwen-extension.json`.
    assert_eq!(
        env.read_json(
            env.paths
                .qwen_sources_dir
                .join("native-qwen/qwen-extension.json")
        )["commands"],
        serde_json::json!(["cmd"])
    );

    // Replace `skills` symlink with a dangling symlink -> `SnapshotDrift` (never crash!).
    let ext_dir = qwen_home.join("extensions/native-qwen");
    let skills_link = ext_dir.join("skills");
    std::fs::remove_file(&skills_link).unwrap();
    std::os::unix::fs::symlink("/nonexistent/skills", &skills_link).unwrap();
    assert!(matches!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));

    // Re-wiring recovers cleanly from the dangling runtime symlink without calling `uninstall` or `update`.
    fake_runner.clear();
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "native-qwen", &det, true)
            .unwrap();
    }
    assert!(fake_runner.calls().is_empty());
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::Live(repo.clone())
    );

    // Replace `workflows/` with a symlink -> `SnapshotDrift`!
    std::fs::remove_dir_all(ext_dir.join("workflows")).unwrap();
    std::os::unix::fs::symlink(repo.join("workflows"), ext_dir.join("workflows")).unwrap();
    assert!(matches!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));

    // Replace `qwen-extension.json` with a symlink into `repo` -> `SnapshotDrift`, and re-wiring turns it back into
    // a regular file without modifying `repo/qwen-extension.json`.
    let ext_manifest = ext_dir.join("qwen-extension.json");
    std::fs::remove_file(&ext_manifest).unwrap();
    std::os::unix::fs::symlink(repo.join("qwen-extension.json"), &ext_manifest).unwrap();
    assert!(matches!(
        adapter
            .status("qwen", &qwen_home, "native-qwen", &spec, Some(&det), &state)
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));
    let orig_repo_manifest = std::fs::read(repo.join("qwen-extension.json")).unwrap();
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "native-qwen", &det, true)
            .unwrap();
    }
    let repaired_manifest_meta = std::fs::symlink_metadata(&ext_manifest).unwrap();
    assert!(repaired_manifest_meta.is_file() && !repaired_manifest_meta.file_type().is_symlink());
    assert_eq!(
        std::fs::read(repo.join("qwen-extension.json")).unwrap(),
        orig_repo_manifest
    );

    // Valid symlinked extension (`qwen extensions link`) scans as `LocalPath`, triggers `SnapshotDrift` in `status()`,
    // and migrates cleanly in `wire_source()`.
    let linked_repo = env.home.join("projects/linked-qwen");
    env.write_file(
        linked_repo.join("qwen-extension.json"),
        r#"{"name":"linked-qwen","version":"1.0.0"}"#,
    );
    env.write_file(
        linked_repo.join("skills/lk/SKILL.md"),
        "---\nname: lk\n---\n",
    );
    let linked_repo = std::fs::canonicalize(&linked_repo).unwrap();
    let linked_det = detect_plugin(&linked_repo).unwrap();
    let linked_ext = qwen_home.join("extensions/linked-qwen");
    std::os::unix::fs::symlink(&linked_repo, &linked_ext).unwrap();
    let scanned_link = adapter.scan("qwen", &qwen_home, &state).unwrap();
    let link_entry = scanned_link
        .iter()
        .find(|p| p.native_id == "linked-qwen")
        .expect("linked extension scanned");
    assert_eq!(
        link_entry.origin,
        ObservedOrigin::LocalPath(linked_repo.clone())
    );
    let linked_spec = PluginSpec::Source {
        path: Some("~/projects/linked-qwen".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };
    assert!(matches!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "linked-qwen",
                &linked_spec,
                Some(&linked_det),
                &state
            )
            .unwrap(),
        TargetStatus::SnapshotDrift(_)
    ));
    let guard_linked = env.source_protection(vec![repo.clone(), linked_repo.clone()]);
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard_linked,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "qwen",
                &qwen_home,
                "linked-qwen",
                &linked_det,
                true,
            )
            .unwrap();
    }
    assert!(
        !std::fs::symlink_metadata(&linked_ext)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::symlink_metadata(linked_ext.join("skills"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(linked_repo.join("qwen-extension.json").is_file());

    // `everyharness.yaml` `gemini` exclude yields `TargetStatus::Unsupported` and `wire_source` error.
    let excluded_repo = env.home.join("projects/gemini-excluded");
    env.write_file(
        excluded_repo.join("gemini-extension.json"),
        r#"{"name":"gemini-excluded","version":"1.0.0"}"#,
    );
    env.write_file(
        excluded_repo.join("everyharness.yaml"),
        "harnesses:\n  exclude:\n    - gemini\n",
    );
    let excluded_repo = std::fs::canonicalize(&excluded_repo).unwrap();
    let excluded_det = detect_plugin(&excluded_repo).unwrap();
    assert!(excluded_det.qwen.is_none());
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "gemini-excluded",
                &spec,
                Some(&excluded_det),
                &state
            )
            .unwrap(),
        TargetStatus::Unsupported
    );

    // 5. SourceProtection rejects `plugin_root` inside `<QWEN_HOME>/extensions/`, inside `qwen_sources_dir`,
    //    and an ancestor of `<QWEN_HOME>/extensions/` (i.e. `qwen_home` itself).
    let inside_ext = qwen_home.join("extensions/local-evil");
    env.write_file(
        inside_ext.join("qwen-extension.json"),
        r#"{"name":"local-evil"}"#,
    );
    let inside_ext_det = detect_plugin(&inside_ext).unwrap();

    let inside_staged = env.paths.qwen_sources_dir.join("staged-evil");
    env.write_file(
        inside_staged.join("qwen-extension.json"),
        r#"{"name":"staged-evil"}"#,
    );
    let inside_staged_det = detect_plugin(&inside_staged).unwrap();

    env.write_file(
        qwen_home.join("qwen-extension.json"),
        r#"{"name":"qwen-home-ancestor"}"#,
    );
    let ancestor_det = detect_plugin(&qwen_home).unwrap();

    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &fake_runner,
            state: &mut state,
            non_interactive: true,
        };
        for (bad_id, bad_det) in [
            ("evil-ext", &inside_ext_det),
            ("evil-staged", &inside_staged_det),
            ("evil-ancestor", &ancestor_det),
        ] {
            assert!(
                matches!(
                    adapter
                        .wire_source(&mut ctx, "qwen", &qwen_home, bad_id, bad_det, true)
                        .unwrap_err(),
                    TackError::SourceProtection { .. }
                ),
                "expected SourceProtection for {bad_id}"
            );
        }
        assert!(matches!(
            adapter
                .wire_source(&mut ctx, "qwen", &qwen_home, "../bad", &det, true)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
        let bad_rec = PluginRecord {
            disposition: Disposition::ManagedActive,
            owned_by_tack: true,
            mode: SyncMode::QwenLocalHybrid,
            native_ids: NativeIds {
                plugin_id: "../escape".to_string(),
                marketplace_id: None,
                dir_basename: None,
                qwen_extension_id: None,
            },
            source_digest: None,
            installed_digest: None,
        };
        assert!(matches!(
            adapter
                .unwire(&mut ctx, "qwen", &qwen_home, "bad", &bad_rec)
                .unwrap_err(),
            TackError::InvalidIdentifier { .. }
        ));
    }

    // 6. Corrupt `extension-store/state.json` fails with path-annotated `TackError::Config`.
    let state_json_path = qwen_home.join("extension-store/state.json");
    env.write_file(&state_json_path, "{broken json");
    let err = adapter.scan("qwen", &qwen_home, &state).unwrap_err();
    assert!(
        matches!(err, TackError::Config { path: Some(ref p), .. } if p == &state_json_path),
        "expected path-annotated Config error, got {err:?}"
    );
}

#[test]
fn test_qwen_catalog_ignores_conflicting_origins_and_source_migrates_unowned_dir_without_uninstall()
{
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);
    let adapter = QwenAdapter;

    let cat_spec = PluginSpec::Catalog {
        enabled: true,
        catalog: BTreeMap::from([(TargetKind::Qwen, "linear@qwen-curated".to_string())]),
        exclude_targets: Vec::new(),
    };

    let guard = env.source_protection(vec![]);
    let mut backups = env.backup_session();
    let mut state = env.new_state();
    // Seed a state record with `plugin_id = "linear"` so state_native_id fallback is also exercised.
    state
        .checkpoint_record(
            &env.paths.state_path,
            "qwen",
            "linear",
            Some(PluginRecord {
                disposition: Disposition::ManagedActive,
                owned_by_tack: true,
                mode: SyncMode::Catalog,
                native_ids: NativeIds {
                    plugin_id: "linear".to_string(),
                    marketplace_id: Some("qwen-curated".to_string()),
                    dir_basename: None,
                    qwen_extension_id: None,
                },
                source_digest: None,
                installed_digest: None,
            }),
        )
        .unwrap();

    // Case 1: Local-hybrid install sharing name `linear` must NOT satisfy catalog `linear@qwen-curated`.
    let linear_ext_dir = qwen_home.join("extensions/linear");
    let staged_linear = env.paths.qwen_sources_dir.join("linear");
    std::fs::create_dir_all(&staged_linear).unwrap();
    env.write_file(
        linear_ext_dir.join("qwen-extension.json"),
        r#"{"name":"linear","version":"1.0.0"}"#,
    );
    env.write_file(
        linear_ext_dir.join(".qwen-extension-install.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "source": staged_linear.to_str().unwrap(),
            "type": "local"
        }))
        .unwrap(),
    );
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Missing
    );

    let runner = make_fake_qwen_runner(&env, &qwen_home);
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
            .wire_catalog(
                &mut ctx,
                "qwen",
                &qwen_home,
                "linear",
                "linear@qwen-curated",
                true,
            )
            .unwrap();
    }
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(
        runner.calls()[0].spec.args,
        vec![
            "extensions",
            "install",
            "--scope",
            "user",
            "linear@qwen-curated",
            "--consent",
        ]
    );

    // Case 2: Extension from a different marketplace (`other-mp`) sharing `name == "linear"` must NOT match `linear@qwen-curated`.
    env.write_file(
        linear_ext_dir.join(".qwen-extension-install.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "source": "https://other.example/marketplace.git",
            "type": "claude-marketplace",
            "pluginName": "linear",
            "marketplaceConfig": { "name": "other-mp" }
        }))
        .unwrap(),
    );
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Missing
    );

    runner.clear();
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
            .wire_catalog(
                &mut ctx,
                "qwen",
                &qwen_home,
                "linear",
                "linear@qwen-curated",
                true,
            )
            .unwrap();
    }
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(
        runner.calls()[0].spec.args,
        vec![
            "extensions",
            "install",
            "--scope",
            "user",
            "linear@qwen-curated",
            "--consent",
        ]
    );

    // Case 3: Compatible catalog provenance (`marketplaceConfig.name == "qwen-curated"`) DOES match cleanly.
    env.write_file(
        linear_ext_dir.join(".qwen-extension-install.json"),
        &serde_json::to_string_pretty(&serde_json::json!({
            "source": "https://qwen.example/curated.git",
            "type": "claude-marketplace",
            "pluginName": "linear",
            "marketplaceConfig": { "name": "qwen-curated" }
        }))
        .unwrap(),
    );
    assert_eq!(
        adapter
            .status("qwen", &qwen_home, "linear", &cat_spec, None, &state)
            .unwrap(),
        TargetStatus::Catalog("linear@qwen-curated".to_string())
    );
    runner.clear();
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
            .wire_catalog(
                &mut ctx,
                "qwen",
                &qwen_home,
                "linear",
                "linear@qwen-curated",
                true,
            )
            .unwrap();
    }
    assert!(
        runner.calls().is_empty(),
        "compatible marketplace install should not re-install"
    );

    // Case 4: Unowned directory WITHOUT `.qwen-extension-install.json` does NOT call `qwen extensions uninstall`.
    let manual_repo = env.home.join("projects/manual-ext");
    env.write_file(
        manual_repo.join("qwen-extension.json"),
        r#"{"name":"manual-ext","version":"1.0.0"}"#,
    );
    env.write_file(
        manual_repo.join("skills/manual/SKILL.md"),
        "---\nname: manual\n---\n",
    );
    let manual_repo = std::fs::canonicalize(&manual_repo).unwrap();
    let manual_det = detect_plugin(&manual_repo).unwrap();

    // Seed `<QWEN_HOME>/extensions/manual-ext/` without `.qwen-extension-install.json`,
    // including an external symlink into `manual_repo/skills` (e.g., an aborted prior hybrid install).
    let manual_ext_dir = qwen_home.join("extensions/manual-ext");
    env.write_file(
        manual_ext_dir.join("qwen-extension.json"),
        r#"{"name":"manual-ext","version":"0.1.0"}"#,
    );
    env.write_file(manual_ext_dir.join("stale-manual.txt"), "stale");
    std::os::unix::fs::symlink(manual_repo.join("skills"), manual_ext_dir.join("skills")).unwrap();

    let manual_guard = env.source_protection(vec![manual_repo.clone()]);
    runner.clear();
    let rec = {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &manual_guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(
                &mut ctx,
                "qwen",
                &qwen_home,
                "manual-ext",
                &manual_det,
                true,
            )
            .unwrap()
    };

    assert_eq!(rec.disposition, Disposition::ManagedActive);
    assert!(rec.owned_by_tack);
    let calls = runner.calls();
    assert_eq!(
        calls.len(),
        1,
        "must not invoke `qwen extensions uninstall` when .qwen-extension-install.json is absent: {calls:?}"
    );
    assert_eq!(
        calls[0].spec.args,
        vec![
            "extensions",
            "install",
            "--scope",
            "user",
            env.paths
                .qwen_sources_dir
                .join("manual-ext")
                .to_str()
                .unwrap(),
            "--consent",
        ]
    );
    assert!(!manual_ext_dir.join("stale-manual.txt").exists());
    assert!(manual_repo.join("skills/manual/SKILL.md").is_file());
    assert!(
        std::fs::symlink_metadata(manual_ext_dir.join("skills"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn test_codex_refuses_to_delete_non_symlink_user_skill_dir_in_case_a_and_case_b() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);
    let adapter = CodexAdapter;

    // 1. Case A: Real user skill directory `<CODEX_HOME>/skills/my-skill` must never be deleted.
    let case_a_repo = create_codex_case_a_plugin(
        &env,
        "projects/my-skill",
        r#"{"name":"my-skill","version":"1.0.0","skills":"./skills","hooks":{}}"#,
    );
    let case_a_det = detect_plugin(&case_a_repo).unwrap();
    let user_skill_a = codex_home.join("skills/my-skill");
    let sentinel_a = user_skill_a.join("SKILL.md");
    env.write_file(&sentinel_a, "custom user skill A");

    let guard = env.source_protection(vec![case_a_repo.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    for enabled in [true, false] {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .wire_source(
                &mut ctx,
                "codex",
                &codex_home,
                "my-skill",
                &case_a_det,
                enabled,
            )
            .unwrap_err();
        assert!(
            matches!(err, TackError::InvalidPath { .. }),
            "Case A wire_source(enabled={enabled}) must return InvalidPath for real skill dir, got {err:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&sentinel_a).unwrap(),
            "custom user skill A"
        );
    }

    let case_a_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::CodexSkillsLink,
        native_ids: NativeIds {
            plugin_id: "my-skill".to_string(),
            marketplace_id: None,
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let disable_err = adapter
            .set_enabled(
                &mut ctx,
                "codex",
                &codex_home,
                "my-skill",
                &case_a_rec,
                false,
            )
            .unwrap_err();
        assert!(matches!(disable_err, TackError::InvalidPath { .. }));
        assert_eq!(
            std::fs::read_to_string(&sentinel_a).unwrap(),
            "custom user skill A"
        );

        let unwire_err = adapter
            .unwire(&mut ctx, "codex", &codex_home, "my-skill", &case_a_rec)
            .unwrap_err();
        assert!(matches!(unwire_err, TackError::InvalidPath { .. }));
        assert_eq!(
            std::fs::read_to_string(&sentinel_a).unwrap(),
            "custom user skill A"
        );
    }

    // 2. Case B: Real user skill directory `<CODEX_HOME>/skills/case-b-skill` must never be deleted.
    let case_b_repo = create_codex_case_b_plugin(
        &env,
        "projects/case-b-skill",
        r#"{"name":"case-b-skill","version":"1.0.0","skills":"./skills"}"#,
        false,
    );
    let case_b_det = detect_plugin(&case_b_repo).unwrap();
    let user_skill_b = codex_home.join("skills/case-b-skill");
    let sentinel_b = user_skill_b.join("SKILL.md");
    env.write_file(&sentinel_b, "custom user skill B");

    let guard_b = env.source_protection(vec![case_b_repo]);
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard_b,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let err_b = adapter
            .wire_source(
                &mut ctx,
                "codex",
                &codex_home,
                "case-b-skill",
                &case_b_det,
                true,
            )
            .unwrap_err();
        assert!(
            matches!(err_b, TackError::InvalidPath { .. }),
            "Case B wire_source must return InvalidPath for real skill dir, got {err_b:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&sentinel_b).unwrap(),
        "custom user skill B"
    );
    assert!(runner.calls().is_empty());
}

#[test]
fn test_staged_adapters_reject_dash_prefixed_catalog_selectors() {
    let env = TestEnv::new();
    let claude_home = init_claude_home(&env);
    let codex_home = init_codex_home(&env);
    let qwen_home = init_qwen_home(&env);

    let claude = ClaudeAdapter;
    let codex = CodexAdapter;
    let qwen = QwenAdapter;
    let guard = env.source_protection(Vec::new());
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    for bad in ["-evil", "--flag", "--consent@mp", " --leading"] {
        let claude_spec = PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(TargetKind::Claude, bad.to_string())]),
            exclude_targets: Vec::new(),
        };
        assert!(
            claude
                .status("claude", &claude_home, "bad", &claude_spec, None, &state)
                .is_err(),
            "claude status must reject {bad:?}"
        );

        let codex_spec = PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(TargetKind::Codex, bad.to_string())]),
            exclude_targets: Vec::new(),
        };
        assert!(
            codex
                .status("codex", &codex_home, "bad", &codex_spec, None, &state)
                .is_err(),
            "codex status must reject {bad:?}"
        );

        let qwen_spec = PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(TargetKind::Qwen, bad.to_string())]),
            exclude_targets: Vec::new(),
        };
        assert!(
            qwen.status("qwen", &qwen_home, "bad", &qwen_spec, None, &state)
                .is_err(),
            "qwen status must reject {bad:?}"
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
            claude
                .wire_catalog(&mut ctx, "claude", &claude_home, "bad", bad, true)
                .is_err(),
            "claude wire_catalog must reject {bad:?}"
        );
        assert!(
            codex
                .wire_catalog(&mut ctx, "codex", &codex_home, "bad", bad, true)
                .is_err(),
            "codex wire_catalog must reject {bad:?}"
        );
        assert!(
            qwen.wire_catalog(&mut ctx, "qwen", &qwen_home, "bad", bad, true)
                .is_err(),
            "qwen wire_catalog must reject {bad:?}"
        );
    }
    assert!(runner.calls().is_empty());
}

#[test]
fn test_claude_staged_recovers_when_marketplace_remove_clears_installed_plugins() {
    let env = TestEnv::new();
    let claude_home = init_claude_home(&env);

    let repo = env.home.join("projects/staged-rec");
    env.write_file(
        repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"staged-rec","version":"1.0.0"}"#,
    );
    env.write_file(repo.join("skills/a/SKILL.md"), "# Skill A\n");
    let repo = std::fs::canonicalize(&repo).unwrap();
    let det = detect_plugin(&repo).unwrap();

    // Fake runner where `marketplace remove` clears `<plugin>@<mp>` from `installed_plugins.json`.
    let base_runner = make_fake_claude_runner(&env, &claude_home);
    let claude_home_for_handler = claude_home.clone();
    let runner = RecordingRunner::with_handler(move |spec, neutral_cwd| {
        let out = base_runner.run(spec, neutral_cwd)?;
        if spec.args
            == [
                "plugin",
                "marketplace",
                "remove",
                "--scope",
                "user",
                "tack-staged-rec",
            ]
        {
            let installed_path = claude_home_for_handler.join("plugins/installed_plugins.json");
            let mut installed = read_or_empty_json_map(&installed_path);
            if let Some(plugins_obj) = installed.get_mut("plugins").and_then(Value::as_object_mut) {
                plugins_obj.remove("staged-rec@tack-staged-rec");
            }
            std::fs::write(
                &installed_path,
                serde_json::to_string_pretty(&installed).unwrap(),
            )
            .unwrap();
        }
        Ok(out)
    });

    let adapter = ClaudeAdapter;
    let guard = env.source_protection(vec![repo]);
    let mut backups = env.backup_session();
    let mut state = env.new_state();

    // 1. Initial staged wire.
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
            .wire_source(&mut ctx, "claude", &claude_home, "staged-rec", &det, true)
            .unwrap()
    };
    state
        .checkpoint_record(&env.paths.state_path, "claude", "staged-rec", Some(rec1))
        .unwrap();

    // 2. Repoint known_marketplaces["tack-staged-rec"] to a wrong directory while keeping source digest identical.
    let known_path = claude_home.join("plugins/known_marketplaces.json");
    let mut known = read_or_empty_json_map(&known_path);
    known.insert(
        "tack-staged-rec".to_string(),
        serde_json::json!({
            "source": { "source": "directory", "path": "/tmp/drifted-mp" },
            "installLocation": "/tmp/drifted-mp"
        }),
    );
    std::fs::write(&known_path, serde_json::to_string_pretty(&known).unwrap()).unwrap();

    runner.clear();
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
            .wire_source(&mut ctx, "claude", &claude_home, "staged-rec", &det, true)
            .unwrap()
    };
    assert_eq!(rec2.mode, SyncMode::ClaudeStagedLocal);

    let cmds: Vec<Vec<String>> = runner.calls().into_iter().map(|c| c.spec.args).collect();
    assert_eq!(
        cmds,
        vec![
            vec![
                "plugin",
                "marketplace",
                "remove",
                "--scope",
                "user",
                "tack-staged-rec",
            ],
            vec![
                "plugin",
                "marketplace",
                "add",
                "--scope",
                "user",
                env.paths
                    .claude_mp_dir
                    .join("tack-staged-rec")
                    .to_str()
                    .unwrap(),
            ],
            vec![
                "plugin",
                "install",
                "--scope",
                "user",
                "staged-rec@tack-staged-rec",
            ],
        ]
    );
}

#[test]
fn test_qwen_install_local_from_staged_reenables_retained_disabled_store_entry() {
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);

    let repo = env.home.join("projects/qwen-retained");
    env.write_file(
        repo.join("qwen-extension.json"),
        r#"{"name":"qwen-retained","version":"1.0.0"}"#,
    );
    let repo = std::fs::canonicalize(&repo).unwrap();
    let det = detect_plugin(&repo).unwrap();

    // Pre-populate extension-store/state.json with retained `defaultActivation: "disabled"`
    // for the deterministic staged source path, and make fake `qwen extensions install` preserve it.
    let staged_source = env.paths.qwen_sources_dir.join("qwen-retained");
    let ext_id = qwen_ext_id(staged_source.to_str().unwrap(), None);
    let store_state_path = qwen_home.join("extension-store/state.json");
    env.write_file_mode(
        &store_state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "extensions": {
                ext_id: {
                    "name": "qwen-retained",
                    "artifactGeneration": 1,
                    "defaultActivation": "disabled",
                    "workspaceOverrides": {}
                }
            }
        }))
        .unwrap(),
        0o600,
    );

    let qwen_home_for_handler = qwen_home.clone();
    let empty_cwd = env.paths.empty_cwd.clone();
    let runner = RecordingRunner::with_handler(move |spec, neutral_cwd| {
        assert_eq!(spec.program, "qwen");
        assert_eq!(neutral_cwd, empty_cwd);
        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
        let extensions_dir = qwen_home_for_handler.join("extensions");
        let state_path = qwen_home_for_handler.join("extension-store/state.json");
        match args.as_slice() {
            [
                "extensions",
                "install",
                "--scope",
                "user",
                src_raw,
                "--consent",
            ] => {
                let dst_dir = extensions_dir.join("qwen-retained");
                copy_dir_recursive_for_fake_codex(Path::new(src_raw), &dst_dir);
                std::fs::write(
                    dst_dir.join(".qwen-extension-install.json"),
                    serde_json::to_string_pretty(&serde_json::json!({
                        "source": src_raw,
                        "type": "local"
                    }))
                    .unwrap(),
                )
                .unwrap();
                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "installed".to_string(),
                    stderr: String::new(),
                })
            }
            ["extensions", "enable", "--scope", "user", "qwen-retained"] => {
                let mut store = read_or_empty_json_map(&state_path);
                if let Some(exts) = store.get_mut("extensions").and_then(Value::as_object_mut) {
                    for (_, v) in exts.iter_mut() {
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert(
                                "defaultActivation".to_string(),
                                Value::String("enabled".to_string()),
                            );
                        }
                    }
                }
                std::fs::write(&state_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: "enabled".to_string(),
                    stderr: String::new(),
                })
            }
            other => panic!("unexpected qwen args: {other:?}"),
        }
    });

    let adapter = QwenAdapter;
    let guard = env.source_protection(vec![repo]);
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
            .wire_source(&mut ctx, "qwen", &qwen_home, "qwen-retained", &det, true)
            .unwrap()
    };
    assert_eq!(rec.disposition, Disposition::ManagedActive);

    let cmds: Vec<Vec<String>> = runner.calls().into_iter().map(|c| c.spec.args).collect();
    assert_eq!(
        cmds,
        vec![
            vec![
                "extensions",
                "install",
                "--scope",
                "user",
                staged_source.to_str().unwrap(),
                "--consent",
            ],
            vec!["extensions", "enable", "--scope", "user", "qwen-retained",],
        ]
    );
    let qwen_spec = PluginSpec::Source {
        path: Some("~/projects/qwen-retained".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };
    assert!(matches!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "qwen-retained",
                &qwen_spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(_)
    ));
}

#[test]
fn test_codex_case_a_cleans_shadowing_non_tack_plugin_and_preserves_user_marketplace() {
    let env = TestEnv::new();
    let codex_home = init_codex_home(&env);

    let repo_root = create_codex_case_a_plugin(
        &env,
        "projects/skills-only",
        r#"{"name":"skills-only","version":"1.0.0","hooks":{}}"#,
    );
    let det = detect_plugin(&repo_root).unwrap();
    assert!(matches!(
        det.codex.as_ref().unwrap().mode,
        CodexMode::SkillsLink { .. }
    ));

    let config_path = codex_home.join("config.toml");
    let initial_config = r#"[marketplaces.user-dev]
source_type = "git"
source = "https://github.com/example/user-dev.git"

[plugins."skills-only@user-dev"]
enabled = true

[plugins."other@user-dev"]
enabled = true
"#;
    env.write_file(&config_path, initial_config);
    env.write_file(
        codex_home.join("plugins/cache/user-dev/skills-only/1.0.0/skills/build/SKILL.md"),
        "cached skills-only\n",
    );
    env.write_file(
        codex_home.join("plugins/cache/user-dev/other/1.0.0/SKILL.md"),
        "cached other\n",
    );

    let adapter = CodexAdapter;
    let guard = env.source_protection(vec![repo_root.clone()]);
    let mut backups = env.backup_session();
    let runner = RecordingRunner::new();
    let mut state = env.new_state();

    let spec = PluginSpec::Source {
        path: Some("~/projects/skills-only".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    // 1. Fail-closed safety: a regular non-symlink dir at <CODEX_HOME>/skills/skills-only
    //    must reject wire_source BEFORE editing config.toml or deleting cached plugin entries.
    let blocking_skill_dir = codex_home.join("skills/skills-only");
    env.write_file(blocking_skill_dir.join("SKILL.md"), "user local skill");
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &runner,
            state: &mut state,
            non_interactive: true,
        };
        let err = adapter
            .wire_source(&mut ctx, "codex", &codex_home, "skills-only", &det, true)
            .unwrap_err();
        assert!(
            matches!(err, TackError::InvalidPath { .. }),
            "expected InvalidPath for blocking skill dir, got {err:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&config_path).unwrap(),
        initial_config,
        "fail-closed error must leave config.toml untouched"
    );
    assert!(
        codex_home
            .join("plugins/cache/user-dev/skills-only/1.0.0/skills/build/SKILL.md")
            .is_file(),
        "fail-closed error must leave cache intact"
    );
    assert_eq!(
        std::fs::read_to_string(blocking_skill_dir.join("SKILL.md")).unwrap(),
        "user local skill"
    );

    // 2. Remove the blocking skill dir -> status reports SnapshotDrift for the shadowing plugin.
    std::fs::remove_dir_all(&blocking_skill_dir).unwrap();
    let drift = adapter
        .status(
            "codex",
            &codex_home,
            "skills-only",
            &spec,
            Some(&det),
            &state,
        )
        .unwrap();
    assert!(
        matches!(drift, TargetStatus::SnapshotDrift(_)),
        "expected SnapshotDrift for shadowing user-dev plugin, got {drift:?}"
    );

    // 3. wire_source cleans the shadowing plugin + its cache dir while preserving [marketplaces.user-dev]
    //    and [plugins."other@user-dev"], and installs the live Case A skill symlink.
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
            .wire_source(&mut ctx, "codex", &codex_home, "skills-only", &det, true)
            .unwrap()
    };
    assert_eq!(rec.mode, SyncMode::CodexSkillsLink);
    assert_eq!(rec.disposition, Disposition::ManagedActive);

    let updated_cfg: toml_edit::DocumentMut = std::fs::read_to_string(&config_path)
        .unwrap()
        .parse()
        .unwrap();
    let plugins_tbl = updated_cfg["plugins"].as_table_like().unwrap();
    assert!(
        plugins_tbl.get("skills-only@user-dev").is_none(),
        "shadowing plugin entry must be removed from config.toml: {updated_cfg}"
    );
    assert!(
        plugins_tbl.get("other@user-dev").is_some(),
        "unrelated plugin entry must remain intact: {updated_cfg}"
    );
    let mps_tbl = updated_cfg["marketplaces"].as_table_like().unwrap();
    assert_eq!(
        mps_tbl
            .get("user-dev")
            .and_then(|m| m.get("source_type"))
            .and_then(|v| v.as_str()),
        Some("git"),
        "user-owned [marketplaces.user-dev] must remain intact: {updated_cfg}"
    );

    assert!(
        !codex_home
            .join("plugins/cache/user-dev/skills-only")
            .exists(),
        "shadowing plugin cache dir must be removed"
    );
    assert!(
        codex_home
            .join("plugins/cache/user-dev/other/1.0.0/SKILL.md")
            .is_file(),
        "unrelated cached plugin must remain intact"
    );

    let link_path = codex_home.join("skills/skills-only");
    assert!(
        std::fs::symlink_metadata(&link_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::canonicalize(&link_path).unwrap(),
        repo_root.join("skills")
    );

    let post_status = adapter
        .status(
            "codex",
            &codex_home,
            "skills-only",
            &spec,
            Some(&det),
            &state,
        )
        .unwrap();
    assert_eq!(post_status, TargetStatus::Live(repo_root));
}

#[test]
fn test_qwen_status_and_scan_honor_legacy_path_rules_and_enablement_fallback() {
    let env = TestEnv::new();
    let qwen_home = init_qwen_home(&env);
    let repo = env.home.join("projects/legacy-toggle");
    env.write_file(
        repo.join("qwen-extension.json"),
        r#"{"name":"legacy-toggle","version":"1.0.0"}"#,
    );
    env.write_file(repo.join("skills/demo/SKILL.md"), "# Demo\n");
    let det = detect_plugin(&repo).unwrap();
    let canon_repo = std::fs::canonicalize(&repo).unwrap();
    let spec = PluginSpec::Source {
        path: Some("~/projects/legacy-toggle".to_string()),
        git: None,
        rev: None,
        subpath: None,
        enabled: true,
        exclude_targets: Vec::new(),
    };

    let process_home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .expect("HOME must be set for Qwen legacyPathRules test");
    let canon_home = std::fs::canonicalize(&process_home).unwrap_or(process_home);
    let canon_home_str = canon_home.to_string_lossy().to_string();
    let rule_base = if canon_home_str == "/" {
        String::new()
    } else {
        canon_home_str.trim_end_matches('/').to_string()
    };
    let disable_rule = format!("!{rule_base}/*");
    let enable_rule = format!("{rule_base}/*");

    let adapter = QwenAdapter;
    let guard = env.source_protection(vec![canon_repo.clone()]);
    let mut backups = env.backup_session();
    let mut state = env.new_state();
    let runner = make_fake_qwen_runner(&env, &qwen_home);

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
            .wire_source(&mut ctx, "qwen", &qwen_home, "legacy-toggle", &det, true)
            .unwrap()
    };
    let ext_id = rec
        .native_ids
        .qwen_extension_id
        .clone()
        .expect("qwen extension id");
    state
        .checkpoint_record(&env.paths.state_path, "qwen", "legacy-toggle", Some(rec))
        .unwrap();

    let state_path = qwen_home.join("extension-store/state.json");
    let enablement_path = qwen_home.join("extensions/extension-enablement.json");

    // 1. Real Qwen 0.29.8 `disable --scope user`: `defaultActivation` stays `"enabled"`,
    //    while `legacyPathRules` records `!<HOME>/*`.
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 2,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": [disable_rule.clone()]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    env.write_file(
        &enablement_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "legacy-toggle": { "overrides": [disable_rule.clone()] }
        }))
        .unwrap(),
    );

    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled,
        "legacyPathRules `!<HOME>/*` must mark user-scope extension Disabled"
    );
    let scanned_disabled = adapter.scan("qwen", &qwen_home, &state).unwrap();
    assert_eq!(scanned_disabled.len(), 1);
    assert!(
        !scanned_disabled[0].enabled,
        "scan() must report enabled=false when disabled via legacyPathRules"
    );

    // 2. Ordered rules: a later `<HOME>/*` overrides an earlier `!<HOME>/*`.
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 3,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": [disable_rule.clone(), enable_rule.clone()]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo.clone())
    );
    assert!(adapter.scan("qwen", &qwen_home, &state).unwrap()[0].enabled);

    // 3. Unrelated sibling and child path disable rules must NOT disable user scope (`$HOME`).
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 4,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": [
                        if rule_base.is_empty() {
                            "!/unrelated-sibling/*".to_string()
                        } else {
                            format!("!{rule_base}-sibling/*")
                        },
                        format!("!{rule_base}/nested-workspace/*")
                    ]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo.clone())
    );

    // 4. Global `!/*` rule disables user scope.
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 5,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": ["!/*"]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    // 5. `defaultActivation: "disabled"` is overridden by matching `<HOME>/*`, while exact
    //    `workspaceOverrides[canon_home]` (`"disabled"` / `"inherit"`) takes precedence per Qwen's
    //    `getPolicyActivation`.
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 6,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "disabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": [enable_rule.clone()]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo.clone())
    );

    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 7,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {
                        canon_home_str.clone(): "disabled"
                    },
                    "legacyPathRules": [enable_rule.clone()]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );

    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 8,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {
                        canon_home_str.clone(): "inherit"
                    },
                    "legacyPathRules": [disable_rule.clone()]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo.clone())
    );

    // 6. Fallback to `extensions/extension-enablement.json` when `extension-store/state.json` is absent.
    std::fs::remove_file(&state_path).unwrap();
    env.write_file(
        &enablement_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "legacy-toggle": { "overrides": [disable_rule.clone()] }
        }))
        .unwrap(),
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Disabled
    );
    assert!(!adapter.scan("qwen", &qwen_home, &state).unwrap()[0].enabled);

    env.write_file(
        &enablement_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "legacy-toggle": { "overrides": [disable_rule.clone(), enable_rule.clone()] }
        }))
        .unwrap(),
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo.clone())
    );

    // 7. Re-wiring with `enabled = true` when disabled via `legacyPathRules` invokes
    //    `qwen extensions enable --scope user legacy-toggle` (without editing state.json directly).
    env.write_file_mode(
        &state_path,
        &serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "generation": 9,
            "extensions": {
                ext_id.clone(): {
                    "name": "legacy-toggle",
                    "artifactGeneration": 1,
                    "defaultActivation": "enabled",
                    "workspaceOverrides": {},
                    "legacyPathRules": [disable_rule]
                }
            }
        }))
        .unwrap(),
        0o600,
    );
    let state_path_for_runner = state_path.clone();
    let enable_rule_for_runner = enable_rule.clone();
    let ext_id_for_runner = ext_id.clone();
    let reenable_runner = RecordingRunner::with_handler(move |spec, _cwd| {
        assert_eq!(spec.program, "qwen");
        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
        assert_eq!(
            args,
            vec!["extensions", "enable", "--scope", "user", "legacy-toggle"]
        );
        std::fs::write(
            &state_path_for_runner,
            serde_json::to_string_pretty(&serde_json::json!({
                "version": 2,
                "generation": 10,
                "extensions": {
                    ext_id_for_runner.clone(): {
                        "name": "legacy-toggle",
                        "artifactGeneration": 1,
                        "defaultActivation": "enabled",
                        "workspaceOverrides": {},
                        "legacyPathRules": [enable_rule_for_runner.clone()]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        Ok(CommandOutput {
            success: true,
            status_code: Some(0),
            stdout: "enabled legacy-toggle".to_string(),
            stderr: String::new(),
        })
    });
    {
        let mut ctx = AdapterContext {
            paths: &env.paths,
            guard: &guard,
            backups: &mut backups,
            runner: &reenable_runner,
            state: &mut state,
            non_interactive: true,
        };
        adapter
            .wire_source(&mut ctx, "qwen", &qwen_home, "legacy-toggle", &det, true)
            .unwrap();
    }
    assert_eq!(
        reenable_runner.calls().len(),
        1,
        "expected `qwen extensions enable --scope user` call"
    );
    assert_eq!(
        adapter
            .status(
                "qwen",
                &qwen_home,
                "legacy-toggle",
                &spec,
                Some(&det),
                &state
            )
            .unwrap(),
        TargetStatus::Live(canon_repo)
    );
}
