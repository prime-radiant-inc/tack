use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use tack::config::TargetKind;
use tack::detect::{
    CodexMode, EvenerManifestFlavor, compute_tree_digest, detect_plugin, is_evener_kebab_case,
    validate_evener_marketplace_name,
};

#[test]
fn test_codex_classification_catches_omitted_hooks_fallback_and_apps() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Omitted "hooks" + hooks/hooks.json present + no skills -> Case B (StagedPlugin)
    let stream_deck = tmp.path().join("deck-hooks");
    std::fs::create_dir_all(stream_deck.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(stream_deck.join("hooks")).unwrap();
    std::fs::write(
        stream_deck.join(".codex-plugin/plugin.json"),
        r#"{"name":"deck-hooks"}"#,
    )
    .unwrap();
    std::fs::write(stream_deck.join("hooks/hooks.json"), r#"{"hooks":{}}"#).unwrap();
    let d1 = detect_plugin(&stream_deck).unwrap();
    assert_eq!(d1.codex.unwrap().mode, CodexMode::StagedPlugin);

    // 2. Explicit "hooks": {} + skills/foo/SKILL.md + no mcp/app -> Case A (SkillsLink)
    let sp = tmp.path().join("superpowers");
    std::fs::create_dir_all(sp.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(sp.join("hooks")).unwrap();
    std::fs::create_dir_all(sp.join("skills/tdd")).unwrap();
    std::fs::write(
        sp.join(".codex-plugin/plugin.json"),
        r#"{"name":"superpowers","skills":"./skills/","hooks":{}}"#,
    )
    .unwrap();
    std::fs::write(sp.join("hooks/hooks.json"), r#"{"hooks":{}}"#).unwrap();
    std::fs::write(sp.join("skills/tdd/SKILL.md"), "---\nname: tdd\n---\n").unwrap();
    let d2 = detect_plugin(&sp).unwrap();
    assert_eq!(
        d2.codex.unwrap().mode,
        CodexMode::SkillsLink {
            skills_rel: PathBuf::from("skills")
        }
    );

    // 3. "hooks": [] or "hooks": null is NOT an empty object -> StagedPlugin
    for hooks_val in [
        "[]",
        "null",
        r#""./hooks/hooks.json""#,
        r#"{"PreToolUse":[]}"#,
    ] {
        let dir = tmp.path().join(format!("hooks-{}", hooks_val.len()));
        std::fs::create_dir_all(dir.join(".codex-plugin")).unwrap();
        std::fs::create_dir_all(dir.join("skills/a")).unwrap();
        std::fs::write(dir.join("skills/a/SKILL.md"), "# skill").unwrap();
        std::fs::write(
            dir.join(".codex-plugin/plugin.json"),
            format!(r#"{{"name":"p","hooks":{hooks_val}}}"#),
        )
        .unwrap();
        let d = detect_plugin(&dir).unwrap();
        assert_eq!(
            d.codex.unwrap().mode,
            CodexMode::StagedPlugin,
            "expected StagedPlugin for hooks={hooks_val}"
        );
    }

    // 4. Non-empty mcpServers / apps fields or .mcp.json / mcp.json / .app.json files -> StagedPlugin
    for (idx, extra_field) in [
        r#""mcpServers":"./.mcp.json""#,
        r#""mcpServers":{"srv":{"command":"echo"}}"#,
        r#""apps":"./.app.json""#,
        r#""apps":{"slack":{"id":"1"}}"#,
    ]
    .iter()
    .enumerate()
    {
        let dir = tmp.path().join(format!("mcp-field-{idx}"));
        std::fs::create_dir_all(dir.join(".codex-plugin")).unwrap();
        std::fs::create_dir_all(dir.join("skills/a")).unwrap();
        std::fs::write(dir.join("skills/a/SKILL.md"), "# skill").unwrap();
        std::fs::write(
            dir.join(".codex-plugin/plugin.json"),
            format!(r#"{{"name":"p","hooks":{{}},{extra_field}}}"#),
        )
        .unwrap();
        let d = detect_plugin(&dir).unwrap();
        assert_eq!(d.codex.unwrap().mode, CodexMode::StagedPlugin);
    }

    for marker in [".mcp.json", "mcp.json", ".app.json"] {
        let dir = tmp.path().join(format!("marker-{marker}"));
        std::fs::create_dir_all(dir.join(".codex-plugin")).unwrap();
        std::fs::create_dir_all(dir.join("skills/a")).unwrap();
        std::fs::write(dir.join("skills/a/SKILL.md"), "# skill").unwrap();
        std::fs::write(
            dir.join(".codex-plugin/plugin.json"),
            r#"{"name":"p","hooks":{}}"#,
        )
        .unwrap();
        std::fs::write(dir.join(marker), "{}").unwrap();
        let d = detect_plugin(&dir).unwrap();
        assert_eq!(d.codex.unwrap().mode, CodexMode::StagedPlugin);
    }

    // 5. Direct <skills_dir>/SKILL.md qualifies, empty skills dir or multi-path array -> StagedPlugin
    let direct_skill = tmp.path().join("direct-skill");
    std::fs::create_dir_all(direct_skill.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(direct_skill.join("custom-skills")).unwrap();
    std::fs::write(direct_skill.join("custom-skills/SKILL.md"), "# direct").unwrap();
    std::fs::write(
        direct_skill.join(".codex-plugin/plugin.json"),
        r#"{"name":"direct","skills":"custom-skills"}"#,
    )
    .unwrap();
    let d_direct = detect_plugin(&direct_skill).unwrap();
    assert_eq!(
        d_direct.codex.unwrap().mode,
        CodexMode::SkillsLink {
            skills_rel: PathBuf::from("custom-skills")
        }
    );

    let empty_skills = tmp.path().join("empty-skills");
    std::fs::create_dir_all(empty_skills.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(empty_skills.join("skills/not-a-skill")).unwrap();
    std::fs::write(empty_skills.join("skills/not-a-skill/README.md"), "hi").unwrap();
    std::fs::write(
        empty_skills.join(".codex-plugin/plugin.json"),
        r#"{"name":"empty"}"#,
    )
    .unwrap();
    assert_eq!(
        detect_plugin(&empty_skills).unwrap().codex.unwrap().mode,
        CodexMode::StagedPlugin
    );

    let multi_skills = tmp.path().join("multi-skills");
    std::fs::create_dir_all(multi_skills.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(multi_skills.join("skills/a")).unwrap();
    std::fs::write(multi_skills.join("skills/a/SKILL.md"), "# a").unwrap();
    std::fs::write(
        multi_skills.join(".codex-plugin/plugin.json"),
        r#"{"name":"multi","skills":["./skills","./other"]}"#,
    )
    .unwrap();
    assert_eq!(
        detect_plugin(&multi_skills).unwrap().codex.unwrap().mode,
        CodexMode::StagedPlugin
    );
}

#[test]
fn test_everyharness_excludes_block_gemini_qwen_and_agent_plugins_agy() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("acme-plugin-ops");
    std::fs::create_dir_all(repo.join(".claude-plugin")).unwrap();
    std::fs::write(
        repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"acme-ops"}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join("gemini-extension.json"),
        r#"{"name":"acme-ops","version":"3.1.1"}"#,
    )
    .unwrap();
    std::fs::write(repo.join("plugin.json"), r#"{"name":"acme-ops"}"#).unwrap();
    std::fs::write(
        repo.join("everyharness.yaml"),
        "name: acme-ops\nharnesses:\n  exclude:\n    - gemini\n    - agent-plugins-1.0\n",
    )
    .unwrap();

    let d = detect_plugin(&repo).unwrap();
    assert!(d.claude.is_some());
    assert!(d.qwen.is_none());
    assert!(d.agy.is_none());

    // Explicit qwen-extension.json overrides `gemini` exclude, and .antigravity-plugin/.gemini-plugin override `agent-plugins-1.0`
    let repo2 = tmp.path().join("explicit-overrides");
    std::fs::create_dir_all(repo2.join(".antigravity-plugin")).unwrap();
    std::fs::create_dir_all(repo2.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(repo2.join(".codex-plugin")).unwrap();
    std::fs::create_dir_all(repo2.join(".kimi-plugin")).unwrap();
    std::fs::write(
        repo2.join(".antigravity-plugin/plugin.json"),
        r#"{"name":"explicit"}"#,
    )
    .unwrap();
    std::fs::write(repo2.join("plugin.json"), r#"{"name":"root-ignored"}"#).unwrap();
    std::fs::write(
        repo2.join("qwen-extension.json"),
        r#"{"name":"explicit","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        repo2.join("gemini-extension.json"),
        r#"{"name":"explicit","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        repo2.join(".claude-plugin/plugin.json"),
        r#"{"name":"explicit"}"#,
    )
    .unwrap();
    std::fs::write(
        repo2.join(".codex-plugin/plugin.json"),
        r#"{"name":"explicit"}"#,
    )
    .unwrap();
    std::fs::write(
        repo2.join(".kimi-plugin/plugin.json"),
        r#"{"name":"explicit"}"#,
    )
    .unwrap();
    std::fs::write(
        repo2.join("everyharness.yaml"),
        "files:\n  exclude:\n    - claude-code\nharnesses:\n  exclude: [gemini, agent-plugins-1.0, codex, kimi] # inline\n",
    )
    .unwrap();

    let d2 = detect_plugin(&repo2).unwrap();
    assert!(d2.agy.is_some());
    assert!(d2.qwen.is_some());
    assert!(d2.claude.is_some()); // `files.exclude` must not affect `harnesses.exclude`
    assert!(d2.codex.is_none());
    assert!(d2.kimi.is_none());

    // `.gemini-plugin/plugin.json` also bypasses `agent-plugins-1.0` exclude, and `claude-code` blocks `claude`.
    let repo3 = tmp.path().join("gemini-plugin-dir");
    std::fs::create_dir_all(repo3.join(".gemini-plugin")).unwrap();
    std::fs::create_dir_all(repo3.join(".claude-plugin")).unwrap();
    std::fs::write(
        repo3.join(".gemini-plugin/plugin.json"),
        r#"{"name":"gem"}"#,
    )
    .unwrap();
    std::fs::write(
        repo3.join(".claude-plugin/plugin.json"),
        r#"{"name":"gem"}"#,
    )
    .unwrap();
    std::fs::write(
        repo3.join("everyharness.yaml"),
        "harnesses:\n  other: true\n  exclude:\n  - \"agent-plugins-1.0\"\n  - 'claude-code' # comment\n  only:\n    - agy\n",
    )
    .unwrap();
    let d3 = detect_plugin(&repo3).unwrap();
    assert!(d3.agy.is_some());
    assert!(d3.claude.is_none());

    // Nested `other.harnesses.exclude` must NOT be treated as top-level `harnesses.exclude`
    let repo4 = tmp.path().join("nested-other-harnesses");
    std::fs::create_dir_all(repo4.join(".codex-plugin")).unwrap();
    std::fs::write(repo4.join(".codex-plugin/plugin.json"), r#"{"name":"ok"}"#).unwrap();
    std::fs::write(
        repo4.join("everyharness.yaml"),
        "other:\n  harnesses:\n    exclude:\n      - codex\n",
    )
    .unwrap();
    assert!(detect_plugin(&repo4).unwrap().codex.is_some());
}

#[test]
fn test_detect_rejects_manifest_name_with_path_separators_or_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("evil");
    std::fs::create_dir_all(repo.join(".kimi-plugin")).unwrap();
    std::fs::write(
        repo.join(".kimi-plugin/plugin.json"),
        r#"{"name":"../escape"}"#,
    )
    .unwrap();
    assert!(detect_plugin(&repo).is_err());

    for (rel_path, body) in [
        (".claude-plugin/plugin.json", r#"{"name":"foo/bar"}"#),
        (".codex-plugin/plugin.json", r#"{"name":".."}"#),
        ("plugin.json", r#"{"name":"bad\\name"}"#),
        ("qwen-extension.json", r#"{"name":""}"#),
        (".claude-plugin/plugin.json", r#"{"name":"   "}"#),
    ] {
        let r = tmp
            .path()
            .join(format!("evil-{}", rel_path.replace(['/', '.'], "_")));
        let target = r.join(rel_path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, body).unwrap();
        assert!(detect_plugin(&r).is_err(), "expected err for {rel_path}");
    }

    // Reject traversal / absolute skills paths in Codex manifest
    for bad_skills in ["../outside", "/etc/skills", "skills/../../bad"] {
        let r = tmp.path().join(format!("bad-skills-{}", bad_skills.len()));
        std::fs::create_dir_all(r.join(".codex-plugin")).unwrap();
        std::fs::write(
            r.join(".codex-plugin/plugin.json"),
            format!(r#"{{"name":"ok","skills":{bad_skills:?}}}"#),
        )
        .unwrap();
        assert!(
            detect_plugin(&r).is_err(),
            "expected err for skills={bad_skills}"
        );
    }

    // Reject invalid marketplace.json name
    let bad_mp = tmp.path().join("bad-mp");
    std::fs::create_dir_all(bad_mp.join(".claude-plugin")).unwrap();
    std::fs::write(
        bad_mp.join(".claude-plugin/plugin.json"),
        r#"{"name":"ok"}"#,
    )
    .unwrap();
    std::fs::write(
        bad_mp.join(".claude-plugin/marketplace.json"),
        r#"{"name":"../evil","plugins":[{"name":"ok","source":"./"}]}"#,
    )
    .unwrap();
    assert!(detect_plugin(&bad_mp).is_err());
}

#[test]
fn test_strict_native_manifests_never_synthesize_across_harnesses() {
    let tmp = tempfile::tempdir().unwrap();
    let claude_only = tmp.path().join("claude-only");
    std::fs::create_dir_all(claude_only.join(".claude-plugin")).unwrap();
    std::fs::write(
        claude_only.join(".claude-plugin/plugin.json"),
        r#"{"name":"claude-only","version":"0.2.0"}"#,
    )
    .unwrap();

    let d = detect_plugin(&claude_only).unwrap();
    assert!(d.supports(TargetKind::Claude));
    assert_eq!(d.native_id(TargetKind::Claude), Some("claude-only"));
    for other in [
        TargetKind::Agy,
        TargetKind::Codex,
        TargetKind::Kimi,
        TargetKind::Qwen,
    ] {
        assert!(!d.supports(other));
        assert_eq!(d.native_id(other), None);
    }

    // Empty directory has no manifests and does not error
    let empty = tmp.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let d_empty = detect_plugin(&empty).unwrap();
    for kind in [
        TargetKind::Agy,
        TargetKind::Claude,
        TargetKind::Codex,
        TargetKind::Evener,
        TargetKind::Kimi,
        TargetKind::Qwen,
    ] {
        assert!(!d_empty.supports(kind));
    }
    assert_eq!(d_empty.tree_digest.len(), 64);
}

#[test]
fn test_agy_manifest_priority_fallback_name_default_disabled_and_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("my-agy-dir");
    std::fs::create_dir_all(repo.join(".antigravity-plugin")).unwrap();
    std::fs::create_dir_all(repo.join(".gemini-plugin")).unwrap();
    std::fs::create_dir_all(repo.join("hooks")).unwrap();
    std::fs::write(
        repo.join(".antigravity-plugin/plugin.json"),
        r#"{"disabled":true}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join(".gemini-plugin/plugin.json"),
        r#"{"name":"gemini-name"}"#,
    )
    .unwrap();
    std::fs::write(repo.join("plugin.json"), r#"{"name":"root-name"}"#).unwrap();
    std::fs::write(repo.join("hooks/hooks.json"), "{}").unwrap();
    std::fs::write(repo.join("AGENTS.md"), "# agents").unwrap();

    let d = detect_plugin(&repo).unwrap();
    let agy = d.agy.as_ref().unwrap();
    assert_eq!(agy.dir_basename, "my-agy-dir");
    assert_eq!(agy.manifest_name, "my-agy-dir"); // omitted "name" in .antigravity-plugin/plugin.json falls back
    assert!(agy.default_disabled);
    assert_eq!(agy.warnings.len(), 2);
    assert_eq!(d.native_id(TargetKind::Agy), Some("my-agy-dir"));

    // Adding root hooks.json and rules/ clears both warnings
    std::fs::write(repo.join("hooks.json"), "{}").unwrap();
    std::fs::create_dir_all(repo.join("rules")).unwrap();
    let d2 = detect_plugin(&repo).unwrap();
    assert!(d2.agy.unwrap().warnings.is_empty());
}

#[test]
fn test_claude_local_marketplace_detection() {
    let tmp = tempfile::tempdir().unwrap();

    for (idx, source_json, expected_mp) in [
        (0, r#""./""#, Some("my-mp")),
        (1, r#"".""#, Some("my-mp")),
        (2, r#"{"source":"local","path":"./"}"#, Some("my-mp")),
        (3, r#"{"source":"local","path":"."}"#, Some("my-mp")),
        (4, r#""./plugin""#, None),
        (5, r#"{"source":"github","repo":"o/r"}"#, None),
    ] {
        let dir = tmp.path().join(format!("mp-{idx}"));
        std::fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
        std::fs::write(
            dir.join(".claude-plugin/plugin.json"),
            r#"{"name":"devkit","version":"1.2.3"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join(".claude-plugin/marketplace.json"),
            format!(r#"{{"name":"my-mp","plugins":[{{"name":"devkit","source":{source_json}}}]}}"#),
        )
        .unwrap();
        let d = detect_plugin(&dir).unwrap();
        let claude = d.claude.unwrap();
        assert_eq!(claude.version.as_deref(), Some("1.2.3"));
        assert_eq!(claude.local_marketplace_name.as_deref(), expected_mp);
    }

    // Empty marketplace name -> None
    let empty_mp_name = tmp.path().join("mp-empty-name");
    std::fs::create_dir_all(empty_mp_name.join(".claude-plugin")).unwrap();
    std::fs::write(
        empty_mp_name.join(".claude-plugin/plugin.json"),
        r#"{"name":"devkit"}"#,
    )
    .unwrap();
    std::fs::write(
        empty_mp_name.join(".claude-plugin/marketplace.json"),
        r#"{"name":"","plugins":[{"name":"devkit","source":"./"}]}"#,
    )
    .unwrap();
    assert_eq!(
        detect_plugin(&empty_mp_name)
            .unwrap()
            .claude
            .unwrap()
            .local_marketplace_name,
        None
    );
}

#[test]
fn test_kimi_manifest_priority_and_name_normalization() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("kimi-repo");
    std::fs::create_dir_all(repo.join(".kimi-plugin")).unwrap();
    std::fs::write(
        repo.join(".kimi-plugin/plugin.json"),
        r#"{"name":"  DevKit-Plugin  ","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(repo.join("kimi.plugin.json"), r#"{"name":"fallback"}"#).unwrap();

    let d = detect_plugin(&repo).unwrap();
    let kimi = d.kimi.unwrap();
    assert_eq!(kimi.native_name, "devkit-plugin");
    assert_eq!(kimi.version.as_deref(), Some("2.0.0"));

    let fallback_repo = tmp.path().join("kimi-fallback");
    std::fs::create_dir_all(&fallback_repo).unwrap();
    std::fs::write(
        fallback_repo.join("kimi.plugin.json"),
        r#"{"name":"Kimi-Fallback"}"#,
    )
    .unwrap();
    let d2 = detect_plugin(&fallback_repo).unwrap();
    assert_eq!(d2.kimi.unwrap().native_name, "kimi-fallback");
}

#[test]
fn test_qwen_translation_bom_stripping_and_manifest_workflows_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("qwen-translated");
    std::fs::create_dir_all(repo.join("workflows")).unwrap();
    std::fs::create_dir_all(repo.join("skills/tdd")).unwrap();
    std::fs::write(repo.join("skills/tdd/SKILL.md"), "# initial").unwrap();
    std::fs::write(repo.join("workflows/check.md"), "# check v1").unwrap();
    std::fs::write(
        repo.join("gemini-extension.json"),
        "\u{feff}{\"name\":\"ops\",\"version\":\"1.0.0\",\"description\":\"d\",\"mcpServers\":{\"s\":{\"command\":\"echo\"}},\"contextFileName\":\"GEMINI.md\",\"settings\":{\"a\":1},\"extraGeminiField\":\"drop-me\"}",
    )
    .unwrap();

    let d1 = detect_plugin(&repo).unwrap();
    let q1 = d1.qwen.unwrap();
    assert_eq!(q1.native_name, "ops");
    assert_eq!(q1.version.as_deref(), Some("1.0.0"));
    assert!(q1.has_workflows);
    let obj = q1.qwen_manifest_json.as_object().unwrap();
    assert_eq!(obj.get("name").and_then(|v| v.as_str()), Some("ops"));
    assert_eq!(
        obj.get("contextFileName").and_then(|v| v.as_str()),
        Some("GEMINI.md")
    );
    assert!(obj.contains_key("mcpServers"));
    assert!(obj.contains_key("settings"));
    assert!(!obj.contains_key("extraGeminiField"));

    // Changing skills/ or extraGeminiField does NOT change manifest_and_workflows_digest,
    // while tree_digest DOES change on skills/ edit.
    std::fs::write(repo.join("skills/tdd/SKILL.md"), "# updated skill").unwrap();
    std::fs::write(
        repo.join("gemini-extension.json"),
        "{\"name\":\"ops\",\"version\":\"1.0.0\",\"description\":\"d\",\"mcpServers\":{\"s\":{\"command\":\"echo\"}},\"contextFileName\":\"GEMINI.md\",\"settings\":{\"a\":1},\"extraGeminiField\":\"changed\"}",
    )
    .unwrap();
    let d2 = detect_plugin(&repo).unwrap();
    let q2 = d2.qwen.unwrap();
    assert_eq!(
        q1.manifest_and_workflows_digest,
        q2.manifest_and_workflows_digest
    );
    assert_ne!(d1.tree_digest, d2.tree_digest);

    // Changing workflows/ or mcpServers DOES change manifest_and_workflows_digest
    std::fs::write(repo.join("workflows/check.md"), "# check v2").unwrap();
    let d3 = detect_plugin(&repo).unwrap();
    assert_ne!(
        q2.manifest_and_workflows_digest,
        d3.qwen.unwrap().manifest_and_workflows_digest
    );

    // Explicit qwen-extension.json is preferred over gemini-extension.json and keeps native Qwen fields
    let native_qwen = tmp.path().join("native-qwen");
    std::fs::create_dir_all(&native_qwen).unwrap();
    std::fs::write(
        native_qwen.join("qwen-extension.json"),
        r#"{"name":"nq","version":"2.0.0","commands":"./commands"}"#,
    )
    .unwrap();
    std::fs::write(
        native_qwen.join("gemini-extension.json"),
        r#"{"name":"wrong","version":"0.1.0"}"#,
    )
    .unwrap();
    let d_native = detect_plugin(&native_qwen).unwrap();
    let qn = d_native.qwen.unwrap();
    assert_eq!(qn.native_name, "nq");
    assert!(!qn.has_workflows);
    assert!(qn.qwen_manifest_json.get("commands").is_some());
}

#[test]
fn test_compute_tree_digest_determinism_exclusions_exec_bit_symlinks_and_empty_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("tree-a");
    let b = tmp.path().join("tree-b");
    for root in [&a, &b] {
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("empty-dir")).unwrap();
        std::fs::write(root.join("bin/run.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let mut perms = std::fs::metadata(root.join("bin/run.sh"))
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(root.join("bin/run.sh"), perms).unwrap();
        std::fs::write(root.join("README.md"), "hello").unwrap();
        std::os::unix::fs::symlink("/nonexistent/target-1", root.join("dangling")).unwrap();
    }

    // Add excluded noise only to `b`
    std::fs::create_dir_all(b.join(".git/objects")).unwrap();
    std::fs::write(b.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(b.join(".worktrees/wt1")).unwrap();
    std::fs::write(b.join(".worktrees/wt1/file"), "wt").unwrap();
    std::fs::write(b.join(".DS_Store"), "finder").unwrap();
    std::fs::write(b.join("bin/.DS_Store"), "finder2").unwrap();

    // Non-exec mode difference (0o644 vs 0o600) must not alter digest
    let mut readme_perms = std::fs::metadata(b.join("README.md"))
        .unwrap()
        .permissions();
    readme_perms.set_mode(0o600);
    std::fs::set_permissions(b.join("README.md"), readme_perms).unwrap();

    let da = compute_tree_digest(&a).unwrap();
    let db = compute_tree_digest(&b).unwrap();
    assert_eq!(da, db);

    // Flipping exec bit changes digest
    let mut run_perms = std::fs::metadata(b.join("bin/run.sh"))
        .unwrap()
        .permissions();
    run_perms.set_mode(0o644);
    std::fs::set_permissions(b.join("bin/run.sh"), run_perms.clone()).unwrap();
    assert_ne!(da, compute_tree_digest(&b).unwrap());

    // Restoring exec bit restores digest, changing symlink target changes digest
    run_perms.set_mode(0o755);
    std::fs::set_permissions(b.join("bin/run.sh"), run_perms).unwrap();
    std::fs::remove_file(b.join("dangling")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/target-2", b.join("dangling")).unwrap();
    assert_ne!(da, compute_tree_digest(&b).unwrap());

    // Removing empty directory changes digest
    std::fs::remove_dir(a.join("empty-dir")).unwrap();
    assert_ne!(da, compute_tree_digest(&a).unwrap());

    // External directory symlink is hashed by link target without traversing external files
    let external = tmp.path().join("external-dir");
    std::fs::create_dir_all(&external).unwrap();
    std::fs::write(external.join("secret.txt"), "v1").unwrap();
    let ext_link_tree = tmp.path().join("ext-link-tree");
    std::fs::create_dir_all(&ext_link_tree).unwrap();
    std::os::unix::fs::symlink(&external, ext_link_tree.join("ext")).unwrap();
    let d_ext1 = compute_tree_digest(&ext_link_tree).unwrap();
    std::fs::write(external.join("secret.txt"), "v2").unwrap();
    let d_ext2 = compute_tree_digest(&ext_link_tree).unwrap();
    assert_eq!(d_ext1, d_ext2);
}

fn run_git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn test_normalize_git_remote_matches_ssh_and_https_variants() {
    use tack::git_store::{GitCoords, normalize_git_remote};

    let a = normalize_git_remote("git@github.com:Acme-Corp/Devkit.git").unwrap();
    let b = normalize_git_remote("https://github.com/acme-corp/devkit/").unwrap();
    let c = normalize_git_remote("ssh://git@github.com/acme-corp/devkit.git").unwrap();
    let d = normalize_git_remote("https://x-access-token:tok@github.com/Acme-Corp/Devkit.git/")
        .unwrap();
    let e = normalize_git_remote("ssh://git@github.com:22/Acme-Corp/Devkit").unwrap();
    let f = normalize_git_remote("Acme-Corp/Devkit").unwrap();
    assert_eq!(a, b);
    assert_eq!(b, c);
    assert_eq!(c, d);
    assert_eq!(d, e);
    assert_eq!(e, f);
    assert_eq!(
        a,
        GitCoords {
            host: "github.com".to_string(),
            owner: "acme-corp".to_string(),
            repo: "devkit".to_string(),
        }
    );

    // Multi-level GitLab groups normalize consistently
    let gl_https = normalize_git_remote("https://gitlab.com/Org/SubGroup/My-Plugin.git").unwrap();
    let gl_ssh = normalize_git_remote("git@gitlab.com:org/subgroup/my-plugin").unwrap();
    assert_eq!(gl_https, gl_ssh);
    assert_eq!(gl_https.owner, "org/subgroup");
    assert_eq!(gl_https.repo, "my-plugin");

    // Local paths, file:// URLs, and invalid remotes return None
    for non_remote in [
        "",
        "   ",
        "/tmp/local/repo",
        "./relative/repo",
        "../parent/repo",
        "~/projects/superpowers",
        "file:///tmp/local/repo",
        "https://github.com/only-owner",
        "https://github.com/owner/.git",
        "not a url",
        "single-segment",
        "a/b/c",
    ] {
        assert_eq!(
            normalize_git_remote(non_remote),
            None,
            "expected None for {non_remote:?}"
        );
    }
}

#[test]
fn test_resolve_local_checkout_disambiguates_worktrees_and_rejects_foreign_remote_name_collision() {
    use tack::git_store::{LocalResolution, resolve_local_checkout};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("projects");
    for (dir, remote) in [
        ("superpowers", "https://github.com/obra/superpowers.git"),
        ("superpowers-wt", "https://github.com/obra/superpowers.git"),
        (
            "superpowers-fork",
            "git@github.com:acme-corp/superpowers-fork.git",
        ),
    ] {
        let p = root.join(dir);
        std::fs::create_dir_all(p.join(".claude-plugin")).unwrap();
        std::fs::write(
            p.join(".claude-plugin/plugin.json"),
            r#"{"name":"superpowers"}"#,
        )
        .unwrap();
        run_git(&p, &["init", "-q"]);
        run_git(&p, &["remote", "add", "origin", remote]);
    }

    let managed_dir = tmp.path().join("managed-claude/plugins");
    std::fs::create_dir_all(&managed_dir).unwrap();
    let guard =
        tack::paths::SourceProtection::new(std::iter::empty(), [managed_dir.clone()]).unwrap();

    // Auto-selects the unique non-worktree checkout matching coords.repo
    let res = resolve_local_checkout(
        std::slice::from_ref(&root),
        &guard,
        &[],
        Some("https://github.com/obra/superpowers"),
        None,
        "superpowers",
    )
    .unwrap();
    assert_eq!(
        res,
        LocalResolution::Bound(root.join("superpowers").canonicalize().unwrap())
    );

    // Foreign remote mismatch on same manifest name MUST NOT auto-bind
    let mismatch = resolve_local_checkout(
        std::slice::from_ref(&root),
        &guard,
        &[],
        Some("https://github.com/other/fork"),
        None,
        "superpowers",
    )
    .unwrap();
    assert!(matches!(mismatch, LocalResolution::Ambiguous(_)));

    // Single candidate with differing remote also MUST NOT auto-bind
    let single_foreign_root = tmp.path().join("single-foreign");
    let sf = single_foreign_root.join("superpowers");
    std::fs::create_dir_all(sf.join(".claude-plugin")).unwrap();
    std::fs::write(
        sf.join(".claude-plugin/plugin.json"),
        r#"{"name":"superpowers"}"#,
    )
    .unwrap();
    run_git(&sf, &["init", "-q"]);
    run_git(
        &sf,
        &[
            "remote",
            "add",
            "origin",
            "git@github.com:other/private-sp.git",
        ],
    );
    let single_mismatch = resolve_local_checkout(
        &[single_foreign_root],
        &guard,
        &[],
        Some("https://github.com/obra/superpowers"),
        None,
        "superpowers",
    )
    .unwrap();
    assert_eq!(
        single_mismatch,
        LocalResolution::Ambiguous(vec![sf.canonicalize().unwrap()])
    );

    // Non-git dirs and multi-plugin monorepos are skipped
    let extra_root = tmp.path().join("extra-root");
    let non_git = extra_root.join("non-git-tool");
    std::fs::create_dir_all(non_git.join(".claude-plugin")).unwrap();
    std::fs::write(
        non_git.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();

    let claude_monorepo = extra_root.join("claude-monorepo");
    std::fs::create_dir_all(claude_monorepo.join(".claude-plugin")).unwrap();
    std::fs::write(
        claude_monorepo.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();
    std::fs::write(
        claude_monorepo.join(".claude-plugin/marketplace.json"),
        r#"{"name":"corp","plugins":[{"name":"a","source":"./plugins/a"},{"name":"b","source":"./plugins/b"}]}"#,
    )
    .unwrap();
    run_git(&claude_monorepo, &["init", "-q"]);
    run_git(
        &claude_monorepo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/corp/my-tool.git",
        ],
    );

    let codex_monorepo = extra_root.join("codex-monorepo");
    std::fs::create_dir_all(codex_monorepo.join(".agents/plugins")).unwrap();
    std::fs::create_dir_all(codex_monorepo.join(".codex-plugin")).unwrap();
    std::fs::write(
        codex_monorepo.join(".codex-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();
    std::fs::write(
        codex_monorepo.join(".agents/plugins/marketplace.json"),
        r#"{"name":"corp","plugins":[{"name":"a","source":{"source":"local","path":"./p/a"}},{"name":"b","source":{"source":"local","path":"./p/b"}}]}"#,
    )
    .unwrap();
    run_git(&codex_monorepo, &["init", "-q"]);

    assert_eq!(
        resolve_local_checkout(
            std::slice::from_ref(&extra_root),
            &guard,
            &[],
            None,
            None,
            "my-tool"
        )
        .unwrap(),
        LocalResolution::NotFound
    );

    // Linked git worktree named `repo` (.git is a file) does NOT win auto-disambiguation
    let wt_root = tmp.path().join("wt-check");
    let main_wt = wt_root.join("repo-base");
    std::fs::create_dir_all(main_wt.join(".claude-plugin")).unwrap();
    std::fs::write(
        main_wt.join(".claude-plugin/plugin.json"),
        r#"{"name":"demo"}"#,
    )
    .unwrap();
    run_git(&main_wt, &["init", "-b", "main", "-q"]);
    run_git(
        &main_wt,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/demo.git",
        ],
    );
    run_git(&main_wt, &["add", "."]);
    run_git(
        &main_wt,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "init",
        ],
    );
    let linked_wt = wt_root.join("demo");
    run_git(
        &main_wt,
        &["worktree", "add", "-b", "pr", linked_wt.to_str().unwrap()],
    );
    assert!(linked_wt.join(".git").is_file());
    let wt_res = resolve_local_checkout(
        std::slice::from_ref(&wt_root),
        &guard,
        &[],
        Some("https://github.com/acme/demo"),
        None,
        "demo",
    )
    .unwrap();
    assert_eq!(
        wt_res,
        LocalResolution::Ambiguous(vec![
            linked_wt.canonicalize().unwrap(),
            main_wt.canonicalize().unwrap(),
        ])
    );

    // Step (1) already_live_paths overrides ambiguity when outside harness-managed dirs,
    // and skips paths inside harness-managed dirs.
    let inside_managed = managed_dir.join("superpowers");
    std::fs::create_dir_all(inside_managed.join(".claude-plugin")).unwrap();
    std::fs::write(
        inside_managed.join(".claude-plugin/plugin.json"),
        r#"{"name":"superpowers"}"#,
    )
    .unwrap();
    let live_res = resolve_local_checkout(
        std::slice::from_ref(&root),
        &guard,
        &[inside_managed, root.join("superpowers-wt")],
        Some("https://github.com/other/fork"),
        None,
        "superpowers",
    )
    .unwrap();
    assert_eq!(
        live_res,
        LocalResolution::Bound(root.join("superpowers-wt").canonicalize().unwrap())
    );

    // Subpath support with remote match
    let sub_root = tmp.path().join("sub-root");
    let sub_repo = sub_root.join("mono-single");
    std::fs::create_dir_all(sub_repo.join("nested/plug/.claude-plugin")).unwrap();
    std::fs::write(
        sub_repo.join("nested/plug/.claude-plugin/plugin.json"),
        r#"{"name":"nested-plug"}"#,
    )
    .unwrap();
    run_git(&sub_repo, &["init", "-q"]);
    run_git(
        &sub_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/mono-single.git",
        ],
    );
    let sub_res = resolve_local_checkout(
        &[sub_root],
        &guard,
        &[],
        Some("https://github.com/acme/mono-single"),
        Some("nested/plug"),
        "nested-plug",
    )
    .unwrap();
    assert_eq!(
        sub_res,
        LocalResolution::Bound(sub_repo.join("nested/plug").canonicalize().unwrap())
    );
}

#[test]
fn test_git_store_isolates_two_refs_of_same_repo_and_handles_pinned_update() {
    use std::collections::BTreeSet;
    use tack::git_store::{GitStore, UpdateOutcome};

    let tmp = tempfile::tempdir().unwrap();
    let upstream = tmp.path().join("upstream");
    std::fs::create_dir_all(&upstream).unwrap();

    run_git(&upstream, &["init", "-b", "main", "-q"]);
    std::fs::write(upstream.join("ver.txt"), "v1").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "v1",
        ],
    );
    let v1_sha = run_git(&upstream, &["rev-parse", "HEAD"]);
    run_git(&upstream, &["tag", "v1.0.0"]);

    run_git(&upstream, &["checkout", "-b", "dev", "-q"]);
    std::fs::write(upstream.join("ver.txt"), "v2").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "v2",
        ],
    );

    run_git(&upstream, &["checkout", "-b", "feat/slash", "-q"]);
    std::fs::write(upstream.join("ver.txt"), "slash").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "slash",
        ],
    );

    run_git(&upstream, &["checkout", "main", "-q"]);

    let repos_dir = tmp.path().join("repos");
    let worktrees_dir = tmp.path().join("worktrees");
    let store = GitStore::new(repos_dir.clone(), worktrees_dir.clone(), true);
    let url = format!("file://{}", upstream.display());

    let wt_main = store.ensure_worktree(&url, Some("main")).unwrap();
    let wt_dev = store.ensure_worktree(&url, Some("dev")).unwrap();
    let wt_slash = store.ensure_worktree(&url, Some("feat/slash")).unwrap();
    let wt_hyphen = store.ensure_worktree(&url, Some("feat-slash")).unwrap_err();
    let _ = wt_hyphen; // `feat-slash` doesn't exist, proving slash branch didn't collide
    let wt_default = store.ensure_worktree(&url, None).unwrap();

    assert_ne!(wt_main, wt_dev);
    assert_ne!(wt_main, wt_slash);
    assert_ne!(wt_main, wt_default);
    assert_eq!(
        std::fs::read_to_string(wt_main.join("ver.txt")).unwrap(),
        "v1"
    );
    assert_eq!(
        std::fs::read_to_string(wt_dev.join("ver.txt")).unwrap(),
        "v2"
    );
    assert_eq!(
        std::fs::read_to_string(wt_slash.join("ver.txt")).unwrap(),
        "slash"
    );
    assert_eq!(
        std::fs::read_to_string(wt_default.join("ver.txt")).unwrap(),
        "v1"
    );

    // UpToDate when main hasn't moved
    assert_eq!(
        store.update_worktree(&url, Some("main")).unwrap(),
        UpdateOutcome::UpToDate(v1_sha.clone())
    );

    // Advance upstream main to v3 -> FastForwarded while dev stays at v2
    std::fs::write(upstream.join("ver.txt"), "v3").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "v3",
        ],
    );
    let v3_sha = run_git(&upstream, &["rev-parse", "HEAD"]);

    assert_eq!(
        store.update_worktree(&url, Some("main")).unwrap(),
        UpdateOutcome::FastForwarded {
            old: v1_sha.clone(),
            new: v3_sha.clone(),
        }
    );
    assert_eq!(
        std::fs::read_to_string(wt_main.join("ver.txt")).unwrap(),
        "v3"
    );
    assert_eq!(
        std::fs::read_to_string(wt_dev.join("ver.txt")).unwrap(),
        "v2"
    );

    // Tag and commit SHA updates return PinnedRef without moving off v1
    let wt_tag = store.ensure_worktree(&url, Some("v1.0.0")).unwrap();
    assert_eq!(
        store.update_worktree(&url, Some("v1.0.0")).unwrap(),
        UpdateOutcome::PinnedRef {
            rev: "v1.0.0".to_string(),
        }
    );
    assert_eq!(
        std::fs::read_to_string(wt_tag.join("ver.txt")).unwrap(),
        "v1"
    );

    let wt_sha = store.ensure_worktree(&url, Some(&v1_sha)).unwrap();
    assert_eq!(
        store.update_worktree(&url, Some(&v1_sha)).unwrap(),
        UpdateOutcome::PinnedRef {
            rev: v1_sha.clone(),
        }
    );
    assert_eq!(
        std::fs::read_to_string(wt_sha.join("ver.txt")).unwrap(),
        "v1"
    );

    // Pruning keeps referenced worktree & bare repo, then removes bare repo when 0 remain
    let active = BTreeSet::from([wt_main.clone()]);
    let pruned_first = store.prune_unreferenced(&active).unwrap();
    assert!(wt_main.exists());
    assert!(!wt_dev.exists());
    assert!(!wt_slash.exists());
    assert!(!wt_default.exists());
    assert!(!wt_tag.exists());
    assert!(!wt_sha.exists());
    assert_eq!(pruned_first.len(), 5);
    assert!(repos_dir.join("local").exists());

    let pruned_second = store.prune_unreferenced(&BTreeSet::new()).unwrap();
    assert_eq!(pruned_second, vec![wt_main.clone()]);
    assert!(!wt_main.exists());
    assert!(
        std::fs::read_dir(&repos_dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true)
    );
}

#[test]
fn test_catalog_official_ids_and_curated_equivalents() {
    use std::collections::BTreeSet;
    use tack::catalog::{curated_equivalents, is_official_catalog, suggest_catalog_equivalents};

    for official in [
        "claude-plugins-official",
        "openai-curated",
        "openai-curated-remote",
        "antigravity-plugins-official",
        "antigravity-plugins-partners",
    ] {
        assert!(
            is_official_catalog(official),
            "expected official: {official}"
        );
    }
    for third_party in [
        "superpowers-marketplace",
        "acme-marketplace",
        "tack-superpowers",
        "",
    ] {
        assert!(
            !is_official_catalog(third_party),
            "expected non-official: {third_party}"
        );
    }

    let linear = curated_equivalents("linear").unwrap();
    assert_eq!(
        linear.get(&TargetKind::Claude).copied(),
        Some("linear@claude-plugins-official")
    );
    assert_eq!(
        linear.get(&TargetKind::Codex).copied(),
        Some("linear@openai-curated")
    );
    assert_eq!(
        linear.get(&TargetKind::Agy).copied(),
        Some("linear@antigravity-plugins-partners")
    );
    assert_eq!(
        linear.get(&TargetKind::Evener).copied(),
        Some("linear@claude-plugins-official")
    );

    let slack = curated_equivalents("slack").unwrap();
    assert_eq!(
        slack.get(&TargetKind::Claude).copied(),
        Some("slack@claude-plugins-official")
    );
    assert_eq!(
        slack.get(&TargetKind::Codex).copied(),
        Some("slack@openai-curated")
    );
    assert_eq!(
        slack.get(&TargetKind::Evener).copied(),
        Some("slack@claude-plugins-official")
    );
    assert_eq!(slack.get(&TargetKind::Agy).copied(), None);

    let github = curated_equivalents("github").unwrap();
    assert_eq!(
        github.get(&TargetKind::Claude).copied(),
        Some("github@claude-plugins-official")
    );
    assert_eq!(
        github.get(&TargetKind::Codex).copied(),
        Some("github@openai-curated")
    );
    assert_eq!(
        github.get(&TargetKind::Evener).copied(),
        Some("github@claude-plugins-official")
    );
    assert_eq!(github.get(&TargetKind::Agy).copied(), None);

    assert!(curated_equivalents("unknown-saas").is_none());

    // suggest_catalog_equivalents filters to configured_kinds and merges known_kind/known_selector
    let configured = BTreeSet::from([
        TargetKind::Claude,
        TargetKind::Codex,
        TargetKind::Evener,
        TargetKind::Kimi,
    ]);
    let suggested = suggest_catalog_equivalents(
        "linear",
        TargetKind::Codex,
        "linear@openai-curated-remote",
        &configured,
    );
    assert_eq!(
        suggested.get(&TargetKind::Claude).map(String::as_str),
        Some("linear@claude-plugins-official")
    );
    assert_eq!(
        suggested.get(&TargetKind::Codex).map(String::as_str),
        Some("linear@openai-curated-remote")
    );
    assert_eq!(
        suggested.get(&TargetKind::Evener).map(String::as_str),
        Some("linear@claude-plugins-official")
    );
    assert!(!suggested.contains_key(&TargetKind::Agy));
    assert!(!suggested.contains_key(&TargetKind::Kimi));

    let uncurated = suggest_catalog_equivalents(
        "notion",
        TargetKind::Claude,
        "notion@claude-plugins-official",
        &configured,
    );
    assert_eq!(uncurated.len(), 1);
    assert_eq!(
        uncurated.get(&TargetKind::Claude).map(String::as_str),
        Some("notion@claude-plugins-official")
    );
}

#[test]
fn test_git_store_remote_layout_annotated_tag_default_update_and_deleted_branch() {
    use std::collections::BTreeSet;
    use tack::git_store::{GitStore, UpdateOutcome};

    let tmp = tempfile::tempdir().unwrap();
    let upstream = tmp.path().join("upstream");
    std::fs::create_dir_all(&upstream).unwrap();
    run_git(&upstream, &["init", "-b", "main", "-q"]);
    std::fs::write(upstream.join("ver.txt"), "v1").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "v1",
        ],
    );
    let v1_sha = run_git(&upstream, &["rev-parse", "HEAD"]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "tag",
            "-a",
            "v2.0.0",
            "-m",
            "annotated",
        ],
    );
    run_git(&upstream, &["checkout", "-b", "ephemeral", "-q"]);
    std::fs::write(upstream.join("ver.txt"), "eph").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "eph",
        ],
    );
    run_git(&upstream, &["checkout", "main", "-q"]);

    let repos_dir = tmp.path().join("repos");
    let worktrees_dir = tmp.path().join("worktrees");
    let store = GitStore::new(repos_dir.clone(), worktrees_dir.clone(), true);
    assert!(store.is_non_interactive());

    // Pre-seed the canonical bare store at `repos/github.com/obra/superpowers.git`
    // pointing to the local upstream so URL normalization & layout are exercised offline.
    let seeded_bare = repos_dir.join("github.com/obra/superpowers.git");
    std::fs::create_dir_all(seeded_bare.parent().unwrap()).unwrap();
    let file_url = format!("file://{}", upstream.display());
    run_git(
        seeded_bare.parent().unwrap(),
        &["clone", "--bare", &file_url, seeded_bare.to_str().unwrap()],
    );

    let wt_https_default = store
        .ensure_worktree("https://github.com/obra/superpowers.git", None)
        .unwrap();
    assert!(
        wt_https_default.starts_with(
            worktrees_dir
                .join("github.com/obra/superpowers/default")
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap()
        )
    );
    assert_eq!(
        std::fs::read_to_string(wt_https_default.join("ver.txt")).unwrap(),
        "v1"
    );

    // SSH and `owner/repo` shorthand reuse the same bare repo & worktree paths
    let wt_shorthand_default = store.ensure_worktree("obra/superpowers", None).unwrap();
    assert_eq!(wt_https_default, wt_shorthand_default);

    let wt_annotated_tag = store
        .ensure_worktree("git@github.com:Obra/Superpowers.git", Some("v2.0.0"))
        .unwrap();
    assert_eq!(
        store
            .update_worktree("https://github.com/obra/superpowers", Some("v2.0.0"))
            .unwrap(),
        UpdateOutcome::PinnedRef {
            rev: "v2.0.0".to_string()
        }
    );
    assert_eq!(
        std::fs::read_to_string(wt_annotated_tag.join("ver.txt")).unwrap(),
        "v1"
    );

    // Advance upstream `main` -> update_worktree(..., None) fast-forwards `default`
    std::fs::write(upstream.join("ver.txt"), "v2").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(
        &upstream,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "v2",
        ],
    );
    let v2_sha = run_git(&upstream, &["rev-parse", "HEAD"]);
    assert_eq!(
        store
            .update_worktree("https://github.com/obra/superpowers.git", None)
            .unwrap(),
        UpdateOutcome::FastForwarded {
            old: v1_sha,
            new: v2_sha,
        }
    );
    assert_eq!(
        std::fs::read_to_string(wt_https_default.join("ver.txt")).unwrap(),
        "v2"
    );

    // Deleting an upstream branch causes update_worktree to fail cleanly after fetch --prune
    let _wt_eph = store
        .ensure_worktree("https://github.com/obra/superpowers.git", Some("ephemeral"))
        .unwrap();
    run_git(&upstream, &["branch", "-D", "ephemeral"]);
    assert!(
        store
            .update_worktree("https://github.com/obra/superpowers.git", Some("ephemeral"))
            .is_err()
    );

    // Raw local filesystem path works identically without file:// scheme
    let raw_wt = store
        .ensure_worktree(upstream.to_str().unwrap(), Some("main"))
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(raw_wt.join("ver.txt")).unwrap(),
        "v2"
    );

    // Pruning everything leaves repos_dir empty
    let _ = store.prune_unreferenced(&BTreeSet::new()).unwrap();
    assert!(
        std::fs::read_dir(&repos_dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true)
    );
}

#[test]
fn test_git_store_and_detect_reject_dash_option_injection_and_handle_double_dash() {
    use tack::TackError;
    use tack::git_store::{GitStore, normalize_git_remote};

    for bad_remote in [
        "-oProxyCommand=payload@github.com:owner/repo.git",
        "--upload-pack=/tmp/payload@github.com:owner/repo.git",
        "ssh://-oProxyCommand=payload@github.com/owner/repo.git",
        "ssh://user@-evil.example/owner/repo.git",
        "git@-evil.example:owner/repo.git",
        "-evil/repo",
        "owner/-repo",
        "-flag",
    ] {
        assert!(
            normalize_git_remote(bad_remote).is_none(),
            "expected normalize_git_remote to reject {bad_remote:?}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let store = GitStore::new(tmp.path().join("repos"), tmp.path().join("worktrees"), true);
    for bad_url in [
        "-oProxyCommand=payload@github.com:owner/repo.git",
        "--upload-pack=/tmp/payload@github.com:owner/repo.git",
        "ssh://-oProxyCommand=payload@github.com/owner/repo.git",
        "ssh://user@-evil.example/owner/repo.git",
        "git@-evil.example:owner/repo.git",
        "-evil/repo",
        "owner/-repo",
        "--bare",
    ] {
        let err = store.ensure_worktree(bad_url, None).unwrap_err();
        assert!(
            matches!(err, TackError::InvalidPath { .. }),
            "expected InvalidPath for {bad_url:?}, got {err:?}"
        );
    }

    // Double-dash `--` before clone/worktree operands handles local repos whose basename starts with `-`.
    let dash_repo = tmp.path().join("-dash-repo");
    std::fs::create_dir_all(&dash_repo).unwrap();
    run_git(&dash_repo, &["init", "-b", "main", "-q"]);
    std::fs::write(dash_repo.join("ok.txt"), "ok").unwrap();
    run_git(&dash_repo, &["add", "."]);
    run_git(
        &dash_repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-m",
            "init",
        ],
    );
    let file_dash_url = format!("file://{}", dash_repo.display());
    let wt = store.ensure_worktree(&file_dash_url, None).unwrap();
    assert_eq!(std::fs::read_to_string(wt.join("ok.txt")).unwrap(), "ok");

    // Manifest names starting with `-` must be rejected by detect_plugin.
    for (rel_manifest, body) in [
        (
            ".claude-plugin/plugin.json",
            r#"{"name":"--upload-pack=evil"}"#,
        ),
        (".codex-plugin/plugin.json", r#"{"name":"-evil"}"#),
        (".antigravity-plugin/plugin.json", r#"{"name":"-agy"}"#),
        ("qwen-extension.json", r#"{"name":"-qwen"}"#),
        (".kimi-plugin/plugin.json", r#"{"name":"-kimi"}"#),
    ] {
        let bad_dir = tmp
            .path()
            .join(format!("bad-{}", rel_manifest.replace('/', "_")));
        std::fs::create_dir_all(bad_dir.join(rel_manifest).parent().unwrap()).unwrap();
        std::fs::write(bad_dir.join(rel_manifest), body).unwrap();
        assert!(
            matches!(
                detect_plugin(&bad_dir).unwrap_err(),
                TackError::InvalidIdentifier { .. }
            ),
            "expected InvalidIdentifier for manifest {rel_manifest} with {body}"
        );
    }
}

#[test]
fn test_resolve_local_checkout_matches_manifests_without_tree_hash_and_digest_skips_claude_worktrees()
 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use tack::git_store::{LocalResolution, resolve_local_checkout};
    use tack::paths::SourceProtection;

    let make_fifo = |path: &std::path::Path| {
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
    };

    let tmp = tempfile::tempdir().unwrap();
    let search_root = tmp.path().join("projects");
    std::fs::create_dir_all(&search_root).unwrap();

    // 1. A plugin repo containing a FIFO inside a build dir (`target/build.pipe`) that would
    //    cause `compute_tree_digest` to fail if `resolve_local_checkout` walked the whole tree.
    let plugin_repo = search_root.join("fast-plugin");
    std::fs::create_dir_all(plugin_repo.join(".claude-plugin")).unwrap();
    std::fs::write(
        plugin_repo.join(".claude-plugin/plugin.json"),
        r#"{"name":"fast-plugin","version":"1.0.0"}"#,
    )
    .unwrap();
    run_git(&plugin_repo, &["init", "-b", "main", "-q"]);
    std::fs::create_dir_all(plugin_repo.join("target")).unwrap();
    make_fifo(&plugin_repo.join("target/build.pipe"));

    // Confirm `compute_tree_digest` itself fails on the special file outside excluded dirs,
    // proving `resolve_local_checkout` cannot have called `compute_tree_digest`.
    assert!(compute_tree_digest(&plugin_repo).is_err());

    let guard = SourceProtection::new(Vec::<PathBuf>::new(), Vec::<PathBuf>::new()).unwrap();
    let res =
        resolve_local_checkout(&[search_root], &guard, &[], None, None, "fast-plugin").unwrap();
    assert_eq!(
        res,
        LocalResolution::Bound(std::fs::canonicalize(&plugin_repo).unwrap()),
        "Step 3 manifest matching must not hash candidate repo trees"
    );

    // 2. `compute_tree_digest` excludes `.claude/worktrees/` (including nested files & FIFOs).
    let wt_plugin = tmp.path().join("superpowers-wt");
    std::fs::create_dir_all(wt_plugin.join("skills/tdd")).unwrap();
    std::fs::create_dir_all(wt_plugin.join(".claude")).unwrap();
    std::fs::write(wt_plugin.join("skills/tdd/SKILL.md"), "# TDD\n").unwrap();
    let before = compute_tree_digest(&wt_plugin).unwrap();

    std::fs::create_dir_all(wt_plugin.join(".claude/worktrees/feature-a")).unwrap();
    std::fs::write(
        wt_plugin.join(".claude/worktrees/feature-a/extra.txt"),
        "nested worktree content",
    )
    .unwrap();
    make_fifo(&wt_plugin.join(".claude/worktrees/feature-a/fsmonitor.ipc"));
    let after = compute_tree_digest(&wt_plugin).unwrap();
    assert_eq!(
        before, after,
        ".claude/worktrees/ must be excluded from compute_tree_digest"
    );
}

#[test]
fn test_detect_evener_manifests_fallback_kebab_excludes_and_marketplaces() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Both .claude-plugin/plugin.json and .codex-plugin/plugin.json -> Claude wins
    let both = tmp.path().join("both-manifests");
    std::fs::create_dir_all(both.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(both.join(".codex-plugin")).unwrap();
    std::fs::write(
        both.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool","version":"1.2.3"}"#,
    )
    .unwrap();
    std::fs::write(
        both.join(".codex-plugin/plugin.json"),
        r#"{"name":"other-name","version":"9.9.9"}"#,
    )
    .unwrap();
    let d_both = detect_plugin(&both).unwrap();
    assert!(d_both.supports(TargetKind::Evener));
    assert_eq!(d_both.native_id(TargetKind::Evener), Some("my-tool"));
    let ev_both = d_both.evener.as_ref().unwrap();
    assert_eq!(ev_both.flavor, EvenerManifestFlavor::Claude);
    assert_eq!(ev_both.native_name, "my-tool");
    assert_eq!(ev_both.version.as_deref(), Some("1.2.3"));
    assert_eq!(ev_both.local_marketplace_name, None);

    // 2. Only .codex-plugin/plugin.json -> Codex fallback
    let codex_only = tmp.path().join("codex-only");
    std::fs::create_dir_all(codex_only.join(".codex-plugin")).unwrap();
    std::fs::write(
        codex_only.join(".codex-plugin/plugin.json"),
        r#"{"name":"codex-only"}"#,
    )
    .unwrap();
    let d_codex = detect_plugin(&codex_only).unwrap();
    assert!(d_codex.supports(TargetKind::Evener));
    assert_eq!(d_codex.native_id(TargetKind::Evener), Some("codex-only"));
    let ev_codex = d_codex.evener.as_ref().unwrap();
    assert_eq!(ev_codex.flavor, EvenerManifestFlavor::Codex);
    assert_eq!(ev_codex.native_name, "codex-only");
    assert_eq!(ev_codex.version, None);

    // 3. Malformed .claude-plugin/plugin.json beside valid .codex-plugin/plugin.json -> Err (no fallback)
    let malformed = tmp.path().join("malformed-claude");
    std::fs::create_dir_all(malformed.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(malformed.join(".codex-plugin")).unwrap();
    std::fs::write(malformed.join(".claude-plugin/plugin.json"), "{not-json").unwrap();
    std::fs::write(
        malformed.join(".codex-plugin/plugin.json"),
        r#"{"name":"valid-codex"}"#,
    )
    .unwrap();
    assert!(detect_plugin(&malformed).is_err());

    // 4. Non-kebab .claude-plugin/plugin.json beside valid kebab .codex-plugin/plugin.json
    //    -> claude: Some(..), evener: None (no error on Claude and no fallback to Codex)
    let underscore_claude = tmp.path().join("underscore-claude");
    std::fs::create_dir_all(underscore_claude.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(underscore_claude.join(".codex-plugin")).unwrap();
    std::fs::write(
        underscore_claude.join(".claude-plugin/plugin.json"),
        r#"{"name":"my_underscore_tool","version":"0.1.0"}"#,
    )
    .unwrap();
    std::fs::write(
        underscore_claude.join(".codex-plugin/plugin.json"),
        r#"{"name":"my-kebab-tool"}"#,
    )
    .unwrap();
    let d_under = detect_plugin(&underscore_claude).unwrap();
    assert_eq!(
        d_under.claude.as_ref().map(|c| c.native_name.as_str()),
        Some("my_underscore_tool")
    );
    assert_eq!(
        d_under.codex.as_ref().map(|c| c.native_name.as_str()),
        Some("my-kebab-tool")
    );
    assert!(d_under.evener.is_none());
    assert!(!d_under.supports(TargetKind::Evener));
    assert_eq!(d_under.native_id(TargetKind::Evener), None);

    // Also non-kebab codex-only yields codex: Some(..), evener: None
    let underscore_codex = tmp.path().join("underscore-codex");
    std::fs::create_dir_all(underscore_codex.join(".codex-plugin")).unwrap();
    std::fs::write(
        underscore_codex.join(".codex-plugin/plugin.json"),
        r#"{"name":"my_codex_tool"}"#,
    )
    .unwrap();
    let d_under_codex = detect_plugin(&underscore_codex).unwrap();
    assert!(d_under_codex.codex.is_some());
    assert!(d_under_codex.evener.is_none());

    // 5. everyharness.yaml excludes
    let excl_evener = tmp.path().join("excl-evener");
    std::fs::create_dir_all(excl_evener.join(".claude-plugin")).unwrap();
    std::fs::write(
        excl_evener.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();
    std::fs::write(
        excl_evener.join("everyharness.yaml"),
        "harnesses:\n  exclude:\n    - evener\n",
    )
    .unwrap();
    let d_excl_evener = detect_plugin(&excl_evener).unwrap();
    assert!(d_excl_evener.claude.is_some());
    assert!(d_excl_evener.evener.is_none());

    let excl_claude = tmp.path().join("excl-claude");
    std::fs::create_dir_all(excl_claude.join(".claude-plugin")).unwrap();
    std::fs::create_dir_all(excl_claude.join(".codex-plugin")).unwrap();
    std::fs::write(
        excl_claude.join(".claude-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();
    std::fs::write(
        excl_claude.join(".codex-plugin/plugin.json"),
        r#"{"name":"my-tool"}"#,
    )
    .unwrap();
    std::fs::write(
        excl_claude.join("everyharness.yaml"),
        "harnesses:\n  exclude:\n    - claude-code\n",
    )
    .unwrap();
    let d_excl_claude = detect_plugin(&excl_claude).unwrap();
    assert!(d_excl_claude.claude.is_none());
    assert!(d_excl_claude.evener.is_none());

    let excl_codex = tmp.path().join("excl-codex");
    std::fs::create_dir_all(excl_codex.join(".codex-plugin")).unwrap();
    std::fs::write(
        excl_codex.join(".codex-plugin/plugin.json"),
        r#"{"name":"codex-only"}"#,
    )
    .unwrap();
    std::fs::write(
        excl_codex.join("everyharness.yaml"),
        "harnesses:\n  exclude:\n    - codex\n",
    )
    .unwrap();
    let d_excl_codex = detect_plugin(&excl_codex).unwrap();
    assert!(d_excl_codex.codex.is_none());
    assert!(d_excl_codex.evener.is_none());

    // 6. .claude-plugin/marketplace.json local marketplace detection for Evener
    for (idx, mp_name, source_json, expected_evener_mp) in [
        (0, "my-mp", r#""./""#, Some("my-mp")),
        (1, "my-mp", r#"".""#, Some("my-mp")),
        (
            2,
            "my-mp",
            r#"{"source":"directory","path":"./","rel":true}"#,
            Some("my-mp"),
        ),
        (
            3,
            "my-mp",
            r#"{"source":"directory","path":".","rel":true}"#,
            Some("my-mp"),
        ),
        (4, ".staging", r#""./""#, None),
        (5, ".old", r#""./""#, None),
        (6, "bad@mp", r#""./""#, None),
        (7, "my-mp", r#"{"source":"local","path":"./"}"#, None),
        (8, "my-mp", r#"{"source":"directory","path":"./"}"#, None),
    ] {
        let dir = tmp.path().join(format!("evener-mp-{idx}"));
        std::fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
        std::fs::write(
            dir.join(".claude-plugin/plugin.json"),
            r#"{"name":"my-tool"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join(".claude-plugin/marketplace.json"),
            format!(
                r#"{{"name":{mp_name:?},"plugins":[{{"name":"my-tool","source":{source_json}}}]}}"#
            ),
        )
        .unwrap();
        let d = detect_plugin(&dir).unwrap();
        if idx == 7 {
            assert_eq!(
                d.claude
                    .as_ref()
                    .and_then(|c| c.local_marketplace_name.as_deref()),
                Some("my-mp")
            );
        }
        assert_eq!(
            d.evener
                .as_ref()
                .and_then(|e| e.local_marketplace_name.as_deref()),
            expected_evener_mp,
            "case {idx} failed (mp_name={mp_name}, source={source_json})"
        );
    }

    // 7. is_evener_kebab_case
    for valid in ["a", "superpowers", "my-plugin-2"] {
        assert!(is_evener_kebab_case(valid), "expected valid: {valid:?}");
    }
    for invalid in [
        "",
        "My-Plugin",
        "my_plugin",
        "-lead",
        "trail-",
        "double--dash",
    ] {
        assert!(
            !is_evener_kebab_case(invalid),
            "expected invalid: {invalid:?}"
        );
    }

    // 8. validate_evener_marketplace_name
    assert!(validate_evener_marketplace_name("tack-superpowers", "evener marketplace").is_ok());
    for bad_mp in [".staging", ".old", "foo@bar", "../x", "-flag", ""] {
        assert!(
            validate_evener_marketplace_name(bad_mp, "evener marketplace").is_err(),
            "expected error for {bad_mp:?}"
        );
    }
}
