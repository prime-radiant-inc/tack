use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tack::fs_atomic::{
    BackupSession, CommandRunner, CommandSpec, NeutralCommandRunner, TackLock,
    atomic_write_no_backup,
};
use tack::paths::{
    SourceProtection, TackPaths, expand_tilde, resolve_symlink_target, validate_identifier,
};

#[test]
fn test_source_protection_blocks_self_ancestor_and_descendant_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("projects/devkit");
    let sub = repo.join("skills");
    let harness_dir = tmp.path().join(".gemini/config/plugins");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(harness_dir.join("vendored")).unwrap();

    let guard = SourceProtection::new([repo.clone()], [harness_dir.clone()]).unwrap();
    assert!(guard.verify_safe_to_delete(&repo).is_err());
    assert!(guard.verify_safe_to_delete(&sub).is_err());
    assert!(
        guard
            .verify_safe_to_delete(&tmp.path().join("projects"))
            .is_err()
    );
    assert!(
        guard
            .verify_safe_to_delete(&harness_dir.join("vendored"))
            .is_ok()
    );
    assert!(
        guard
            .is_inside_harness_managed(&harness_dir.join("vendored"))
            .unwrap()
    );
    assert!(!guard.is_inside_harness_managed(&repo).unwrap());
}

#[test]
fn test_source_protection_handles_nonexistent_paths_siblings_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("projects/devkit");
    let sibling = tmp.path().join("projects/devkit-extra");
    let missing_harness = tmp.path().join(".qwen/extensions");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();

    let symlink_to_repo = tmp.path().join("alias-to-repo");
    std::os::unix::fs::symlink(&repo, &symlink_to_repo).unwrap();

    let guard = SourceProtection::new([repo.clone()], [missing_harness.clone()]).unwrap();
    assert!(guard.verify_safe_to_delete(&sibling).is_ok());
    assert!(guard.verify_safe_to_delete(&symlink_to_repo).is_err());
    assert!(
        guard
            .verify_safe_to_delete(&repo.join("does-not-exist-yet"))
            .is_err()
    );
    assert!(
        guard
            .is_inside_harness_managed(&missing_harness.join("some-plugin"))
            .unwrap()
    );
    assert!(
        !guard
            .is_inside_harness_managed(&tmp.path().join(".qwen"))
            .unwrap()
    );
}

#[test]
fn test_expand_tilde_handles_home_subpaths_and_non_tilde_inputs() {
    let home = Path::new("/Users/tester");
    assert_eq!(expand_tilde("~", home), PathBuf::from("/Users/tester"));
    assert_eq!(expand_tilde("~/", home), PathBuf::from("/Users/tester"));
    assert_eq!(expand_tilde("~//", home), PathBuf::from("/Users/tester"));
    assert_eq!(
        expand_tilde("~//foo", home),
        PathBuf::from("/Users/tester/foo")
    );
    assert_eq!(
        expand_tilde("~///a/b", home),
        PathBuf::from("/Users/tester/a/b")
    );
    assert_eq!(
        expand_tilde("~/projects/superpowers", home),
        PathBuf::from("/Users/tester/projects/superpowers")
    );
    assert_eq!(
        expand_tilde("~other/foo", home),
        PathBuf::from("~other/foo")
    );
    assert_eq!(expand_tilde("/abs/path", home), PathBuf::from("/abs/path"));
    assert_eq!(expand_tilde("rel/path", home), PathBuf::from("rel/path"));
}

#[test]
fn test_validate_identifier_rejects_empty_traversal_separators_and_nul() {
    assert!(validate_identifier("superpowers", "plugin id").is_ok());
    assert!(validate_identifier("claude-work_1.0", "target id").is_ok());

    for bad in [
        "",
        ".",
        "..",
        "-",
        "-foo",
        "--upload-pack=evil",
        "a/b",
        "a\\b",
        "../escape",
        "foo\0bar",
        "/abs",
    ] {
        assert!(
            validate_identifier(bad, "plugin id").is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

#[test]
fn test_tack_paths_resolve_defaults_overrides_and_stable_state_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let resolved_before = TackPaths::resolve(&home, None, None).unwrap();
    assert_eq!(
        resolved_before.config_path,
        home.join(".config/tack/tack.toml")
    );
    assert_eq!(resolved_before.data_dir, home.join(".local/share/tack"));
    assert_eq!(
        resolved_before.lock_path,
        home.join(".local/share/tack/tack.lock")
    );
    assert_eq!(
        resolved_before.empty_cwd,
        home.join(".local/share/tack/empty-cwd")
    );
    assert_eq!(
        resolved_before.backups_dir,
        home.join(".local/share/tack/backups")
    );
    assert_eq!(
        resolved_before.repos_dir,
        home.join(".local/share/tack/repos")
    );
    assert_eq!(
        resolved_before.worktrees_dir,
        home.join(".local/share/tack/worktrees")
    );
    assert_eq!(
        resolved_before.claude_mp_dir,
        home.join(".local/share/tack/claude-marketplaces")
    );
    assert_eq!(
        resolved_before.codex_mp_dir,
        home.join(".local/share/tack/codex-marketplaces")
    );
    assert_eq!(
        resolved_before.qwen_sources_dir,
        home.join(".local/share/tack/qwen-sources")
    );

    assert_eq!(
        resolved_before.state_path.parent().unwrap(),
        home.join(".local/share/tack/state")
    );
    let state_file_name = resolved_before
        .state_path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    assert!(state_file_name.ends_with(".json"));
    let stem = state_file_name.strip_suffix(".json").unwrap();
    assert_eq!(stem.len(), 16);
    assert!(
        stem.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );

    // Creating tack.toml must produce the exact same state hash on macOS (/var -> /private/var)
    std::fs::create_dir_all(resolved_before.config_path.parent().unwrap()).unwrap();
    std::fs::write(&resolved_before.config_path, b"version = 1\n").unwrap();
    let resolved_after = TackPaths::resolve(&home, None, None).unwrap();
    assert_eq!(resolved_before.state_path, resolved_after.state_path);

    // Different config path gives a different state hash, and state_override wins when given
    let custom_cfg = Path::new("~/custom/tack.toml");
    let custom_resolved = TackPaths::resolve(&home, Some(custom_cfg), None).unwrap();
    assert_eq!(custom_resolved.config_path, home.join("custom/tack.toml"));
    assert_ne!(custom_resolved.state_path, resolved_after.state_path);

    let state_override = Path::new("~/custom/state.json");
    let overridden = TackPaths::resolve(&home, Some(custom_cfg), Some(state_override)).unwrap();
    assert_eq!(overridden.state_path, home.join("custom/state.json"));
}

#[test]
fn test_resolve_symlink_target_follows_chains_and_rejects_loops() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real/target.toml");
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::write(&real, b"hello").unwrap();

    let mid = tmp.path().join("mid");
    std::fs::create_dir_all(&mid).unwrap();
    let link2 = mid.join("link2.toml");
    std::os::unix::fs::symlink("../real/target.toml", &link2).unwrap();
    let link1 = tmp.path().join("link1.toml");
    std::os::unix::fs::symlink(&link2, &link1).unwrap();

    let resolved = resolve_symlink_target(&link1).unwrap();
    assert_eq!(
        std::fs::canonicalize(&resolved).unwrap(),
        std::fs::canonicalize(&real).unwrap()
    );

    // Self-referential loop
    let loop_a = tmp.path().join("loop_a");
    let loop_b = tmp.path().join("loop_b");
    std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
    std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
    assert!(resolve_symlink_target(&loop_a).is_err());

    // 32 hops succeeds; 33 hops fails as SymlinkLoop
    let chain_dir = tmp.path().join("chain");
    std::fs::create_dir_all(&chain_dir).unwrap();
    let chain_target = chain_dir.join("leaf.txt");
    std::fs::write(&chain_target, b"leaf").unwrap();
    let mut prev = chain_target.clone();
    for i in (1..=32).rev() {
        let link = chain_dir.join(format!("l{i}"));
        std::os::unix::fs::symlink(&prev, &link).unwrap();
        prev = link;
    }
    let resolved_32 = resolve_symlink_target(&prev).unwrap();
    assert_eq!(resolved_32, chain_target);

    let hop_33 = chain_dir.join("l0");
    std::os::unix::fs::symlink(&prev, &hop_33).unwrap();
    assert!(resolve_symlink_target(&hop_33).is_err());
}

#[test]
fn test_atomic_write_preserves_symlink_0600_mode_and_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let dotfile = tmp.path().join("dotfiles/tack.toml");
    std::fs::create_dir_all(dotfile.parent().unwrap()).unwrap();
    std::fs::write(&dotfile, b"version = 1\n").unwrap();
    std::fs::set_permissions(&dotfile, std::fs::Permissions::from_mode(0o600)).unwrap();

    let link = tmp.path().join(".config/tack/tack.toml");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&dotfile, &link).unwrap();

    let backups_root = tmp.path().join("backups");
    let mut backups = BackupSession::new(&backups_root, "20261209T000000Z").unwrap();
    let written_path = backups
        .atomic_write(&link, b"version = 1\n# updated\n", 0o644)
        .unwrap();

    assert_eq!(written_path, dotfile);
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(&dotfile).unwrap(),
        "version = 1\n# updated\n"
    );
    assert_eq!(
        std::fs::metadata(&dotfile).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Verify backup snapshot preserved original bytes and mode
    let canon_dotfile = std::fs::canonicalize(&dotfile).unwrap();
    let rel: PathBuf = canon_dotfile
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let backup_file = backups_root.join("20261209T000000Z").join(rel);
    assert_eq!(
        std::fs::read_to_string(&backup_file).unwrap(),
        "version = 1\n"
    );
    assert_eq!(
        std::fs::metadata(&backup_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Second write in the same session keeps the pre-session original backup intact
    backups
        .atomic_write(&link, b"version = 1\n# second\n", 0o644)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&dotfile).unwrap(),
        "version = 1\n# second\n"
    );
    assert_eq!(
        std::fs::read_to_string(&backup_file).unwrap(),
        "version = 1\n"
    );

    // Traversal timestamps are rejected
    assert!(BackupSession::new(&backups_root, "../escape").is_err());
}

#[test]
fn test_atomic_write_follows_dangling_symlink_target() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("dotfiles/new-tack.toml");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let link = tmp.path().join("tack.toml");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut backups = BackupSession::new(&tmp.path().join("backups"), "20261209T000001Z").unwrap();
    let written = backups
        .atomic_write(&link, b"version = 1\n", 0o600)
        .unwrap();
    assert_eq!(written, target);
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "version = 1\n");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn test_atomic_write_fails_on_missing_symlink_parent_and_no_backup_preserves_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_parent_target = tmp.path().join("missing-dir/tack.toml");
    let link = tmp.path().join("dangling.toml");
    std::os::unix::fs::symlink(&missing_parent_target, &link).unwrap();

    let mut backups = BackupSession::new(&tmp.path().join("backups"), "20261209T000002Z").unwrap();
    assert!(
        backups
            .atomic_write(&link, b"version = 1\n", 0o600)
            .is_err()
    );
    assert!(!missing_parent_target.parent().unwrap().exists());

    let state_file = tmp.path().join("state.json");
    let written = atomic_write_no_backup(&state_file, br#"{"v":1}"#, 0o600).unwrap();
    assert_eq!(written, state_file);
    assert_eq!(
        std::fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Overwrite preserves explicit existing mode (0o640) rather than default_mode (0o600)
    std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o640)).unwrap();
    atomic_write_no_backup(&state_file, br#"{"v":2}"#, 0o600).unwrap();
    assert_eq!(std::fs::read_to_string(&state_file).unwrap(), r#"{"v":2}"#);
    assert_eq!(
        std::fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn test_exclusive_lock_blocks_second_nonblocking_holder() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("nested/tack.lock");
    let first = TackLock::try_acquire_exclusive(&lock_path).unwrap();
    assert!(TackLock::try_acquire_exclusive(&lock_path).is_err());
    drop(first);
    assert!(TackLock::try_acquire_exclusive(&lock_path).is_ok());
}

#[test]
fn test_blocking_exclusive_lock_waits_until_previous_holder_drops() {
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("tack.lock");
    let first = TackLock::acquire_exclusive(&lock_path).unwrap();

    let (tx, rx) = mpsc::channel();
    let lock_path_clone = lock_path.clone();
    let handle = std::thread::spawn(move || {
        let _second = TackLock::acquire_exclusive(&lock_path_clone).unwrap();
        tx.send(()).unwrap();
    });

    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    drop(first);
    assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
    handle.join().unwrap();
}

#[test]
fn test_neutral_command_runner_creates_cwd_sets_env_stdin_and_batch_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let neutral_cwd = tmp.path().join("nested/empty-cwd");
    let env_dir = tmp.path().join("target-home");

    let runner = NeutralCommandRunner::new(true);
    let spec = CommandSpec {
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            "read line; pwd; printf '%s|%s|%s\\n' \"$TACK_TEST_HOME\" \"$GIT_SSH_COMMAND\" \"$line\""
                .into(),
        ],
        env: vec![("TACK_TEST_HOME".into(), env_dir.clone())],
        stdin: Some(b"y\n".to_vec()),
    };

    let out = runner.run(&spec, &neutral_cwd).unwrap();
    assert!(out.success);
    assert_eq!(out.status_code, Some(0));
    assert!(neutral_cwd.is_dir());

    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        PathBuf::from(lines[0]),
        std::fs::canonicalize(&neutral_cwd).unwrap()
    );
    assert_eq!(
        lines[1],
        format!("{}|ssh -o BatchMode=yes|y", env_dir.display())
    );

    // Non-zero exit code returns Ok(CommandOutput { success: false, ... }) and interactive mode omits GIT_SSH_COMMAND
    let interactive_runner = NeutralCommandRunner::new(false);
    let spec_fail = CommandSpec {
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            "printf 'ssh=%s' \"$GIT_SSH_COMMAND\"; echo err >&2; exit 7".into(),
        ],
        env: vec![],
        stdin: None,
    };
    let out_fail = interactive_runner.run(&spec_fail, &neutral_cwd).unwrap();
    assert!(!out_fail.success);
    assert_eq!(out_fail.status_code, Some(7));
    assert_eq!(out_fail.stderr.trim(), "err");
    let expected_ssh = std::env::var("GIT_SSH_COMMAND").unwrap_or_default();
    assert_eq!(out_fail.stdout, format!("ssh={expected_ssh}"));
}

#[test]
fn test_config_doc_preserves_comments_and_enforces_secondary_allowlist() {
    let raw = r#"# Top comment
version = 1
local_search_roots = ["~/projects"]

[targets.claude]
kind = "claude"
home = "~/.claude"
role = "primary"

# Keep work profile locked down
[targets.claude-work]
kind = "claude"
home = "~/.claude-work"
role = "secondary"
allow_plugins = ["superpowers"]

[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
"#;
    let mut doc = tack::config::ConfigDoc::from_str(raw).unwrap();
    assert!(
        doc.parsed()
            .target_accepts_plugin("claude-work", "superpowers")
    );
    assert!(
        !doc.parsed()
            .target_accepts_plugin("claude-work", "acme-ops")
    );

    doc.upsert_plugin(
        "devkit",
        &tack::config::PluginSpec::Source {
            path: Some("~/projects/devkit".into()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: vec![],
        },
    )
    .unwrap();
    let rendered = doc.to_string();
    assert!(rendered.contains("# Top comment"));
    assert!(rendered.contains("# Keep work profile locked down"));
    assert!(rendered.contains("[plugins.devkit]"));
    assert!(doc.parsed().plugins.contains_key("devkit"));
}

#[test]
fn test_corrupt_toml_returns_path_annotated_error() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.toml");
    std::fs::write(&bad, "version = [unclosed").unwrap();
    let err = tack::config::ConfigDoc::load(&bad).unwrap_err().to_string();
    assert!(err.contains("bad.toml"), "unexpected error: {err}");
}

#[test]
fn test_config_validation_rejects_bad_version_identifiers_and_source_variants() {
    use tack::config::{ConfigDoc, PluginSpec};

    // Wrong version or missing version
    assert!(ConfigDoc::from_str("version = 2\n").is_err());
    assert!(ConfigDoc::from_str("local_search_roots = []\n").is_err());

    // Invalid tack_id / target_id keys
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[plugins.\"../bad\"]\nkind = \"source\"\npath = \"~/x\"\n"
        )
        .is_err()
    );
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[targets.\"a/b\"]\nkind = \"claude\"\nhome = \"~/.claude\"\nrole = \"primary\"\n"
        )
        .is_err()
    );
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[targets.claude]\nkind = \"claude\"\nhome = \"  \"\nrole = \"primary\"\n"
        )
        .is_err()
    );

    // Source plugin with neither path nor git
    assert!(ConfigDoc::from_str("version = 1\n[plugins.foo]\nkind = \"source\"\n").is_err());

    // Source plugin with both path and git
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[plugins.foo]\nkind = \"source\"\npath = \"~/foo\"\ngit = \"https://example.com/foo.git\"\n"
        )
        .is_err()
    );

    // Source plugin with empty path or traversal subpath
    assert!(
        ConfigDoc::from_str("version = 1\n[plugins.foo]\nkind = \"source\"\npath = \"\"\n")
            .is_err()
    );
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[plugins.foo]\nkind = \"source\"\ngit = \"https://example.com/repo.git\"\nsubpath = \"../escape\"\n"
        )
        .is_err()
    );

    // Catalog plugin with invalid TargetKind key
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[plugins.linear]\nkind = \"catalog\"\n[plugins.linear.catalog]\nvscode = \"linear\"\n"
        )
        .is_err()
    );

    // Unknown fields are rejected across schema structs
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[targets.work]\nkind = \"claude\"\nhome = \"~/.claude-work\"\nrole = \"secondary\"\nallow_plugin = [\"superpowers\"]\n"
        )
        .is_err()
    );
    assert!(
        ConfigDoc::from_str(
            "version = 1\n[plugins.linear]\nkind = \"catalog\"\npath = \"~/oops\"\n"
        )
        .is_err()
    );

    // Programmatic upsert validation leaves doc unmodified on error
    let mut doc = ConfigDoc::from_str("version = 1\n").unwrap();
    assert!(
        doc.upsert_plugin(
            "bad/id",
            &PluginSpec::Source {
                path: Some("~/foo".into()),
                git: None,
                rev: None,
                subpath: None,
                enabled: true,
                exclude_targets: vec![],
            },
        )
        .is_err()
    );
    assert!(
        doc.upsert_plugin(
            "both",
            &PluginSpec::Source {
                path: Some("~/foo".into()),
                git: Some("https://example.com/foo.git".into()),
                rev: None,
                subpath: None,
                enabled: true,
                exclude_targets: vec![],
            },
        )
        .is_err()
    );
    assert!(doc.parsed().plugins.is_empty());
}

#[test]
fn test_config_parses_ref_defaults_tilde_expansion_and_exclusions() {
    use std::collections::BTreeMap;
    use tack::config::{ConfigDoc, PluginSpec, TargetKind, TargetRole};

    let raw = r#"
version = 1
local_search_roots = ["~/projects", "/opt/plugins"]

[ignore]
plugins = ["ignored-plugin"]
[ignore.targets]
codex = ["deck-hooks-agents-codex@custom-local"]

[targets.agy]
kind = "agy"
home = "~/.gemini"
role = "primary"

[targets.codex-second]
kind = "codex"
home = "~/.codex-second"
role = "secondary"
allow_plugins = ["episodic-memory", "ignored-plugin"]

[targets.claude-locked]
kind = "claude"
home = "~/.claude-locked"
role = "secondary"

[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"

[plugins.episodic-memory]
kind = "source"
git = "https://github.com/obra/episodic-memory.git"
ref = "main"
subpath = "plugins/episodic"
exclude_targets = ["agy"]

[plugins.linear]
kind = "catalog"
enabled = false
[plugins.linear.catalog]
agy = "linear@antigravity-plugins-partners"
claude = "linear@claude-plugins-official"
codex = "linear@openai-curated"
kimi = "linear@kimi-official"
qwen = "linear@qwen-curated"
"#;

    let doc = ConfigDoc::from_str(raw).unwrap();
    let cfg = doc.parsed();
    let home = Path::new("/Users/tester");

    assert_eq!(cfg.version, 1);
    assert_eq!(
        cfg.expanded_local_search_roots(home),
        vec![
            PathBuf::from("/Users/tester/projects"),
            PathBuf::from("/opt/plugins"),
        ]
    );
    assert_eq!(
        cfg.targets["agy"].expanded_home(home),
        PathBuf::from("/Users/tester/.gemini")
    );
    assert_eq!(
        cfg.plugins["superpowers"].expanded_path(home),
        Some(PathBuf::from("/Users/tester/projects/superpowers"))
    );
    assert_eq!(cfg.plugins["episodic-memory"].expanded_path(home), None);
    assert_eq!(cfg.plugins["linear"].expanded_path(home), None);
    assert_eq!(cfg.targets["codex-second"].role, TargetRole::Secondary);

    match &cfg.plugins["episodic-memory"] {
        PluginSpec::Source {
            path,
            git,
            rev,
            subpath,
            enabled,
            exclude_targets,
        } => {
            assert_eq!(path, &None);
            assert_eq!(
                git.as_deref(),
                Some("https://github.com/obra/episodic-memory.git")
            );
            assert_eq!(rev.as_deref(), Some("main"));
            assert_eq!(subpath.as_deref(), Some("plugins/episodic"));
            assert!(*enabled);
            assert_eq!(exclude_targets, &vec!["agy".to_string()]);
        }
        other => panic!("expected Source, got {other:?}"),
    }

    match &cfg.plugins["linear"] {
        PluginSpec::Catalog {
            enabled,
            catalog,
            exclude_targets,
        } => {
            assert!(!*enabled);
            assert!(exclude_targets.is_empty());
            let expected = BTreeMap::from([
                (
                    TargetKind::Agy,
                    "linear@antigravity-plugins-partners".into(),
                ),
                (TargetKind::Claude, "linear@claude-plugins-official".into()),
                (TargetKind::Codex, "linear@openai-curated".into()),
                (TargetKind::Kimi, "linear@kimi-official".into()),
                (TargetKind::Qwen, "linear@qwen-curated".into()),
            ]);
            assert_eq!(catalog, &expected);
        }
        other => panic!("expected Catalog, got {other:?}"),
    }

    // Exclusion and global ignore enforcement
    assert!(!cfg.target_accepts_plugin("agy", "episodic-memory"));
    assert!(cfg.target_accepts_plugin("codex-second", "episodic-memory"));
    assert!(!cfg.target_accepts_plugin("codex-second", "ignored-plugin"));
    assert!(!cfg.target_accepts_plugin("agy", "ignored-plugin"));
    assert!(!cfg.target_accepts_plugin("missing-target", "episodic-memory"));
    // Disabled plugin is still accepted (managed in disabled state) on eligible primary targets
    assert!(cfg.target_accepts_plugin("agy", "linear"));
    assert!(!cfg.target_accepts_plugin("codex-second", "linear"));
    // Secondary target without allow_plugins accepts nothing
    assert!(!cfg.target_accepts_plugin("claude-locked", "superpowers"));
}

#[test]
fn test_config_doc_mutations_preserve_comments_and_round_trip() {
    use std::collections::BTreeMap;
    use tack::config::{ConfigDoc, PluginSpec, TargetKind};

    let raw = r#"# Global header
version = 1

[ignore]
# Permanently ignored
plugins = []
[ignore.targets]
# Existing target ignore comment
codex = ["existing@custom-local"]

[targets.claude]
kind = "claude"
home = "~/.claude"
role = "primary"

[targets.qwen]
kind = "qwen"
home = "~/.qwen"
role = "primary"

# Core workflow plugin
[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers" # main checkout

# SaaS integration
[plugins.linear]
kind = "catalog"
enabled = true
[plugins.linear.catalog]
claude = "linear@claude-plugins-official"
"#;

    let mut doc = ConfigDoc::from_str(raw).unwrap();

    // set_plugin_enabled toggles and reports change accurately
    assert!(doc.set_plugin_enabled("superpowers", false).unwrap());
    assert!(!doc.parsed().plugins["superpowers"].is_enabled());
    assert!(!doc.set_plugin_enabled("superpowers", false).unwrap());
    assert!(!doc.set_plugin_enabled("nonexistent", false).unwrap());

    // add_exclude_target adds once and deduplicates (including on catalog plugins with subtables)
    assert!(doc.add_exclude_target("superpowers", "qwen").unwrap());
    assert!(!doc.add_exclude_target("superpowers", "qwen").unwrap());
    assert!(!doc.add_exclude_target("nonexistent", "qwen").unwrap());
    assert!(doc.add_exclude_target("nonexistent", "bad/id").is_err());
    assert!(!doc.parsed().target_accepts_plugin("qwen", "superpowers"));
    assert!(doc.add_exclude_target("linear", "qwen").unwrap());
    assert!(!doc.parsed().target_accepts_plugin("qwen", "linear"));

    // add_target_ignore appends without duplicating and creates new target key
    doc.add_target_ignore("codex", "existing@custom-local")
        .unwrap();
    doc.add_target_ignore("codex", "second@custom-local")
        .unwrap();
    doc.add_target_ignore("claude", "local@unofficial").unwrap();
    assert_eq!(
        doc.parsed().ignore.targets["codex"],
        vec![
            "existing@custom-local".to_string(),
            "second@custom-local".to_string(),
        ]
    );
    assert_eq!(
        doc.parsed().ignore.targets["claude"],
        vec!["local@unofficial".to_string()]
    );

    // upsert_plugin migrates Catalog -> Source cleanly (removing stale [plugins.linear.catalog])
    doc.upsert_plugin(
        "linear",
        &PluginSpec::Source {
            path: Some("~/projects/issue-cli".into()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: vec![],
        },
    )
    .unwrap();
    assert!(matches!(
        &doc.parsed().plugins["linear"],
        PluginSpec::Source { path: Some(p), .. } if p == "~/projects/issue-cli"
    ));

    // upsert_plugin can also add a Catalog plugin with ref/subpath/catalog round-trip
    doc.upsert_plugin(
        "github",
        &PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(
                TargetKind::Claude,
                "github@claude-plugins-official".into(),
            )]),
            exclude_targets: vec!["qwen".into()],
        },
    )
    .unwrap();
    doc.upsert_plugin(
        "episodic",
        &PluginSpec::Source {
            path: None,
            git: Some("https://github.com/obra/episodic-memory.git".into()),
            rev: Some("v1.0.0".into()),
            subpath: Some("plugin".into()),
            enabled: true,
            exclude_targets: vec![],
        },
    )
    .unwrap();

    // remove_plugin removes existing and returns false when absent
    assert!(doc.remove_plugin("github").unwrap());
    assert!(!doc.remove_plugin("github").unwrap());
    assert!(!doc.parsed().plugins.contains_key("github"));

    let rendered = doc.to_string();
    assert!(rendered.contains("# Global header"));
    assert!(rendered.contains("# Permanently ignored"));
    assert!(rendered.contains("# Existing target ignore comment"));
    assert!(rendered.contains("# Core workflow plugin"));
    assert!(rendered.contains("# main checkout"));
    assert!(rendered.contains("# SaaS integration"));
    assert!(rendered.contains("ref = \"v1.0.0\""));
    assert!(!rendered.contains("[plugins.linear.catalog]"));
    assert!(!rendered.contains("[plugins.github]"));

    // Rendered TOML re-parses identically
    let reparsed = ConfigDoc::from_str(&rendered).unwrap();
    assert_eq!(reparsed.parsed(), doc.parsed());

    // Inline plugin tables can be updated via set_plugin_enabled and upsert_plugin
    let mut inline_doc = "version = 1\n[plugins]\nsuperpowers = { kind = \"source\", path = \"~/projects/superpowers\" }\n"
        .parse::<ConfigDoc>()
        .unwrap();
    assert!(inline_doc.set_plugin_enabled("superpowers", false).unwrap());
    inline_doc
        .upsert_plugin(
            "superpowers",
            &PluginSpec::Source {
                path: Some("~/projects/superpowers-v2".into()),
                git: None,
                rev: None,
                subpath: None,
                enabled: true,
                exclude_targets: vec![],
            },
        )
        .unwrap();
    assert!(inline_doc.parsed().plugins["superpowers"].is_enabled());
}

#[test]
fn test_config_doc_save_preserves_symlink_mode_0600_and_creates_backup() {
    use tack::config::{ConfigDoc, PluginSpec};

    let tmp = tempfile::tempdir().unwrap();
    let backups_root = tmp.path().join("backups");
    let mut backups = BackupSession::new(&backups_root, "20261209T120000Z").unwrap();

    // Saving a new config creates missing parent directory and uses mode 0600
    let fresh_path = tmp.path().join(".config/tack/tack.toml");
    let mut doc = ConfigDoc::from_str("version = 1\n").unwrap();
    doc.add_target_ignore("codex", "local@custom").unwrap();
    assert!(!doc.to_string().contains("\n[ignore]\n"));
    assert!(doc.to_string().contains("[ignore.targets]"));
    doc.save(&mut backups, &fresh_path).unwrap();
    assert_eq!(
        std::fs::metadata(&fresh_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Saving through a symlink preserves the symlink, referent mode, and creates backup
    let dotfile = tmp.path().join("dotfiles/tack.toml");
    std::fs::create_dir_all(dotfile.parent().unwrap()).unwrap();
    std::fs::write(&dotfile, "# User comment\nversion = 1\n").unwrap();
    std::fs::set_permissions(&dotfile, std::fs::Permissions::from_mode(0o600)).unwrap();

    let symlink_path = tmp.path().join("linked/tack.toml");
    std::fs::create_dir_all(symlink_path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&dotfile, &symlink_path).unwrap();

    let mut linked_doc = ConfigDoc::load(&symlink_path).unwrap();
    linked_doc
        .upsert_plugin(
            "superpowers",
            &PluginSpec::Source {
                path: Some("~/projects/superpowers".into()),
                git: None,
                rev: None,
                subpath: None,
                enabled: true,
                exclude_targets: vec![],
            },
        )
        .unwrap();
    let written = linked_doc.save(&mut backups, &symlink_path).unwrap();
    assert_eq!(written, dotfile);
    assert!(
        std::fs::symlink_metadata(&symlink_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(&dotfile).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved_text = std::fs::read_to_string(&dotfile).unwrap();
    assert!(saved_text.contains("# User comment"));
    assert!(saved_text.contains("[plugins.superpowers]"));

    let canon_dotfile = std::fs::canonicalize(&dotfile).unwrap();
    let rel: PathBuf = canon_dotfile
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(
        std::fs::read_to_string(backups_root.join("20261209T120000Z").join(rel)).unwrap(),
        "# User comment\nversion = 1\n"
    );

    // Dangling symlink whose referent parent does not exist must fail without creating parent dir
    let missing_referent = tmp.path().join("missing-parent/tack.toml");
    let bad_link = tmp.path().join("dangling-tack.toml");
    std::os::unix::fs::symlink(&missing_referent, &bad_link).unwrap();
    assert!(linked_doc.save(&mut backups, &bad_link).is_err());
    assert!(!missing_referent.parent().unwrap().exists());
}

#[test]
fn test_state_marketplace_refcount_and_target_home_rebootstrap() {
    use tack::config::TargetKind;
    use tack::state::TackState;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("tack.toml");
    let st_path = tmp.path().join("state.json");
    let mut st = TackState::load_or_new(&st_path, &cfg).unwrap();

    assert!(st.target_needs_rebootstrap("codex", TargetKind::Codex, Path::new("/a/.codex")));
    st.register_target("codex", TargetKind::Codex, Path::new("/a/.codex"));
    assert!(!st.target_needs_rebootstrap("codex", TargetKind::Codex, Path::new("/a/.codex")));
    assert!(st.target_needs_rebootstrap("codex", TargetKind::Codex, Path::new("/b/.codex-second")));
    assert!(st.target_needs_rebootstrap("codex", TargetKind::Claude, Path::new("/a/.codex")));

    // User-owned marketplace is never authorized for deletion even when consumers hit 0
    st.acquire_marketplace(
        "claude",
        "superpowers-marketplace",
        false,
        "obra/superpowers-marketplace",
        "episodic-memory",
    );
    assert!(
        !st.marketplace("claude", "superpowers-marketplace")
            .unwrap()
            .owned_by_tack
    );
    // Subsequent acquire cannot hijack user-owned marketplace into tack-owned
    st.acquire_marketplace(
        "claude",
        "superpowers-marketplace",
        true,
        "/hijack",
        "other-plugin",
    );
    let user_mp = st.marketplace("claude", "superpowers-marketplace").unwrap();
    assert!(!user_mp.owned_by_tack);
    assert_eq!(user_mp.source, "obra/superpowers-marketplace");
    assert!(!st.release_marketplace("claude", "superpowers-marketplace", "episodic-memory"));
    assert!(!st.release_marketplace("claude", "superpowers-marketplace", "other-plugin"));

    // Tack-owned marketplace deletes only after last unique consumer releases
    st.acquire_marketplace("claude", "tack-elem", true, "/stage/tack-elem", "elem-a");
    st.acquire_marketplace("claude", "tack-elem", true, "/stage/tack-elem", "elem-a");
    st.acquire_marketplace("claude", "tack-elem", true, "/stage/tack-elem", "elem-b");
    assert_eq!(
        st.marketplace("claude", "tack-elem")
            .unwrap()
            .consumers
            .len(),
        2
    );
    assert!(!st.release_marketplace("claude", "tack-elem", "unknown-consumer"));
    assert!(!st.release_marketplace("claude", "tack-elem", "elem-a"));
    assert!(st.release_marketplace("claude", "tack-elem", "elem-b"));
    assert!(!st.release_marketplace("claude", "tack-elem", "elem-b"));
    assert!(st.marketplace("claude", "tack-elem").is_none());

    // Tack-owned marketplace demotes safely if a user-owned entry acquires it
    st.acquire_marketplace("claude", "shared-mp", true, "/stage/shared-mp", "plugin-a");
    st.acquire_marketplace("claude", "shared-mp", false, "org/shared-mp", "plugin-b");
    let demoted = st.marketplace("claude", "shared-mp").unwrap();
    assert!(!demoted.owned_by_tack);
    assert_eq!(demoted.source, "org/shared-mp");
    assert!(!st.release_marketplace("claude", "shared-mp", "plugin-a"));
    assert!(!st.release_marketplace("claude", "shared-mp", "plugin-b"));
}

#[test]
fn test_state_reset_target_baseline_clears_stale_target_state_only() {
    use tack::config::TargetKind;
    use tack::state::{Disposition, NativeIds, PendingOp, PluginRecord, SyncMode, TackState};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("tack.toml");
    let st_path = tmp.path().join("state/abc.json");
    let mut st = TackState::load_or_new(&st_path, &cfg).unwrap();

    st.register_target("codex", TargetKind::Codex, Path::new("/a/.codex"));
    st.register_target("claude", TargetKind::Claude, Path::new("/a/.claude"));

    let codex_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::CodexStagedLocal,
        native_ids: NativeIds {
            plugin_id: "elem@tack-elem".into(),
            marketplace_id: Some("tack-elem".into()),
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: Some("src123".into()),
        installed_digest: Some("inst123".into()),
    };
    let claude_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::LiveLink,
        native_ids: NativeIds {
            plugin_id: "elem@prime".into(),
            marketplace_id: Some("prime".into()),
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: None,
        installed_digest: None,
    };

    st.checkpoint_record(&st_path, "codex", "elem", Some(codex_rec))
        .unwrap();
    st.checkpoint_record(&st_path, "claude", "elem", Some(claude_rec.clone()))
        .unwrap();
    st.acquire_marketplace("codex", "tack-elem", true, "/stage/codex/tack-elem", "elem");
    st.acquire_marketplace("claude", "prime", false, "obra/prime", "elem");
    st.begin_op(
        &st_path,
        PendingOp {
            target_id: "codex".into(),
            plugin_key: "other".into(),
            action: "wire".into(),
            started_at: "2026-12-10T00:00:00Z".into(),
        },
    )
    .unwrap();
    st.begin_op(
        &st_path,
        PendingOp {
            target_id: "claude".into(),
            plugin_key: "other".into(),
            action: "wire".into(),
            started_at: "2026-12-10T00:00:01Z".into(),
        },
    )
    .unwrap();

    st.reset_target_baseline("codex", TargetKind::Codex, Path::new("/b/.codex"));

    assert!(!st.target_needs_rebootstrap("codex", TargetKind::Codex, Path::new("/b/.codex")));
    assert!(st.record("codex", "elem").is_none());
    assert!(st.target_records("codex").is_none());
    assert!(st.marketplace("codex", "tack-elem").is_none());

    // Healthy sibling target remains untouched
    assert!(!st.target_needs_rebootstrap("claude", TargetKind::Claude, Path::new("/a/.claude")));
    assert_eq!(st.record("claude", "elem"), Some(&claude_rec));
    assert_eq!(st.target_records("claude").unwrap().len(), 1);
    assert!(st.marketplace("claude", "prime").is_some());
    assert_eq!(st.pending_ops().len(), 1);
    assert_eq!(st.pending_ops()[0].target_id, "claude");
}

#[test]
fn test_state_write_ahead_journal_checkpoints_and_persists_0600_through_symlinks() {
    use tack::config::TargetKind;
    use tack::state::{Disposition, NativeIds, PendingOp, PluginRecord, SyncMode, TackState};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("tack.toml");
    let st_path = tmp.path().join("nested/state/0123456789abcdef.json");
    let mut st = TackState::load_or_new(&st_path, &cfg).unwrap();
    st.register_target("claude", TargetKind::Claude, Path::new("/home/.claude"));
    st.register_target("qwen", TargetKind::Qwen, Path::new("/home/.qwen"));

    st.begin_op(
        &st_path,
        PendingOp {
            target_id: "claude".into(),
            plugin_key: "devkit".into(),
            action: "wire_source".into(),
            started_at: "2026-12-10T01:00:00Z".into(),
        },
    )
    .unwrap();
    st.begin_op(
        &st_path,
        PendingOp {
            target_id: "qwen".into(),
            plugin_key: "devkit".into(),
            action: "wire_source".into(),
            started_at: "2026-12-10T01:00:01Z".into(),
        },
    )
    .unwrap();

    // Pending ops were immediately persisted to disk with 0600 permissions
    assert_eq!(
        std::fs::metadata(&st_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mid_crash = TackState::load_or_new(&st_path, &cfg).unwrap();
    assert_eq!(mid_crash.pending_ops().len(), 2);

    let claude_rec = PluginRecord {
        disposition: Disposition::ManagedActive,
        owned_by_tack: true,
        mode: SyncMode::ClaudeStagedLocal,
        native_ids: NativeIds {
            plugin_id: "devkit@tack-devkit".into(),
            marketplace_id: Some("tack-devkit".into()),
            dir_basename: None,
            qwen_extension_id: None,
        },
        source_digest: Some("sha-src".into()),
        installed_digest: Some("sha-inst".into()),
    };
    st.checkpoint_record(&st_path, "claude", "devkit", Some(claude_rec.clone()))
        .unwrap();

    // Only the matching (claude, devkit) op was cleared; qwen op stays pending
    assert_eq!(st.pending_ops().len(), 1);
    assert_eq!(st.pending_ops()[0].target_id, "qwen");

    // Check serialized JSON schema names and reload fidelity
    let raw_json = std::fs::read_to_string(&st_path).unwrap();
    assert!(raw_json.contains("\"version\": 1"));
    assert!(raw_json.contains("\"managed_active\""));
    assert!(raw_json.contains("\"claude-staged-local\""));

    let reloaded = TackState::load_or_new(&st_path, &cfg).unwrap();
    assert_eq!(reloaded.record("claude", "devkit"), Some(&claude_rec));
    assert_eq!(reloaded.pending_ops().len(), 1);
    assert_eq!(reloaded.pending_ops()[0].target_id, "qwen");

    // Checkpoint None removes record and clears matching pending op
    st.checkpoint_record(&st_path, "qwen", "devkit", None)
        .unwrap();
    assert!(st.pending_ops().is_empty());
    st.checkpoint_record(&st_path, "claude", "devkit", None)
        .unwrap();
    assert!(st.record("claude", "devkit").is_none());
    assert!(st.target_records("claude").is_none());

    // Saving through a symlink preserves symlink and existing referent mode; dangling missing-parent fails cleanly
    let real_state = tmp.path().join("dotfiles/state.json");
    std::fs::create_dir_all(real_state.parent().unwrap()).unwrap();
    std::fs::write(&real_state, "{}").unwrap();
    std::fs::set_permissions(&real_state, std::fs::Permissions::from_mode(0o640)).unwrap();
    let link_state = tmp.path().join("linked-state.json");
    std::os::unix::fs::symlink(&real_state, &link_state).unwrap();

    let written = st.save(&link_state).unwrap();
    assert_eq!(written, real_state);
    assert!(
        std::fs::symlink_metadata(&link_state)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(&real_state).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let missing_referent = tmp.path().join("no-such-dir/state.json");
    let bad_link = tmp.path().join("dangling-state.json");
    std::os::unix::fs::symlink(&missing_referent, &bad_link).unwrap();
    assert!(st.save(&bad_link).is_err());
    assert!(!missing_referent.parent().unwrap().exists());

    // Failed begin_op / checkpoint_record writes leave in-memory state unchanged
    let mut guarded = TackState::load_or_new(&st_path, &cfg).unwrap();
    let ops_before = guarded.pending_ops().to_vec();
    assert!(
        guarded
            .begin_op(
                &bad_link,
                PendingOp {
                    target_id: "claude".into(),
                    plugin_key: "broken".into(),
                    action: "wire".into(),
                    started_at: "2026-12-10T01:02:00Z".into(),
                },
            )
            .is_err()
    );
    assert_eq!(guarded.pending_ops(), ops_before.as_slice());

    assert!(
        guarded
            .checkpoint_record(
                &bad_link,
                "claude",
                "broken",
                Some(PluginRecord {
                    disposition: Disposition::ManagedDisabled,
                    owned_by_tack: true,
                    mode: SyncMode::LiveLink,
                    native_ids: NativeIds {
                        plugin_id: "broken".into(),
                        marketplace_id: None,
                        dir_basename: Some("broken".into()),
                        qwen_extension_id: None,
                    },
                    source_digest: None,
                    installed_digest: None,
                }),
            )
            .is_err()
    );
    assert!(guarded.record("claude", "broken").is_none());

    // Dangling symlink whose referent parent exists loads fresh and writes referent with 0600
    let dangling_referent = tmp.path().join("dotfiles/fresh-state.json");
    let dangling_link = tmp.path().join("fresh-link.json");
    std::os::unix::fs::symlink(&dangling_referent, &dangling_link).unwrap();
    let mut fresh_via_link = TackState::load_or_new(&dangling_link, &cfg).unwrap();
    fresh_via_link
        .checkpoint_record(
            &dangling_link,
            "qwen",
            "devkit",
            Some(PluginRecord {
                disposition: Disposition::SuspendedUnsupported,
                owned_by_tack: true,
                mode: SyncMode::QwenLocalHybrid,
                native_ids: NativeIds {
                    plugin_id: "devkit".into(),
                    marketplace_id: None,
                    dir_basename: None,
                    qwen_extension_id: Some("ext-sha".into()),
                },
                source_digest: Some("d1".into()),
                installed_digest: None,
            }),
        )
        .unwrap();
    assert!(
        std::fs::symlink_metadata(&dangling_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(&dangling_referent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let link_json = std::fs::read_to_string(&dangling_referent).unwrap();
    assert!(link_json.contains("\"suspended_unsupported\""));
    assert!(link_json.contains("\"qwen-local-hybrid\""));
}

#[test]
fn test_state_load_rejects_corrupt_wrong_version_and_mismatched_config_path() {
    use tack::state::TackState;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_a = tmp.path().join("a/tack.toml");
    let cfg_b = tmp.path().join("b/tack.toml");

    // Corrupt JSON
    let corrupt_path = tmp.path().join("corrupt.json");
    std::fs::write(&corrupt_path, "{not valid json").unwrap();
    let err = TackState::load_or_new(&corrupt_path, &cfg_a)
        .unwrap_err()
        .to_string();
    assert!(err.contains("corrupt.json"), "unexpected error: {err}");
    assert_eq!(
        std::fs::read_to_string(&corrupt_path).unwrap(),
        "{not valid json"
    );

    // Empty 0-byte state file
    let empty_path = tmp.path().join("empty.json");
    std::fs::write(&empty_path, "").unwrap();
    let err_empty = TackState::load_or_new(&empty_path, &cfg_a)
        .unwrap_err()
        .to_string();
    assert!(
        err_empty.contains("empty.json"),
        "unexpected error: {err_empty}"
    );

    // Unsupported version
    let wrong_ver = tmp.path().join("v2.json");
    let v2_json = format!(
        r#"{{
  "version": 2,
  "config_path": {:?},
  "targets": {{}},
  "pending_ops": [],
  "marketplaces": {{}},
  "records": {{}}
}}"#,
        cfg_a.display().to_string()
    );
    std::fs::write(&wrong_ver, &v2_json).unwrap();
    let err_ver = TackState::load_or_new(&wrong_ver, &cfg_a)
        .unwrap_err()
        .to_string();
    assert!(err_ver.contains("v2.json"), "unexpected error: {err_ver}");
    assert_eq!(std::fs::read_to_string(&wrong_ver).unwrap(), v2_json);

    // Mismatched config_path (--state reuse across different configs)
    let scoped_state = tmp.path().join("scoped.json");
    let st_a = TackState::load_or_new(&scoped_state, &cfg_a).unwrap();
    st_a.save(&scoped_state).unwrap();
    let err_cfg = TackState::load_or_new(&scoped_state, &cfg_b)
        .unwrap_err()
        .to_string();
    assert!(
        err_cfg.contains("scoped.json"),
        "expected path in error: {err_cfg}"
    );
    // Original state file was not overwritten
    let reloaded_a = TackState::load_or_new(&scoped_state, &cfg_a).unwrap();
    assert_eq!(reloaded_a.config_path, cfg_a);

    // Symlink-equivalent config paths match the same state file; all enum wire strings round-trip
    let real_cfg = tmp.path().join("real-cfg/tack.toml");
    std::fs::create_dir_all(real_cfg.parent().unwrap()).unwrap();
    std::fs::write(&real_cfg, "version = 1\n").unwrap();
    let link_cfg = tmp.path().join("alias-tack.toml");
    std::os::unix::fs::symlink(&real_cfg, &link_cfg).unwrap();

    let symlink_state = tmp.path().join("symlink-cfg-state.json");
    let mut st_real = TackState::load_or_new(&symlink_state, &real_cfg).unwrap();
    for (idx, (disp, mode)) in [
        (
            tack::state::Disposition::ManagedActive,
            tack::state::SyncMode::LiveLink,
        ),
        (
            tack::state::Disposition::ManagedDisabled,
            tack::state::SyncMode::ClaudeStagedLocal,
        ),
        (
            tack::state::Disposition::SuspendedUnsupported,
            tack::state::SyncMode::CodexSkillsLink,
        ),
        (
            tack::state::Disposition::IgnoredDisabled,
            tack::state::SyncMode::CodexStagedLocal,
        ),
        (
            tack::state::Disposition::RetainedUnmanaged,
            tack::state::SyncMode::QwenLocalHybrid,
        ),
        (
            tack::state::Disposition::ManagedActive,
            tack::state::SyncMode::Catalog,
        ),
        (
            tack::state::Disposition::RetainedUnmanaged,
            tack::state::SyncMode::Unmanaged,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        st_real
            .checkpoint_record(
                &symlink_state,
                "codex",
                &format!("p{idx}"),
                Some(tack::state::PluginRecord {
                    disposition: disp,
                    owned_by_tack: false,
                    mode,
                    native_ids: tack::state::NativeIds {
                        plugin_id: format!("native-{idx}"),
                        marketplace_id: None,
                        dir_basename: None,
                        qwen_extension_id: None,
                    },
                    source_digest: None,
                    installed_digest: None,
                }),
            )
            .unwrap();
    }

    let loaded_via_link = TackState::load_or_new(&symlink_state, &link_cfg).unwrap();
    assert_eq!(loaded_via_link.target_records("codex").unwrap().len(), 7);
    let raw = std::fs::read_to_string(&symlink_state).unwrap();
    for expected in [
        "\"managed_active\"",
        "\"managed_disabled\"",
        "\"suspended_unsupported\"",
        "\"ignored_disabled\"",
        "\"retained_unmanaged\"",
        "\"live-link\"",
        "\"claude-staged-local\"",
        "\"codex-skills-link\"",
        "\"codex-staged-local\"",
        "\"qwen-local-hybrid\"",
        "\"catalog\"",
        "\"unmanaged\"",
    ] {
        assert!(raw.contains(expected), "missing {expected} in {raw}");
    }
}

#[test]
fn test_evener_paths_and_target_kind_config() {
    use std::collections::BTreeMap;
    use tack::config::{ConfigDoc, PluginSpec, TargetKind, TargetRole};

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let paths = TackPaths::resolve(&home, None, None).unwrap();
    assert_eq!(
        paths.evener_mp_dir,
        home.join(".local/share/tack/evener-marketplaces")
    );

    assert_eq!("evener".parse::<TargetKind>().unwrap(), TargetKind::Evener);
    assert_eq!(TargetKind::Evener.as_str(), "evener");
    assert_eq!(TargetKind::Evener.to_string(), "evener");
    let invalid_err = "unknown".parse::<TargetKind>().unwrap_err().to_string();
    assert!(
        invalid_err.contains("evener"),
        "expected error listing evener, got: {invalid_err}"
    );

    let raw = r#"
version = 1

[targets.evener]
kind = "evener"
home = "~/.config/evener"
role = "primary"

[plugins.linear]
kind = "catalog"
[plugins.linear.catalog]
evener = "linear@claude-plugins-official"
"#;

    let mut doc = ConfigDoc::from_str(raw).unwrap();
    let cfg = doc.parsed();
    assert_eq!(cfg.targets["evener"].kind, TargetKind::Evener);
    assert_eq!(cfg.targets["evener"].role, TargetRole::Primary);
    assert_eq!(
        cfg.targets["evener"].expanded_home(&home),
        home.join(".config/evener")
    );
    match &cfg.plugins["linear"] {
        PluginSpec::Catalog { catalog, .. } => {
            assert_eq!(
                catalog.get(&TargetKind::Evener).map(String::as_str),
                Some("linear@claude-plugins-official")
            );
        }
        other => panic!("expected Catalog, got {other:?}"),
    }

    let rendered = doc.to_string();
    let reparsed = ConfigDoc::from_str(&rendered).unwrap();
    assert_eq!(reparsed.parsed(), doc.parsed());

    doc.upsert_plugin(
        "github",
        &PluginSpec::Catalog {
            enabled: true,
            catalog: BTreeMap::from([(
                TargetKind::Evener,
                "github@claude-plugins-official".into(),
            )]),
            exclude_targets: vec![],
        },
    )
    .unwrap();
    let rendered_with_github = doc.to_string();
    let reparsed_with_github = ConfigDoc::from_str(&rendered_with_github).unwrap();
    assert_eq!(reparsed_with_github.parsed(), doc.parsed());
}
