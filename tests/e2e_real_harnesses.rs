use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const TACK_BIN: &str = env!("CARGO_BIN_EXE_tack");

const SCRUBBED_ENV_VARS: [&str; 16] = [
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "QWEN_HOME",
    "QWEN_RUNTIME_DIR",
    "KIMI_CODE_HOME",
    "EVENER_STATE_DIR",
    "EVENER_PROVIDERS_CONFIG",
    "TACK_CONFIG",
    "TACK_STATE",
    "FORCE_COLOR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_SYSTEM",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
];

#[derive(Debug, Clone)]
struct DiscoveredClis {
    agy: Option<PathBuf>,
    claude: Option<PathBuf>,
    codex: Option<PathBuf>,
    evener: Option<PathBuf>,
    evener_from_override: bool,
    kimi: Option<PathBuf>,
    qwen: Option<PathBuf>,
}

impl DiscoveredClis {
    fn detect() -> Self {
        let agy = find_in_path("agy");
        let claude = find_in_path("claude");
        let codex = find_in_path("codex");
        let (evener, evener_from_override) = resolve_evener_bin();
        let kimi = find_in_path("kimi");
        let qwen = find_in_path("qwen");

        let require_all = std::env::var("TACK_E2E_REQUIRE_ALL").ok().as_deref() == Some("1");
        if require_all {
            let mut missing = Vec::new();
            if agy.is_none() {
                missing.push("agy (PATH)");
            }
            if claude.is_none() {
                missing.push("claude (PATH)");
            }
            if codex.is_none() {
                missing.push("codex (PATH)");
            }
            if evener.is_none() {
                missing.push("evener (EVENER_BIN or PATH)");
            }
            if kimi.is_none() {
                missing.push("kimi (PATH)");
            }
            if qwen.is_none() {
                missing.push("qwen (PATH)");
            }
            assert!(
                missing.is_empty(),
                "TACK_E2E_REQUIRE_ALL=1 requires all 6 real harness CLIs; missing: {}",
                missing.join(", ")
            );
        }

        Self {
            agy,
            claude,
            codex,
            evener,
            evener_from_override,
            kimi,
            qwen,
        }
    }

    fn any_present(&self) -> bool {
        self.agy.is_some()
            || self.claude.is_some()
            || self.codex.is_some()
            || self.evener.is_some()
            || self.kimi.is_some()
            || self.qwen.is_some()
    }
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn find_in_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn resolve_evener_bin() -> (Option<PathBuf>, bool) {
    if let Ok(raw) = std::env::var("EVENER_BIN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            assert!(
                is_executable_file(&path),
                "EVENER_BIN={} is not an executable file",
                path.display()
            );
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|err| {
                panic!(
                    "failed to canonicalize EVENER_BIN={}: {err}",
                    path.display()
                )
            });
            return (Some(canonical), true);
        }
    }
    (find_in_path("evener"), false)
}

struct E2eEnv {
    _tempdir: TempDir,
    root: PathBuf,
    home: PathBuf,
    cwd: PathBuf,
    extra_bin_dir: Option<PathBuf>,
    clis: DiscoveredClis,
}

impl E2eEnv {
    fn new(clis: DiscoveredClis, include_secondary_claude: bool) -> Self {
        let tempdir = tempfile::tempdir().expect("create tempdir");
        let root = std::fs::canonicalize(tempdir.path()).expect("canonicalize tempdir");
        let home = root.join("home");
        let cwd = root.join("cwd");
        std::fs::create_dir_all(&home).expect("create temp home");
        std::fs::create_dir_all(&cwd).expect("create neutral cwd");

        let extra_bin_dir = if let Some(evener_path) = clis.evener.as_ref()
            && clis.evener_from_override
        {
            let bin_dir = root.join("bin");
            std::fs::create_dir_all(&bin_dir).expect("create bin dir");
            std::os::unix::fs::symlink(evener_path, bin_dir.join("evener"))
                .expect("symlink evener binary into isolated PATH bin");
            Some(bin_dir)
        } else {
            None
        };

        let mut env = Self {
            _tempdir: tempdir,
            root,
            home,
            cwd,
            extra_bin_dir,
            clis,
        };
        env.init_target_homes(include_secondary_claude);
        env.write_initial_tack_toml(include_secondary_claude);
        env
    }

    fn agy_home(&self) -> PathBuf {
        self.home.join(".gemini")
    }

    fn claude_home(&self) -> PathBuf {
        self.home.join(".claude")
    }

    fn claude_work_home(&self) -> PathBuf {
        self.home.join(".claude-work")
    }

    fn codex_home(&self) -> PathBuf {
        self.home.join(".codex")
    }

    fn evener_home(&self) -> PathBuf {
        self.home.join(".config/evener")
    }

    fn kimi_home(&self) -> PathBuf {
        self.home.join(".kimi-code")
    }

    fn qwen_home(&self) -> PathBuf {
        self.home.join(".qwen")
    }

    fn tack_config_path(&self) -> PathBuf {
        self.home.join(".config/tack/tack.toml")
    }

    fn tack_data_dir(&self) -> PathBuf {
        self.home.join(".local/share/tack")
    }

    fn projects_dir(&self) -> PathBuf {
        self.home.join("projects")
    }

    fn init_target_homes(&mut self, include_secondary_claude: bool) {
        if self.clis.agy.is_some() {
            std::fs::create_dir_all(self.agy_home().join("config")).expect("create agy config dir");
        }
        if self.clis.claude.is_some() {
            std::fs::create_dir_all(self.claude_home().join("plugins"))
                .expect("create claude plugins dir");
            if include_secondary_claude {
                std::fs::create_dir_all(self.claude_work_home().join("plugins"))
                    .expect("create secondary claude plugins dir");
            }
        }
        if self.clis.codex.is_some() {
            std::fs::create_dir_all(self.codex_home()).expect("create codex home");
        }
        if self.clis.evener.is_some() {
            std::fs::create_dir_all(self.evener_home().join("plugins"))
                .expect("create evener plugins dir");
        }
        if self.clis.kimi.is_some() {
            std::fs::create_dir_all(self.kimi_home().join("plugins"))
                .expect("create kimi plugins dir");
        }
        if self.clis.qwen.is_some() {
            std::fs::create_dir_all(self.qwen_home().join("extensions"))
                .expect("create qwen extensions dir");
        }
        std::fs::create_dir_all(self.projects_dir()).expect("create projects dir");
    }

    fn write_initial_tack_toml(&self, include_secondary_claude: bool) {
        let mut toml = String::from("version = 1\nlocal_search_roots = [\"~/projects\"]\n");
        if self.clis.agy.is_some() {
            toml.push_str(
                "\n[targets.agy]\nkind = \"agy\"\nhome = \"~/.gemini\"\nrole = \"primary\"\n",
            );
        }
        if self.clis.claude.is_some() {
            toml.push_str(
                "\n[targets.claude]\nkind = \"claude\"\nhome = \"~/.claude\"\nrole = \"primary\"\n",
            );
            if include_secondary_claude {
                toml.push_str(
                    "\n[targets.claude-work]\nkind = \"claude\"\nhome = \"~/.claude-work\"\nrole = \"secondary\"\nallow_plugins = [\"allowed-only\"]\n",
                );
            }
        }
        if self.clis.codex.is_some() {
            toml.push_str(
                "\n[targets.codex]\nkind = \"codex\"\nhome = \"~/.codex\"\nrole = \"primary\"\n",
            );
        }
        if self.clis.evener.is_some() {
            toml.push_str("\n[targets.evener]\nkind = \"evener\"\nhome = \"~/.config/evener\"\nrole = \"primary\"\n");
        }
        if self.clis.kimi.is_some() {
            toml.push_str(
                "\n[targets.kimi]\nkind = \"kimi\"\nhome = \"~/.kimi-code\"\nrole = \"primary\"\n",
            );
        }
        if self.clis.qwen.is_some() {
            toml.push_str(
                "\n[targets.qwen]\nkind = \"qwen\"\nhome = \"~/.qwen\"\nrole = \"primary\"\n",
            );
        }
        write_file(self.tack_config_path(), &toml);
    }

    fn build_isolated_command(&self, program: &Path, dir: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(dir);
        for var in SCRUBBED_ENV_VARS {
            cmd.env_remove(var);
        }
        cmd.env("HOME", &self.home);
        cmd.env("XDG_CONFIG_HOME", self.home.join(".config"));
        cmd.env("XDG_DATA_HOME", self.home.join(".local/share"));
        cmd.env("XDG_STATE_HOME", self.home.join(".local/state"));
        cmd.env("XDG_CACHE_HOME", self.home.join(".cache"));
        cmd.env("NO_COLOR", "1");

        if let Some(bin_dir) = &self.extra_bin_dir {
            let mut joined = OsString::from(bin_dir.as_os_str());
            if let Some(existing) = std::env::var_os("PATH") {
                joined.push(":");
                joined.push(existing);
            }
            cmd.env("PATH", joined);
        }

        cmd
    }

    fn run_tack(&self, args: &[&str]) -> Output {
        self.build_isolated_command(Path::new(TACK_BIN), &self.cwd)
            .args(args)
            .output()
            .expect("spawn tack binary")
    }

    fn run_tack_ok(&self, args: &[&str]) -> Output {
        let out = self.run_tack(args);
        assert!(
            out.status.success(),
            "`tack {}` failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn run_cli(&self, program: &Path, args: &[&str], extra_env: &[(&str, &Path)]) -> Output {
        let mut cmd = self.build_isolated_command(program, &self.cwd);
        cmd.args(args);
        for (key, val) in extra_env {
            cmd.env(key, val);
        }
        cmd.output()
            .unwrap_or_else(|err| panic!("spawn {}: {err}", program.display()))
    }

    fn run_cli_ok(&self, program: &Path, args: &[&str], extra_env: &[(&str, &Path)]) -> Output {
        let out = self.run_cli(program, args, extra_env);
        assert!(
            out.status.success(),
            "`{} {}` failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
            program.display(),
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn run_git(&self, repo_dir: &Path, args: &[&str]) {
        let out = self
            .build_isolated_command(Path::new("git"), repo_dir)
            .args([
                "-c",
                "user.name=Tack E2E",
                "-c",
                "user.email=test@example.com",
            ])
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "`git {}` in {} failed:\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            repo_dir.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn status_json(&self) -> Value {
        let out = self.run_tack_ok(&["status", "--json"]);
        serde_json::from_slice(&out.stdout).expect("parse `tack status --json` output")
    }

    fn assert_status_cell(
        &self,
        status_json: &Value,
        tack_id: &str,
        target_id: &str,
        expected: &str,
    ) {
        let rows = status_json["rows"].as_array().expect("status rows array");
        let row = rows
            .iter()
            .find(|r| r["tack_id"] == tack_id)
            .unwrap_or_else(|| panic!("missing status row for `{tack_id}`: {status_json}"));
        let cell = &row["cells"][target_id];
        assert_eq!(
            cell["status"].as_str(),
            Some(expected),
            "expected status `{expected}` for `{tack_id}` on `{target_id}`, got {cell}: {status_json}"
        );
    }

    fn assert_agy_plugin(
        &self,
        dir_basename: &str,
        agent_name: Option<&str>,
        expected_enabled: Option<bool>,
        plugin_root: Option<&Path>,
    ) {
        let Some(agy_bin) = self.clis.agy.as_deref() else {
            return;
        };

        let list_out = self.run_cli_ok(agy_bin, &["plugin", "list", "--json"], &[]);
        let listed: Value =
            serde_json::from_slice(&list_out.stdout).expect("parse `agy plugin list --json`");
        let arr = listed
            .as_array()
            .expect("`agy plugin list --json` must return JSON array");
        assert!(
            !arr.iter().any(|item| {
                item["name"].as_str() == Some(dir_basename)
                    || item["path"]
                        .as_str()
                        .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
                        == Some(dir_basename)
            }),
            "expected no snapshot copy shadowing `{dir_basename}` under agy config/plugins/: {listed}"
        );

        if let Some(root) = plugin_root {
            let root_arg = root.to_str().expect("utf-8 plugin root");
            let val_out =
                self.run_cli_ok(agy_bin, &["plugin", "validate", root_arg, "--json"], &[]);
            let val_json: Value = serde_json::from_slice(&val_out.stdout)
                .expect("parse `agy plugin validate --json`");
            let errors: Vec<&Value> = val_json["findings"]
                .as_array()
                .map(|items| items.iter().filter(|f| f["severity"] == "error").collect())
                .unwrap_or_default();
            assert!(
                errors.is_empty(),
                "`agy plugin validate` reported errors for {root_arg}: {val_json}"
            );
        }

        if let Some(agent) = agent_name {
            let agents_out = self.run_cli_ok(agy_bin, &["agents"], &[]);
            let agents_stdout = String::from_utf8_lossy(&agents_out.stdout);
            let agent_listed = agents_stdout.lines().any(|line| line.trim() == agent);
            assert_eq!(
                agent_listed,
                expected_enabled == Some(true),
                "`agy agents` output mismatch for `{agent}` (expected_enabled={expected_enabled:?}):\n{agents_stdout}"
            );
        }

        let plugins_json = read_optional_json(&self.agy_home().join("config/plugins.json"));
        let config_json = read_optional_json(&self.agy_home().join("config/config.json"));
        let wired_in_plugins_json = plugins_json
            .as_ref()
            .and_then(|v| v["entries"].as_array())
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["include_only"]
                        .as_array()
                        .is_some_and(|items| items.iter().any(|i| i.as_str() == Some(dir_basename)))
                })
            });
        let cfg_enabled = config_json
            .as_ref()
            .and_then(|v| v["plugins"].get(dir_basename))
            .and_then(|p| p["enabled"].as_bool());

        match expected_enabled {
            Some(b) => {
                assert!(
                    wired_in_plugins_json,
                    "expected `{dir_basename}` wired in agy config/plugins.json: {plugins_json:?}"
                );
                assert_eq!(
                    cfg_enabled,
                    Some(b),
                    "expected agy config/config.json enabled={b} for `{dir_basename}`: {config_json:?}"
                );
            }
            None => {
                assert!(
                    !wired_in_plugins_json,
                    "expected `{dir_basename}` unwired from agy config/plugins.json: {plugins_json:?}"
                );
                assert!(
                    cfg_enabled.is_none(),
                    "expected `{dir_basename}` removed from agy config/config.json: {config_json:?}"
                );
            }
        }
    }

    fn assert_claude_plugin(
        &self,
        claude_home: &Path,
        native_name: &str,
        expected_enabled: Option<bool>,
        expected_version: Option<&str>,
    ) {
        let Some(claude_bin) = self.clis.claude.as_deref() else {
            return;
        };

        let out = self.run_cli_ok(
            claude_bin,
            &["plugin", "list", "--json"],
            &[("CLAUDE_CONFIG_DIR", claude_home)],
        );
        let parsed: Value =
            serde_json::from_slice(&out.stdout).expect("parse `claude plugin list --json`");
        let items = parsed
            .as_array()
            .expect("`claude plugin list --json` must return an array");
        let prefix = format!("{native_name}@");
        let matches: Vec<&Value> = items
            .iter()
            .filter(|entry| {
                entry["scope"].as_str() == Some("user")
                    && entry["id"]
                        .as_str()
                        .is_some_and(|id| id.starts_with(&prefix) && !id.ends_with("@builtin"))
            })
            .collect();

        match expected_enabled {
            Some(b) => {
                assert_eq!(
                    matches.len(),
                    1,
                    "expected 1 user-scope Claude entry for `{native_name}` in {}, got: {parsed}",
                    claude_home.display()
                );
                let entry = matches[0];
                assert_eq!(
                    entry["enabled"].as_bool(),
                    Some(b),
                    "expected Claude `{native_name}` enabled={b}: {entry}"
                );
                if let Some(ver) = expected_version {
                    let reported = entry["folderVersion"]
                        .as_str()
                        .or_else(|| entry["version"].as_str());
                    assert_eq!(
                        reported,
                        Some(ver),
                        "expected Claude `{native_name}` version `{ver}`: {entry}"
                    );
                }
            }
            None => {
                assert!(
                    matches.is_empty(),
                    "expected no Claude entry for `{native_name}` in {}, got: {matches:?}",
                    claude_home.display()
                );
            }
        }
    }

    fn assert_codex_case_a_symlink(&self, native_name: &str, expected_target: Option<&Path>) {
        let Some(codex_bin) = self.clis.codex.as_deref() else {
            return;
        };

        let mp_out = self.run_cli_ok(
            codex_bin,
            &["plugin", "marketplace", "list", "--json"],
            &[("CODEX_HOME", &self.codex_home())],
        );
        let _mp_json: Value = serde_json::from_slice(&mp_out.stdout)
            .expect("parse `codex plugin marketplace list --json`");

        let link_path = self.codex_home().join("skills").join(native_name);
        match expected_target {
            Some(target) => {
                let meta = std::fs::symlink_metadata(&link_path).unwrap_or_else(|err| {
                    panic!(
                        "expected Codex Case A symlink at {}: {err}",
                        link_path.display()
                    )
                });
                assert!(
                    meta.file_type().is_symlink(),
                    "expected `{}` to be a symlink",
                    link_path.display()
                );
                let actual = std::fs::canonicalize(&link_path).expect("canonicalize codex symlink");
                let expected = std::fs::canonicalize(target).expect("canonicalize target skills");
                assert_eq!(
                    actual,
                    expected,
                    "Codex symlink target mismatch at {}",
                    link_path.display()
                );
            }
            None => {
                assert!(
                    std::fs::symlink_metadata(&link_path).is_err(),
                    "expected Codex Case A symlink `{}` to be absent",
                    link_path.display()
                );
            }
        }
    }

    fn assert_codex_staged_marketplace(
        &self,
        tack_id: &str,
        native_name: &str,
        expected_enabled: Option<bool>,
        expected_version: Option<&str>,
    ) {
        let Some(codex_bin) = self.clis.codex.as_deref() else {
            return;
        };

        let mp_name = format!("tack-{tack_id}");
        let plugin_id = format!("{native_name}@{mp_name}");

        let mp_out = self.run_cli_ok(
            codex_bin,
            &["plugin", "marketplace", "list", "--json"],
            &[("CODEX_HOME", &self.codex_home())],
        );
        let mp_json: Value = serde_json::from_slice(&mp_out.stdout)
            .expect("parse `codex plugin marketplace list --json`");
        let marketplaces = mp_json["marketplaces"]
            .as_array()
            .expect("codex marketplaces array");
        let mp_entry = marketplaces
            .iter()
            .find(|m| m["name"].as_str() == Some(mp_name.as_str()));

        let list_out = self.run_cli_ok(
            codex_bin,
            &["plugin", "list", "--json"],
            &[("CODEX_HOME", &self.codex_home())],
        );
        let list_json: Value =
            serde_json::from_slice(&list_out.stdout).expect("parse `codex plugin list --json`");
        let installed = list_json["installed"]
            .as_array()
            .expect("codex installed array");
        let plugin_entry = installed
            .iter()
            .find(|p| p["pluginId"].as_str() == Some(plugin_id.as_str()));

        match expected_enabled {
            Some(b) => {
                let mp = mp_entry.unwrap_or_else(|| {
                    panic!("expected Codex staged marketplace `{mp_name}` in: {mp_json}")
                });
                assert_eq!(
                    mp["marketplaceSource"]["sourceType"].as_str(),
                    Some("local"),
                    "expected Codex local marketplace sourceType: {mp}"
                );
                let plugin = plugin_entry.unwrap_or_else(|| {
                    panic!("expected Codex plugin `{plugin_id}` in: {list_json}")
                });
                assert_eq!(plugin["installed"].as_bool(), Some(true), "{plugin}");
                assert_eq!(plugin["enabled"].as_bool(), Some(b), "{plugin}");
                if let Some(ver) = expected_version {
                    assert_eq!(plugin["version"].as_str(), Some(ver), "{plugin}");
                }
            }
            None => {
                assert!(
                    mp_entry.is_none(),
                    "expected Codex marketplace `{mp_name}` absent, got: {mp_json}"
                );
                assert!(
                    plugin_entry.is_none(),
                    "expected Codex plugin `{plugin_id}` absent, got: {list_json}"
                );
            }
        }
    }

    fn assert_evener_plugin_and_doctor(
        &self,
        native_name: &str,
        expected_selector: Option<&str>,
        expected_enabled: Option<bool>,
        expected_version: Option<&str>,
    ) {
        let Some(evener_bin) = self.clis.evener.as_deref() else {
            return;
        };

        let list_text = self.run_cli_ok(evener_bin, &["plugin", "list"], &[]);
        let list_stdout = String::from_utf8_lossy(&list_text.stdout);
        let list_json_out = self.run_cli_ok(evener_bin, &["plugin", "list", "-json"], &[]);
        let list_json: Value = serde_json::from_slice(&list_json_out.stdout)
            .expect("parse `evener plugin list -json`");
        let entries = list_json
            .as_array()
            .expect("`evener plugin list -json` must return JSON array");
        let matched = entries
            .iter()
            .find(|e| e["plugin"].as_str() == Some(native_name));

        let doctor_out = self.run_cli_ok(evener_bin, &["plugin", "doctor"], &[]);
        let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
        assert!(
            doctor_stdout.contains("0 WARN, 0 FAIL"),
            "expected `evener plugin doctor` to report `0 WARN, 0 FAIL`, got:\n{doctor_stdout}"
        );

        let doctor_json_out = self.run_cli_ok(evener_bin, &["plugin", "doctor", "-json"], &[]);
        let doctor_json: Value = serde_json::from_slice(&doctor_json_out.stdout)
            .expect("parse `evener plugin doctor -json`");
        let checks = doctor_json
            .as_array()
            .expect("`evener plugin doctor -json` must return JSON array");
        assert!(
            checks.iter().all(|c| c["level"].as_str() == Some("OK")),
            "expected all `evener plugin doctor -json` checks OK: {doctor_json}"
        );

        match expected_enabled {
            Some(b) => {
                let entry = matched.unwrap_or_else(|| {
                    panic!(
                        "expected Evener plugin `{native_name}` in list:\n{list_stdout}\njson={list_json}"
                    )
                });
                assert_eq!(entry["enabled"].as_bool(), Some(b), "{entry}");
                assert_eq!(entry["broken"].as_bool(), Some(false), "{entry}");
                if let Some(sel) = expected_selector {
                    let expected_mp = sel.rsplit_once('@').map(|(_, mp)| mp).unwrap();
                    assert_eq!(entry["marketplace"].as_str(), Some(expected_mp), "{entry}");
                    assert!(
                        list_stdout.contains(sel),
                        "expected `{sel}` in `evener plugin list`:\n{list_stdout}"
                    );
                    if b {
                        assert!(
                            doctor_stdout.contains(&format!("OK   {sel}: loads cleanly")),
                            "expected `OK   {sel}: loads cleanly` in `evener plugin doctor`:\n{doctor_stdout}"
                        );
                    }
                    assert!(
                        doctor_stdout.contains(&format!("OK   {expected_mp}: healthy")),
                        "expected `OK   {expected_mp}: healthy` in `evener plugin doctor`:\n{doctor_stdout}"
                    );
                }
                if let Some(ver) = expected_version {
                    assert_eq!(entry["version"].as_str(), Some(ver), "{entry}");
                }
            }
            None => {
                assert!(
                    matched.is_none(),
                    "expected Evener plugin `{native_name}` absent, got: {list_json}"
                );
            }
        }
    }

    fn assert_kimi_doctor_and_installed(
        &self,
        native_name: &str,
        expected_enabled: Option<bool>,
        expected_root: Option<&Path>,
    ) {
        let Some(kimi_bin) = self.clis.kimi.as_deref() else {
            return;
        };

        let doctor_out = self.run_cli_ok(kimi_bin, &["doctor"], &[]);
        let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
        assert!(
            doctor_stdout.contains("All checked config files are valid."),
            "unexpected `kimi doctor` output:\n{doctor_stdout}"
        );

        let installed_path = self.kimi_home().join("plugins/installed.json");
        let installed = read_optional_json(&installed_path)
            .unwrap_or_else(|| serde_json::json!({ "plugins": [] }));
        let plugins = installed["plugins"]
            .as_array()
            .expect("kimi installed.json `plugins` array");
        let matched = plugins
            .iter()
            .find(|p| p["id"].as_str() == Some(native_name));

        match expected_enabled {
            Some(b) => {
                let entry = matched.unwrap_or_else(|| {
                    panic!(
                        "expected Kimi entry `{native_name}` in {}: {installed}",
                        installed_path.display()
                    )
                });
                assert_eq!(entry["enabled"].as_bool(), Some(b), "{entry}");
                assert_eq!(entry["source"].as_str(), Some("local-path"), "{entry}");
                if let Some(expected) = expected_root {
                    let raw_root = entry["root"].as_str().expect("kimi entry root");
                    let actual_canon =
                        std::fs::canonicalize(raw_root).expect("canonicalize kimi root");
                    let expected_canon =
                        std::fs::canonicalize(expected).expect("canonicalize expected root");
                    assert_eq!(actual_canon, expected_canon, "{entry}");
                }
            }
            None => {
                assert!(
                    matched.is_none(),
                    "expected Kimi entry `{native_name}` absent in {}, got: {installed}",
                    installed_path.display()
                );
            }
        }
    }

    fn assert_qwen_extension(
        &self,
        native_name: &str,
        expected_enabled: Option<bool>,
        expected_version: Option<&str>,
    ) {
        let Some(qwen_bin) = self.clis.qwen.as_deref() else {
            return;
        };

        let out = self.run_cli_ok(
            qwen_bin,
            &["extensions", "list"],
            &[("QWEN_HOME", &self.qwen_home())],
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let section = extract_qwen_extension_section(&stdout, native_name);

        match expected_enabled {
            Some(b) => {
                let sec = section.unwrap_or_else(|| {
                    panic!(
                        "expected Qwen extension `{native_name}` in `qwen extensions list`:\n{stdout}"
                    )
                });
                if let Some(ver) = expected_version {
                    assert!(
                        sec.contains(&format!("✓ {native_name} ({ver})"))
                            || sec.contains(&format!("✗ {native_name} ({ver})")),
                        "expected version `{ver}` for Qwen `{native_name}` in:\n{sec}"
                    );
                }
                assert!(
                    sec.contains(&format!("Enabled (User): {b}")),
                    "expected `Enabled (User): {b}` for Qwen `{native_name}` in:\n{sec}"
                );
            }
            None => {
                assert!(
                    section.is_none(),
                    "expected Qwen extension `{native_name}` absent in `qwen extensions list`:\n{stdout}"
                );
            }
        }
    }
}

fn extract_qwen_extension_section(stdout: &str, native_name: &str) -> Option<String> {
    let enabled_prefix = format!("✓ {native_name} ");
    let disabled_prefix = format!("✗ {native_name} ");
    let mut collecting = false;
    let mut lines = Vec::new();
    for line in stdout.lines() {
        if line.starts_with("✓ ") || line.starts_with("✗ ") {
            if collecting {
                break;
            }
            if line.starts_with(&enabled_prefix) || line.starts_with(&disabled_prefix) {
                collecting = true;
                lines.push(line);
            }
        } else if collecting {
            lines.push(line);
        }
    }
    collecting.then(|| lines.join("\n"))
}

fn read_optional_json(path: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(path).ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    Some(
        serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("invalid JSON at {}: {err}", path.display())),
    )
}

fn write_file(path: impl AsRef<Path>, content: &str) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent directory");
    }
    std::fs::write(path, content).expect("write fixture file");
}

#[derive(Clone, Copy)]
struct PluginFixtureOpts<'a> {
    name: &'a str,
    version: &'a str,
    with_marketplace: bool,
    with_hooks: bool,
    skill_name: &'a str,
    skill_description: &'a str,
    skill_body: &'a str,
    agent_name: &'a str,
}

fn write_multi_harness_plugin(root: &Path, opts: PluginFixtureOpts<'_>) {
    write_file(
        root.join(".antigravity-plugin/plugin.json"),
        &format!(
            "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\"\n}}\n",
            opts.name, opts.version
        ),
    );
    write_file(
        root.join(".claude-plugin/plugin.json"),
        &format!(
            "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\",\n  \"description\": \"End-to-end fixture plugin\"\n}}\n",
            opts.name, opts.version
        ),
    );
    if opts.with_marketplace {
        write_file(
            root.join(".claude-plugin/marketplace.json"),
            &format!(
                "{{\n  \"name\": \"{}-local\",\n  \"owner\": {{ \"name\": \"tack\" }},\n  \"plugins\": [\n    {{ \"name\": \"{}\", \"source\": \"./\" }}\n  ]\n}}\n",
                opts.name, opts.name
            ),
        );
    }
    if opts.with_hooks {
        write_file(
            root.join(".codex-plugin/plugin.json"),
            &format!(
                "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\",\n  \"hooks\": \"./hooks/hooks.json\"\n}}\n",
                opts.name, opts.version
            ),
        );
        write_file(root.join("hooks/hooks.json"), "{\n  \"hooks\": {}\n}\n");
        write_file(root.join("hooks.json"), "{\n  \"hooks\": {}\n}\n");
    } else {
        write_file(
            root.join(".codex-plugin/plugin.json"),
            &format!(
                "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\"\n}}\n",
                opts.name, opts.version
            ),
        );
    }
    write_file(
        root.join(".kimi-plugin/plugin.json"),
        &format!(
            "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\"\n}}\n",
            opts.name, opts.version
        ),
    );
    write_file(
        root.join("qwen-extension.json"),
        &format!(
            "{{\n  \"name\": \"{}\",\n  \"version\": \"{}\"\n}}\n",
            opts.name, opts.version
        ),
    );
    write_file(
        root.join(format!("skills/{}/SKILL.md", opts.skill_name)),
        &format!(
            "---\nname: {}\ndescription: {}\n---\n\n{}\n",
            opts.skill_name, opts.skill_description, opts.skill_body
        ),
    );
    write_file(
        root.join(format!("agents/{}.md", opts.agent_name)),
        &format!(
            "---\nname: {}\ndescription: End-to-end test agent\n---\n\n# {}\n",
            opts.agent_name, opts.agent_name
        ),
    );
}

fn replace_plugin_enabled_in_tack_toml(toml_path: &Path, tack_id: &str, enabled: bool) {
    let raw = std::fs::read_to_string(toml_path).expect("read tack.toml");
    let mut doc: toml_edit::DocumentMut = raw.parse().expect("parse tack.toml");
    doc["plugins"][tack_id]["enabled"] = toml_edit::value(enabled);
    std::fs::write(toml_path, doc.to_string()).expect("write tack.toml");
}

fn verify_all_active_v1_or_v2(
    env: &E2eEnv,
    name: &str,
    agent_name: &str,
    marketplace_name: &str,
    plugin_root: &Path,
    version: &str,
) {
    let selector = format!("{name}@{marketplace_name}");
    env.assert_agy_plugin(
        plugin_root
            .file_name()
            .and_then(|n| n.to_str())
            .expect("plugin root basename"),
        Some(agent_name),
        Some(true),
        Some(plugin_root),
    );
    env.assert_claude_plugin(&env.claude_home(), name, Some(true), Some(version));
    env.assert_codex_case_a_symlink(name, Some(&plugin_root.join("skills")));
    env.assert_evener_plugin_and_doctor(name, Some(&selector), Some(true), Some(version));
    env.assert_kimi_doctor_and_installed(name, Some(true), Some(plugin_root));
    env.assert_qwen_extension(name, Some(true), Some(version));
}

#[test]
#[ignore = "requires real harness CLIs; run with --ignored"]
fn e2e_real_local_live_skills_plugin_and_secondary_allowlist() {
    let clis = DiscoveredClis::detect();
    if !clis.any_present() {
        eprintln!("skipping: no real harness CLIs found on PATH / EVENER_BIN");
        return;
    }

    let env = E2eEnv::new(clis, true);
    let plugin_name = "e2e-live-skill";
    let agent_name = "e2e-live-agent";
    let plugin_root = env.projects_dir().join(plugin_name);
    write_multi_harness_plugin(
        &plugin_root,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.1.0",
            with_marketplace: true,
            with_hooks: false,
            skill_name: "hello",
            skill_description: "Say hello in real E2E tests",
            skill_body: "# Hello v1",
            agent_name,
        },
    );

    let add_out = env.run_tack_ok(&["add", "~/projects/e2e-live-skill", "--non-interactive"]);
    let add_stderr = String::from_utf8_lossy(&add_out.stderr);
    assert!(
        !add_stderr.contains("Warnings:") && !add_stderr.contains("Errors:"),
        "unexpected warnings/errors during `tack add`:\n{add_stderr}"
    );

    let status = env.status_json();
    for (tid, present) in [
        ("agy", env.clis.agy.is_some()),
        ("claude", env.clis.claude.is_some()),
        ("codex", env.clis.codex.is_some()),
        ("evener", env.clis.evener.is_some()),
        ("kimi", env.clis.kimi.is_some()),
        ("qwen", env.clis.qwen.is_some()),
    ] {
        if present {
            env.assert_status_cell(&status, plugin_name, tid, "live");
        }
    }
    if env.clis.claude.is_some() {
        env.assert_status_cell(&status, plugin_name, "claude-work", "excluded");
        env.assert_claude_plugin(&env.claude_work_home(), plugin_name, None, None);
    }

    verify_all_active_v1_or_v2(
        &env,
        plugin_name,
        agent_name,
        "e2e-live-skill-local",
        &plugin_root,
        "0.1.0",
    );

    // Edit SKILL.md in place and assert immediate live propagation without re-sync.
    let updated_skill =
        "---\nname: hello\ndescription: Say hello in real E2E tests\n---\n\nLIVE_EDIT_MARKER\n";
    write_file(plugin_root.join("skills/hello/SKILL.md"), updated_skill);

    if env.clis.codex.is_some() {
        let codex_skill = env
            .codex_home()
            .join("skills/e2e-live-skill/hello/SKILL.md");
        let content = std::fs::read_to_string(&codex_skill)
            .unwrap_or_else(|e| panic!("read {}: {e}", codex_skill.display()));
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }
    if env.clis.qwen.is_some() {
        let qwen_skill = env
            .qwen_home()
            .join("extensions/e2e-live-skill/skills/hello/SKILL.md");
        let content = std::fs::read_to_string(&qwen_skill)
            .unwrap_or_else(|e| panic!("read {}: {e}", qwen_skill.display()));
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }
    if env.clis.evener.is_some() {
        let out = env.run_cli_ok(
            env.clis.evener.as_deref().unwrap(),
            &["plugin", "list", "-json"],
            &[],
        );
        let json: Value = serde_json::from_slice(&out.stdout).expect("parse evener json");
        let install_path = json[0]["installPath"].as_str().expect("evener installPath");
        let content =
            std::fs::read_to_string(Path::new(install_path).join("skills/hello/SKILL.md"))
                .expect("read evener live SKILL.md");
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }
    if env.clis.claude.is_some() {
        let out = env.run_cli_ok(
            env.clis.claude.as_deref().unwrap(),
            &["plugin", "list", "--json"],
            &[("CLAUDE_CONFIG_DIR", &env.claude_home())],
        );
        let items: Value = serde_json::from_slice(&out.stdout).expect("parse claude json");
        let entry = items
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "e2e-live-skill@e2e-live-skill-local")
            .expect("claude live entry");
        let folder = entry["readFromFolder"]
            .as_str()
            .expect("claude readFromFolder");
        let content = std::fs::read_to_string(Path::new(folder).join("skills/hello/SKILL.md"))
            .expect("read claude live SKILL.md");
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }
    if env.clis.agy.is_some() {
        let plugins_json = read_optional_json(&env.agy_home().join("config/plugins.json"))
            .expect("agy plugins.json");
        let parent_path = plugins_json["entries"][0]["path"]
            .as_str()
            .expect("agy plugins.json parent");
        let content = std::fs::read_to_string(
            Path::new(parent_path).join("e2e-live-skill/skills/hello/SKILL.md"),
        )
        .expect("read agy live SKILL.md");
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }
    if env.clis.kimi.is_some() {
        let installed =
            read_optional_json(&env.kimi_home().join("plugins/installed.json")).expect("kimi json");
        let root_path = installed["plugins"][0]["root"].as_str().expect("kimi root");
        let content = std::fs::read_to_string(Path::new(root_path).join("skills/hello/SKILL.md"))
            .expect("read kimi live SKILL.md");
        assert!(content.contains("LIVE_EDIT_MARKER"), "{content}");
    }

    let sync_out = env.run_tack_ok(&["sync", "--non-interactive"]);
    let sync_stdout = String::from_utf8_lossy(&sync_out.stdout);
    let sync_stderr = String::from_utf8_lossy(&sync_out.stderr);
    assert!(
        sync_stdout.contains("everything up to date"),
        "expected `everything up to date`, got:\n{sync_stdout}"
    );
    assert!(
        !sync_stderr.contains("Warnings:") && !sync_stderr.contains("Errors:"),
        "expected zero warnings/errors on stderr, got:\n{sync_stderr}"
    );
}

#[test]
#[ignore = "requires real harness CLIs; run with --ignored"]
fn e2e_real_staged_hooks_plugin_without_marketplace_and_qwen_version_update() {
    let clis = DiscoveredClis::detect();
    if !clis.any_present() {
        eprintln!("skipping: no real harness CLIs found on PATH / EVENER_BIN");
        return;
    }

    let env = E2eEnv::new(clis, false);
    let plugin_name = "e2e-staged-hooks";
    let agent_name = "e2e-staged-agent";
    let plugin_root = env.projects_dir().join(plugin_name);
    write_multi_harness_plugin(
        &plugin_root,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.1.0",
            with_marketplace: false,
            with_hooks: true,
            skill_name: "hook-skill",
            skill_description: "Initial hook skill description",
            skill_body: "# Hook Skill v1",
            agent_name,
        },
    );

    env.run_tack_ok(&["add", "~/projects/e2e-staged-hooks", "--non-interactive"]);

    let sync_out = env.run_tack_ok(&["sync", "--non-interactive"]);
    let sync_stdout = String::from_utf8_lossy(&sync_out.stdout);
    let sync_stderr = String::from_utf8_lossy(&sync_out.stderr);
    assert!(
        !sync_stderr.contains("Warnings:") && !sync_stderr.contains("Errors:"),
        "expected zero Warnings/Errors on stderr, got:\n{sync_stderr}"
    );
    if env.clis.codex.is_some() {
        assert!(
            sync_stdout.contains("ℹ Notes:"),
            "expected `ℹ Notes:` in stdout:\n{sync_stdout}"
        );
        assert!(
            sync_stdout.contains("codex: approve hooks for `e2e-staged-hooks` in Codex TUI"),
            "expected Codex hook approval notice in stdout:\n{sync_stdout}"
        );
    }

    env.assert_agy_plugin(
        plugin_name,
        Some(agent_name),
        Some(true),
        Some(&plugin_root),
    );
    env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(true), Some("0.1.0"));
    env.assert_codex_staged_marketplace(plugin_name, plugin_name, Some(true), Some("0.1.0"));
    env.assert_evener_plugin_and_doctor(
        plugin_name,
        Some("e2e-staged-hooks@tack-e2e-staged-hooks"),
        Some(true),
        Some("0.1.0"),
    );
    env.assert_kimi_doctor_and_installed(plugin_name, Some(true), Some(&plugin_root));
    env.assert_qwen_extension(plugin_name, Some(true), Some("0.1.0"));

    // Bump version to 0.2.0 and modify SKILL.md description (triggers Qwen consent prompt on update + staged drift).
    write_multi_harness_plugin(
        &plugin_root,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.2.0",
            with_marketplace: false,
            with_hooks: true,
            skill_name: "hook-skill",
            skill_description: "Updated hook skill description for 0.2.0",
            skill_body: "# Hook Skill v2",
            agent_name,
        },
    );

    let stale_status = env.status_json();
    if env.clis.claude.is_some() {
        env.assert_status_cell(&stale_status, plugin_name, "claude", "cache-stale");
    }
    if env.clis.codex.is_some() {
        env.assert_status_cell(&stale_status, plugin_name, "codex", "cache-stale");
    }
    if env.clis.qwen.is_some() {
        env.assert_status_cell(&stale_status, plugin_name, "qwen", "cache-stale");
    }

    let refresh_out = env.run_tack_ok(&["sync", "--non-interactive"]);
    let refresh_stderr = String::from_utf8_lossy(&refresh_out.stderr);
    assert!(
        !refresh_stderr.contains("Warnings:") && !refresh_stderr.contains("Errors:"),
        "unexpected warnings/errors refreshing staged targets:\n{refresh_stderr}"
    );

    let converged = env.status_json();
    if env.clis.claude.is_some() {
        env.assert_status_cell(&converged, plugin_name, "claude", "staged-current");
    }
    if env.clis.codex.is_some() {
        env.assert_status_cell(&converged, plugin_name, "codex", "hook-approval-needed");
    }
    if env.clis.qwen.is_some() {
        env.assert_status_cell(&converged, plugin_name, "qwen", "live");
    }
    if env.clis.evener.is_some() {
        env.assert_status_cell(&converged, plugin_name, "evener", "live");
    }

    env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(true), Some("0.2.0"));
    env.assert_codex_staged_marketplace(plugin_name, plugin_name, Some(true), Some("0.2.0"));
    env.assert_evener_plugin_and_doctor(
        plugin_name,
        Some("e2e-staged-hooks@tack-e2e-staged-hooks"),
        Some(true),
        Some("0.2.0"),
    );
    env.assert_qwen_extension(plugin_name, Some(true), Some("0.2.0"));
    if env.clis.qwen.is_some() {
        let qwen_skill = std::fs::read_to_string(
            env.qwen_home()
                .join("extensions/e2e-staged-hooks/skills/hook-skill/SKILL.md"),
        )
        .expect("read updated qwen runtime skill");
        assert!(
            qwen_skill.contains("Updated hook skill description for 0.2.0"),
            "{qwen_skill}"
        );
    }
}

#[test]
#[ignore = "requires real harness CLIs; run with --ignored"]
fn e2e_real_outbound_adoption_from_native_claude_install() {
    let clis = DiscoveredClis::detect();
    let Some(claude_bin) = clis.claude.clone() else {
        eprintln!("skipping: `claude` binary is required for native Claude outbound adoption");
        return;
    };

    let env = E2eEnv::new(clis, false);
    let plugin_name = "e2e-adopted";
    let agent_name = "e2e-adopted-agent";
    let plugin_root = env.projects_dir().join(plugin_name);
    write_multi_harness_plugin(
        &plugin_root,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.1.0",
            with_marketplace: true,
            with_hooks: false,
            skill_name: "adopted-skill",
            skill_description: "Natively installed Claude plugin adopted by tack",
            skill_body: "# Adopted",
            agent_name,
        },
    );

    let root_str = plugin_root.to_str().expect("utf-8 plugin root");
    env.run_cli_ok(
        &claude_bin,
        &["plugin", "marketplace", "add", "--scope", "user", root_str],
        &[("CLAUDE_CONFIG_DIR", &env.claude_home())],
    );
    env.run_cli_ok(
        &claude_bin,
        &[
            "plugin",
            "install",
            "--scope",
            "user",
            "e2e-adopted@e2e-adopted-local",
        ],
        &[("CLAUDE_CONFIG_DIR", &env.claude_home())],
    );
    env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(true), Some("0.1.0"));

    env.run_tack_ok(&["sync", "--non-interactive"]);

    let toml_raw = std::fs::read_to_string(env.tack_config_path()).expect("read tack.toml");
    let doc: toml_edit::DocumentMut = toml_raw.parse().expect("parse tack.toml");
    let adopted = &doc["plugins"][plugin_name];
    assert_eq!(adopted["kind"].as_str(), Some("source"), "{toml_raw}");
    assert_eq!(
        adopted["path"].as_str(),
        Some("~/projects/e2e-adopted"),
        "{toml_raw}"
    );
    assert_eq!(adopted["enabled"].as_bool(), Some(true), "{toml_raw}");

    verify_all_active_v1_or_v2(
        &env,
        plugin_name,
        agent_name,
        "e2e-adopted-local",
        &plugin_root,
        "0.1.0",
    );

    let resync = env.run_tack_ok(&["sync", "--non-interactive"]);
    let resync_stdout = String::from_utf8_lossy(&resync.stdout);
    assert!(
        resync_stdout.contains("everything up to date"),
        "expected converged sync after adoption, got:\n{resync_stdout}"
    );
}

#[test]
#[ignore = "requires real harness CLIs; run with --ignored"]
fn e2e_real_git_remote_update_toggle_restore_and_keep_on_prune() {
    let clis = DiscoveredClis::detect();
    if !clis.any_present() {
        eprintln!("skipping: no real harness CLIs found on PATH / EVENER_BIN");
        return;
    }

    let env = E2eEnv::new(clis, false);
    let plugin_name = "e2e-git-plugin";
    let agent_name = "e2e-git-agent";
    let upstream_work = env.root.join("upstream/e2e-git-plugin");
    let remotes_dir = env.root.join("remotes");
    let bare_repo = remotes_dir.join("e2e-git-plugin.git");
    std::fs::create_dir_all(&remotes_dir).expect("create remotes dir");

    write_multi_harness_plugin(
        &upstream_work,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.1.0",
            with_marketplace: true,
            with_hooks: false,
            skill_name: "git-skill",
            skill_description: "Git remote lifecycle skill v1",
            skill_body: "# Git Skill v1",
            agent_name,
        },
    );
    env.run_git(&upstream_work, &["init", "-b", "main"]);
    env.run_git(&upstream_work, &["add", "-A"]);
    env.run_git(&upstream_work, &["commit", "-m", "v1"]);
    env.run_git(
        &env.root,
        &[
            "clone",
            "--bare",
            upstream_work.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ],
    );
    let git_url = format!("file://{}", bare_repo.display());

    // 1. `tack add <file_url> --no-prefer-local --non-interactive`
    env.run_tack_ok(&["add", &git_url, "--no-prefer-local", "--non-interactive"]);

    let status_v1 = env.status_json();
    let wt_path = extract_worktree_path(&status_v1, plugin_name, &env)
        .expect("locate managed git worktree from status");
    let agy_dir_basename = wt_path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("worktree dir basename");
    verify_all_active_v1_or_v2(
        &env,
        plugin_name,
        agent_name,
        "e2e-git-plugin-local",
        &wt_path,
        "0.1.0",
    );

    // 2. Push v2 ("0.2.0") and run `tack update --non-interactive`.
    write_multi_harness_plugin(
        &upstream_work,
        PluginFixtureOpts {
            name: plugin_name,
            version: "0.2.0",
            with_marketplace: true,
            with_hooks: false,
            skill_name: "git-skill",
            skill_description: "Git remote lifecycle skill v2",
            skill_body: "# Git Skill v2",
            agent_name,
        },
    );
    env.run_git(&upstream_work, &["add", "-A"]);
    env.run_git(&upstream_work, &["commit", "-m", "v2"]);
    env.run_git(
        &upstream_work,
        &["push", bare_repo.to_str().unwrap(), "HEAD:main"],
    );

    let update_out = env.run_tack_ok(&["update", "--non-interactive"]);
    let update_stdout = String::from_utf8_lossy(&update_out.stdout);
    assert!(
        update_stdout.contains("fast-forwarded"),
        "expected fast-forward output from `tack update`, got:\n{update_stdout}"
    );
    verify_all_active_v1_or_v2(
        &env,
        plugin_name,
        agent_name,
        "e2e-git-plugin-local",
        &wt_path,
        "0.2.0",
    );
    if env.clis.codex.is_some() {
        let skill_body = std::fs::read_to_string(
            env.codex_home()
                .join("skills/e2e-git-plugin/git-skill/SKILL.md"),
        )
        .expect("read codex v2 skill");
        assert!(skill_body.contains("# Git Skill v2"), "{skill_body}");
    }

    // 3. Disable via `tack.toml` + `tack sync --non-interactive` and verify across real CLIs.
    replace_plugin_enabled_in_tack_toml(&env.tack_config_path(), plugin_name, false);
    env.run_tack_ok(&["sync", "--non-interactive"]);

    env.assert_agy_plugin(agy_dir_basename, Some(agent_name), Some(false), None);
    env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(false), None);
    env.assert_codex_case_a_symlink(plugin_name, None);
    env.assert_evener_plugin_and_doctor(
        plugin_name,
        Some("e2e-git-plugin@e2e-git-plugin-local"),
        Some(false),
        Some("0.2.0"),
    );
    env.assert_kimi_doctor_and_installed(plugin_name, Some(false), Some(&wt_path));
    env.assert_qwen_extension(plugin_name, Some(false), Some("0.2.0"));

    let disabled_status = env.status_json();
    for (tid, present) in [
        ("agy", env.clis.agy.is_some()),
        ("claude", env.clis.claude.is_some()),
        ("codex", env.clis.codex.is_some()),
        ("evener", env.clis.evener.is_some()),
        ("kimi", env.clis.kimi.is_some()),
        ("qwen", env.clis.qwen.is_some()),
    ] {
        if present {
            env.assert_status_cell(&disabled_status, plugin_name, tid, "disabled");
        }
    }

    // 4. Re-enable via `tack.toml` + `tack sync --non-interactive`.
    replace_plugin_enabled_in_tack_toml(&env.tack_config_path(), plugin_name, true);
    env.run_tack_ok(&["sync", "--non-interactive"]);
    verify_all_active_v1_or_v2(
        &env,
        plugin_name,
        agent_name,
        "e2e-git-plugin-local",
        &wt_path,
        "0.2.0",
    );

    // 5. Native `claude plugin uninstall --scope user` + `tack sync --restore-missing --non-interactive`.
    if let Some(claude_bin) = env.clis.claude.as_deref() {
        env.run_cli_ok(
            claude_bin,
            &[
                "plugin",
                "uninstall",
                "--scope",
                "user",
                "e2e-git-plugin@e2e-git-plugin-local",
            ],
            &[("CLAUDE_CONFIG_DIR", &env.claude_home())],
        );
        env.assert_claude_plugin(&env.claude_home(), plugin_name, None, None);

        env.run_tack_ok(&["sync", "--restore-missing", "--non-interactive"]);
        env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(true), Some("0.2.0"));
    }

    // 6. `tack rm e2e-git-plugin --keep-on <target>` + non-readoption + `tack doctor --prune`.
    let keep_target = if env.clis.evener.is_some() {
        "evener"
    } else if env.clis.kimi.is_some() {
        "kimi"
    } else if env.clis.claude.is_some() {
        "claude"
    } else if env.clis.agy.is_some() {
        "agy"
    } else if env.clis.codex.is_some() {
        "codex"
    } else {
        "qwen"
    };

    env.run_tack_ok(&[
        "rm",
        plugin_name,
        "--keep-on",
        keep_target,
        "--non-interactive",
    ]);

    if keep_target == "agy" {
        env.assert_agy_plugin(
            agy_dir_basename,
            Some(agent_name),
            Some(true),
            Some(&wt_path),
        );
    } else {
        env.assert_agy_plugin(agy_dir_basename, Some(agent_name), None, None);
    }
    if keep_target == "claude" {
        env.assert_claude_plugin(&env.claude_home(), plugin_name, Some(true), Some("0.2.0"));
    } else {
        env.assert_claude_plugin(&env.claude_home(), plugin_name, None, None);
    }
    if keep_target == "codex" {
        env.assert_codex_case_a_symlink(plugin_name, Some(&wt_path.join("skills")));
    } else {
        env.assert_codex_case_a_symlink(plugin_name, None);
    }
    if keep_target == "evener" {
        env.assert_evener_plugin_and_doctor(
            plugin_name,
            Some("e2e-git-plugin@e2e-git-plugin-local"),
            Some(true),
            Some("0.2.0"),
        );
    } else {
        env.assert_evener_plugin_and_doctor(plugin_name, None, None, None);
    }
    if keep_target == "kimi" {
        env.assert_kimi_doctor_and_installed(plugin_name, Some(true), Some(&wt_path));
    } else {
        env.assert_kimi_doctor_and_installed(plugin_name, None, None);
    }
    if keep_target == "qwen" {
        env.assert_qwen_extension(plugin_name, Some(true), Some("0.2.0"));
    } else {
        env.assert_qwen_extension(plugin_name, None, None);
    }

    let post_rm_sync = env.run_tack_ok(&["sync", "--non-interactive"]);
    let post_rm_stdout = String::from_utf8_lossy(&post_rm_sync.stdout);
    assert!(
        post_rm_stdout.contains("everything up to date"),
        "retained plugin should not trigger re-adoption:\n{post_rm_stdout}"
    );
    let post_rm_toml = std::fs::read_to_string(env.tack_config_path()).expect("read tack.toml");
    let doc: toml_edit::DocumentMut = post_rm_toml.parse().expect("parse tack.toml");
    assert!(
        doc.get("plugins")
            .and_then(|p| p.get(plugin_name))
            .is_none(),
        "retained plugin must NOT be re-adopted into tack.toml:\n{post_rm_toml}"
    );

    env.run_tack_ok(&["doctor", "--prune", "--non-interactive"]);
    assert!(
        wt_path.is_dir(),
        "`tack doctor --prune` must preserve retained git worktree {}",
        wt_path.display()
    );
    if keep_target == "evener" {
        env.assert_evener_plugin_and_doctor(
            plugin_name,
            Some("e2e-git-plugin@e2e-git-plugin-local"),
            Some(true),
            Some("0.2.0"),
        );
    }
}

fn extract_worktree_path(status_json: &Value, tack_id: &str, env: &E2eEnv) -> Option<PathBuf> {
    let row = status_json["rows"]
        .as_array()?
        .iter()
        .find(|r| r["tack_id"] == tack_id)?;
    let cells = row["cells"].as_object()?;
    for cell in cells.values() {
        if cell["status"].as_str() == Some("live")
            && let Some(detail) = cell["detail"].as_str()
        {
            let path = PathBuf::from(detail);
            if path.starts_with(env.tack_data_dir().join("worktrees")) && path.is_dir() {
                return Some(path);
            }
        }
    }
    None
}
