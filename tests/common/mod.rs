#![allow(dead_code)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tack::Result;
use tack::fs_atomic::{BackupSession, CommandOutput, CommandRunner, CommandSpec};
use tack::paths::{SourceProtection, TackPaths};
use tack::state::TackState;

/// Recorded subprocess invocation captured by [`RecordingRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    pub spec: CommandSpec,
    pub neutral_cwd: PathBuf,
}

type RunnerHandler = Box<dyn Fn(&CommandSpec, &Path) -> Result<CommandOutput> + Send + Sync>;

/// Deterministic `CommandRunner` test double that records every invocation and neutral CWD.
#[derive(Default)]
pub struct RecordingRunner {
    calls: Mutex<Vec<RecordedCommand>>,
    queued: Mutex<VecDeque<Result<CommandOutput>>>,
    handler: Mutex<Option<RunnerHandler>>,
}

impl RecordingRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(&CommandSpec, &Path) -> Result<CommandOutput> + Send + Sync + 'static,
    {
        Self {
            calls: Mutex::new(Vec::new()),
            queued: Mutex::new(VecDeque::new()),
            handler: Mutex::new(Some(Box::new(handler))),
        }
    }

    pub fn push_output(&self, output: Result<CommandOutput>) {
        self.queued.lock().unwrap().push_back(output);
    }

    pub fn set_handler<F>(&self, handler: F)
    where
        F: Fn(&CommandSpec, &Path) -> Result<CommandOutput> + Send + Sync + 'static,
    {
        *self.handler.lock().unwrap() = Some(Box::new(handler));
    }

    pub fn calls(&self) -> Vec<RecordedCommand> {
        self.calls.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.calls.lock().unwrap().clear();
    }
}

impl CommandRunner for RecordingRunner {
    fn run(&self, spec: &CommandSpec, neutral_cwd: &Path) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(RecordedCommand {
            spec: spec.clone(),
            neutral_cwd: neutral_cwd.to_path_buf(),
        });

        if let Some(next) = self.queued.lock().unwrap().pop_front() {
            return next;
        }
        if let Some(handler) = self.handler.lock().unwrap().as_ref() {
            return handler(spec, neutral_cwd);
        }

        Ok(CommandOutput {
            success: true,
            status_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

/// Hermetic isolated filesystem environment with temporary `HOME`, target homes, and `TackPaths`.
pub struct TestEnv {
    pub tempdir: tempfile::TempDir,
    pub home: PathBuf,
    pub paths: TackPaths,
}

impl TestEnv {
    pub fn new() -> Self {
        let tempdir = tempfile::tempdir().expect("create tempdir");
        let home = tempdir.path().join("home");
        std::fs::create_dir_all(&home).expect("create fake home");
        let paths = TackPaths::resolve(&home, None, None).expect("resolve TackPaths");
        Self {
            tempdir,
            home,
            paths,
        }
    }

    pub fn agy_home(&self) -> PathBuf {
        self.home.join(".gemini")
    }

    pub fn claude_home(&self) -> PathBuf {
        self.home.join(".claude")
    }

    pub fn claude_work_home(&self) -> PathBuf {
        self.home.join(".claude-work")
    }

    pub fn codex_home(&self) -> PathBuf {
        self.home.join(".codex")
    }

    pub fn codex_second_home(&self) -> PathBuf {
        self.home.join(".codex-second")
    }

    pub fn evener_home(&self) -> PathBuf {
        self.home.join(".config/evener")
    }

    pub fn kimi_home(&self) -> PathBuf {
        self.home.join(".kimi-code")
    }

    pub fn qwen_home(&self) -> PathBuf {
        self.home.join(".qwen")
    }

    pub fn init_agy(&self) -> PathBuf {
        let dir = self.agy_home();
        std::fs::create_dir_all(dir.join("config")).expect("create agy config dir");
        dir
    }

    pub fn init_evener(&self) -> PathBuf {
        let dir = self.evener_home();
        std::fs::create_dir_all(dir.join("plugins")).expect("create evener plugins dir");
        dir
    }

    pub fn init_kimi(&self) -> PathBuf {
        let dir = self.kimi_home();
        std::fs::create_dir_all(dir.join("plugins")).expect("create kimi plugins dir");
        dir
    }

    pub fn backup_session(&self) -> BackupSession {
        BackupSession::new(&self.paths.backups_dir, "20261210T000000Z")
            .expect("create BackupSession")
    }

    pub fn new_state(&self) -> TackState {
        TackState::load_or_new(&self.paths.state_path, &self.paths.config_path)
            .expect("create TackState")
    }

    pub fn source_protection(&self, protected_roots: Vec<PathBuf>) -> SourceProtection {
        let harness_managed = vec![
            self.agy_home().join("config/plugins"),
            self.claude_home().join("plugins"),
            self.claude_work_home().join("plugins"),
            self.codex_home().join("plugins"),
            self.codex_second_home().join("plugins"),
            self.evener_home().join("plugins"),
            self.kimi_home().join("plugins"),
            self.qwen_home().join("extensions"),
            self.paths.claude_mp_dir.clone(),
            self.paths.codex_mp_dir.clone(),
            self.paths.evener_mp_dir.clone(),
            self.paths.qwen_sources_dir.clone(),
        ];
        SourceProtection::new(protected_roots, harness_managed).expect("create SourceProtection")
    }

    pub fn write_file(&self, path: impl AsRef<Path>, content: &str) {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(path, content).expect("write test file");
    }

    pub fn write_file_mode(&self, path: impl AsRef<Path>, content: &str, mode: u32) {
        let path = path.as_ref();
        self.write_file(path, content);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set file mode");
    }

    pub fn file_mode(&self, path: impl AsRef<Path>) -> u32 {
        std::fs::symlink_metadata(path.as_ref())
            .expect("stat file")
            .permissions()
            .mode()
            & 0o7777
    }

    pub fn read_json(&self, path: impl AsRef<Path>) -> serde_json::Value {
        let raw = std::fs::read_to_string(path.as_ref()).expect("read json file");
        serde_json::from_str(&raw).expect("parse json file")
    }

    pub fn create_agy_plugin(
        &self,
        rel_path: &str,
        manifest_rel: &str,
        manifest_json: &str,
    ) -> PathBuf {
        let root = self.home.join(rel_path);
        self.write_file(root.join(manifest_rel), manifest_json);
        std::fs::canonicalize(&root).expect("canonicalize plugin dir")
    }

    pub fn create_kimi_plugin(&self, rel_path: &str, manifest_json: &str) -> PathBuf {
        let root = self.home.join(rel_path);
        self.write_file(root.join(".kimi-plugin/plugin.json"), manifest_json);
        std::fs::canonicalize(&root).expect("canonicalize plugin dir")
    }
}
