use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use clap::{ArgGroup, Args, Parser, Subcommand};
use serde_json::Value;
use toml_edit::{DocumentMut, Item};

use crate::adapters::kimi::KimiAdapter;
use crate::adapters::{AdapterContext, ObservedOrigin, read_optional_json_object, safe_join_rel};
use crate::config::{ConfigDoc, PluginSpec, TackConfig, TargetKind};
use crate::detect::{DetectedPlugin, detect_plugin};
use crate::fs_atomic::{BackupSession, NeutralCommandRunner, TackLock};
use crate::git_store::{
    GitStore, LocalResolution, UpdateOutcome, normalize_git_remote, resolve_local_checkout,
};
use crate::paths::{
    SourceProtection, TackPaths, canonicalize_or_normalize, expand_tilde, validate_identifier,
};
use crate::reconcile::{
    AdapterRegistry, CellStatus, ConflictResolution, DEFAULT_BOOTSTRAP_TOML,
    NonInteractivePromptIo, OrphanResolution, ProgressReporter, PromptIo, ReconcileContext,
    StatusMatrix, SyncOptions, SyncReport, bootstrap_init_with_progress, build_source_protection,
    collect_status, collect_status_with_progress, reconcile_sync_with_progress,
};
use crate::state::{Disposition, NativeIds, PendingOp, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

const BACKUP_RETENTION_LIMIT: usize = 20;
const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPINNER_TICK_INTERVAL: Duration = Duration::from_millis(100);
const SPINNER_CLEAR_LINE: &[u8] = b"\r\x1b[2K";
const MAX_PROGRESS_LINE_CHARS: usize = 78;

/// Cross-harness coding-agent plugin synchronizer CLI.
#[derive(Debug, Parser)]
#[command(
    name = "tack",
    version,
    about = "Keep coding-agent plugins wired live and synchronized across agy, claude, codex, evener, kimi, and qwen"
)]
pub struct Cli {
    /// Override path to tack.toml (defaults to ~/.config/tack/tack.toml)
    #[arg(long, global = true, env = "TACK_CONFIG", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Override path to state.json (defaults to config-scoped hash under ~/.local/share/tack/state/)
    #[arg(long, global = true, env = "TACK_STATE", value_name = "PATH")]
    pub state: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show plugins x targets verification matrix
    Status(StatusArgs),
    /// Reconcile native harness installs, conflicts, and tack.toml across targets
    Sync(SyncArgs),
    /// Scan installed harnesses and generate initial tack.toml + baseline state
    Init(InitArgs),
    /// Register a source plugin or vendor-catalog mapping and sync it
    Add(Box<AddArgs>),
    /// Unwire a plugin from managed targets and remove it from tack.toml
    Rm(RmArgs),
    /// Fetch and fast-forward tack-managed git worktrees and refresh staged targets
    Update(UpdateArgs),
    /// Verify target homes, binaries, symlinks, Codex hook trust, and optionally prune stale artifacts
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Output the full StatusMatrix as pretty-printed JSON
    #[arg(long)]
    pub json: bool,

    /// Restrict output to the given plugin ID(s)
    #[arg(long = "plugin", value_name = "ID")]
    pub plugin: Vec<String>,

    /// Restrict output to the given target ID(s)
    #[arg(long = "target", value_name = "ID")]
    pub target: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Plan reconciliation without modifying files, git checkouts, or harness configs
    #[arg(long)]
    pub dry_run: bool,

    /// Fail or skip safely rather than prompting for interactive resolution
    #[arg(long)]
    pub non_interactive: bool,

    /// Automatically restore missing plugins on primary targets without prompting
    #[arg(long)]
    pub restore_missing: bool,

    /// Restrict synchronization to the given plugin ID(s)
    #[arg(long = "plugin", value_name = "ID")]
    pub plugin: Vec<String>,

    /// Restrict Phase 5 mutations to the given target ID(s)
    #[arg(long = "target", value_name = "ID")]
    pub target: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Print the proposed initial tack.toml without writing files
    #[arg(long)]
    pub dry_run: bool,

    /// Accept default bootstrap proposal without interactive confirmation
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("source_or_catalog")
        .required(true)
        .args(["source", "catalog"])
))]
pub struct AddArgs {
    /// Local path, git URL, or owner/repo shorthand to register as a source plugin
    #[arg(value_name = "SOURCE", conflicts_with = "catalog")]
    pub source: Option<String>,

    /// Register or update a vendor-catalog capability mapping with this tack_id
    #[arg(long, value_name = "TACK_ID", conflicts_with = "source")]
    pub catalog: Option<String>,

    /// Custom tack_id key in tack.toml (alias: --as)
    #[arg(
        long = "name",
        visible_alias = "as",
        value_name = "TACK_ID",
        conflicts_with = "catalog"
    )]
    pub name: Option<String>,

    /// Git branch, tag, or commit ref for git-backed source plugins
    #[arg(long = "ref", value_name = "REV", conflicts_with = "catalog")]
    pub rev: Option<String>,

    /// Subdirectory within the repository/directory containing the plugin root
    #[arg(long, value_name = "DIR", conflicts_with = "catalog")]
    pub subpath: Option<String>,

    /// Restrict post-add sync to specific target ID(s)
    #[arg(long = "target", value_name = "ID")]
    pub target: Vec<String>,

    /// Do not resolve a git URL or owner/repo to a matching local checkout
    #[arg(long, conflicts_with = "catalog")]
    pub no_prefer_local: bool,

    /// Claude catalog selector (<plugin>@<marketplace>)
    #[arg(long, value_name = "SELECTOR", requires = "catalog")]
    pub claude: Option<String>,

    /// Codex catalog selector (<plugin>@<marketplace>)
    #[arg(long, value_name = "SELECTOR", requires = "catalog")]
    pub codex: Option<String>,

    /// Antigravity catalog selector (<plugin>@<marketplace>)
    #[arg(long, value_name = "SELECTOR", requires = "catalog")]
    pub agy: Option<String>,

    /// Evener catalog selector (<plugin>@<marketplace>)
    #[arg(long, value_name = "SELECTOR", requires = "catalog")]
    pub evener: Option<String>,

    /// Kimi catalog selector or URL
    #[arg(long, value_name = "URL_OR_ID", requires = "catalog")]
    pub kimi: Option<String>,

    /// Qwen catalog selector
    #[arg(long, value_name = "SELECTOR", requires = "catalog")]
    pub qwen: Option<String>,

    /// Register the plugin with enabled = false
    #[arg(long)]
    pub disabled: bool,

    /// Update tack.toml without running sync afterwards
    #[arg(long)]
    pub no_sync: bool,

    /// Fail instead of prompting when an interactive choice is needed
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Plugin key ([plugins.<tack_id>]) to remove
    #[arg(value_name = "TACK_ID")]
    pub tack_id: String,

    /// Retain plugin on specific target(s) as retained_unmanaged (not re-adopted on sync)
    #[arg(long = "keep-on", value_name = "TARGET_ID")]
    pub keep_on: Vec<String>,

    /// Run external uninstallers in non-interactive batch mode
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Specific plugin ID(s) to update (defaults to all configured plugins)
    #[arg(value_name = "TACK_ID")]
    pub plugins: Vec<String>,

    /// Fail instead of prompting when SSH/git credentials or prompts occur
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Prune orphaned Kimi managed/ snapshots, unreferenced git worktrees, and excess backups (> 20)
    #[arg(long)]
    pub prune: bool,

    /// Run external subprocesses in non-interactive batch mode
    #[arg(long)]
    pub non_interactive: bool,
}

/// Interactive terminal [`PromptIo`] reading line input and handling EOF cleanly.
pub struct TermPromptIo<R, W> {
    reader: R,
    writer: W,
}

impl TermPromptIo<BufReader<std::io::Stdin>, std::io::Stderr> {
    /// Construct a [`TermPromptIo`] bound to stdin and stderr.
    pub fn stdio() -> Self {
        Self {
            reader: BufReader::new(std::io::stdin()),
            writer: std::io::stderr(),
        }
    }
}

impl<R: BufRead, W: Write> TermPromptIo<R, W> {
    /// Construct a [`TermPromptIo`] from custom reader/writer streams (useful for testing).
    pub fn with_io(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    fn prompt_line(&mut self, prompt: &str) -> Result<String> {
        write!(self.writer, "{prompt}")?;
        self.writer.flush()?;
        let mut line = String::new();
        let bytes = self.reader.read_line(&mut line)?;
        if bytes == 0 {
            return Err(TackError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading interactive prompt response (pass --non-interactive to skip prompts)",
            )));
        }
        Ok(line.trim().to_string())
    }
}

impl<R: BufRead, W: Write> PromptIo for TermPromptIo<R, W> {
    fn choose_ambiguous_checkout(
        &mut self,
        plugin_name: &str,
        candidates: &[PathBuf],
        remote_url: Option<&str>,
    ) -> Result<Option<PathBuf>> {
        if candidates.is_empty() {
            return Err(TackError::State {
                message: format!("no candidate checkouts provided for `{plugin_name}`"),
            });
        }
        writeln!(
            self.writer,
            "Multiple local checkouts found for `{plugin_name}`:"
        )?;
        if let Some(url) = remote_url {
            writeln!(self.writer, "  [0] Use remote git URL instead ({url})")?;
        }
        for (idx, cand) in candidates.iter().enumerate() {
            writeln!(self.writer, "  [{}] {}", idx + 1, cand.display())?;
        }
        let min_choice = usize::from(remote_url.is_none());
        loop {
            let reply = self.prompt_line(&format!(
                "Select checkout [{min_choice}-{}]: ",
                candidates.len()
            ))?;
            if let Ok(num) = reply.parse::<usize>() {
                if remote_url.is_some() && num == 0 {
                    return Ok(None);
                }
                if (1..=candidates.len()).contains(&num) {
                    return Ok(Some(candidates[num - 1].clone()));
                }
            }
            writeln!(
                self.writer,
                "Invalid selection {reply:?}; enter a number between {min_choice} and {}.",
                candidates.len()
            )?;
        }
    }

    fn confirm_catalog_equivalents(
        &mut self,
        plugin_name: &str,
        proposed: &BTreeMap<TargetKind, String>,
    ) -> Result<BTreeMap<TargetKind, String>> {
        if proposed.len() <= 1 {
            return Ok(proposed.clone());
        }
        writeln!(
            self.writer,
            "Suggested vendor catalog equivalents for `{plugin_name}`:"
        )?;
        for (kind, selector) in proposed {
            writeln!(self.writer, "  {kind}: {selector}")?;
        }
        loop {
            let reply = self.prompt_line("Accept suggested equivalents? [Y/n]: ")?;
            match reply.to_ascii_lowercase().as_str() {
                "" | "y" | "yes" => return Ok(proposed.clone()),
                "n" | "no" => return Ok(BTreeMap::new()),
                _ => writeln!(self.writer, "Please answer `y` or `n`.")?,
            }
        }
    }

    fn resolve_single_target_conflict(
        &mut self,
        plugin_name: &str,
        target_id: &str,
        was_disabled: bool,
    ) -> Result<ConflictResolution> {
        let verb = if was_disabled { "disabled" } else { "missing" };
        writeln!(
            self.writer,
            "Conflict: `{plugin_name}` is {verb} on primary target `{target_id}`."
        )?;
        writeln!(self.writer, "  [1] Restore onto `{target_id}`")?;
        writeln!(self.writer, "  [2] Disable everywhere in tack.toml")?;
        writeln!(self.writer, "  [3] Remove everywhere from tack.toml")?;
        writeln!(
            self.writer,
            "  [4] Exclude `{target_id}` in [plugins.{plugin_name}].exclude_targets"
        )?;
        writeln!(self.writer, "  [5] Skip for now")?;

        loop {
            let reply = self.prompt_line("Choose action [1-5]: ")?;
            match reply.to_ascii_lowercase().as_str() {
                "1" | "r" | "restore" => return Ok(ConflictResolution::RestoreToTarget),
                "2" | "d" | "disable" => return Ok(ConflictResolution::DisableEverywhere),
                "3" | "x" | "remove" => return Ok(ConflictResolution::RemoveEverywhere),
                "4" | "e" | "exclude" => return Ok(ConflictResolution::ExcludeTarget),
                "5" | "s" | "skip" => return Ok(ConflictResolution::Skip),
                _ => writeln!(self.writer, "Invalid choice {reply:?}; enter 1-5.")?,
            }
        }
    }

    fn resolve_manual_toml_orphan(
        &mut self,
        plugin_name: &str,
        targets: &[String],
    ) -> Result<OrphanResolution> {
        writeln!(
            self.writer,
            "`[plugins.{plugin_name}]` was removed from tack.toml while still managed on [{}].",
            targets.join(", ")
        )?;
        writeln!(self.writer, "  [1] Unwire from managed targets")?;
        writeln!(self.writer, "  [2] Keep on targets as retained_unmanaged")?;
        loop {
            let reply = self.prompt_line("Choose action [1-2]: ")?;
            match reply.to_ascii_lowercase().as_str() {
                "1" | "u" | "unwire" => return Ok(OrphanResolution::UnwireManaged),
                "2" | "k" | "retain" => return Ok(OrphanResolution::RetainUnmanaged),
                _ => writeln!(self.writer, "Invalid choice {reply:?}; enter 1 or 2.")?,
            }
        }
    }

    fn confirm_bootstrap(&mut self, proposed_toml: &str) -> Result<bool> {
        writeln!(self.writer, "Proposed initial tack.toml:\n{proposed_toml}")?;
        loop {
            let reply = self.prompt_line("Write initial tack.toml and baseline state? [Y/n]: ")?;
            match reply.to_ascii_lowercase().as_str() {
                "" | "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => writeln!(self.writer, "Please answer `y` or `n`.")?,
            }
        }
    }
}

fn no_color_absent() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|val| val.is_empty())
}

struct ProgressState {
    prefix: String,
    message: String,
    frame_idx: usize,
    paused: bool,
    stopped: bool,
    visible: bool,
    color: bool,
    last_render: Option<Instant>,
    sink: Box<dyn Write + Send>,
}

struct TermProgressInner {
    shared: Arc<(Mutex<ProgressState>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// Animated single-line TTY stderr spinner implementing [`ProgressReporter`].
///
/// Becomes a zero-overhead no-op when `stderr` is not a terminal, and clears
/// any active line cleanly on [`Self::pause`], [`Self::finish`], and [`Drop`].
pub struct TermProgress {
    inner: Option<TermProgressInner>,
}

impl TermProgress {
    /// Start an animated progress spinner on `stderr` when `stderr` is a TTY.
    pub fn stderr(prefix: &str) -> Self {
        if !std::io::stderr().is_terminal() {
            return Self { inner: None };
        }
        Self::start(
            prefix,
            Box::new(std::io::stderr()),
            no_color_absent(),
            SPINNER_TICK_INTERVAL,
        )
    }

    #[cfg(test)]
    fn for_test(
        prefix: &str,
        sink: impl Write + Send + 'static,
        color: bool,
        tick_interval: Duration,
    ) -> Self {
        Self::start(prefix, Box::new(sink), color, tick_interval)
    }

    fn start(
        prefix: &str,
        sink: Box<dyn Write + Send>,
        color: bool,
        tick_interval: Duration,
    ) -> Self {
        let interval = tick_interval.max(Duration::from_millis(1));
        let state = ProgressState {
            prefix: prefix.to_string(),
            message: String::new(),
            frame_idx: 0,
            paused: false,
            stopped: false,
            visible: false,
            color,
            last_render: None,
            sink,
        };
        let shared = Arc::new((Mutex::new(state), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("tack-progress".to_string())
            .spawn(move || {
                let (lock, cvar) = &*worker_shared;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if guard.stopped {
                        break;
                    }
                    let elapsed = guard.last_render.map(|t| t.elapsed());
                    let due = elapsed.is_some_and(|e| e >= interval);
                    if !guard.paused && due {
                        render_spinner_frame(&mut guard);
                    }
                    let wait_for = if guard.paused {
                        interval
                    } else if let Some(el) = guard.last_render.map(|t| t.elapsed()) {
                        interval.saturating_sub(el).max(Duration::from_millis(1))
                    } else {
                        guard.last_render = Some(Instant::now());
                        interval
                    };
                    let (next_guard, _) = cvar
                        .wait_timeout(guard, wait_for)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                }
            })
            .ok();

        if handle.is_none() {
            return Self { inner: None };
        }
        Self {
            inner: Some(TermProgressInner { shared, handle }),
        }
    }
}

impl ProgressReporter for TermProgress {
    fn update(&mut self, message: &str) {
        let Some(inner) = &self.inner else {
            return;
        };
        let (lock, cvar) = &*inner.shared;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stopped {
            return;
        }
        guard.message = message.to_string();
        let resume = guard.paused || !guard.visible;
        guard.paused = false;
        if resume {
            render_spinner_frame(&mut guard);
            cvar.notify_all();
        }
    }

    fn pause(&mut self) {
        let Some(inner) = &self.inner else {
            return;
        };
        let (lock, _cvar) = &*inner.shared;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stopped {
            return;
        }
        guard.paused = true;
        if guard.visible {
            clear_spinner_line(&mut guard);
        }
    }

    fn finish(&mut self) {
        let Some(inner) = self.inner.as_mut() else {
            return;
        };
        let (lock, cvar) = &*inner.shared;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.stopped {
                guard.stopped = true;
                cvar.notify_all();
            }
        }
        if let Some(handle) = inner.handle.take() {
            let _ = handle.join();
        }
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.visible {
            clear_spinner_line(&mut guard);
        }
    }
}

impl Drop for TermProgress {
    fn drop(&mut self) {
        self.finish();
    }
}

fn render_spinner_frame(state: &mut ProgressState) {
    let frame = SPINNER_FRAMES[state.frame_idx % SPINNER_FRAMES.len()];
    state.frame_idx = (state.frame_idx + 1) % SPINNER_FRAMES.len();
    let line = format_spinner_line(frame, &state.prefix, &state.message, state.color);
    let _ = state.sink.write_all(line.as_bytes());
    let _ = state.sink.flush();
    state.visible = true;
    state.last_render = Some(Instant::now());
}

fn clear_spinner_line(state: &mut ProgressState) {
    let _ = state.sink.write_all(SPINNER_CLEAR_LINE);
    let _ = state.sink.flush();
    state.visible = false;
}

fn format_spinner_line(frame: &str, prefix: &str, message: &str, color: bool) -> String {
    let styled_frame = if color {
        format!("\x1b[36m{frame}\x1b[0m")
    } else {
        frame.to_string()
    };
    let frame_cols = frame.chars().count() + 1;
    let single_line = message.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        format!("\r\x1b[2K{styled_frame} {prefix}...")
    } else if prefix.is_empty()
        || trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    {
        let max_msg_chars = MAX_PROGRESS_LINE_CHARS.saturating_sub(frame_cols);
        let display_msg = truncate_display(trimmed, max_msg_chars);
        format!("\r\x1b[2K{styled_frame} {display_msg}")
    } else {
        let overhead = frame_cols + prefix.chars().count() + 4;
        let max_msg_chars = MAX_PROGRESS_LINE_CHARS.saturating_sub(overhead);
        let display_msg = truncate_display(trimmed, max_msg_chars);
        format!("\r\x1b[2K{styled_frame} {prefix}... {display_msg}")
    }
}

fn truncate_display(s: &str, max_chars: usize) -> Cow<'_, str> {
    if s.chars().count() <= max_chars {
        Cow::Borrowed(s)
    } else if max_chars <= 3 {
        Cow::Owned(s.chars().take(max_chars).collect())
    } else {
        let keep = max_chars - 3;
        let mut out: String = s.chars().take(keep).collect();
        out.push_str("...");
        Cow::Owned(out)
    }
}

/// Execute the parsed `tack` CLI invocation and return its process [`ExitCode`].
pub fn run_cli(cli: Cli) -> Result<ExitCode> {
    let user_home = resolve_user_home()?;
    let paths = TackPaths::resolve(&user_home, cli.config.as_deref(), cli.state.as_deref())?;

    match cli.command {
        Commands::Status(args) => cmd_status(&user_home, &paths, args),
        Commands::Sync(args) => cmd_sync(&user_home, &paths, args),
        Commands::Init(args) => cmd_init(&user_home, &paths, args),
        Commands::Add(args) => cmd_add(&user_home, &paths, *args),
        Commands::Rm(args) => cmd_rm(&user_home, &paths, args),
        Commands::Update(args) => cmd_update(&user_home, &paths, args),
        Commands::Doctor(args) => cmd_doctor(&user_home, &paths, args),
    }
}

fn resolve_user_home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| TackError::Config {
        path: None,
        message: "HOME environment variable is not set".to_string(),
    })?;
    if home.is_empty() {
        return Err(TackError::Config {
            path: None,
            message: "HOME environment variable is empty".to_string(),
        });
    }
    Ok(PathBuf::from(home))
}

fn cmd_status(user_home: &Path, paths: &TackPaths, args: StatusArgs) -> Result<ExitCode> {
    let doc = ConfigDoc::load(&paths.config_path)?;
    let canon_cfg_path = canonicalize_or_normalize(&paths.config_path)?;
    let state = TackState::load_or_new(&paths.state_path, &canon_cfg_path)?;

    let runner = NeutralCommandRunner::new(true);
    let adapters = AdapterRegistry::new();
    let ctx = ReconcileContext {
        user_home,
        paths,
        runner: &runner,
        adapters: &adapters,
    };

    let matrix = if args.json {
        collect_status(&ctx, doc.parsed(), &state, &args.plugin, &args.target)?
    } else {
        let mut progress = TermProgress::stderr("Checking status");
        let matrix = collect_status_with_progress(
            &ctx,
            doc.parsed(),
            &state,
            &args.plugin,
            &args.target,
            &mut progress,
        )?;
        progress.finish();
        matrix
    };
    if args.json {
        let rendered = serde_json::to_string_pretty(&matrix).map_err(|err| TackError::State {
            message: format!("failed to serialize status JSON: {err}"),
        })?;
        println!("{rendered}");
    } else {
        print_status_matrix(&matrix, doc.parsed(), &args.target, user_home);
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_sync(user_home: &Path, paths: &TackPaths, args: SyncArgs) -> Result<ExitCode> {
    let _lock = if !args.dry_run {
        Some(TackLock::try_acquire_exclusive(&paths.lock_path)?)
    } else {
        None
    };

    let options = SyncOptions {
        dry_run: args.dry_run,
        non_interactive: args.non_interactive,
        restore_missing: args.restore_missing,
        filter_plugins: args.plugin,
        filter_targets: args.target,
    };
    let report = run_reconcile_sync(user_home, paths, &options)?;

    print_sync_report("sync", &report);
    if !args.dry_run {
        let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;
    }

    Ok(if report.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_init(user_home: &Path, paths: &TackPaths, args: InitArgs) -> Result<ExitCode> {
    let _lock = if !args.dry_run {
        Some(TackLock::try_acquire_exclusive(&paths.lock_path)?)
    } else {
        None
    };

    let runner = NeutralCommandRunner::new(args.non_interactive);
    let adapters = AdapterRegistry::new();
    let ctx = ReconcileContext {
        user_home,
        paths,
        runner: &runner,
        adapters: &adapters,
    };
    let options = SyncOptions {
        dry_run: args.dry_run,
        non_interactive: args.non_interactive,
        ..Default::default()
    };

    let mut progress = TermProgress::stderr("Initializing");
    let report = if args.non_interactive {
        bootstrap_init_with_progress(&ctx, &options, &mut NonInteractivePromptIo, &mut progress)?
    } else {
        let mut prompt = TermPromptIo::stdio();
        bootstrap_init_with_progress(&ctx, &options, &mut prompt, &mut progress)?
    };
    progress.finish();

    if args.dry_run
        && let Some(proposed) = &report.proposed_toml
    {
        print!("{proposed}");
        if !proposed.ends_with('\n') {
            println!();
        }
    }
    print_sync_report("init", &report);

    if !args.dry_run && report.config_saved {
        let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;
    }

    Ok(if report.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

enum AddSourceKind {
    Local(PathBuf),
    Git(String),
}

fn cmd_add(user_home: &Path, paths: &TackPaths, args: AddArgs) -> Result<ExitCode> {
    let _lock = TackLock::try_acquire_exclusive(&paths.lock_path)?;

    let config_existed = std::fs::symlink_metadata(&paths.config_path).is_ok();
    let mut doc = if config_existed {
        ConfigDoc::load(&paths.config_path)?
    } else {
        ConfigDoc::from_str(DEFAULT_BOOTSTRAP_TOML)?
    };

    for tid in &args.target {
        if !doc.parsed().targets.contains_key(tid) {
            return Err(TackError::Config {
                path: Some(paths.config_path.clone()),
                message: format!("unknown target `{tid}` in --target filter"),
            });
        }
    }

    let canon_cfg_path = canonicalize_or_normalize(&paths.config_path)?;
    let mut state = TackState::load_or_new(&paths.state_path, &canon_cfg_path)?;
    let guard = build_source_protection(doc.parsed(), &state, user_home, paths, &[])?;

    let (tack_id, spec) = if let Some(catalog_id) = args.catalog.clone() {
        build_catalog_add_spec(&doc, &catalog_id, &args)?
    } else {
        let raw_source = args
            .source
            .clone()
            .expect("ArgGroup requires source or catalog");
        build_source_add_spec(user_home, paths, &doc, &guard, &raw_source, &args)?
    };

    doc.upsert_plugin(&tack_id, &spec)?;

    let mut backups = new_backup_session(&paths.backups_dir)?;
    doc.save(&mut backups, &paths.config_path)?;
    if !config_existed {
        for (target_id, target_cfg) in &doc.parsed().targets {
            let canon_home = canonicalize_or_normalize(&target_cfg.expanded_home(user_home))?;
            state.register_target(target_id, target_cfg.kind, &canon_home);
        }
        state.save(&paths.state_path)?;
    }

    if args.no_sync {
        println!(
            "added `{tack_id}` to {} (sync skipped via --no-sync)",
            paths.config_path.display()
        );
        let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;
        return Ok(ExitCode::SUCCESS);
    }

    let options = SyncOptions {
        dry_run: false,
        non_interactive: args.non_interactive,
        restore_missing: false,
        filter_plugins: vec![tack_id],
        filter_targets: args.target,
    };
    let report = run_reconcile_sync(user_home, paths, &options)?;

    print_sync_report("add", &report);
    let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;

    Ok(if report.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn build_catalog_add_spec(
    doc: &ConfigDoc,
    catalog_id: &str,
    args: &AddArgs,
) -> Result<(String, PluginSpec)> {
    validate_identifier(catalog_id, "plugin id")?;

    let mut catalog_map = match doc.parsed().plugins.get(catalog_id) {
        Some(PluginSpec::Catalog { catalog, .. }) => catalog.clone(),
        _ => BTreeMap::new(),
    };
    let exclude_targets = match doc.parsed().plugins.get(catalog_id) {
        Some(PluginSpec::Catalog {
            exclude_targets, ..
        }) => exclude_targets.clone(),
        _ => Vec::new(),
    };

    let updates = [
        (TargetKind::Claude, &args.claude),
        (TargetKind::Codex, &args.codex),
        (TargetKind::Agy, &args.agy),
        (TargetKind::Evener, &args.evener),
        (TargetKind::Kimi, &args.kimi),
        (TargetKind::Qwen, &args.qwen),
    ];
    let mut any_flag = false;
    for (kind, opt) in updates {
        if let Some(selector) = opt {
            if selector.trim().is_empty() {
                return Err(TackError::Config {
                    path: None,
                    message: format!("catalog selector for `{kind}` must not be empty"),
                });
            }
            catalog_map.insert(kind, selector.trim().to_string());
            any_flag = true;
        }
    }

    if !any_flag && catalog_map.is_empty() {
        return Err(TackError::Config {
            path: None,
            message: format!(
                "specify at least one harness selector (--claude, --codex, --agy, --evener, --kimi, --qwen) for catalog plugin `{catalog_id}`"
            ),
        });
    }

    Ok((
        catalog_id.to_string(),
        PluginSpec::Catalog {
            enabled: !args.disabled,
            catalog: catalog_map,
            exclude_targets,
        },
    ))
}

fn build_source_add_spec(
    user_home: &Path,
    paths: &TackPaths,
    doc: &ConfigDoc,
    guard: &SourceProtection,
    raw_source: &str,
    args: &AddArgs,
) -> Result<(String, PluginSpec)> {
    let mut prompt = TermPromptIo::stdio();
    build_source_add_spec_with_prompt(user_home, paths, doc, guard, raw_source, args, &mut prompt)
}

fn build_source_add_spec_with_prompt(
    user_home: &Path,
    paths: &TackPaths,
    doc: &ConfigDoc,
    guard: &SourceProtection,
    raw_source: &str,
    args: &AddArgs,
    prompt: &mut dyn PromptIo,
) -> Result<(String, PluginSpec)> {
    if let Some(custom_id) = args.name.as_deref() {
        validate_identifier(custom_id, "plugin id")?;
    }
    let normalized_subpath = normalize_subpath_opt(args.subpath.as_deref())?;

    match classify_add_source(raw_source, user_home)? {
        AddSourceKind::Local(local_path) => {
            if args.rev.is_some() {
                return Err(TackError::Config {
                    path: None,
                    message: "`--ref` only applies to git sources, not local directory paths"
                        .to_string(),
                });
            }
            build_local_source_spec(
                user_home,
                guard,
                &local_path,
                normalized_subpath,
                args.name.as_deref(),
                !args.disabled,
            )
        }
        AddSourceKind::Git(git_url) => {
            if !args.no_prefer_local && args.rev.is_none() {
                let search_roots = doc.parsed().expanded_local_search_roots(user_home);
                let hint_name = args
                    .name
                    .clone()
                    .or_else(|| {
                        normalized_subpath.as_deref().and_then(|s| {
                            Path::new(s)
                                .file_name()
                                .and_then(|f| f.to_str())
                                .map(str::to_string)
                        })
                    })
                    .or_else(|| normalize_git_remote(&git_url).map(|c| c.repo))
                    .unwrap_or_default();

                match resolve_local_checkout(
                    &search_roots,
                    guard,
                    &[],
                    Some(&git_url),
                    normalized_subpath.as_deref(),
                    &hint_name,
                )? {
                    LocalResolution::Bound(bound_root) => {
                        return build_local_source_spec(
                            user_home,
                            guard,
                            &bound_root,
                            None,
                            args.name.as_deref(),
                            !args.disabled,
                        );
                    }
                    LocalResolution::Ambiguous(candidates) => {
                        let chosen = if args.non_interactive {
                            let list: Vec<String> =
                                candidates.iter().map(|p| p.display().to_string()).collect();
                            return Err(TackError::Config {
                                path: None,
                                message: format!(
                                    "ambiguous local checkout match for `{git_url}` in --non-interactive mode (pass --no-prefer-local to clone remote): {}",
                                    list.join(", ")
                                ),
                            });
                        } else {
                            prompt.choose_ambiguous_checkout(
                                &hint_name,
                                &candidates,
                                Some(&git_url),
                            )?
                        };
                        if let Some(chosen_root) = chosen {
                            return build_local_source_spec(
                                user_home,
                                guard,
                                &chosen_root,
                                None,
                                args.name.as_deref(),
                                !args.disabled,
                            );
                        }
                    }
                    LocalResolution::NotFound => {}
                }
            }

            let detected_opt = if !args.no_sync {
                let git_store = GitStore::new(
                    paths.repos_dir.clone(),
                    paths.worktrees_dir.clone(),
                    args.non_interactive,
                );
                let wt = git_store.ensure_worktree(&git_url, args.rev.as_deref())?;
                let plugin_root = resolve_subpath_dir(&wt, normalized_subpath.as_deref())?;
                Some(detect_plugin(&plugin_root)?)
            } else {
                None
            };

            let tack_id = if let Some(custom_id) = args.name.as_deref() {
                custom_id.to_string()
            } else if let Some(det) = detected_opt.as_ref() {
                derive_tack_id_from_detected(det)?
            } else if let Some(sub) = normalized_subpath.as_deref()
                && let Some(leaf) = Path::new(sub).file_name().and_then(|f| f.to_str())
            {
                sanitize_tack_id(leaf)?
            } else {
                derive_tack_id_from_git_url(&git_url)?
            };

            Ok((
                tack_id,
                PluginSpec::Source {
                    path: None,
                    git: Some(git_url),
                    rev: args.rev.clone(),
                    subpath: normalized_subpath,
                    enabled: !args.disabled,
                    exclude_targets: Vec::new(),
                },
            ))
        }
    }
}

fn build_local_source_spec(
    user_home: &Path,
    guard: &SourceProtection,
    raw_base: &Path,
    subpath: Option<String>,
    custom_name: Option<&str>,
    enabled: bool,
) -> Result<(String, PluginSpec)> {
    if guard.is_inside_harness_managed(raw_base)? {
        return Err(TackError::SourceProtection {
            candidate: raw_base.to_path_buf(),
            protected: raw_base.to_path_buf(),
        });
    }
    let canon_base = std::fs::canonicalize(raw_base).map_err(|source| TackError::IoAt {
        path: raw_base.to_path_buf(),
        source,
    })?;
    if !canon_base.is_dir() {
        return Err(TackError::InvalidPath {
            path: canon_base,
            reason: "plugin source path must be a directory".to_string(),
        });
    }
    if guard.is_inside_harness_managed(&canon_base)? {
        return Err(TackError::SourceProtection {
            candidate: canon_base.clone(),
            protected: canon_base,
        });
    }

    let plugin_root = resolve_subpath_dir(&canon_base, subpath.as_deref())?;
    if guard.is_inside_harness_managed(&plugin_root)? {
        return Err(TackError::SourceProtection {
            candidate: plugin_root.clone(),
            protected: plugin_root,
        });
    }

    let detected = detect_plugin(&plugin_root)?;
    let tack_id = if let Some(name) = custom_name {
        validate_identifier(name, "plugin id")?;
        name.to_string()
    } else {
        derive_tack_id_from_detected(&detected)?
    };
    let path_str = format_path_for_config(&canon_base, user_home);

    Ok((
        tack_id,
        PluginSpec::Source {
            path: Some(path_str),
            git: None,
            rev: None,
            subpath,
            enabled,
            exclude_targets: Vec::new(),
        },
    ))
}

fn classify_add_source(raw: &str, user_home: &Path) -> Result<AddSourceKind> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(TackError::InvalidPath {
            path: PathBuf::from(raw),
            reason: "source must not be empty or contain NUL bytes".to_string(),
        });
    }

    if trimmed.starts_with("file://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("ssh://")
        || trimmed.starts_with("git://")
        || trimmed.starts_with("git+ssh://")
        || trimmed.starts_with("ssh+git://")
        || trimmed.starts_with("git@")
    {
        return Ok(AddSourceKind::Git(trimmed.to_string()));
    }

    if trimmed == "~" || trimmed.starts_with("~/") {
        return Ok(AddSourceKind::Local(expand_tilde(trimmed, user_home)));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed == "."
        || trimmed == ".."
    {
        let p = PathBuf::from(trimmed);
        let abs = if p.is_absolute() {
            p
        } else {
            std::env::current_dir()?.join(p)
        };
        return Ok(AddSourceKind::Local(abs));
    }

    if !trimmed.contains("://")
        && let Some((left, _)) = trimmed.split_once(':')
        && !left.contains('/')
        && !left.contains('\\')
        && (left.contains('@') || left.contains('.'))
    {
        return Ok(AddSourceKind::Git(trimmed.to_string()));
    }

    let local_candidate = std::env::current_dir()?.join(trimmed);
    if local_candidate.exists() {
        return Ok(AddSourceKind::Local(local_candidate));
    }

    if let Some(coords) = normalize_git_remote(trimmed) {
        return Ok(AddSourceKind::Git(format!(
            "https://{}/{}/{}.git",
            coords.host, coords.owner, coords.repo
        )));
    }

    Ok(AddSourceKind::Local(local_candidate))
}

fn normalize_subpath_opt(raw: Option<&str>) -> Result<Option<String>> {
    let Some(sub) = raw else {
        return Ok(None);
    };
    if sub.trim().is_empty() || sub.contains('\0') || sub.contains('\\') {
        return Err(TackError::InvalidPath {
            path: PathBuf::from(sub),
            reason: "subpath must be a non-empty relative directory without backslashes"
                .to_string(),
        });
    }
    let mut normalized = PathBuf::new();
    for comp in Path::new(sub).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TackError::InvalidPath {
                    path: PathBuf::from(sub),
                    reason: "subpath must be relative and must not contain `..`".to_string(),
                });
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(normalized.to_str().map(str::to_string))
    }
}

fn resolve_subpath_dir(base: &Path, subpath: Option<&str>) -> Result<PathBuf> {
    let joined = match subpath {
        Some(sub) => safe_join_rel(base, sub).ok_or_else(|| TackError::InvalidPath {
            path: PathBuf::from(sub),
            reason: "invalid relative subpath".to_string(),
        })?,
        None => base.to_path_buf(),
    };
    let canon_base = std::fs::canonicalize(base).map_err(|source| TackError::IoAt {
        path: base.to_path_buf(),
        source,
    })?;
    let canon_joined = std::fs::canonicalize(&joined).map_err(|source| TackError::IoAt {
        path: joined,
        source,
    })?;
    if !canon_joined.starts_with(&canon_base) {
        return Err(TackError::InvalidPath {
            path: canon_joined,
            reason: "subpath escapes repository root".to_string(),
        });
    }
    if !canon_joined.is_dir() {
        return Err(TackError::InvalidPath {
            path: canon_joined,
            reason: "plugin root must be a directory".to_string(),
        });
    }
    Ok(canon_joined)
}

fn derive_tack_id_from_detected(det: &DetectedPlugin) -> Result<String> {
    let raw = det
        .claude
        .as_ref()
        .map(|c| c.native_name.as_str())
        .or_else(|| det.codex.as_ref().map(|c| c.native_name.as_str()))
        .or_else(|| det.kimi.as_ref().map(|k| k.native_name.as_str()))
        .or_else(|| det.qwen.as_ref().map(|q| q.native_name.as_str()))
        .or_else(|| det.agy.as_ref().map(|a| a.manifest_name.as_str()))
        .or_else(|| det.plugin_root.file_name().and_then(|s| s.to_str()))
        .unwrap_or("plugin");
    sanitize_tack_id(raw)
}

fn derive_tack_id_from_git_url(url: &str) -> Result<String> {
    if let Some(coords) = normalize_git_remote(url) {
        return sanitize_tack_id(&coords.repo);
    }
    let trimmed = url.trim().trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("plugin");
    let stripped = last.strip_suffix(".git").unwrap_or(last);
    sanitize_tack_id(stripped)
}

fn sanitize_tack_id(raw: &str) -> Result<String> {
    if validate_identifier(raw, "plugin id").is_ok() {
        return Ok(raw.to_string());
    }
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches(['-', '.']);
    let candidate = if trimmed.is_empty() {
        "plugin"
    } else {
        trimmed
    };
    validate_identifier(candidate, "plugin id")?;
    Ok(candidate.to_string())
}

fn cmd_rm(user_home: &Path, paths: &TackPaths, args: RmArgs) -> Result<ExitCode> {
    let _lock = TackLock::try_acquire_exclusive(&paths.lock_path)?;
    validate_identifier(&args.tack_id, "plugin id")?;

    let mut doc = ConfigDoc::load(&paths.config_path)?;
    let canon_cfg_path = canonicalize_or_normalize(&paths.config_path)?;
    let mut state = TackState::load_or_new(&paths.state_path, &canon_cfg_path)?;

    for keep_tid in &args.keep_on {
        validate_identifier(keep_tid, "target id")?;
        if !doc.parsed().targets.contains_key(keep_tid) && !state.targets.contains_key(keep_tid) {
            return Err(TackError::Config {
                path: Some(paths.config_path.clone()),
                message: format!("unknown target `{keep_tid}` in --keep-on"),
            });
        }
    }

    let in_config = doc.parsed().plugins.contains_key(&args.tack_id);
    let in_state = state
        .records
        .values()
        .any(|recs| recs.contains_key(&args.tack_id));
    if !in_config && !in_state {
        return Err(TackError::Config {
            path: Some(paths.config_path.clone()),
            message: format!("unknown plugin `{}`", args.tack_id),
        });
    }

    let guard = build_source_protection(doc.parsed(), &state, user_home, paths, &[])?;
    let keep_set: BTreeSet<String> = args.keep_on.iter().cloned().collect();

    // Collect all owned_by_tack targets to unwire (excluding --keep-on).
    let mut to_unwire: Vec<(String, PluginRecord)> = Vec::new();
    for (target_id, recs) in &state.records {
        if keep_set.contains(target_id) {
            continue;
        }
        if let Some(rec) = recs.get(&args.tack_id)
            && rec.owned_by_tack
            && rec.disposition != Disposition::RetainedUnmanaged
        {
            to_unwire.push((target_id.clone(), rec.clone()));
        }
    }

    let runner = NeutralCommandRunner::new(args.non_interactive);
    let adapters = AdapterRegistry::new();
    let mut backups: Option<BackupSession> = None;
    let mut errors = Vec::new();

    for (target_id, rec) in to_unwire {
        let (kind, home) = if let Some(tcfg) = doc.parsed().targets.get(&target_id) {
            (tcfg.kind, tcfg.expanded_home(user_home))
        } else if let Some(baseline) = state.targets.get(&target_id) {
            (baseline.kind, baseline.canonical_home.clone())
        } else {
            errors.push(format!(
                "target `{target_id}` missing from both tack.toml and state baseline"
            ));
            continue;
        };

        let adapter = adapters.get(kind)?;
        if rec.disposition == Disposition::SuspendedUnsupported || !adapter.is_initialized(&home) {
            state.checkpoint_record(&paths.state_path, &target_id, &args.tack_id, None)?;
            continue;
        }

        state.begin_op(
            &paths.state_path,
            PendingOp {
                target_id: target_id.clone(),
                plugin_key: args.tack_id.clone(),
                action: "unwire_rm".to_string(),
                started_at: now_iso(),
            },
        )?;

        let backup_session = ensure_backups(&mut backups, &paths.backups_dir)?;
        let mut adapter_ctx = AdapterContext {
            paths,
            guard: &guard,
            backups: backup_session,
            runner: &runner,
            state: &mut state,
            non_interactive: args.non_interactive,
        };

        let unwire_res = adapter.unwire(&mut adapter_ctx, &target_id, &home, &args.tack_id, &rec);
        for notice in state.take_notices() {
            println!("note: {notice}");
        }
        for warn in state.take_warnings() {
            eprintln!("warning: {warn}");
        }
        match unwire_res {
            Ok(()) => {
                state.checkpoint_record(&paths.state_path, &target_id, &args.tack_id, None)?;
                println!("unwired `{}` from `{target_id}`", args.tack_id);
            }
            Err(err) => {
                errors.push(format!("target `{target_id}`: {err}"));
            }
        }
    }

    if !errors.is_empty() {
        let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;
        for err in &errors {
            eprintln!("tack: rm error: {err}");
        }
        return Ok(ExitCode::FAILURE);
    }

    // Only mark --keep-on targets RetainedUnmanaged and remove from tack.toml after all unwires succeed.
    for keep_tid in &keep_set {
        let existing_rec = state.record(keep_tid, &args.tack_id).cloned();
        let native_ids = if let Some(prev) = existing_rec.as_ref() {
            if let Some(mp_name) = prev.native_ids.marketplace_id.as_deref()
                && let Some(mp_rec) = state
                    .marketplaces
                    .get_mut(keep_tid)
                    .and_then(|mps| mps.get_mut(mp_name))
            {
                mp_rec.owned_by_tack = false;
            }
            prev.native_ids.clone()
        } else {
            infer_native_ids_for_keep(user_home, paths, doc.parsed(), keep_tid, &args.tack_id)
        };

        let retained = PluginRecord {
            disposition: Disposition::RetainedUnmanaged,
            owned_by_tack: false,
            mode: SyncMode::Unmanaged,
            native_ids,
            source_digest: None,
            installed_digest: None,
        };
        state.checkpoint_record(&paths.state_path, keep_tid, &args.tack_id, Some(retained))?;
        println!(
            "retained `{}` on `{keep_tid}` as retained_unmanaged",
            args.tack_id
        );
    }

    if doc.remove_plugin(&args.tack_id)? {
        let backup_session = ensure_backups(&mut backups, &paths.backups_dir)?;
        doc.save(backup_session, &paths.config_path)?;
        println!(
            "removed `[plugins.{}]` from {}",
            args.tack_id,
            paths.config_path.display()
        );
    }

    let git_store = GitStore::new(
        paths.repos_dir.clone(),
        paths.worktrees_dir.clone(),
        args.non_interactive,
    );
    let post_guard = build_source_protection(doc.parsed(), &state, user_home, paths, &[])?;
    let (active_worktrees, inspect_errors) = collect_active_worktrees(
        doc.parsed(),
        &git_store,
        paths,
        user_home,
        &adapters,
        &state,
    );
    if inspect_errors.is_empty() {
        verify_prune_candidates_against_guard(
            &paths.worktrees_dir,
            &active_worktrees,
            &post_guard,
        )?;
        let pruned_wts = git_store.prune_unreferenced(&active_worktrees)?;
        for wt in pruned_wts {
            println!("pruned unreferenced worktree {}", wt.display());
        }
    } else {
        for err in inspect_errors {
            eprintln!("tack: warning: skipping worktree prune after inspection error: {err}");
        }
    }

    let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;
    Ok(ExitCode::SUCCESS)
}

fn infer_native_ids_for_keep(
    user_home: &Path,
    paths: &TackPaths,
    config: &TackConfig,
    target_id: &str,
    tack_id: &str,
) -> NativeIds {
    let Some(target) = config.targets.get(target_id) else {
        return NativeIds {
            plugin_id: tack_id.to_string(),
            marketplace_id: None,
            dir_basename: None,
            qwen_extension_id: None,
        };
    };
    if let Some(spec) = config.plugins.get(tack_id) {
        match spec {
            PluginSpec::Source {
                path: Some(_),
                subpath,
                ..
            } => {
                if let Some(base) = spec.expanded_path(user_home)
                    && let Ok(root) = resolve_subpath_dir(&base, subpath.as_deref())
                    && let Ok(det) = detect_plugin(&root)
                {
                    return native_ids_from_detected(&det, target.kind, tack_id);
                }
            }
            PluginSpec::Source {
                git: Some(url),
                rev,
                subpath,
                ..
            } => {
                let git_store =
                    GitStore::new(paths.repos_dir.clone(), paths.worktrees_dir.clone(), true);
                if let Ok(Some(wt)) = git_store.existing_worktree_path(url, rev.as_deref())
                    && let Ok(root) = resolve_subpath_dir(&wt, subpath.as_deref())
                    && let Ok(det) = detect_plugin(&root)
                {
                    return native_ids_from_detected(&det, target.kind, tack_id);
                }
            }
            PluginSpec::Catalog { catalog, .. } => {
                if let Some(sel) = catalog.get(&target.kind) {
                    return NativeIds {
                        plugin_id: sel.clone(),
                        marketplace_id: sel.rsplit_once('@').map(|(_, mp)| mp.to_string()),
                        dir_basename: None,
                        qwen_extension_id: None,
                    };
                }
            }
            _ => {}
        }
    }
    NativeIds {
        plugin_id: tack_id.to_string(),
        marketplace_id: None,
        dir_basename: None,
        qwen_extension_id: None,
    }
}

fn native_ids_from_detected(det: &DetectedPlugin, kind: TargetKind, tack_id: &str) -> NativeIds {
    let plugin_id = det.native_id(kind).unwrap_or(tack_id).to_string();
    let dir_basename = if kind == TargetKind::Agy {
        det.agy.as_ref().map(|a| a.dir_basename.clone())
    } else {
        None
    };
    NativeIds {
        plugin_id,
        marketplace_id: None,
        dir_basename,
        qwen_extension_id: None,
    }
}

fn cmd_update(user_home: &Path, paths: &TackPaths, args: UpdateArgs) -> Result<ExitCode> {
    let _lock = TackLock::try_acquire_exclusive(&paths.lock_path)?;

    let doc = ConfigDoc::load(&paths.config_path)?;
    for id in &args.plugins {
        validate_identifier(id, "plugin id")?;
        if !doc.parsed().plugins.contains_key(id) {
            return Err(TackError::Config {
                path: Some(paths.config_path.clone()),
                message: format!("unknown plugin `{id}`"),
            });
        }
    }

    let target_plugins: Vec<String> = if args.plugins.is_empty() {
        doc.parsed().plugins.keys().cloned().collect()
    } else {
        let mut seen = BTreeSet::new();
        args.plugins
            .iter()
            .filter(|id| seen.insert((*id).clone()))
            .cloned()
            .collect()
    };

    let git_store = GitStore::new(
        paths.repos_dir.clone(),
        paths.worktrees_dir.clone(),
        args.non_interactive,
    );

    let mut sync_plugins = Vec::new();
    let mut update_errors = Vec::new();

    for tack_id in target_plugins {
        match &doc.parsed().plugins[&tack_id] {
            PluginSpec::Source {
                git: Some(url),
                rev,
                ..
            } => match git_store.update_worktree(url, rev.as_deref()) {
                Ok(UpdateOutcome::FastForwarded { old, new }) => {
                    println!(
                        "updated `{tack_id}`: fast-forwarded {} -> {}",
                        short_sha(&old),
                        short_sha(&new)
                    );
                    sync_plugins.push(tack_id);
                }
                Ok(UpdateOutcome::UpToDate(sha)) => {
                    println!("up-to-date `{tack_id}`: {}", short_sha(&sha));
                    sync_plugins.push(tack_id);
                }
                Ok(UpdateOutcome::PinnedRef { rev }) => {
                    println!("pinned `{tack_id}`: pinned to ref `{rev}` (not fast-forwarded)");
                    sync_plugins.push(tack_id);
                }
                Err(err) => {
                    let msg = format!("failed updating `{tack_id}`: {err}");
                    eprintln!("tack: error: {msg}");
                    update_errors.push(msg);
                }
            },
            PluginSpec::Source { path: Some(p), .. } => {
                println!(
                    "local `{tack_id}`: user-owned checkout ({p}), skipping git fetch (refreshing staged targets)"
                );
                sync_plugins.push(tack_id);
            }
            PluginSpec::Source {
                path: None,
                git: None,
                ..
            } => {}
            PluginSpec::Catalog { .. } => {
                println!("catalog `{tack_id}`: vendor catalog plugin, skipping git update");
            }
        }
    }

    let mut sync_failed = false;
    if !sync_plugins.is_empty() {
        let options = SyncOptions {
            dry_run: false,
            non_interactive: args.non_interactive,
            restore_missing: false,
            filter_plugins: sync_plugins,
            filter_targets: Vec::new(),
        };
        let report = run_reconcile_sync(user_home, paths, &options)?;
        print_sync_report("update", &report);
        sync_failed = report.has_errors();
    }

    let _ = prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT)?;

    Ok(if !update_errors.is_empty() || sync_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn run_reconcile_sync(
    user_home: &Path,
    paths: &TackPaths,
    options: &SyncOptions,
) -> Result<SyncReport> {
    let runner = NeutralCommandRunner::new(options.non_interactive);
    let adapters = AdapterRegistry::new();
    let ctx = ReconcileContext {
        user_home,
        paths,
        runner: &runner,
        adapters: &adapters,
    };
    let mut progress = TermProgress::stderr("Syncing");
    let report = if options.non_interactive {
        reconcile_sync_with_progress(&ctx, options, &mut NonInteractivePromptIo, &mut progress)?
    } else {
        let mut prompt = TermPromptIo::stdio();
        reconcile_sync_with_progress(&ctx, options, &mut prompt, &mut progress)?
    };
    progress.finish();
    Ok(report)
}

fn cmd_doctor(user_home: &Path, paths: &TackPaths, args: DoctorArgs) -> Result<ExitCode> {
    let _lock = if args.prune {
        Some(TackLock::try_acquire_exclusive(&paths.lock_path)?)
    } else {
        None
    };

    let mut has_errors = false;

    // 1. Check CLI binaries on PATH.
    for tool in ["git", "claude", "codex", "evener", "qwen", "agy"] {
        match find_executable_in_path(tool) {
            Some(path) => println!("[ok] binary `{tool}`: {}", path.display()),
            None => println!("[warn] binary `{tool}` not found in PATH"),
        }
    }

    // 2. Check config, state, targets, symlinks, Codex hook trust, and status matrix.
    let mut loaded_doc: Option<ConfigDoc> = None;
    let mut loaded_state: Option<TackState> = None;

    if std::fs::symlink_metadata(&paths.config_path).is_err() {
        println!(
            "[warn] config file does not exist at {} (run `tack init`)",
            paths.config_path.display()
        );
    } else {
        match ConfigDoc::load(&paths.config_path) {
            Ok(doc) => {
                println!("[ok] config: {}", paths.config_path.display());
                let canon_cfg_path = canonicalize_or_normalize(&paths.config_path)?;
                let state_exists = std::fs::symlink_metadata(&paths.state_path).is_ok();
                match TackState::load_or_new(&paths.state_path, &canon_cfg_path) {
                    Ok(state) => {
                        if state_exists {
                            println!("[ok] state: {}", paths.state_path.display());
                        } else {
                            println!(
                                "[info] state: {} (not yet written; run `tack sync` to initialize baseline)",
                                paths.state_path.display()
                            );
                        }
                        if !state.pending_ops().is_empty() {
                            for op in state.pending_ops() {
                                println!(
                                    "[warn] pending op: target=`{}`, plugin=`{}`, action=`{}` (started {})",
                                    op.target_id, op.plugin_key, op.action, op.started_at
                                );
                            }
                        }
                        loaded_state = Some(state);
                    }
                    Err(err) => {
                        has_errors = true;
                        eprintln!("[error] state invalid: {err}");
                    }
                }
                loaded_doc = Some(doc);
            }
            Err(err) => {
                has_errors = true;
                eprintln!("[error] config invalid: {err}");
            }
        }
    }

    if let (Some(doc), Some(state)) = (&loaded_doc, &loaded_state) {
        let cfg = doc.parsed();
        let runner = NeutralCommandRunner::new(args.non_interactive);
        let adapters = AdapterRegistry::new();
        let ctx = ReconcileContext {
            user_home,
            paths,
            runner: &runner,
            adapters: &adapters,
        };

        for (target_id, target_cfg) in &cfg.targets {
            let home = target_cfg.expanded_home(user_home);
            let adapter = adapters.get(target_cfg.kind)?;
            if !adapter.is_initialized(&home) {
                println!(
                    "[info] target `{target_id}` ({}): uninitialized ({})",
                    target_cfg.kind,
                    home.display()
                );
                continue;
            }
            match adapter.scan(target_id, &home, state) {
                Ok(entries) => {
                    println!(
                        "[ok] target `{target_id}` ({}): {} scanned entries",
                        target_cfg.kind,
                        entries.len()
                    );
                }
                Err(err) => {
                    has_errors = true;
                    eprintln!("[error] target `{target_id}` scan failed: {err}");
                }
            }

            for broken in find_broken_target_symlinks(target_cfg.kind, &home) {
                has_errors = true;
                eprintln!(
                    "[error] target `{target_id}` broken symlink: {}",
                    broken.display()
                );
            }

            if target_cfg.kind == TargetKind::Codex {
                report_codex_hook_trust(target_id, &home);
            }
        }

        for (tack_id, spec) in &cfg.plugins {
            if let PluginSpec::Source {
                path: Some(_),
                subpath,
                ..
            } = spec
                && let Some(base) = spec.expanded_path(user_home)
                && let Err(err) = resolve_subpath_dir(&base, subpath.as_deref())
            {
                has_errors = true;
                eprintln!("[error] plugin `{tack_id}` unreadable source: {err}");
            }
        }

        match collect_status(&ctx, cfg, state, &[], &[]) {
            Ok(matrix) => {
                for warn in &matrix.warnings {
                    println!("[warn] {warn}");
                }
                for row in &matrix.rows {
                    for (target_id, cell) in &row.cells {
                        match cell {
                            CellStatus::Error(msg) => {
                                has_errors = true;
                                eprintln!(
                                    "[error] status `{}` on `{target_id}`: {msg}",
                                    row.tack_id
                                );
                            }
                            CellStatus::SnapshotDrift(msg) => {
                                has_errors = true;
                                eprintln!(
                                    "[error] snapshot drift `{}` on `{target_id}`: {msg}",
                                    row.tack_id
                                );
                            }
                            CellStatus::HookApprovalNeeded => {
                                println!(
                                    "[info] {target_id}: approve hooks for `{}` in Codex TUI",
                                    row.tack_id
                                );
                            }
                            CellStatus::CacheStale => {
                                println!(
                                    "[warn] staged cache stale for `{}` on `{target_id}` (run `tack sync`)",
                                    row.tack_id
                                );
                            }
                            CellStatus::Missing => {
                                println!(
                                    "[warn] plugin `{}` missing on `{target_id}` (run `tack sync`)",
                                    row.tack_id
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            Err(err) => {
                has_errors = true;
                eprintln!("[error] status collection failed: {err}");
            }
        }

        // 3. Orphaned Kimi `managed/` snapshots.
        let guard_res = build_source_protection(cfg, state, user_home, paths, &[]);
        if let Err(err) = &guard_res {
            has_errors = true;
            eprintln!("[error] failed constructing source-protection guard: {err}");
        }
        let kimi_adapter = KimiAdapter::new();
        for (target_id, target_cfg) in &cfg.targets {
            if target_cfg.kind != TargetKind::Kimi {
                continue;
            }
            let home = target_cfg.expanded_home(user_home);
            match list_orphaned_kimi_managed(&home) {
                Ok(orphaned) => {
                    if args.prune {
                        if let Ok(guard) = &guard_res {
                            match kimi_adapter.prune_orphaned_managed(&home, guard) {
                                Ok(pruned) => {
                                    for path in &pruned {
                                        println!(
                                            "[pruned] target `{target_id}` orphaned Kimi managed snapshot: {}",
                                            path.display()
                                        );
                                    }
                                    if !orphaned.is_empty() && pruned.is_empty() {
                                        println!(
                                            "[warn] target `{target_id}` has {} orphaned Kimi managed/ snapshot(s), skipped pruning while `kimi` process is running",
                                            orphaned.len()
                                        );
                                    }
                                }
                                Err(err) => {
                                    has_errors = true;
                                    eprintln!(
                                        "[error] target `{target_id}` Kimi managed/ prune failed: {err}"
                                    );
                                }
                            }
                        }
                    } else if orphaned.is_empty() {
                        println!("[ok] target `{target_id}` Kimi managed/: clean");
                    } else {
                        for path in orphaned {
                            println!(
                                "[warn] target `{target_id}` orphaned Kimi managed snapshot (run `tack doctor --prune`): {}",
                                path.display()
                            );
                        }
                    }
                }
                Err(err) => {
                    has_errors = true;
                    eprintln!("[error] target `{target_id}` Kimi managed/ check failed: {err}");
                }
            }
        }

        // 4. Unreferenced git worktrees & bare repos.
        let git_store = GitStore::new(
            paths.repos_dir.clone(),
            paths.worktrees_dir.clone(),
            args.non_interactive,
        );
        let (active_worktrees, wt_errors) =
            collect_active_worktrees(cfg, &git_store, paths, user_home, &adapters, state);
        let has_wt_errors = !wt_errors.is_empty();
        for err in wt_errors {
            has_errors = true;
            eprintln!("[error] {err}");
        }
        if args.prune {
            if has_wt_errors {
                println!("[warn] git worktrees: skipped pruning due to target inspection error(s)");
            } else if let Ok(guard) = &guard_res {
                match verify_prune_candidates_against_guard(
                    &paths.worktrees_dir,
                    &active_worktrees,
                    guard,
                )
                .and_then(|()| git_store.prune_unreferenced(&active_worktrees))
                {
                    Ok(pruned) => {
                        if pruned.is_empty() {
                            println!("[ok] git worktrees: no unreferenced worktrees to prune");
                        } else {
                            for wt in pruned {
                                println!("[pruned] unreferenced worktree: {}", wt.display());
                            }
                        }
                    }
                    Err(err) => {
                        has_errors = true;
                        eprintln!("[error] git worktree prune failed: {err}");
                    }
                }
            }
        } else {
            match list_unreferenced_worktrees(&paths.worktrees_dir, &active_worktrees) {
                Ok(unref) => {
                    if unref.is_empty() {
                        println!("[ok] git worktrees: clean");
                    } else {
                        for wt in unref {
                            println!(
                                "[warn] unreferenced git worktree (run `tack doctor --prune`): {}",
                                wt.display()
                            );
                        }
                    }
                }
                Err(err) => {
                    has_errors = true;
                    eprintln!("[error] git worktree check failed: {err}");
                }
            }
        }
    }

    // 5. Backup retention check / prune.
    match list_backup_dirs(&paths.backups_dir) {
        Ok(backup_dirs) => {
            if args.prune {
                match prune_excess_backups(&paths.backups_dir, BACKUP_RETENTION_LIMIT) {
                    Ok(pruned) => {
                        println!(
                            "[ok] backups: {} snapshot(s) remaining ({} pruned, retention limit {BACKUP_RETENTION_LIMIT})",
                            backup_dirs.len().saturating_sub(pruned.len()),
                            pruned.len()
                        );
                    }
                    Err(err) => {
                        has_errors = true;
                        eprintln!("[error] backup prune failed: {err}");
                    }
                }
            } else if backup_dirs.len() > BACKUP_RETENTION_LIMIT {
                println!(
                    "[warn] backups: {} snapshot(s) exceed retention limit {BACKUP_RETENTION_LIMIT} (run `tack doctor --prune`)",
                    backup_dirs.len()
                );
            } else {
                println!(
                    "[ok] backups: {} snapshot(s) (retention limit {BACKUP_RETENTION_LIMIT})",
                    backup_dirs.len()
                );
            }
        }
        Err(err) => {
            has_errors = true;
            eprintln!("[error] backup check failed: {err}");
        }
    }

    Ok(if has_errors {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn print_status_matrix(
    matrix: &StatusMatrix,
    config: &TackConfig,
    filter_targets: &[String],
    user_home: &Path,
) {
    let target_ids: Vec<String> = config
        .targets
        .keys()
        .filter(|tid| filter_targets.is_empty() || filter_targets.contains(*tid))
        .cloned()
        .collect();

    if matrix.rows.is_empty() {
        println!("(no plugins configured)");
    } else {
        let mut headers = Vec::with_capacity(2 + target_ids.len());
        headers.push("PLUGIN".to_string());
        headers.push("KIND".to_string());
        headers.extend(target_ids.iter().cloned());

        let mut table_rows: Vec<Vec<String>> = Vec::with_capacity(matrix.rows.len() + 1);
        table_rows.push(headers);

        let mut detail_notes: Vec<String> = Vec::new();
        for row in &matrix.rows {
            let mut line = Vec::with_capacity(2 + target_ids.len());
            line.push(row.tack_id.clone());
            line.push(if row.enabled {
                row.kind.clone()
            } else {
                format!("{} (disabled)", row.kind)
            });

            for tid in &target_ids {
                let cell = row.cells.get(tid);
                let text = match cell {
                    Some(CellStatus::Live(path)) => {
                        format!("✔ live ({})", format_path_for_config(path, user_home))
                    }
                    Some(CellStatus::StagedCurrent) => "✔ staged-current".to_string(),
                    Some(CellStatus::Catalog(sel)) => format!("✔ catalog ({sel})"),
                    Some(CellStatus::CacheStale) => "↻ cache-stale".to_string(),
                    Some(CellStatus::HookApprovalNeeded) => "⚠ hook-approval-needed".to_string(),
                    Some(CellStatus::SnapshotDrift(msg)) => {
                        detail_notes.push(format!(
                            "target `{tid}` plugin `{}` snapshot drift: {msg}",
                            row.tack_id
                        ));
                        "⚠ snapshot-drift".to_string()
                    }
                    Some(CellStatus::Disabled) => "◯ disabled".to_string(),
                    Some(CellStatus::Missing) => "✗ missing".to_string(),
                    Some(CellStatus::Unsupported) => "· unsupported".to_string(),
                    Some(CellStatus::Excluded) => "- excluded".to_string(),
                    Some(CellStatus::Uninitialized) | None => "· uninitialized".to_string(),
                    Some(CellStatus::Error(msg)) => {
                        detail_notes.push(format!(
                            "target `{tid}` plugin `{}` error: {msg}",
                            row.tack_id
                        ));
                        "✗ error".to_string()
                    }
                };
                line.push(text);
            }
            table_rows.push(line);
        }

        let num_cols = table_rows[0].len();
        let mut widths = vec![0usize; num_cols];
        for row in &table_rows {
            for (idx, cell) in row.iter().enumerate() {
                widths[idx] = widths[idx].max(cell.chars().count());
            }
        }

        for row in &table_rows {
            let mut out = String::new();
            for (idx, cell) in row.iter().enumerate() {
                if idx > 0 {
                    out.push_str("  ");
                }
                let char_len = cell.chars().count();
                out.push_str(cell);
                if idx + 1 < num_cols {
                    for _ in char_len..widths[idx] {
                        out.push(' ');
                    }
                }
            }
            println!("{out}");
        }

        for note in detail_notes {
            eprintln!("note: {note}");
        }
    }

    if !matrix.notices.is_empty() {
        let stdout_color = no_color_absent() && std::io::stdout().is_terminal();
        let heading = style_token("ℹ Notes:", "\x1b[36m", stdout_color);
        println!("\n{heading}");
        for note in &matrix.notices {
            println!("  • {note}");
        }
    }

    for warn in &matrix.warnings {
        eprintln!("warning: {warn}");
    }
}

fn print_sync_report(label: &str, report: &SyncReport) {
    let allow_color = no_color_absent();
    let stdout_color = allow_color && std::io::stdout().is_terminal();
    let stderr_color = allow_color && std::io::stderr().is_terminal();
    let (stdout_text, stderr_text) =
        render_sync_report_streams(label, report, stdout_color, stderr_color);
    if !stdout_text.is_empty() {
        print!("{stdout_text}");
    }
    if !stderr_text.is_empty() {
        eprint!("{stderr_text}");
    }
}

/// Render a [`SyncReport`] into `(stdout_text, stderr_text)` with optional ANSI styling.
pub fn render_sync_report(label: &str, report: &SyncReport, color: bool) -> (String, String) {
    render_sync_report_streams(label, report, color, color)
}

fn render_sync_report_streams(
    label: &str,
    report: &SyncReport,
    stdout_color: bool,
    stderr_color: bool,
) -> (String, String) {
    use std::fmt::Write as _;

    let mut out = String::new();
    let mut err = String::new();

    let title = report_label_title(label);
    let past_prefix = report_label_past_prefix(label);
    let applied_count = report
        .actions
        .iter()
        .filter(|a| a.applied && a.error.is_none())
        .count();
    let planned_count = report.actions.iter().filter(|a| a.error.is_none()).count();
    let cancelled_init = !report.dry_run
        && !report.config_saved
        && applied_count == 0
        && report.proposed_toml.is_some();
    let scope_paren = format_scope_paren(report.plugin_count, report.target_count, stdout_color);
    let action_target_count = report
        .actions
        .iter()
        .filter(|a| {
            if report.dry_run {
                a.error.is_none()
            } else {
                a.applied && a.error.is_none()
            }
        })
        .filter_map(|a| a.target_id.as_deref())
        .collect::<BTreeSet<_>>()
        .len();
    let across_targets = if action_target_count > 0 {
        format!(
            " across {}",
            pluralize(action_target_count, "target", "targets")
        )
    } else {
        String::new()
    };
    let saved_suffix = if report.config_saved {
        " (saved tack.toml)"
    } else {
        ""
    };

    if report.has_errors() {
        let sym = style_token("✗", "\x1b[31m", stdout_color);
        let dry_tag = if report.dry_run {
            format!("{} ", style_token("[dry-run]", "\x1b[36m", stdout_color))
        } else {
            String::new()
        };
        let count_detail = if report.dry_run {
            format!("{} planned", pluralize(planned_count, "change", "changes"))
        } else {
            format!("{} applied", pluralize(applied_count, "change", "changes"))
        };
        let saved_note = if report.config_saved {
            ", saved tack.toml"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{sym} {dry_tag}{title} finished with errors ({count_detail}{saved_note})"
        );
    } else if report.dry_run {
        if report.actions.is_empty() && !report.config_saved {
            let sym = style_token("✔", "\x1b[32m", stdout_color);
            let dry_tag = style_token("[dry-run]", "\x1b[36m", stdout_color);
            let _ = writeln!(
                out,
                "{sym} {dry_tag} {title} complete — everything up to date{scope_paren}"
            );
        } else {
            let sym = style_token("→", "\x1b[36m", stdout_color);
            let _ = writeln!(
                out,
                "{sym} Dry run: {}{across_targets}{saved_suffix}",
                pluralize(planned_count, "planned change", "planned changes")
            );
        }
    } else if cancelled_init {
        let sym = style_token("·", "\x1b[2m", stdout_color);
        let _ = writeln!(out, "{sym} {title} cancelled — no files written");
    } else if report.actions.is_empty() && !report.config_saved {
        let sym = style_token("✔", "\x1b[32m", stdout_color);
        let _ = writeln!(
            out,
            "{sym} {title} complete — everything up to date{scope_paren}"
        );
    } else if applied_count == 0 && report.config_saved {
        let sym = style_token("✔", "\x1b[32m", stdout_color);
        let _ = writeln!(out, "{sym} {title}: saved tack.toml{scope_paren}");
    } else if applied_count == 0 {
        let sym = style_token("·", "\x1b[2m", stdout_color);
        let _ = writeln!(
            out,
            "{sym} {title} complete — 0 changes applied ({} skipped){scope_paren}",
            report.actions.len()
        );
    } else {
        let sym = style_token("✔", "\x1b[32m", stdout_color);
        let _ = writeln!(
            out,
            "{sym} {past_prefix} {}{across_targets}{saved_suffix}",
            pluralize(applied_count, "change", "changes")
        );
    }

    if !cancelled_init {
        for action in &report.actions {
            let sym = if action.error.is_some() {
                style_token("✗", "\x1b[31m", stdout_color)
            } else if report.dry_run {
                style_token("→", "\x1b[36m", stdout_color)
            } else if action.applied {
                style_token("+", "\x1b[32m", stdout_color)
            } else {
                style_token("·", "\x1b[2m", stdout_color)
            };
            let _ = writeln!(out, "  {sym} {}", action.description);
        }
    }

    if !report.notices.is_empty() {
        let heading = style_token("ℹ Notes:", "\x1b[36m", stdout_color);
        let _ = writeln!(out, "\n{heading}");
        for note in &report.notices {
            let _ = writeln!(out, "  • {note}");
        }
    }

    if !report.warnings.is_empty() {
        let heading = style_token("⚠ Warnings:", "\x1b[33m", stderr_color);
        let _ = writeln!(err, "\n{heading}");
        for warn in &report.warnings {
            let _ = writeln!(err, "  • {warn}");
        }
    }

    let mut error_lines = Vec::new();
    for (tid, msg) in &report.target_errors {
        error_lines.push(format!("target `{tid}`: {msg}"));
    }
    for (pid, msg) in &report.plugin_errors {
        error_lines.push(format!("plugin `{pid}`: {msg}"));
    }
    for action in &report.actions {
        if let Some(msg) = &action.error {
            error_lines.push(format!("{}: {msg}", action.description));
        }
    }
    if !error_lines.is_empty() {
        let heading = style_token("✗ Errors:", "\x1b[31m", stderr_color);
        let _ = writeln!(err, "\n{heading}");
        for line in error_lines {
            let _ = writeln!(err, "  • {line}");
        }
    }

    (out, err)
}

fn style_token<'a>(token: &'a str, ansi_prefix: &str, color: bool) -> Cow<'a, str> {
    if color {
        Cow::Owned(format!("{ansi_prefix}{token}\x1b[0m"))
    } else {
        Cow::Borrowed(token)
    }
}

fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("{count} {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn format_scope_paren(plugin_count: usize, target_count: usize, color: bool) -> String {
    if plugin_count == 0 && target_count == 0 {
        return String::new();
    }
    let inner = format!(
        "({} across {})",
        pluralize(plugin_count, "plugin", "plugins"),
        pluralize(target_count, "target", "targets")
    );
    format!(" {}", style_token(&inner, "\x1b[2m", color))
}

fn report_label_title(label: &str) -> Cow<'_, str> {
    match label {
        "sync" => Cow::Borrowed("Sync"),
        "init" => Cow::Borrowed("Init"),
        "add" => Cow::Borrowed("Add"),
        "update" => Cow::Borrowed("Update"),
        other => Cow::Owned(title_case_word(other)),
    }
}

fn report_label_past_prefix(label: &str) -> Cow<'_, str> {
    match label {
        "sync" => Cow::Borrowed("Synced"),
        "init" => Cow::Borrowed("Initialized —"),
        "add" => Cow::Borrowed("Added —"),
        "update" => Cow::Borrowed("Updated —"),
        other => Cow::Owned(format!("{} —", title_case_word(other))),
    }
}

fn title_case_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::new();
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => "Command".to_string(),
    }
}

fn collect_active_worktrees(
    config: &TackConfig,
    git_store: &GitStore,
    paths: &TackPaths,
    user_home: &Path,
    adapters: &AdapterRegistry,
    state: &TackState,
) -> (BTreeSet<PathBuf>, Vec<String>) {
    let mut active = BTreeSet::new();
    let mut errors = Vec::new();
    let canon_worktrees_opt = if paths.worktrees_dir.is_dir() {
        canonicalize_or_normalize(&paths.worktrees_dir).ok()
    } else {
        None
    };

    for spec in config.plugins.values() {
        match spec {
            PluginSpec::Source {
                git: Some(url),
                rev,
                ..
            } => {
                if let Ok(wt) = git_store.expected_worktree_path(url, rev.as_deref())
                    && let Ok(canon) = canonicalize_or_normalize(&wt)
                {
                    active.insert(canon);
                }
            }
            PluginSpec::Source { path: Some(_), .. } => {
                if let Some(base) = spec.expanded_path(user_home)
                    && let Ok(canon) = canonicalize_or_normalize(&base)
                {
                    if let Some(canon_wt) = canon_worktrees_opt.as_deref()
                        && let Some(wt_root) = worktree_root_for_path(&canon, canon_wt)
                    {
                        active.insert(wt_root);
                    }
                    active.insert(canon);
                }
            }
            _ => {}
        }
    }

    let Some(canon_worktrees) = canon_worktrees_opt.as_deref() else {
        return (active, errors);
    };

    for (target_id, target_cfg) in &config.targets {
        let home = target_cfg.expanded_home(user_home);
        let Ok(adapter) = adapters.get(target_cfg.kind) else {
            continue;
        };
        if !adapter.is_initialized(&home) {
            continue;
        }

        match adapter.scan(target_id, &home, state) {
            Ok(scanned) => {
                for entry in scanned {
                    if let ObservedOrigin::LocalPath(p) = &entry.origin
                        && let Some(wt_root) = worktree_root_for_path(p, canon_worktrees)
                    {
                        active.insert(wt_root);
                    }
                }
            }
            Err(err) => {
                errors.push(format!(
                    "target `{target_id}` worktree inspection failed: {err}"
                ));
            }
        }

        match target_cfg.kind {
            TargetKind::Codex => {
                record_symlinks_under_worktrees(&home.join("skills"), canon_worktrees, &mut active);
            }
            TargetKind::Qwen => {
                let ext_dir = home.join("extensions");
                record_symlinks_under_worktrees(&ext_dir, canon_worktrees, &mut active);
                if let Ok(rd) = std::fs::read_dir(&ext_dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            record_symlinks_under_worktrees(&p, canon_worktrees, &mut active);
                        }
                    }
                }
            }
            TargetKind::Claude => {
                collect_known_marketplaces_worktrees(
                    &home,
                    target_id,
                    "Claude",
                    canon_worktrees,
                    &mut active,
                    &mut errors,
                );
            }
            TargetKind::Evener => {
                collect_evener_installed_worktrees(
                    &home,
                    target_id,
                    canon_worktrees,
                    &mut active,
                    &mut errors,
                );
                collect_known_marketplaces_worktrees(
                    &home,
                    target_id,
                    "Evener",
                    canon_worktrees,
                    &mut active,
                    &mut errors,
                );
            }
            TargetKind::Agy => {
                if let Ok(Some(map)) = read_optional_json_object(&home.join("config/plugins.json"))
                    && let Some(entries) = map.get("entries").and_then(Value::as_array)
                {
                    for entry in entries {
                        let Some(raw_parent) = entry.get("path").and_then(Value::as_str) else {
                            continue;
                        };
                        let parent = Path::new(raw_parent);
                        if !parent.is_absolute() {
                            continue;
                        }
                        if let Some(wt_root) = worktree_root_for_path(parent, canon_worktrees) {
                            active.insert(wt_root);
                        }
                        if let Some(items) = entry.get("include_only").and_then(Value::as_array) {
                            for item in items {
                                if let Some(dir_name) = item.as_str()
                                    && let Some(wt_root) = worktree_root_for_path(
                                        &parent.join(dir_name),
                                        canon_worktrees,
                                    )
                                {
                                    active.insert(wt_root);
                                }
                            }
                        }
                    }
                }
            }
            TargetKind::Kimi => {
                if let Ok(Some(map)) =
                    read_optional_json_object(&home.join("plugins/installed.json"))
                    && let Some(arr) = map.get("plugins").and_then(Value::as_array)
                {
                    for entry in arr {
                        if let Some(raw_root) = entry.get("root").and_then(Value::as_str)
                            && !raw_root.trim().is_empty()
                            && let Some(wt_root) =
                                worktree_root_for_path(Path::new(raw_root), canon_worktrees)
                        {
                            active.insert(wt_root);
                        }
                    }
                }
            }
        }
    }

    (active, errors)
}

fn collect_known_marketplaces_worktrees(
    home: &Path,
    target_id: &str,
    label: &str,
    canon_worktrees: &Path,
    active: &mut BTreeSet<PathBuf>,
    errors: &mut Vec<String>,
) {
    let known_path = home.join("plugins/known_marketplaces.json");
    match read_optional_json_object(&known_path) {
        Ok(Some(map)) => {
            for entry in map.values() {
                if let Some(loc) = entry.get("installLocation").and_then(Value::as_str)
                    && !loc.trim().is_empty()
                    && let Some(wt_root) = worktree_root_for_path(Path::new(loc), canon_worktrees)
                {
                    active.insert(wt_root);
                }
                if let Some(path_str) = entry
                    .get("source")
                    .and_then(|s| s.get("path"))
                    .and_then(Value::as_str)
                    && !path_str.trim().is_empty()
                    && let Some(wt_root) =
                        worktree_root_for_path(Path::new(path_str), canon_worktrees)
                {
                    active.insert(wt_root);
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            errors.push(format!(
                "target `{target_id}` {label} marketplace inspection failed: {err}"
            ));
        }
    }
}

fn collect_evener_installed_worktrees(
    home: &Path,
    target_id: &str,
    canon_worktrees: &Path,
    active: &mut BTreeSet<PathBuf>,
    errors: &mut Vec<String>,
) {
    let installed_path = home.join("plugins/installed_plugins.json");
    match read_optional_json_object(&installed_path) {
        Ok(Some(map)) => {
            if let Some(plugins_obj) = map.get("plugins").and_then(Value::as_object) {
                for entries_val in plugins_obj.values() {
                    let record_entry = |entry: &Value, active: &mut BTreeSet<PathBuf>| {
                        if let Some(install_path) = entry.get("installPath").and_then(Value::as_str)
                            && !install_path.trim().is_empty()
                            && let Some(wt_root) =
                                worktree_root_for_path(Path::new(install_path), canon_worktrees)
                        {
                            active.insert(wt_root);
                        }
                    };
                    if let Some(entries) = entries_val.as_array() {
                        for entry in entries {
                            record_entry(entry, active);
                        }
                    } else if entries_val.is_object() {
                        record_entry(entries_val, active);
                    }
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            errors.push(format!(
                "target `{target_id}` Evener installed_plugins inspection failed: {err}"
            ));
        }
    }
}

fn record_symlinks_under_worktrees(
    dir: &Path,
    canon_worktrees: &Path,
    active: &mut BTreeSet<PathBuf>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
            && let Ok(canon_target) = std::fs::canonicalize(&path)
            && let Some(wt_root) = worktree_root_for_path(&canon_target, canon_worktrees)
        {
            active.insert(wt_root);
        }
    }
}

fn worktree_root_for_path(candidate: &Path, canon_worktrees: &Path) -> Option<PathBuf> {
    let canon = canonicalize_or_normalize(candidate).ok()?;
    if !canon.starts_with(canon_worktrees) || canon == *canon_worktrees {
        return None;
    }
    let mut cur = canon.as_path();
    while cur.starts_with(canon_worktrees) && cur != canon_worktrees {
        if std::fs::symlink_metadata(cur.join(".git")).is_ok() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
    None
}

fn verify_prune_candidates_against_guard(
    worktrees_dir: &Path,
    active_worktrees: &BTreeSet<PathBuf>,
    guard: &SourceProtection,
) -> Result<()> {
    for wt in list_unreferenced_worktrees(worktrees_dir, active_worktrees)? {
        guard.verify_safe_to_delete(&wt)?;
    }
    Ok(())
}

fn list_unreferenced_worktrees(
    worktrees_dir: &Path,
    active_worktrees: &BTreeSet<PathBuf>,
) -> Result<Vec<PathBuf>> {
    if !worktrees_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut active_canon = BTreeSet::new();
    for wt in active_worktrees {
        active_canon.insert(canonicalize_or_normalize(wt)?);
    }

    let mut leaves = Vec::new();
    collect_worktree_leaves_readonly(worktrees_dir, &mut leaves)?;
    let mut unref = Vec::new();
    for wt in leaves {
        let canon = canonicalize_or_normalize(&wt)?;
        if !active_canon.contains(&canon) {
            unref.push(canon);
        }
    }
    unref.sort();
    Ok(unref)
}

fn collect_worktree_leaves_readonly(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry_res in std::fs::read_dir(dir).map_err(|source| TackError::IoAt {
        path: dir.to_path_buf(),
        source,
    })? {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|source| TackError::IoAt {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if std::fs::symlink_metadata(path.join(".git")).is_ok() {
            out.push(path);
        } else {
            collect_worktree_leaves_readonly(&path, out)?;
        }
    }
    Ok(())
}

fn list_orphaned_kimi_managed(home: &Path) -> Result<Vec<PathBuf>> {
    if !home.is_dir() {
        return Ok(Vec::new());
    }
    let managed_dir = home.join("plugins/managed");
    if !managed_dir.is_dir() {
        return Ok(Vec::new());
    }
    let installed_path = home.join("plugins/installed.json");
    let mut active_roots = BTreeSet::new();
    if let Some(map) = read_optional_json_object(&installed_path)?
        && let Some(arr) = map.get("plugins").and_then(Value::as_array)
    {
        for entry in arr {
            if let Some(raw_root) = entry.get("root").and_then(Value::as_str)
                && !raw_root.trim().is_empty()
                && let Ok(canon) = canonicalize_or_normalize(Path::new(raw_root))
            {
                active_roots.insert(canon);
            }
        }
    }

    let mut orphaned = Vec::new();
    for entry_res in std::fs::read_dir(&managed_dir).map_err(|source| TackError::IoAt {
        path: managed_dir.clone(),
        source,
    })? {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: managed_dir.clone(),
            source,
        })?;
        if entry.file_name() == ".DS_Store" {
            continue;
        }
        let candidate = entry.path();
        let canon = canonicalize_or_normalize(&candidate)?;
        if !active_roots.contains(&canon) {
            orphaned.push(candidate);
        }
    }
    orphaned.sort();
    Ok(orphaned)
}

fn find_broken_target_symlinks(kind: TargetKind, home: &Path) -> Vec<PathBuf> {
    let mut broken = Vec::new();
    match kind {
        TargetKind::Codex => {
            collect_broken_symlinks_in_dir(&home.join("skills"), &mut broken);
        }
        TargetKind::Qwen => {
            let ext_dir = home.join("extensions");
            collect_broken_symlinks_in_dir(&ext_dir, &mut broken);
            if let Ok(rd) = std::fs::read_dir(&ext_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        collect_broken_symlinks_in_dir(&p, &mut broken);
                    }
                }
            }
        }
        TargetKind::Agy | TargetKind::Claude | TargetKind::Evener | TargetKind::Kimi => {}
    }
    broken.sort();
    broken
}

fn collect_broken_symlinks_in_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
            && std::fs::canonicalize(&path).is_err()
        {
            out.push(path);
        }
    }
}

fn report_codex_hook_trust(target_id: &str, home: &Path) {
    let cfg_path = home.join("config.toml");
    let Ok(raw) = std::fs::read_to_string(&cfg_path) else {
        println!("[info] target `{target_id}` Codex hook trust: no config.toml yet");
        return;
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return;
    };
    let features = doc.get("features").and_then(Item::as_table_like);
    let hooks_on = features
        .and_then(|f| f.get("hooks"))
        .and_then(Item::as_bool)
        == Some(true);
    let plugin_hooks_on = features
        .and_then(|f| f.get("plugin_hooks"))
        .and_then(Item::as_bool)
        == Some(true);
    if hooks_on && plugin_hooks_on {
        println!("[ok] target `{target_id}` Codex hook features: enabled");
    } else {
        println!(
            "[info] target `{target_id}` Codex hook features: hooks={hooks_on}, plugin_hooks={plugin_hooks_on}"
        );
    }
}

fn find_executable_in_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111 != 0)
        {
            return Some(candidate);
        }
    }
    None
}

fn list_backup_dirs(backups_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !backups_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs = Vec::new();
    for entry_res in std::fs::read_dir(backups_dir).map_err(|source| TackError::IoAt {
        path: backups_dir.to_path_buf(),
        source,
    })? {
        let entry = entry_res.map_err(|source| TackError::IoAt {
            path: backups_dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|source| TackError::IoAt {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".DS_Store" {
            continue;
        }
        dirs.push((name, path));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(dirs)
}

fn prune_excess_backups(backups_dir: &Path, keep: usize) -> Result<Vec<PathBuf>> {
    let dirs = list_backup_dirs(backups_dir)?;
    if dirs.len() <= keep {
        return Ok(Vec::new());
    }
    let prune_count = dirs.len() - keep;
    let mut pruned = Vec::with_capacity(prune_count);
    for (_, path) in dirs.into_iter().take(prune_count) {
        std::fs::remove_dir_all(&path).map_err(|source| TackError::IoAt {
            path: path.clone(),
            source,
        })?;
        pruned.push(path);
    }
    Ok(pruned)
}

fn ensure_backups<'a>(
    backups: &'a mut Option<BackupSession>,
    backups_dir: &Path,
) -> Result<&'a mut BackupSession> {
    if backups.is_none() {
        *backups = Some(new_backup_session(backups_dir)?);
    }
    Ok(backups.as_mut().expect("initialized BackupSession"))
}

fn new_backup_session(backups_dir: &Path) -> Result<BackupSession> {
    let base_ts = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut candidate = base_ts.clone();
    let mut counter = 2usize;
    while backups_dir.join(&candidate).exists() {
        candidate = format!("{base_ts}-{counter}");
        counter += 1;
    }
    BackupSession::new(backups_dir, &candidate)
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn short_sha(sha: &str) -> &str {
    if sha.len() > 12 { &sha[..12] } else { sha }
}

fn format_path_for_config(canon_path: &Path, user_home: &Path) -> String {
    if let Ok(canon_home) = std::fs::canonicalize(user_home) {
        if canon_path == canon_home {
            return "~".to_string();
        }
        if let Ok(rel) = canon_path.strip_prefix(&canon_home) {
            return format!("~/{}", rel.display());
        }
    }
    if let Ok(rel) = canon_path.strip_prefix(user_home) {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    canon_path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn term_prompt_io_handles_eof_without_looping() {
        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b""), &mut out);
        assert!(
            prompt
                .choose_ambiguous_checkout("sp", &[PathBuf::from("/tmp/a")], None)
                .is_err()
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b""), &mut out);
        let proposed = BTreeMap::from([
            (TargetKind::Claude, "linear@claude-plugins-official".into()),
            (TargetKind::Codex, "linear@openai-curated".into()),
        ]);
        assert!(
            prompt
                .confirm_catalog_equivalents("linear", &proposed)
                .is_err()
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b""), &mut out);
        assert!(
            prompt
                .resolve_single_target_conflict("sp", "codex", false)
                .is_err()
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b""), &mut out);
        assert!(
            prompt
                .resolve_manual_toml_orphan("sp", &["codex".into()])
                .is_err()
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b""), &mut out);
        assert!(prompt.confirm_bootstrap("version = 1\n").is_err());
    }

    #[test]
    fn term_prompt_io_retries_invalid_inputs_and_parses_choices() {
        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"0\nbad\n2\n"), &mut out);
        let chosen = prompt
            .choose_ambiguous_checkout("sp", &[PathBuf::from("/a"), PathBuf::from("/b")], None)
            .unwrap();
        assert_eq!(chosen, Some(PathBuf::from("/b")));
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            !rendered.contains("[0]"),
            "must not offer [0] when remote_url is None: {rendered}"
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"0\n"), &mut out);
        let chosen_remote = prompt
            .choose_ambiguous_checkout(
                "superpowers",
                &[PathBuf::from("/home/u/projects/superpowers-fork")],
                Some("https://github.com/obra/superpowers.git"),
            )
            .unwrap();
        assert_eq!(chosen_remote, None);
        let rendered_remote = String::from_utf8(out).unwrap();
        assert!(
            rendered_remote.contains(
                "[0] Use remote git URL instead (https://github.com/obra/superpowers.git)"
            ),
            "expected remote fallback choice in prompt output: {rendered_remote}"
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"maybe\nn\n"), &mut out);
        let proposed = BTreeMap::from([
            (TargetKind::Claude, "linear@claude-plugins-official".into()),
            (TargetKind::Codex, "linear@openai-curated".into()),
        ]);
        assert!(
            prompt
                .confirm_catalog_equivalents("linear", &proposed)
                .unwrap()
                .is_empty()
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"99\n4\n"), &mut out);
        assert_eq!(
            prompt
                .resolve_single_target_conflict("sp", "codex", true)
                .unwrap(),
            ConflictResolution::ExcludeTarget
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"nope\n1\n"), &mut out);
        assert_eq!(
            prompt
                .resolve_manual_toml_orphan("sp", &["codex".into()])
                .unwrap(),
            OrphanResolution::UnwireManaged
        );

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"n\n"), &mut out);
        assert!(!prompt.confirm_bootstrap("version = 1\n").unwrap());
    }

    #[test]
    fn term_prompt_io_zero_falls_back_to_remote_git_url_in_add_spec() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let fork = home.join("projects/superpowers-fork");
        std::fs::create_dir_all(fork.join(".claude-plugin")).unwrap();
        std::fs::write(
            fork.join(".claude-plugin/plugin.json"),
            r#"{"name":"superpowers","version":"1.0.0"}"#,
        )
        .unwrap();
        for args in [
            vec!["init", "-b", "main", "-q"],
            vec!["config", "user.name", "Tack Test"],
            vec!["config", "user.email", "test@example.com"],
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/example/superpowers-fork.git",
            ],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let out = std::process::Command::new("git")
                .args(&args)
                .current_dir(&fork)
                .output()
                .unwrap();
            assert!(out.status.success());
        }

        let paths = TackPaths::resolve(&home, None, None).unwrap();
        let doc = ConfigDoc::from_str(DEFAULT_BOOTSTRAP_TOML).unwrap();
        let guard = SourceProtection::new(Vec::new(), Vec::new()).unwrap();
        let args = AddArgs {
            source: Some("https://github.com/obra/superpowers.git".to_string()),
            catalog: None,
            name: None,
            rev: None,
            subpath: None,
            target: Vec::new(),
            no_prefer_local: false,
            claude: None,
            codex: None,
            agy: None,
            evener: None,
            kimi: None,
            qwen: None,
            disabled: false,
            no_sync: true,
            non_interactive: false,
        };

        let mut out = Vec::new();
        let mut prompt = TermPromptIo::with_io(Cursor::new(b"0\n"), &mut out);
        let (tack_id, spec) = build_source_add_spec_with_prompt(
            &home,
            &paths,
            &doc,
            &guard,
            "https://github.com/obra/superpowers.git",
            &args,
            &mut prompt,
        )
        .unwrap();

        assert_eq!(tack_id, "superpowers");
        assert_eq!(
            spec,
            PluginSpec::Source {
                path: None,
                git: Some("https://github.com/obra/superpowers.git".to_string()),
                rev: None,
                subpath: None,
                enabled: true,
                exclude_targets: Vec::new(),
            }
        );
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("superpowers-fork"));
        assert!(
            rendered.contains(
                "[0] Use remote git URL instead (https://github.com/obra/superpowers.git)"
            )
        );
    }

    #[derive(Clone, Default)]
    struct SharedSink {
        buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl SharedSink {
        fn snapshot(&self) -> String {
            let guard = self.buf.lock().unwrap();
            String::from_utf8_lossy(&guard).into_owned()
        }

        fn len(&self) -> usize {
            self.buf.lock().unwrap().len()
        }
    }

    impl std::io::Write for SharedSink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn render_sync_report_prints_up_to_date_with_notices_and_warnings_separately() {
        // 1. Up-to-date with notices only: stdout shows up-to-date + `Notes:`, stderr stays empty.
        let notice_only = SyncReport {
            dry_run: false,
            proposed_toml: None,
            config_saved: false,
            plugin_count: 15,
            target_count: 8,
            actions: Vec::new(),
            target_errors: BTreeMap::new(),
            plugin_errors: BTreeMap::new(),
            notices: vec!["codex: approve hooks for `demo` in Codex TUI".to_string()],
            warnings: Vec::new(),
        };

        let (stdout_plain, stderr_plain) = render_sync_report("sync", &notice_only, false);
        assert!(
            stdout_plain.contains("everything up to date"),
            "stdout_plain={stdout_plain:?}"
        );
        assert!(
            stdout_plain.contains("(15 plugins across 8 targets)"),
            "stdout_plain={stdout_plain:?}"
        );
        assert!(
            stdout_plain.contains("ℹ Notes:")
                && stdout_plain.contains("codex: approve hooks for `demo` in Codex TUI"),
            "stdout_plain={stdout_plain:?}"
        );
        assert!(
            !stdout_plain.contains("\x1b["),
            "plain stdout must not contain ANSI escapes: {stdout_plain:?}"
        );
        assert!(
            stderr_plain.is_empty(),
            "notices-only report must not write to stderr: {stderr_plain:?}"
        );

        let (stdout_color, stderr_color) = render_sync_report("sync", &notice_only, true);
        assert!(
            stdout_color.contains("\x1b[36mℹ Notes:\x1b[0m"),
            "colored stdout must style Notes heading in cyan: {stdout_color:?}"
        );
        assert!(stderr_color.is_empty(), "{stderr_color:?}");

        // 2. Up-to-date with a real warning: stdout still shows up-to-date; stderr shows `Warnings:`.
        let with_warning = SyncReport {
            plugin_count: 15,
            target_count: 8,
            notices: vec!["codex: approve hooks for `demo` in Codex TUI".to_string()],
            warnings: vec!["skipped corrupt target `broken`".to_string()],
            ..Default::default()
        };
        let (out_plain, err_plain) = render_sync_report("sync", &with_warning, false);
        assert!(out_plain.contains("everything up to date"), "{out_plain:?}");
        assert!(out_plain.contains("ℹ Notes:"), "{out_plain:?}");
        assert!(
            err_plain.contains("Warnings:")
                && err_plain.contains("skipped corrupt target `broken`"),
            "{err_plain:?}"
        );
        assert!(!err_plain.contains("\x1b["), "{err_plain:?}");

        let (out_color, err_color) = render_sync_report("sync", &with_warning, true);
        assert!(out_color.contains("\x1b["), "{out_color:?}");
        assert!(
            err_color.contains("\x1b[33m⚠ Warnings:\x1b[0m"),
            "colored stderr must style Warnings heading in yellow: {err_color:?}"
        );
    }

    #[test]
    fn render_sync_report_covers_dry_run_applied_config_saved_and_errors() {
        use crate::reconcile::{ActionKind, SyncAction};

        // 1. Dry-run with 0 actions
        let dry_clean = SyncReport {
            dry_run: true,
            plugin_count: 3,
            target_count: 2,
            ..Default::default()
        };
        let (out, err) = render_sync_report("sync", &dry_clean, false);
        assert!(out.contains("[dry-run]"), "{out:?}");
        assert!(out.contains("everything up to date"), "{out:?}");
        assert!(out.contains("(3 plugins across 2 targets)"), "{out:?}");
        assert!(err.is_empty(), "{err:?}");

        // 2. Dry-run with 2 planned actions
        let dry_planned = SyncReport {
            dry_run: true,
            plugin_count: 1,
            target_count: 2,
            actions: vec![
                SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some("claude".into()),
                    plugin_id: Some("demo".into()),
                    description: "would wire `demo` onto `claude` (enabled=true)".into(),
                    applied: false,
                    error: None,
                },
                SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some("codex".into()),
                    plugin_id: Some("demo".into()),
                    description: "would wire `demo` onto `codex` (enabled=true)".into(),
                    applied: false,
                    error: None,
                },
            ],
            ..Default::default()
        };
        let (out, err) = render_sync_report("sync", &dry_planned, false);
        assert!(out.contains("Dry run:"), "{out:?}");
        assert!(out.contains("2 planned changes"), "{out:?}");
        assert!(out.contains('→'), "{out:?}");
        assert!(!out.contains("phase "), "{out:?}");
        assert!(err.is_empty(), "{err:?}");

        // 3. Applied 2 changes + config_saved: true across labels
        let applied = SyncReport {
            dry_run: false,
            config_saved: true,
            plugin_count: 1,
            target_count: 2,
            actions: vec![
                SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some("claude".into()),
                    plugin_id: Some("demo".into()),
                    description: "wired `demo` onto `claude` (enabled=true)".into(),
                    applied: true,
                    error: None,
                },
                SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some("codex".into()),
                    plugin_id: Some("demo".into()),
                    description: "wired `demo` onto `codex` (enabled=true)".into(),
                    applied: true,
                    error: None,
                },
            ],
            ..Default::default()
        };
        for label in ["sync", "init", "add", "update"] {
            let (out, err) = render_sync_report(label, &applied, false);
            assert!(out.contains("2 changes"), "{label}: {out:?}");
            assert!(out.contains("saved tack.toml"), "{label}: {out:?}");
            assert!(out.contains('+') || out.contains('✔'), "{label}: {out:?}");
            assert!(!out.contains("Inited"), "{label}: {out:?}");
            assert!(!out.contains("phase "), "{label}: {out:?}");
            assert!(err.is_empty(), "{label}: {err:?}");
        }

        // 4. config_saved: true with 0 actions
        let saved_only = SyncReport {
            dry_run: false,
            config_saved: true,
            plugin_count: 1,
            target_count: 2,
            ..Default::default()
        };
        let (out, err) = render_sync_report("sync", &saved_only, false);
        assert!(out.contains("saved tack.toml"), "{out:?}");
        assert!(!out.contains("everything up to date"), "{out:?}");
        assert!(err.is_empty(), "{err:?}");

        // 5. Target error + plugin error + failed action
        let errored = SyncReport {
            dry_run: false,
            plugin_count: 2,
            target_count: 2,
            actions: vec![SyncAction {
                phase: 5,
                kind: ActionKind::WireSource,
                target_id: Some("codex".into()),
                plugin_id: Some("demo".into()),
                description: "failed wiring `demo` onto `codex`".into(),
                applied: false,
                error: Some("permission denied".into()),
            }],
            target_errors: BTreeMap::from([("claude".into(), "corrupt settings.json".into())]),
            plugin_errors: BTreeMap::from([("broken".into(), "missing manifest".into())]),
            ..Default::default()
        };
        let (out, err) = render_sync_report("sync", &errored, false);
        assert!(out.contains("finished with errors"), "{out:?}");
        assert!(out.contains('✗'), "{out:?}");
        assert!(err.contains("Errors:"), "{err:?}");
        assert!(err.contains("corrupt settings.json"), "{err:?}");
        assert!(err.contains("missing manifest"), "{err:?}");
        assert!(err.contains("permission denied"), "{err:?}");

        // 6. Singular counts, skipped action, cancelled init, and warnings + errors together
        let singular_skipped = SyncReport {
            dry_run: false,
            plugin_count: 1,
            target_count: 1,
            actions: vec![SyncAction {
                phase: 4,
                kind: ActionKind::WireSource,
                target_id: Some("codex".into()),
                plugin_id: Some("demo".into()),
                description: "skipped conflict on `codex`".into(),
                applied: false,
                error: None,
            }],
            warnings: vec!["standing warning".into()],
            plugin_errors: BTreeMap::from([("demo".into(), "source missing".into())]),
            ..Default::default()
        };
        let (out, err) = render_sync_report("sync", &singular_skipped, false);
        assert!(out.contains("finished with errors"), "{out:?}");
        assert!(out.contains("· skipped conflict on `codex`"), "{out:?}");
        assert!(err.contains("⚠ Warnings:\n  • standing warning"), "{err:?}");
        assert!(
            err.contains("\n\n✗ Errors:\n  • plugin `demo`: source missing"),
            "{err:?}"
        );

        let cancelled_init = SyncReport {
            dry_run: false,
            proposed_toml: Some("version = 1\n".into()),
            config_saved: false,
            plugin_count: 1,
            target_count: 1,
            actions: vec![SyncAction {
                phase: 3,
                kind: ActionKind::AdoptSource,
                target_id: Some("claude".into()),
                plugin_id: Some("demo".into()),
                description: "adopted `demo` from ~/projects/demo".into(),
                applied: false,
                error: None,
            }],
            ..Default::default()
        };
        let (out, err) = render_sync_report("init", &cancelled_init, false);
        assert!(out.contains("Init cancelled — no files written"), "{out:?}");
        assert!(!out.contains("everything up to date"), "{out:?}");
        assert!(!out.contains("adopted"), "{out:?}");
        assert!(!out.contains("· adopted"), "{out:?}");
        assert!(err.is_empty(), "{err:?}");

        // 7. Distinct affected target counts vs configured target_count.
        let single_target_applied = SyncReport {
            dry_run: false,
            plugin_count: 1,
            target_count: 6,
            actions: vec![
                SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some("claude".into()),
                    plugin_id: Some("demo".into()),
                    description: "wired `demo` onto `claude` (enabled=true)".into(),
                    applied: true,
                    error: None,
                },
                SyncAction {
                    phase: 4,
                    kind: ActionKind::WireSource,
                    target_id: Some("codex".into()),
                    plugin_id: Some("demo".into()),
                    description: "skipped conflict on `codex`".into(),
                    applied: false,
                    error: None,
                },
            ],
            ..Default::default()
        };
        let (out, _) = render_sync_report("sync", &single_target_applied, false);
        assert!(out.contains("Synced 1 change across 1 target"), "{out:?}");
        assert!(!out.contains("across 6 targets"), "{out:?}");

        let config_only_applied = SyncReport {
            dry_run: false,
            config_saved: true,
            plugin_count: 1,
            target_count: 6,
            actions: vec![SyncAction {
                phase: 4,
                kind: ActionKind::DisableInConfig,
                target_id: None,
                plugin_id: Some("demo".into()),
                description: "set `[plugins.demo].enabled = false`".into(),
                applied: true,
                error: None,
            }],
            ..Default::default()
        };
        let (out, _) = render_sync_report("sync", &config_only_applied, false);
        assert!(out.contains("Synced 1 change (saved tack.toml)"), "{out:?}");
        assert!(!out.contains("across"), "{out:?}");

        let single_target_dry = SyncReport {
            dry_run: true,
            plugin_count: 1,
            target_count: 6,
            actions: vec![SyncAction {
                phase: 5,
                kind: ActionKind::WireSource,
                target_id: Some("claude".into()),
                plugin_id: Some("demo".into()),
                description: "would wire `demo` onto `claude` (enabled=true)".into(),
                applied: false,
                error: None,
            }],
            ..Default::default()
        };
        let (out, _) = render_sync_report("sync", &single_target_dry, false);
        assert!(
            out.contains("Dry run: 1 planned change across 1 target"),
            "{out:?}"
        );
    }

    #[test]
    fn term_progress_ticker_animates_pauses_and_stops_cleanly_on_drop() {
        let sink = SharedSink::default();
        let mut progress = TermProgress::for_test(
            "Syncing",
            sink.clone(),
            false,
            std::time::Duration::from_millis(15),
        );

        progress.update("Scanning targets (1/4: demo)...");
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        let mut rendered_first = sink.snapshot();
        let mut braille_seen;
        loop {
            braille_seen = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
                .iter()
                .filter(|frame| rendered_first.contains(*frame))
                .count();
            if braille_seen >= 2 || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            rendered_first = sink.snapshot();
        }
        assert!(
            rendered_first.contains("\r\x1b[2K"),
            "expected clear+render sequence: {rendered_first:?}"
        );
        assert!(
            rendered_first.contains("Syncing... Scanning targets (1/4: demo)..."),
            "expected prefix and message: {rendered_first:?}"
        );
        assert!(
            braille_seen >= 2,
            "expected ticker thread to advance across multiple Braille frames: {rendered_first:?}"
        );

        progress.pause();
        let after_pause = sink.snapshot();
        assert!(
            after_pause.ends_with("\r\x1b[2K"),
            "pause() must clear the active progress line: {after_pause:?}"
        );
        let paused_len = sink.len();
        std::thread::sleep(std::time::Duration::from_millis(45));
        assert_eq!(
            sink.len(),
            paused_len,
            "ticker must remain silent while paused"
        );

        progress.update("Converging targets (1/4: demo)...");
        std::thread::sleep(std::time::Duration::from_millis(40));

        let drop_start = std::time::Instant::now();
        drop(progress);
        assert!(
            drop_start.elapsed() < std::time::Duration::from_secs(1),
            "Drop must join ticker thread promptly"
        );

        let after_drop = sink.snapshot();
        assert!(
            after_drop.contains("Converging targets (1/4: demo)..."),
            "expected resumed update before drop: {after_drop:?}"
        );
        assert!(
            after_drop.ends_with("\r\x1b[2K"),
            "Drop without finish() must clear final line: {after_drop:?}"
        );

        // Colored TTY mode truncates overly long UTF-8 messages safely and finishes idempotently.
        let colored_sink = SharedSink::default();
        let mut colored = TermProgress::for_test(
            "Checking status",
            colored_sink.clone(),
            true,
            std::time::Duration::from_millis(15),
        );
        let long_utf8 = "é".repeat(120);
        colored.update(&long_utf8);
        colored.finish();
        colored.finish();
        let colored_rendered = colored_sink.snapshot();
        assert!(
            colored_rendered.contains("\x1b[36m"),
            "{colored_rendered:?}"
        );
        assert!(colored_rendered.contains("..."), "{colored_rendered:?}");
        assert!(
            colored_rendered.ends_with("\r\x1b[2K"),
            "{colored_rendered:?}"
        );
    }

    fn strip_spinner_controls(s: &str) -> String {
        s.replace("\r\x1b[2K", "")
            .replace("\x1b[36m", "")
            .replace("\x1b[0m", "")
    }

    #[test]
    fn format_spinner_line_deduplicates_prefix_and_caps_visible_width() {
        let dedup_exact = format_spinner_line(
            "⠋",
            "Checking status",
            "Checking status (1/3: demo)...",
            false,
        );
        assert_eq!(dedup_exact, "\r\x1b[2K⠋ Checking status (1/3: demo)...");

        let dedup_case = format_spinner_line(
            "⠋",
            "Checking status",
            "checking status (1/3: demo)...",
            false,
        );
        assert_eq!(dedup_case, "\r\x1b[2K⠋ checking status (1/3: demo)...");

        let long_dedup = format_spinner_line(
            "⠋",
            "Checking status",
            &format!("Checking status {}", "a".repeat(120)),
            true,
        );
        let long_dedup_visible = strip_spinner_controls(&long_dedup);
        assert!(!long_dedup_visible.contains("Checking status..."));
        assert!(
            long_dedup_visible.chars().count() <= 78,
            "expected <= 78 visible chars, got {}: {long_dedup_visible:?}",
            long_dedup_visible.chars().count()
        );
        assert!(long_dedup_visible.ends_with("..."));

        let long_prefixed = format_spinner_line("⠋", "Checking status", &"b".repeat(120), true);
        let long_prefixed_visible = strip_spinner_controls(&long_prefixed);
        assert!(long_prefixed_visible.starts_with("⠋ Checking status... "));
        assert!(
            long_prefixed_visible.chars().count() <= 78,
            "expected <= 78 visible chars, got {}: {long_prefixed_visible:?}",
            long_prefixed_visible.chars().count()
        );
        assert!(long_prefixed_visible.ends_with("..."));
    }
}
