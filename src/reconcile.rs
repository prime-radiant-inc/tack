use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::adapters::agy::AgyAdapter;
use crate::adapters::claude::ClaudeAdapter;
use crate::adapters::codex::CodexAdapter;
use crate::adapters::evener::EvenerAdapter;
use crate::adapters::kimi::KimiAdapter;
use crate::adapters::qwen::QwenAdapter;
use crate::adapters::{
    AdapterContext, ObservedOrigin, ScannedPlugin, TargetAdapter, TargetStatus, safe_join_rel,
    split_optional_selector,
};
use crate::catalog::suggest_catalog_equivalents;
use crate::config::{ConfigDoc, PluginSpec, TackConfig, TargetConfig, TargetKind, TargetRole};
use crate::detect::{DetectedPlugin, detect_plugin};
use crate::fs_atomic::{BackupSession, CommandRunner};
use crate::git_store::{GitStore, LocalResolution, normalize_git_remote, resolve_local_checkout};
use crate::paths::{SourceProtection, TackPaths, canonicalize_or_normalize, validate_identifier};
use crate::state::{Disposition, NativeIds, PendingOp, PluginRecord, SyncMode, TackState};
use crate::{Result, TackError};

/// Default initial `tack.toml` template used when bootstrapping a new configuration.
pub const DEFAULT_BOOTSTRAP_TOML: &str = r#"version = 1
local_search_roots = ["~/projects", "~/src", "~/code"]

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

[targets.codex]
kind = "codex"
home = "~/.codex"
role = "primary"

[targets.evener]
kind = "evener"
home = "~/.config/evener"
role = "primary"

[targets.kimi]
kind = "kimi"
home = "~/.kimi-code"
role = "primary"

[targets.qwen]
kind = "qwen"
home = "~/.qwen"
role = "primary"

# Optional secondary profiles (only allowlisted plugins fan out here;
# pre-existing installs outside allow_plugins stay retained_unmanaged):
# [targets.claude-work]
# kind = "claude"
# home = "~/.claude-work"
# role = "secondary"
# allow_plugins = ["superpowers"]
"#;

/// Interactive resolution chosen when a `ManagedActive` plugin disappears or is disabled on one primary target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    RestoreToTarget,
    RemoveEverywhere,
    DisableEverywhere,
    ExcludeTarget,
    Skip,
}

/// Interactive resolution chosen when `[plugins.<id>]` was manually removed from `tack.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrphanResolution {
    UnwireManaged,
    RetainUnmanaged,
}

/// User-interaction abstraction for TTY prompts during bootstrap, adoption, conflicts, and orphans.
pub trait PromptIo {
    fn choose_ambiguous_checkout(
        &mut self,
        plugin_name: &str,
        candidates: &[PathBuf],
        remote_url: Option<&str>,
    ) -> Result<Option<PathBuf>>;

    fn confirm_catalog_equivalents(
        &mut self,
        plugin_name: &str,
        proposed: &BTreeMap<TargetKind, String>,
    ) -> Result<BTreeMap<TargetKind, String>>;

    fn resolve_single_target_conflict(
        &mut self,
        plugin_name: &str,
        target_id: &str,
        was_disabled: bool,
    ) -> Result<ConflictResolution>;

    fn resolve_manual_toml_orphan(
        &mut self,
        plugin_name: &str,
        targets: &[String],
    ) -> Result<OrphanResolution>;

    fn confirm_bootstrap(&mut self, proposed_toml: &str) -> Result<bool>;
}

/// Non-interactive fallback [`PromptIo`] implementation that rejects interactive-only choices cleanly.
#[derive(Debug, Clone, Default)]
pub struct NonInteractivePromptIo;

impl PromptIo for NonInteractivePromptIo {
    fn choose_ambiguous_checkout(
        &mut self,
        plugin_name: &str,
        candidates: &[PathBuf],
        _remote_url: Option<&str>,
    ) -> Result<Option<PathBuf>> {
        Err(ambiguous_checkout_error(plugin_name, candidates))
    }

    fn confirm_catalog_equivalents(
        &mut self,
        _plugin_name: &str,
        proposed: &BTreeMap<TargetKind, String>,
    ) -> Result<BTreeMap<TargetKind, String>> {
        Ok(proposed.clone())
    }

    fn resolve_single_target_conflict(
        &mut self,
        _plugin_name: &str,
        _target_id: &str,
        _was_disabled: bool,
    ) -> Result<ConflictResolution> {
        Ok(ConflictResolution::Skip)
    }

    fn resolve_manual_toml_orphan(
        &mut self,
        _plugin_name: &str,
        _targets: &[String],
    ) -> Result<OrphanResolution> {
        Ok(OrphanResolution::RetainUnmanaged)
    }

    fn confirm_bootstrap(&mut self, _proposed_toml: &str) -> Result<bool> {
        Ok(true)
    }
}

/// Live progress reporter invoked across target scanning, plugin detection, convergence, and status inspection.
pub trait ProgressReporter {
    fn update(&mut self, message: &str);
    fn pause(&mut self) {}
    fn finish(&mut self) {}
}

/// Silent [`ProgressReporter`] implementation used by non-progress reconciliation entrypoints.
#[derive(Debug, Clone, Default)]
pub struct NoopProgress;

impl ProgressReporter for NoopProgress {
    fn update(&mut self, _message: &str) {}
}

/// Execution options controlling dry-run planning, non-interactive safety, and filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub non_interactive: bool,
    pub restore_missing: bool,
    pub filter_plugins: Vec<String>,
    pub filter_targets: Vec<String>,
}

/// Serializable per-`(plugin, target)` cell status rendered by `tack status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "kebab-case")]
pub enum CellStatus {
    Uninitialized,
    Live(PathBuf),
    StagedCurrent,
    Catalog(String),
    CacheStale,
    HookApprovalNeeded,
    SnapshotDrift(String),
    Disabled,
    Missing,
    Unsupported,
    Excluded,
    Error(String),
}

impl From<TargetStatus> for CellStatus {
    fn from(value: TargetStatus) -> Self {
        match value {
            TargetStatus::Uninitialized => Self::Uninitialized,
            TargetStatus::Live(p) => Self::Live(p),
            TargetStatus::StagedCurrent => Self::StagedCurrent,
            TargetStatus::Catalog(sel) => Self::Catalog(sel),
            TargetStatus::CacheStale => Self::CacheStale,
            TargetStatus::HookApprovalNeeded => Self::HookApprovalNeeded,
            TargetStatus::SnapshotDrift(msg) => Self::SnapshotDrift(msg),
            TargetStatus::Disabled => Self::Disabled,
            TargetStatus::Missing => Self::Missing,
            TargetStatus::Unsupported => Self::Unsupported,
        }
    }
}

/// Single plugin row in [`StatusMatrix`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRow {
    pub tack_id: String,
    pub kind: String,
    pub enabled: bool,
    pub cells: BTreeMap<String, CellStatus>,
}

/// Full plugins × targets status matrix produced by [`collect_status`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusMatrix {
    pub rows: Vec<StatusRow>,
    #[serde(default)]
    pub notices: Vec<String>,
    pub warnings: Vec<String>,
}

/// Classification of a planned or executed reconciliation action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    BootstrapConfig,
    RebootstrapTargetBaseline,
    AdoptSource,
    AdoptCatalog,
    AdoptGitPendingClone,
    RecordIgnoredDisabled,
    RecordRetainedUnmanaged,
    UnwireOrphan,
    UnwireCatalogForMigration,
    WireSource,
    WireCatalog,
    EnablePlugin,
    DisablePlugin,
    SuspendUnsupported,
    RemoveFromConfig,
    DisableInConfig,
    ExcludeTargetInConfig,
}

/// Individual action planned (under `--dry-run`) or executed during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAction {
    pub phase: u8,
    pub kind: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    pub description: String,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Structured summary of `bootstrap_init` or `reconcile_sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_toml: Option<String>,
    pub config_saved: bool,
    #[serde(default)]
    pub plugin_count: usize,
    #[serde(default)]
    pub target_count: usize,
    pub actions: Vec<SyncAction>,
    pub target_errors: BTreeMap<String, String>,
    pub plugin_errors: BTreeMap<String, String>,
    #[serde(default)]
    pub notices: Vec<String>,
    pub warnings: Vec<String>,
}

impl SyncReport {
    /// Return `true` when any per-target error, per-plugin error, or action error occurred.
    pub fn has_errors(&self) -> bool {
        !self.target_errors.is_empty()
            || !self.plugin_errors.is_empty()
            || self.actions.iter().any(|a| a.error.is_some())
    }
}

/// Registry mapping each [`TargetKind`] to its [`TargetAdapter`] implementation.
pub struct AdapterRegistry {
    adapters: BTreeMap<TargetKind, Box<dyn TargetAdapter>>,
}

impl Default for AdapterRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AdapterRegistry {
    /// Build a registry containing all six production harness adapters.
    pub fn new() -> Self {
        Self::with_kimi_adapter(KimiAdapter::new())
    }

    /// Build a registry with a custom Kimi running-process detector for deterministic testing.
    pub fn with_kimi_process_detector(detector: Box<dyn Fn(&Path) -> bool>) -> Self {
        Self::with_kimi_adapter(KimiAdapter::with_process_detector(detector))
    }

    fn with_kimi_adapter(kimi: KimiAdapter) -> Self {
        let mut reg = Self {
            adapters: BTreeMap::new(),
        };
        reg.register(Box::new(AgyAdapter));
        reg.register(Box::new(ClaudeAdapter));
        reg.register(Box::new(CodexAdapter));
        reg.register(Box::new(EvenerAdapter));
        reg.register(Box::new(kimi));
        reg.register(Box::new(QwenAdapter));
        reg
    }

    /// Register or replace the adapter for `adapter.kind()`.
    pub fn register(&mut self, adapter: Box<dyn TargetAdapter>) {
        self.adapters.insert(adapter.kind(), adapter);
    }

    /// Borrow the adapter registered for `kind`.
    pub fn get(&self, kind: TargetKind) -> Result<&dyn TargetAdapter> {
        self.adapters
            .get(&kind)
            .map(|b| b.as_ref())
            .ok_or_else(|| TackError::Config {
                path: None,
                message: format!("no TargetAdapter registered for harness kind `{kind}`"),
            })
    }
}

/// Shared non-owning context passed to [`collect_status`], [`bootstrap_init`], and [`reconcile_sync`].
pub struct ReconcileContext<'a> {
    pub user_home: &'a Path,
    pub paths: &'a TackPaths,
    pub runner: &'a dyn CommandRunner,
    pub adapters: &'a AdapterRegistry,
}

/// Construct a [`SourceProtection`] guard protecting all configured/adopted/worktree source roots
/// and marking all configured targets' harness-managed directories and staging directories.
pub fn build_source_protection(
    config: &TackConfig,
    _state: &TackState,
    user_home: &Path,
    paths: &TackPaths,
    extra_protected_roots: &[PathBuf],
) -> Result<SourceProtection> {
    let git_store = GitStore::new(paths.repos_dir.clone(), paths.worktrees_dir.clone(), true);
    let mut protected_roots = Vec::new();

    for spec in config.plugins.values() {
        match spec {
            PluginSpec::Source {
                path: Some(_),
                subpath,
                ..
            } => {
                if let Some(base) = spec.expanded_path(user_home) {
                    if let Some(sub) = subpath.as_deref()
                        && let Some(joined) = safe_join_rel(&base, sub)
                    {
                        protected_roots.push(joined);
                    }
                    protected_roots.push(base);
                }
            }
            PluginSpec::Source {
                git: Some(url),
                rev,
                subpath,
                ..
            } => {
                if let Ok(wt) = git_store.expected_worktree_path(url, rev.as_deref()) {
                    if let Some(sub) = subpath.as_deref()
                        && let Some(joined) = safe_join_rel(&wt, sub)
                    {
                        protected_roots.push(joined);
                    }
                    protected_roots.push(wt);
                }
            }
            _ => {}
        }
    }
    protected_roots.extend(extra_protected_roots.iter().cloned());

    let mut harness_managed_roots = Vec::new();
    for target in config.targets.values() {
        let home = target.expanded_home(user_home);
        match target.kind {
            TargetKind::Agy => harness_managed_roots.push(home.join("config/plugins")),
            TargetKind::Claude => harness_managed_roots.push(home.join("plugins")),
            TargetKind::Codex => {
                harness_managed_roots.push(home.join("plugins"));
                harness_managed_roots.push(home.join("skills"));
            }
            TargetKind::Evener => harness_managed_roots.push(home.join("plugins")),
            TargetKind::Kimi => harness_managed_roots.push(home.join("plugins")),
            TargetKind::Qwen => harness_managed_roots.push(home.join("extensions")),
        }
    }
    harness_managed_roots.push(paths.claude_mp_dir.clone());
    harness_managed_roots.push(paths.codex_mp_dir.clone());
    harness_managed_roots.push(paths.evener_mp_dir.clone());
    harness_managed_roots.push(paths.qwen_sources_dir.clone());

    SourceProtection::new(protected_roots, harness_managed_roots)
}

/// Read-only inspection producing the verified plugins × targets [`StatusMatrix`].
pub fn collect_status(
    ctx: &ReconcileContext<'_>,
    config: &TackConfig,
    state: &TackState,
    filter_plugins: &[String],
    filter_targets: &[String],
) -> Result<StatusMatrix> {
    collect_status_with_progress(
        ctx,
        config,
        state,
        filter_plugins,
        filter_targets,
        &mut NoopProgress,
    )
}

/// Read-only inspection producing the verified plugins × targets [`StatusMatrix`] while emitting progress updates.
pub fn collect_status_with_progress(
    ctx: &ReconcileContext<'_>,
    config: &TackConfig,
    state: &TackState,
    filter_plugins: &[String],
    filter_targets: &[String],
    progress: &mut dyn ProgressReporter,
) -> Result<StatusMatrix> {
    validate_target_filters(config, filter_targets)?;

    let target_ids: Vec<String> = config
        .targets
        .keys()
        .filter(|tid| filter_targets.is_empty() || filter_targets.contains(*tid))
        .cloned()
        .collect();
    let plugin_ids: Vec<String> = config
        .plugins
        .keys()
        .filter(|pid| filter_plugins.is_empty() || filter_plugins.contains(*pid))
        .cloned()
        .collect();

    let mut matrix = StatusMatrix::default();
    for op in state.pending_ops() {
        matrix.warnings.push(format!(
            "incomplete pending operation from previous run: target=`{}`, plugin=`{}`, action=`{}` (started {})",
            op.target_id, op.plugin_key, op.action, op.started_at
        ));
    }

    let git_store = GitStore::new(
        ctx.paths.repos_dir.clone(),
        ctx.paths.worktrees_dir.clone(),
        true,
    );
    let agy_configured = target_ids.iter().any(|tid| {
        config
            .targets
            .get(tid)
            .is_some_and(|t| t.kind == TargetKind::Agy)
    });

    let total_plugins = plugin_ids.len();
    for (idx, tack_id) in plugin_ids.into_iter().enumerate() {
        progress.update(&format!(
            "Checking status ({}/{total_plugins}: {tack_id})...",
            idx + 1
        ));
        let spec = &config.plugins[&tack_id];
        let detected_opt = match spec {
            PluginSpec::Source {
                path,
                git,
                rev,
                subpath,
                ..
            } => {
                let root_opt = if path.is_some() {
                    let base = spec.expanded_path(ctx.user_home).unwrap();
                    match resolve_plugin_root(&base, subpath.as_deref()) {
                        Ok(p) => Some(p),
                        Err(err) => {
                            matrix
                                .warnings
                                .push(format!("plugin `{tack_id}` invalid subpath: {err}"));
                            None
                        }
                    }
                } else if let Some(url) = git.as_deref() {
                    match git_store.existing_worktree_path(url, rev.as_deref()) {
                        Ok(Some(wt)) => match resolve_plugin_root(&wt, subpath.as_deref()) {
                            Ok(p) => Some(p),
                            Err(err) => {
                                matrix
                                    .warnings
                                    .push(format!("plugin `{tack_id}` invalid subpath: {err}"));
                                None
                            }
                        },
                        Ok(None) => {
                            matrix.warnings.push(format!(
                                "plugin `{tack_id}` git worktree is not cloned yet (pending clone of {url}); run `tack sync`"
                            ));
                            None
                        }
                        Err(err) => {
                            matrix
                                .warnings
                                .push(format!("plugin `{tack_id}` git location error: {err}"));
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(plugin_root) = root_opt {
                    match detect_plugin(&plugin_root) {
                        Ok(det) => {
                            if agy_configured
                                && let Some(agy) = det.agy.as_ref()
                                && target_ids.iter().any(|tid| {
                                    config.targets[tid].kind == TargetKind::Agy
                                        && config.target_accepts_plugin(tid, &tack_id)
                                })
                            {
                                for warn in &agy.warnings {
                                    matrix
                                        .warnings
                                        .push(format!("plugin `{tack_id}` (agy): {warn}"));
                                }
                            }
                            Some(det)
                        }
                        Err(err) => {
                            matrix.warnings.push(format!(
                                "plugin `{tack_id}` capability detection failed: {err}"
                            ));
                            None
                        }
                    }
                } else {
                    None
                }
            }
            PluginSpec::Catalog { .. } => None,
        };

        let mut cells = BTreeMap::new();
        for target_id in &target_ids {
            if !config.target_accepts_plugin(target_id, &tack_id) {
                cells.insert(target_id.clone(), CellStatus::Excluded);
                continue;
            }
            let target = &config.targets[target_id];
            let adapter = ctx.adapters.get(target.kind)?;
            let home = target.expanded_home(ctx.user_home);
            match adapter.status(
                target_id,
                &home,
                &tack_id,
                spec,
                detected_opt.as_ref(),
                state,
            ) {
                Ok(ts) => {
                    if ts == TargetStatus::HookApprovalNeeded {
                        matrix.notices.push(format!(
                            "{target_id}: approve hooks for `{tack_id}` in Codex TUI"
                        ));
                    }
                    cells.insert(target_id.clone(), CellStatus::from(ts));
                }
                Err(err) => {
                    matrix.warnings.push(format!(
                        "target `{target_id}` error checking `{tack_id}`: {err}"
                    ));
                    cells.insert(target_id.clone(), CellStatus::Error(err.to_string()));
                }
            }
        }

        matrix.rows.push(StatusRow {
            tack_id,
            kind: match spec {
                PluginSpec::Source { .. } => "source".to_string(),
                PluginSpec::Catalog { .. } => "catalog".to_string(),
            },
            enabled: spec.is_enabled(),
            cells,
        });
    }

    progress.finish();
    Ok(matrix)
}

/// Phase 1 entry point (`tack init [--dry-run]`): scan targets, propose initial `tack.toml`
/// (keeping secondary allowlists at `["superpowers"]` and recording other secondary installs as
/// `RetainedUnmanaged`), and save `tack.toml` + baseline `state.json` unless `--dry-run` or declined.
///
/// Mutating callers (`!options.dry_run`) are expected to hold [`crate::fs_atomic::TackLock`].
pub fn bootstrap_init(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
) -> Result<SyncReport> {
    bootstrap_init_with_progress(ctx, options, prompt, &mut NoopProgress)
}

/// Phase 1 entry point (`tack init [--dry-run]`) with live progress reporting.
///
/// Mutating callers (`!options.dry_run`) are expected to hold [`crate::fs_atomic::TackLock`].
pub fn bootstrap_init_with_progress(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    progress: &mut dyn ProgressReporter,
) -> Result<SyncReport> {
    bootstrap_init_with_template_and_progress(
        ctx,
        options,
        prompt,
        DEFAULT_BOOTSTRAP_TOML,
        progress,
    )
}

/// Phase 1 entry point using an explicit bootstrap template TOML string.
pub fn bootstrap_init_with_template(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    template_toml: &str,
) -> Result<SyncReport> {
    bootstrap_init_with_template_and_progress(
        ctx,
        options,
        prompt,
        template_toml,
        &mut NoopProgress,
    )
}

/// Phase 1 entry point using an explicit bootstrap template TOML string and live progress reporting.
pub fn bootstrap_init_with_template_and_progress(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    template_toml: &str,
    progress: &mut dyn ProgressReporter,
) -> Result<SyncReport> {
    if std::fs::symlink_metadata(&ctx.paths.config_path).is_ok() {
        return Err(TackError::Config {
            path: Some(ctx.paths.config_path.clone()),
            message: "config file already exists; run `tack sync` instead of `tack init`"
                .to_string(),
        });
    }

    let mut report = SyncReport {
        dry_run: options.dry_run,
        ..Default::default()
    };
    let boot = run_bootstrap_phase(ctx, options, prompt, template_toml, &mut report, progress)?;
    populate_report_counts(&mut report, boot.config.parsed(), options);
    progress.finish();
    Ok(report)
}

/// Run all five §9.2 reconciliation phases (`Bootstrap -> Scan & Orphan Check -> Outbound Adoption -> Conflict Check -> Inbound Convergence`).
///
/// Under `options.dry_run`, performs zero filesystem writes, zero `BackupSession` dir creation,
/// zero git clones/fetches/prunes, and zero mutating `CommandRunner` invocations.
/// Mutating callers (`!options.dry_run`) are expected to hold [`crate::fs_atomic::TackLock`].
pub fn reconcile_sync(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
) -> Result<SyncReport> {
    reconcile_sync_with_progress(ctx, options, prompt, &mut NoopProgress)
}

/// Run all five §9.2 reconciliation phases while emitting live progress updates.
///
/// Under `options.dry_run`, performs zero filesystem writes, zero `BackupSession` dir creation,
/// zero git clones/fetches/prunes, and zero mutating `CommandRunner` invocations.
/// Mutating callers (`!options.dry_run`) are expected to hold [`crate::fs_atomic::TackLock`].
pub fn reconcile_sync_with_progress(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    progress: &mut dyn ProgressReporter,
) -> Result<SyncReport> {
    let mut report = SyncReport {
        dry_run: options.dry_run,
        ..Default::default()
    };

    let config_exists = match std::fs::symlink_metadata(&ctx.paths.config_path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(TackError::IoAt {
                path: ctx.paths.config_path.clone(),
                source,
            });
        }
    };

    let (
        mut working_config,
        mut working_state,
        just_bootstrapped,
        mut detected_plugins,
        mut pending_clone_urls,
        mut plugin_root_unreadable,
        mut extra_protected_roots,
        mut state_dirty,
    ) = if !config_exists {
        let boot = run_bootstrap_phase(
            ctx,
            options,
            prompt,
            DEFAULT_BOOTSTRAP_TOML,
            &mut report,
            progress,
        )?;
        if !options.dry_run && !boot.confirmed {
            populate_report_counts(&mut report, boot.config.parsed(), options);
            progress.finish();
            return Ok(report);
        }
        (
            boot.config,
            boot.state,
            true,
            boot.detected_plugins,
            boot.pending_clone_urls,
            boot.plugin_root_unreadable,
            boot.extra_protected_roots,
            boot.state_dirty,
        )
    } else {
        let doc = ConfigDoc::load(&ctx.paths.config_path)?;
        validate_target_filters(doc.parsed(), &options.filter_targets)?;
        let canon_cfg_path = canonicalize_or_normalize(&ctx.paths.config_path)?;
        let state = TackState::load_or_new(&ctx.paths.state_path, &canon_cfg_path)?;
        (
            doc,
            state,
            false,
            BTreeMap::new(),
            BTreeMap::new(),
            HashSet::new(),
            Vec::new(),
            false,
        )
    };

    // Audit any interrupted write-ahead operations before scanning/reconciling.
    let mut pending_op_keys = HashSet::new();
    for op in working_state.pending_ops() {
        report.warnings.push(format!(
            "recovering incomplete pending operation: target=`{}`, plugin=`{}`, action=`{}` (started {})",
            op.target_id, op.plugin_key, op.action, op.started_at
        ));
        pending_op_keys.insert((op.target_id.clone(), op.plugin_key.clone()));
    }

    // Phase 2: Target baselines, target scans, and orphaned-config check.
    let target_ids: Vec<String> = working_config.parsed().targets.keys().cloned().collect();
    for target_id in &target_ids {
        let target_cfg = &working_config.parsed().targets[target_id];
        let canon_home = canonicalize_or_normalize(&target_cfg.expanded_home(ctx.user_home))?;
        if working_state.target_needs_rebootstrap(target_id, target_cfg.kind, &canon_home) {
            if working_state.targets.contains_key(target_id) {
                report.actions.push(SyncAction {
                    phase: 2,
                    kind: ActionKind::RebootstrapTargetBaseline,
                    target_id: Some(target_id.clone()),
                    plugin_id: None,
                    description: format!(
                        "re-bootstrap baseline for target `{target_id}` ({}, {})",
                        target_cfg.kind,
                        canon_home.display()
                    ),
                    applied: !options.dry_run,
                    error: None,
                });
                working_state.reset_target_baseline(target_id, target_cfg.kind, &canon_home);
            } else {
                working_state.register_target(target_id, target_cfg.kind, &canon_home);
            }
            state_dirty = true;
        }
    }

    let scan_out = scan_all_targets(
        ctx,
        working_config.parsed(),
        &working_state,
        options,
        &mut report,
        progress,
    )?;
    let mut failed_targets = scan_out.failed_targets;
    let uninitialized_targets = scan_out.uninitialized_targets;
    let scanned_by_target = scan_out.scanned_by_target;

    // Phase 2C: Orphaned-config check (manual deletion of [plugins.<id>] in tack.toml).
    let mut unwire_queue: Vec<(String, String)> = Vec::new();
    let mut orphan_skip_keys: HashSet<String> = HashSet::new();
    let mut orphan_skip_records: Vec<(String, PluginRecord)> = Vec::new();

    let orphaned = collect_orphaned_plugins(working_config.parsed(), &working_state, options);
    for (orphan_key, orphan_targets) in orphaned {
        orphan_skip_keys.insert(orphan_key.clone());
        for tid in &orphan_targets {
            if let Some(rec) = working_state.record(tid, &orphan_key) {
                orphan_skip_records.push((tid.clone(), rec.clone()));
            }
        }

        if options.dry_run {
            report.actions.push(SyncAction {
                phase: 2,
                kind: ActionKind::UnwireOrphan,
                target_id: None,
                plugin_id: Some(orphan_key.clone()),
                description: format!(
                    "orphan plugin `{orphan_key}` removed from tack.toml while still managed on [{}] (would prompt to unwire or retain)",
                    orphan_targets.join(", ")
                ),
                applied: false,
                error: None,
            });
        } else if options.non_interactive {
            report.warnings.push(format!(
                "plugin `{orphan_key}` was removed from tack.toml while still managed on [{}]; run interactively or `tack rm {orphan_key}` to unwire",
                orphan_targets.join(", ")
            ));
        } else {
            progress.pause();
            match prompt.resolve_manual_toml_orphan(&orphan_key, &orphan_targets)? {
                OrphanResolution::UnwireManaged => {
                    for tid in orphan_targets {
                        if options.filter_targets.is_empty()
                            || options.filter_targets.contains(&tid)
                        {
                            unwire_queue.push((tid, orphan_key.clone()));
                        } else {
                            report.warnings.push(format!(
                                "skipping orphan unwire of `{orphan_key}` on non-filtered target `{tid}` due to --target filter"
                            ));
                        }
                    }
                }
                OrphanResolution::RetainUnmanaged => {
                    for tid in orphan_targets {
                        if options.filter_targets.is_empty()
                            || options.filter_targets.contains(&tid)
                        {
                            if let Some(mut rec) = working_state.record(&tid, &orphan_key).cloned()
                            {
                                rec.disposition = Disposition::RetainedUnmanaged;
                                rec.owned_by_tack = false;
                                rec.mode = SyncMode::Unmanaged;
                                rec.source_digest = None;
                                rec.installed_digest = None;
                                working_state.checkpoint_record(
                                    &ctx.paths.state_path,
                                    &tid,
                                    &orphan_key,
                                    Some(rec),
                                )?;
                                report.actions.push(SyncAction {
                                    phase: 2,
                                    kind: ActionKind::RecordRetainedUnmanaged,
                                    target_id: Some(tid),
                                    plugin_id: Some(orphan_key.clone()),
                                    description: format!(
                                        "marked removed plugin `{orphan_key}` as retained_unmanaged"
                                    ),
                                    applied: true,
                                    error: None,
                                });
                            }
                        } else {
                            report.warnings.push(format!(
                                "skipping orphan retain_unmanaged for `{orphan_key}` on non-filtered target `{tid}` due to --target filter"
                            ));
                        }
                    }
                }
            }
        }
    }

    // Pre-Phase 3: Resolve and detect configured Source plugins so Phase 3 matches existing plugins by native_id/path.
    if !just_bootstrapped {
        detect_configured_source_plugins(
            ctx,
            working_config.parsed(),
            options,
            &mut detected_plugins,
            &mut pending_clone_urls,
            &mut plugin_root_unreadable,
            &mut extra_protected_roots,
            &mut report,
            progress,
        )?;
    }

    // Phase 3: Outbound Adoption (Primary Harnesses -> tack.toml), skipped if we literally just bootstrapped Phase 1.
    let mut config_dirty = false;
    if !just_bootstrapped {
        let phase3_guard = build_source_protection(
            working_config.parsed(),
            &working_state,
            ctx.user_home,
            ctx.paths,
            &extra_protected_roots,
        )?;
        let adoption = run_phase3_outbound_adoption(
            ctx,
            options,
            prompt,
            false,
            &phase3_guard,
            &scanned_by_target,
            &failed_targets,
            &orphan_skip_keys,
            &orphan_skip_records,
            &mut working_config,
            &mut working_state,
            &mut detected_plugins,
            &mut pending_clone_urls,
            &mut extra_protected_roots,
            &mut report,
            progress,
        )?;
        config_dirty = adoption.config_dirty;
        state_dirty |= adoption.state_dirty;
    }

    // Persist tack.toml immediately after Phase 3 adoption (before Phase 5 mutations), and baseline state updates if any.
    let mut backups: Option<BackupSession> = None;
    if !options.dry_run {
        if config_dirty {
            let b = ensure_backups(&mut backups, &ctx.paths.backups_dir)?;
            working_config.save(b, &ctx.paths.config_path)?;
            report.config_saved = true;
        }
        if state_dirty {
            working_state.save(&ctx.paths.state_path)?;
        }
    }

    let guard = build_source_protection(
        working_config.parsed(),
        &working_state,
        ctx.user_home,
        ctx.paths,
        &extra_protected_roots,
    )?;

    // Phase 4: Conflict Check (catalog <-> source transitions + single-target removals/disables).
    let mut conflict_skip: HashSet<(String, String)> = HashSet::new();
    let mut remove_everywhere_ids: HashSet<String> = HashSet::new();
    let mut failed_ops: HashSet<(String, String)> = HashSet::new();
    let mut phase4_config_dirty = false;

    run_phase4_transitions_and_conflicts(
        ctx,
        options,
        prompt,
        just_bootstrapped,
        &guard,
        &detected_plugins,
        &plugin_root_unreadable,
        &pending_op_keys,
        &uninitialized_targets,
        &mut failed_targets,
        &mut failed_ops,
        &mut working_config,
        &mut working_state,
        &mut backups,
        &mut conflict_skip,
        &mut unwire_queue,
        &mut remove_everywhere_ids,
        &mut phase4_config_dirty,
        &mut report,
        progress,
    )?;

    if !options.dry_run && phase4_config_dirty {
        let b = ensure_backups(&mut backups, &ctx.paths.backups_dir)?;
        working_config.save(b, &ctx.paths.config_path)?;
        report.config_saved = true;
    }

    // Phase 5: Inbound Convergence (tack.toml -> Harnesses).
    run_phase5_convergence(
        ctx,
        options,
        &guard,
        &scanned_by_target,
        &detected_plugins,
        &pending_clone_urls,
        &plugin_root_unreadable,
        &uninitialized_targets,
        &conflict_skip,
        &remove_everywhere_ids,
        &unwire_queue,
        &mut failed_targets,
        &mut failed_ops,
        working_config.parsed(),
        &mut working_state,
        &mut backups,
        &mut report,
        progress,
    )?;

    // Clean up any verified-resolved stale PendingOps on healthy targets.
    if !options.dry_run && !working_state.pending_ops().is_empty() {
        let mut stale_to_clear: BTreeSet<(String, String)> = BTreeSet::new();
        for op in working_state.pending_ops() {
            if failed_targets.contains(&op.target_id)
                || uninitialized_targets.contains(&op.target_id)
                || failed_ops.contains(&(op.target_id.clone(), op.plugin_key.clone()))
            {
                continue;
            }
            if !options.filter_targets.is_empty() && !options.filter_targets.contains(&op.target_id)
            {
                continue;
            }
            if !options.filter_plugins.is_empty()
                && !options.filter_plugins.contains(&op.plugin_key)
            {
                continue;
            }
            if plugin_root_unreadable.contains(&op.plugin_key)
                || pending_clone_urls.contains_key(&op.plugin_key)
            {
                continue;
            }
            let rec = working_state.record(&op.target_id, &op.plugin_key);
            let cfg = working_config.parsed();
            let resolved = match (
                cfg.targets.get(&op.target_id),
                cfg.plugins.get(&op.plugin_key),
            ) {
                (None, _) | (_, None) => rec.is_none(),
                (Some(target_cfg), Some(spec)) => {
                    if !cfg.target_accepts_plugin(&op.target_id, &op.plugin_key) {
                        rec.is_none_or(|r| !r.owned_by_tack)
                    } else if !is_natively_supported(
                        spec,
                        detected_plugins.get(&op.plugin_key),
                        target_cfg.kind,
                    ) {
                        rec.is_none_or(|r| {
                            !r.owned_by_tack
                                || matches!(
                                    r.disposition,
                                    Disposition::SuspendedUnsupported
                                        | Disposition::RetainedUnmanaged
                                )
                        })
                    } else {
                        false
                    }
                }
            };
            if resolved {
                stale_to_clear.insert((op.target_id.clone(), op.plugin_key.clone()));
            }
        }
        for (tid, pkey) in stale_to_clear {
            let existing_rec = working_state.record(&tid, &pkey).cloned();
            working_state.checkpoint_record(&ctx.paths.state_path, &tid, &pkey, existing_rec)?;
        }
    }

    populate_report_counts(&mut report, working_config.parsed(), options);
    progress.finish();
    Ok(report)
}

fn populate_report_counts(report: &mut SyncReport, config: &TackConfig, options: &SyncOptions) {
    report.plugin_count = config
        .plugins
        .keys()
        .filter(|pid| options.filter_plugins.is_empty() || options.filter_plugins.contains(*pid))
        .count();
    report.target_count = config
        .targets
        .keys()
        .filter(|tid| options.filter_targets.is_empty() || options.filter_targets.contains(*tid))
        .count();
}

struct ScanOutcome {
    failed_targets: HashSet<String>,
    uninitialized_targets: HashSet<String>,
    scanned_by_target: BTreeMap<String, Vec<ScannedPlugin>>,
}

struct AdoptionOutcome {
    config_dirty: bool,
    state_dirty: bool,
}

struct BootstrapOutcome {
    config: ConfigDoc,
    state: TackState,
    confirmed: bool,
    detected_plugins: BTreeMap<String, DetectedPlugin>,
    pending_clone_urls: BTreeMap<String, String>,
    plugin_root_unreadable: HashSet<String>,
    extra_protected_roots: Vec<PathBuf>,
    state_dirty: bool,
}

fn run_bootstrap_phase(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    template_toml: &str,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<BootstrapOutcome> {
    let mut working_config: ConfigDoc = template_toml.parse()?;
    validate_target_filters(working_config.parsed(), &options.filter_targets)?;

    let canon_cfg_path = canonicalize_or_normalize(&ctx.paths.config_path)?;
    let mut working_state = TackState::load_or_new(&ctx.paths.state_path, &canon_cfg_path)?;

    for (target_id, target_cfg) in &working_config.parsed().targets {
        let canon_home = canonicalize_or_normalize(&target_cfg.expanded_home(ctx.user_home))?;
        working_state.register_target(target_id, target_cfg.kind, &canon_home);
    }

    let scan_out = scan_all_targets(
        ctx,
        working_config.parsed(),
        &working_state,
        options,
        report,
        progress,
    )?;
    let phase3_guard = build_source_protection(
        working_config.parsed(),
        &working_state,
        ctx.user_home,
        ctx.paths,
        &[],
    )?;

    let mut detected_plugins = BTreeMap::new();
    let mut pending_clone_urls = BTreeMap::new();
    let mut plugin_root_unreadable = HashSet::new();
    let mut extra_protected_roots = Vec::new();
    let empty_set = HashSet::new();

    // Defer git clones during proposal so declining `confirm_bootstrap` leaves zero disk artifacts.
    let _adoption = run_phase3_outbound_adoption(
        ctx,
        options,
        prompt,
        true,
        &phase3_guard,
        &scan_out.scanned_by_target,
        &scan_out.failed_targets,
        &empty_set,
        &[],
        &mut working_config,
        &mut working_state,
        &mut detected_plugins,
        &mut pending_clone_urls,
        &mut extra_protected_roots,
        report,
        progress,
    )?;

    // Record any pre-existing secondary target installs NOT in allow_plugins as RetainedUnmanaged.
    for (target_id, target_cfg) in &working_config.parsed().targets {
        if target_cfg.role != TargetRole::Secondary || scan_out.failed_targets.contains(target_id) {
            continue;
        }
        let Some(entries) = scan_out.scanned_by_target.get(target_id) else {
            continue;
        };
        for scanned in entries {
            if is_secondary_allowlisted(
                target_cfg,
                working_config.parsed(),
                &detected_plugins,
                scanned,
            ) {
                continue;
            }
            if record_unmanaged_in_state(
                &mut working_state,
                target_id,
                scanned,
                Disposition::RetainedUnmanaged,
            ) {
                report.actions.push(SyncAction {
                    phase: 1,
                    kind: ActionKind::RecordRetainedUnmanaged,
                    target_id: Some(target_id.clone()),
                    plugin_id: Some(scanned.native_id.clone()),
                    description: format!(
                        "recorded pre-existing secondary plugin `{}` on `{target_id}` as retained_unmanaged",
                        scanned.selector
                    ),
                    applied: false,
                    error: None,
                });
            }
        }
    }

    let proposed_toml = working_config.to_string();
    report.proposed_toml = Some(proposed_toml.clone());

    if options.dry_run {
        report.actions.push(SyncAction {
            phase: 1,
            kind: ActionKind::BootstrapConfig,
            target_id: None,
            plugin_id: None,
            description: format!(
                "would create {} and baseline state {}",
                ctx.paths.config_path.display(),
                ctx.paths.state_path.display()
            ),
            applied: false,
            error: None,
        });
        return Ok(BootstrapOutcome {
            config: working_config,
            state: working_state,
            confirmed: false,
            detected_plugins,
            pending_clone_urls,
            plugin_root_unreadable,
            extra_protected_roots,
            state_dirty: false,
        });
    }

    let confirmed = if options.non_interactive {
        true
    } else {
        progress.pause();
        prompt.confirm_bootstrap(&proposed_toml)?
    };
    if !confirmed {
        for action in &mut report.actions {
            action.applied = false;
        }
        return Ok(BootstrapOutcome {
            config: working_config,
            state: working_state,
            confirmed: false,
            detected_plugins,
            pending_clone_urls,
            plugin_root_unreadable,
            extra_protected_roots,
            state_dirty: false,
        });
    }

    // Now confirmed: materialize any deferred git clones before saving config/state.
    let git_store = GitStore::new(
        ctx.paths.repos_dir.clone(),
        ctx.paths.worktrees_dir.clone(),
        options.non_interactive,
    );
    let pending_clones = std::mem::take(&mut pending_clone_urls);
    let total_clones = pending_clones.len();
    for (idx, (tack_id, url)) in pending_clones.into_iter().enumerate() {
        progress.update(&format!(
            "Checking source plugins ({}/{total_clones}: {tack_id})...",
            idx + 1
        ));
        let (rev, subpath) = match working_config.parsed().plugins.get(&tack_id) {
            Some(PluginSpec::Source { rev, subpath, .. }) => (rev.clone(), subpath.clone()),
            _ => (None, None),
        };
        match git_store.ensure_worktree(&url, rev.as_deref()) {
            Ok(wt) => {
                extra_protected_roots.push(wt.clone());
                detect_and_register_source_plugin(
                    &tack_id,
                    &wt,
                    subpath.as_deref(),
                    &mut detected_plugins,
                    &mut plugin_root_unreadable,
                    &mut extra_protected_roots,
                    report,
                );
                if !plugin_root_unreadable.contains(&tack_id) {
                    for action in &mut report.actions {
                        if action.plugin_id.as_deref() == Some(tack_id.as_str())
                            && action.kind == ActionKind::AdoptGitPendingClone
                        {
                            action.kind = ActionKind::AdoptSource;
                            action.description =
                                format!("adopted git plugin `{tack_id}` from {url}");
                        }
                    }
                }
            }
            Err(err) => {
                report
                    .plugin_errors
                    .insert(tack_id.clone(), err.to_string());
                plugin_root_unreadable.insert(tack_id);
            }
        }
    }

    let mut backups = new_backup_session(&ctx.paths.backups_dir)?;
    working_config.save(&mut backups, &ctx.paths.config_path)?;
    working_state.save(&ctx.paths.state_path)?;
    report.config_saved = true;
    for action in &mut report.actions {
        action.applied = !action
            .plugin_id
            .as_deref()
            .is_some_and(|pid| plugin_root_unreadable.contains(pid));
    }
    report.actions.push(SyncAction {
        phase: 1,
        kind: ActionKind::BootstrapConfig,
        target_id: None,
        plugin_id: None,
        description: format!("created {}", ctx.paths.config_path.display()),
        applied: true,
        error: None,
    });

    Ok(BootstrapOutcome {
        config: working_config,
        state: working_state,
        confirmed: true,
        detected_plugins,
        pending_clone_urls,
        plugin_root_unreadable,
        extra_protected_roots,
        state_dirty: false,
    })
}

fn scan_all_targets(
    ctx: &ReconcileContext<'_>,
    config: &TackConfig,
    state: &TackState,
    options: &SyncOptions,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<ScanOutcome> {
    let mut failed_targets = HashSet::new();
    let mut uninitialized_targets = HashSet::new();
    let mut scanned_by_target = BTreeMap::new();

    let total_targets = config.targets.len();
    for (idx, (target_id, target_cfg)) in config.targets.iter().enumerate() {
        progress.update(&format!(
            "Scanning targets ({}/{total_targets}: {target_id})...",
            idx + 1
        ));
        let adapter = ctx.adapters.get(target_cfg.kind)?;
        let home = target_cfg.expanded_home(ctx.user_home);
        if !adapter.is_initialized(&home) {
            uninitialized_targets.insert(target_id.clone());
            continue;
        }
        match adapter.scan(target_id, &home, state) {
            Ok(entries) => {
                scanned_by_target.insert(target_id.clone(), entries);
            }
            Err(err) => {
                if options.filter_targets.is_empty() || options.filter_targets.contains(target_id) {
                    record_target_error(report, target_id, &err.to_string());
                } else {
                    report.warnings.push(format!(
                        "ignored scan error on non-filtered target `{target_id}`: {err}"
                    ));
                }
                failed_targets.insert(target_id.clone());
            }
        }
    }

    Ok(ScanOutcome {
        failed_targets,
        uninitialized_targets,
        scanned_by_target,
    })
}

fn collect_orphaned_plugins(
    config: &TackConfig,
    state: &TackState,
    options: &SyncOptions,
) -> BTreeMap<String, Vec<String>> {
    let mut orphaned: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (target_id, recs) in &state.records {
        for (plugin_key, rec) in recs {
            if config.plugins.contains_key(plugin_key) {
                continue;
            }
            if !options.filter_plugins.is_empty() && !options.filter_plugins.contains(plugin_key) {
                continue;
            }
            if rec.owned_by_tack && rec.disposition != Disposition::RetainedUnmanaged {
                orphaned
                    .entry(plugin_key.clone())
                    .or_default()
                    .push(target_id.clone());
            }
        }
    }
    orphaned
}

#[allow(clippy::too_many_arguments)]
fn detect_configured_source_plugins(
    ctx: &ReconcileContext<'_>,
    config: &TackConfig,
    options: &SyncOptions,
    detected_plugins: &mut BTreeMap<String, DetectedPlugin>,
    pending_clone_urls: &mut BTreeMap<String, String>,
    plugin_root_unreadable: &mut HashSet<String>,
    extra_protected_roots: &mut Vec<PathBuf>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    let git_store = GitStore::new(
        ctx.paths.repos_dir.clone(),
        ctx.paths.worktrees_dir.clone(),
        options.non_interactive,
    );

    let source_plugins: Vec<(&String, &PluginSpec)> = config
        .plugins
        .iter()
        .filter(|(tack_id, spec)| {
            (options.filter_plugins.is_empty() || options.filter_plugins.contains(*tack_id))
                && matches!(spec, PluginSpec::Source { .. })
        })
        .collect();
    let total_sources = source_plugins.len();
    for (idx, (tack_id, spec)) in source_plugins.into_iter().enumerate() {
        progress.update(&format!(
            "Checking source plugins ({}/{total_sources}: {tack_id})...",
            idx + 1
        ));
        let PluginSpec::Source {
            path,
            git,
            rev,
            subpath,
            ..
        } = spec
        else {
            continue;
        };

        if path.is_some() {
            let base = spec.expanded_path(ctx.user_home).unwrap();
            detect_and_register_source_plugin(
                tack_id,
                &base,
                subpath.as_deref(),
                detected_plugins,
                plugin_root_unreadable,
                extra_protected_roots,
                report,
            );
        } else if let Some(url) = git.as_deref() {
            if options.dry_run {
                match git_store.existing_worktree_path(url, rev.as_deref()) {
                    Ok(Some(wt)) => {
                        detect_and_register_source_plugin(
                            tack_id,
                            &wt,
                            subpath.as_deref(),
                            detected_plugins,
                            plugin_root_unreadable,
                            extra_protected_roots,
                            report,
                        );
                    }
                    Ok(None) => {
                        pending_clone_urls.insert(tack_id.clone(), url.to_string());
                    }
                    Err(err) => {
                        report
                            .plugin_errors
                            .insert(tack_id.clone(), err.to_string());
                        plugin_root_unreadable.insert(tack_id.clone());
                    }
                }
            } else {
                match git_store.ensure_worktree(url, rev.as_deref()) {
                    Ok(wt) => {
                        extra_protected_roots.push(wt.clone());
                        detect_and_register_source_plugin(
                            tack_id,
                            &wt,
                            subpath.as_deref(),
                            detected_plugins,
                            plugin_root_unreadable,
                            extra_protected_roots,
                            report,
                        );
                    }
                    Err(err) => {
                        report
                            .plugin_errors
                            .insert(tack_id.clone(), err.to_string());
                        plugin_root_unreadable.insert(tack_id.clone());
                    }
                }
            }
        }
    }

    Ok(())
}

fn detect_and_register_source_plugin(
    tack_id: &str,
    base_dir: &Path,
    subpath: Option<&str>,
    detected_plugins: &mut BTreeMap<String, DetectedPlugin>,
    plugin_root_unreadable: &mut HashSet<String>,
    extra_protected_roots: &mut Vec<PathBuf>,
    report: &mut SyncReport,
) {
    let plugin_root = match resolve_plugin_root(base_dir, subpath) {
        Ok(p) => p,
        Err(err) => {
            report
                .plugin_errors
                .insert(tack_id.to_string(), err.to_string());
            plugin_root_unreadable.insert(tack_id.to_string());
            return;
        }
    };
    match detect_plugin(&plugin_root) {
        Ok(det) => {
            extra_protected_roots.push(det.plugin_root.clone());
            detected_plugins.insert(tack_id.to_string(), det);
        }
        Err(err) => {
            report
                .plugin_errors
                .insert(tack_id.to_string(), err.to_string());
            plugin_root_unreadable.insert(tack_id.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_phase3_outbound_adoption(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    defer_git_clones: bool,
    guard: &SourceProtection,
    scanned_by_target: &BTreeMap<String, Vec<ScannedPlugin>>,
    failed_targets: &HashSet<String>,
    orphan_skip_keys: &HashSet<String>,
    orphan_skip_records: &[(String, PluginRecord)],
    working_config: &mut ConfigDoc,
    working_state: &mut TackState,
    detected_plugins: &mut BTreeMap<String, DetectedPlugin>,
    pending_clone_urls: &mut BTreeMap<String, String>,
    extra_protected_roots: &mut Vec<PathBuf>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<AdoptionOutcome> {
    let mut config_dirty = false;
    let mut state_dirty = false;

    let search_roots = working_config
        .parsed()
        .expanded_local_search_roots(ctx.user_home);
    let configured_kinds: BTreeSet<TargetKind> = working_config
        .parsed()
        .targets
        .values()
        .map(|t| t.kind)
        .collect();
    let git_store = GitStore::new(
        ctx.paths.repos_dir.clone(),
        ctx.paths.worktrees_dir.clone(),
        options.non_interactive,
    );

    let target_ids: Vec<String> = working_config.parsed().targets.keys().cloned().collect();

    for target_id in target_ids {
        let target_cfg = working_config.parsed().targets[&target_id].clone();
        if target_cfg.role != TargetRole::Primary || failed_targets.contains(&target_id) {
            continue;
        }
        let Some(entries) = scanned_by_target.get(&target_id) else {
            continue;
        };

        for scanned in entries {
            if is_target_selector_ignored(working_config.parsed(), &target_id, scanned) {
                if record_unmanaged_in_state(
                    working_state,
                    &target_id,
                    scanned,
                    Disposition::RetainedUnmanaged,
                ) {
                    state_dirty = true;
                }
                continue;
            }

            if orphan_skip_keys.contains(&scanned.native_id)
                || orphan_skip_records
                    .iter()
                    .any(|(tid, rec)| tid == &target_id && record_matches_scanned(rec, scanned))
            {
                continue;
            }

            if matches_existing_config_plugin(
                working_config.parsed(),
                working_state,
                detected_plugins,
                ctx.user_home,
                &target_id,
                target_cfg.kind,
                scanned,
            ) {
                continue;
            }

            // Check existing state record on this target for RetainedUnmanaged or IgnoredDisabled.
            let matched_state = find_state_record_for_scanned(working_state, &target_id, scanned);
            if let Some((rec_key, rec)) = matched_state {
                match rec.disposition {
                    Disposition::RetainedUnmanaged => continue,
                    Disposition::IgnoredDisabled if !scanned.enabled => continue,
                    Disposition::IgnoredDisabled => {
                        // Transition IgnoredDisabled -> adopted below.
                        let _ = rec_key;
                    }
                    Disposition::ManagedActive
                    | Disposition::ManagedDisabled
                    | Disposition::SuspendedUnsupported => {
                        // If a state record matches by native_ids and wasn't matched above, don't duplicate.
                        continue;
                    }
                }
            }

            if working_config
                .parsed()
                .ignore
                .plugins
                .iter()
                .any(|ig| ig == &scanned.native_id || ig == &scanned.selector)
            {
                if record_unmanaged_in_state(
                    working_state,
                    &target_id,
                    scanned,
                    Disposition::RetainedUnmanaged,
                ) {
                    state_dirty = true;
                }
                continue;
            }

            match &scanned.origin {
                ObservedOrigin::HarnessLocal { reason } => {
                    if record_unmanaged_in_state(
                        working_state,
                        &target_id,
                        scanned,
                        Disposition::RetainedUnmanaged,
                    ) {
                        state_dirty = true;
                        report.actions.push(SyncAction {
                            phase: 3,
                            kind: ActionKind::RecordRetainedUnmanaged,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(scanned.native_id.clone()),
                            description: format!(
                                "classified `{}` on `{target_id}` as retained_unmanaged ({reason})",
                                scanned.selector
                            ),
                            applied: !options.dry_run,
                            error: None,
                        });
                    }
                    continue;
                }
                ObservedOrigin::LocalPath(local_path) => {
                    if guard.is_inside_harness_managed(local_path)? {
                        if record_unmanaged_in_state(
                            working_state,
                            &target_id,
                            scanned,
                            Disposition::RetainedUnmanaged,
                        ) {
                            state_dirty = true;
                        }
                        report.warnings.push(format!(
                            "refusing to adopt `{}` from harness-managed path {}; marked retained_unmanaged",
                            scanned.selector,
                            local_path.display()
                        ));
                        report.actions.push(SyncAction {
                            phase: 3,
                            kind: ActionKind::RecordRetainedUnmanaged,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(scanned.native_id.clone()),
                            description: format!(
                                "rejected harness-managed path {} for `{}`",
                                local_path.display(),
                                scanned.selector
                            ),
                            applied: !options.dry_run,
                            error: None,
                        });
                        continue;
                    }
                }
                ObservedOrigin::OfficialCatalog { .. } | ObservedOrigin::GitUrl { .. } => {}
            }

            if !options.filter_plugins.is_empty()
                && !options.filter_plugins.contains(&scanned.native_id)
                && !options.filter_plugins.contains(&scanned.selector)
            {
                continue;
            }

            if !scanned.enabled {
                if record_unmanaged_in_state(
                    working_state,
                    &target_id,
                    scanned,
                    Disposition::IgnoredDisabled,
                ) {
                    state_dirty = true;
                    report.actions.push(SyncAction {
                        phase: 3,
                        kind: ActionKind::RecordIgnoredDisabled,
                        target_id: Some(target_id.clone()),
                        plugin_id: Some(scanned.native_id.clone()),
                        description: format!(
                            "recorded disabled plugin `{}` on primary `{target_id}` as ignored_disabled",
                            scanned.selector
                        ),
                        applied: !options.dry_run,
                        error: None,
                    });
                }
                continue;
            }

            // `scanned.enabled == true` on a primary target and absent from tack.toml -> adopt!
            let adopted_spec = match &scanned.origin {
                ObservedOrigin::LocalPath(local_path) => {
                    match resolve_local_checkout(
                        &search_roots,
                        guard,
                        std::slice::from_ref(local_path),
                        None,
                        None,
                        &scanned.native_id,
                    )? {
                        LocalResolution::Bound(bound) => adopt_local_checkout_entry(
                            &bound,
                            guard,
                            working_config.parsed(),
                            ctx.user_home,
                            scanned,
                            extra_protected_roots,
                            detected_plugins,
                            report,
                            "from",
                        )?,
                        LocalResolution::Ambiguous(candidates) => {
                            match choose_ambiguous_or_plan(
                                options,
                                prompt,
                                &scanned.native_id,
                                &candidates,
                                None,
                                report,
                                progress,
                            )? {
                                AmbiguousPlanDecision::UseLocal(bound) => {
                                    adopt_local_checkout_entry(
                                        &bound,
                                        guard,
                                        working_config.parsed(),
                                        ctx.user_home,
                                        scanned,
                                        extra_protected_roots,
                                        detected_plugins,
                                        report,
                                        "from",
                                    )?
                                }
                                AmbiguousPlanDecision::UseRemote
                                | AmbiguousPlanDecision::DryRunDeferred => None,
                            }
                        }
                        LocalResolution::NotFound => {
                            report.warnings.push(format!(
                                "could not resolve local directory {} for `{}`; leaving retained_unmanaged",
                                local_path.display(),
                                scanned.selector
                            ));
                            if record_unmanaged_in_state(
                                working_state,
                                &target_id,
                                scanned,
                                Disposition::RetainedUnmanaged,
                            ) {
                                state_dirty = true;
                            }
                            None
                        }
                    }
                }
                ObservedOrigin::OfficialCatalog { selector, .. } => {
                    let suggested = suggest_catalog_equivalents(
                        &scanned.native_id,
                        target_cfg.kind,
                        selector,
                        &configured_kinds,
                    );
                    let sanitized_id = sanitize_base_tack_id(&scanned.native_id)?;
                    let existing_match = working_config.parsed().plugins.iter().find_map(
                        |(existing_id, existing_spec)| {
                            let PluginSpec::Catalog {
                                enabled,
                                catalog,
                                exclude_targets,
                            } = existing_spec
                            else {
                                return None;
                            };
                            if catalog.contains_key(&target_cfg.kind) {
                                return None;
                            }
                            let shares_curated_selector = catalog
                                .iter()
                                .any(|(k, v)| suggested.get(k).is_some_and(|s| s == v));
                            if existing_id.eq_ignore_ascii_case(&sanitized_id)
                                || shares_curated_selector
                            {
                                Some((
                                    existing_id.clone(),
                                    *enabled,
                                    catalog.clone(),
                                    exclude_targets.clone(),
                                ))
                            } else {
                                None
                            }
                        },
                    );

                    if let Some((existing_id, enabled, mut merged_catalog, exclude_targets)) =
                        existing_match
                    {
                        merged_catalog.insert(target_cfg.kind, selector.clone());
                        Some((
                            existing_id.clone(),
                            PluginSpec::Catalog {
                                enabled,
                                catalog: merged_catalog,
                                exclude_targets,
                            },
                            ActionKind::AdoptCatalog,
                            format!(
                                "merged catalog plugin `{selector}` from `{target_id}` into `{existing_id}`"
                            ),
                        ))
                    } else {
                        let mut catalog = if options.non_interactive {
                            if suggested.len() > 1 {
                                let pending: Vec<String> = suggested
                                    .iter()
                                    .filter(|(k, _)| **k != target_cfg.kind)
                                    .map(|(k, v)| format!("{k}={v}"))
                                    .collect();
                                report.warnings.push(format!(
                                    "catalog equivalents for `{}` pending interactive confirmation: {}",
                                    scanned.native_id,
                                    pending.join(", ")
                                ));
                            }
                            BTreeMap::from([(target_cfg.kind, selector.clone())])
                        } else if options.dry_run {
                            suggested
                        } else {
                            progress.pause();
                            prompt.confirm_catalog_equivalents(&scanned.native_id, &suggested)?
                        };
                        catalog
                            .entry(target_cfg.kind)
                            .or_insert_with(|| selector.clone());
                        let tack_id =
                            allocate_tack_id(working_config.parsed(), &scanned.native_id)?;
                        Some((
                            tack_id,
                            PluginSpec::Catalog {
                                enabled: true,
                                catalog,
                                exclude_targets: Vec::new(),
                            },
                            ActionKind::AdoptCatalog,
                            format!("adopted catalog plugin `{selector}` from `{target_id}`"),
                        ))
                    }
                }
                ObservedOrigin::GitUrl {
                    url, rev, subpath, ..
                } => {
                    match resolve_local_checkout(
                        &search_roots,
                        guard,
                        &[],
                        Some(url),
                        subpath.as_deref(),
                        &scanned.native_id,
                    )? {
                        LocalResolution::Bound(bound) => adopt_local_checkout_entry(
                            &bound,
                            guard,
                            working_config.parsed(),
                            ctx.user_home,
                            scanned,
                            extra_protected_roots,
                            detected_plugins,
                            report,
                            "matched to local checkout",
                        )?,
                        LocalResolution::Ambiguous(candidates) => {
                            match choose_ambiguous_or_plan(
                                options,
                                prompt,
                                &scanned.native_id,
                                &candidates,
                                Some(url),
                                report,
                                progress,
                            )? {
                                AmbiguousPlanDecision::UseLocal(bound) => {
                                    adopt_local_checkout_entry(
                                        &bound,
                                        guard,
                                        working_config.parsed(),
                                        ctx.user_home,
                                        scanned,
                                        extra_protected_roots,
                                        detected_plugins,
                                        report,
                                        "from selected checkout",
                                    )?
                                }
                                AmbiguousPlanDecision::UseRemote => adopt_git_url_entry(
                                    url,
                                    rev.as_deref(),
                                    subpath.as_deref(),
                                    options,
                                    defer_git_clones,
                                    &git_store,
                                    working_config.parsed(),
                                    scanned,
                                    extra_protected_roots,
                                    detected_plugins,
                                    pending_clone_urls,
                                    report,
                                    progress,
                                )?,
                                AmbiguousPlanDecision::DryRunDeferred => None,
                            }
                        }
                        LocalResolution::NotFound => adopt_git_url_entry(
                            url,
                            rev.as_deref(),
                            subpath.as_deref(),
                            options,
                            defer_git_clones,
                            &git_store,
                            working_config.parsed(),
                            scanned,
                            extra_protected_roots,
                            detected_plugins,
                            pending_clone_urls,
                            report,
                            progress,
                        )?,
                    }
                }
                ObservedOrigin::HarnessLocal { .. } => None,
            };

            if let Some((tack_id, spec, action_kind, desc)) = adopted_spec {
                // Remove stale IgnoredDisabled record if keyed differently from tack_id.
                if let Some((old_key, old_rec)) =
                    find_state_record_for_scanned(working_state, &target_id, scanned)
                    && old_rec.disposition == Disposition::IgnoredDisabled
                    && old_key != tack_id
                    && let Some(tmap) = working_state.records.get_mut(&target_id)
                {
                    tmap.remove(&old_key);
                    state_dirty = true;
                }

                working_config.upsert_plugin(&tack_id, &spec)?;
                config_dirty = true;
                report.actions.push(SyncAction {
                    phase: 3,
                    kind: action_kind,
                    target_id: Some(target_id.clone()),
                    plugin_id: Some(tack_id),
                    description: desc,
                    applied: !options.dry_run,
                    error: None,
                });
            }
        }
    }

    Ok(AdoptionOutcome {
        config_dirty,
        state_dirty,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_phase4_transitions_and_conflicts(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    just_bootstrapped: bool,
    guard: &SourceProtection,
    detected_plugins: &BTreeMap<String, DetectedPlugin>,
    plugin_root_unreadable: &HashSet<String>,
    pending_op_keys: &HashSet<(String, String)>,
    uninitialized_targets: &HashSet<String>,
    failed_targets: &mut HashSet<String>,
    failed_ops: &mut HashSet<(String, String)>,
    working_config: &mut ConfigDoc,
    working_state: &mut TackState,
    backups: &mut Option<BackupSession>,
    conflict_skip: &mut HashSet<(String, String)>,
    unwire_queue: &mut Vec<(String, String)>,
    remove_everywhere_ids: &mut HashSet<String>,
    config_dirty: &mut bool,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    let plugin_ids: Vec<String> = working_config.parsed().plugins.keys().cloned().collect();
    let target_ids: Vec<String> = working_config.parsed().targets.keys().cloned().collect();

    // Phase 4A: `catalog <-> source` (or changed catalog selector) migrations.
    for tack_id in &plugin_ids {
        if !options.filter_plugins.is_empty() && !options.filter_plugins.contains(tack_id) {
            continue;
        }
        if plugin_root_unreadable.contains(tack_id) {
            continue;
        }
        let spec = working_config.parsed().plugins[tack_id].clone();
        for target_id in &target_ids {
            if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id) {
                continue;
            }
            if failed_targets.contains(target_id)
                || uninitialized_targets.contains(target_id)
                || failed_ops.contains(&(target_id.clone(), tack_id.clone()))
            {
                continue;
            }
            let Some(rec) = working_state.record(target_id, tack_id).cloned() else {
                continue;
            };
            if !rec.owned_by_tack || rec.disposition == Disposition::SuspendedUnsupported {
                continue;
            }
            let target_cfg = &working_config.parsed().targets[target_id];
            let adapter = ctx.adapters.get(target_cfg.kind)?;
            let home = target_cfg.expanded_home(ctx.user_home);

            let needs_migration_unwire = match &spec {
                PluginSpec::Source { .. } => rec.mode == SyncMode::Catalog,
                PluginSpec::Catalog { catalog, .. } => {
                    if rec.mode != SyncMode::Catalog && rec.mode != SyncMode::Unmanaged {
                        true
                    } else if rec.mode == SyncMode::Catalog {
                        match catalog.get(&target_cfg.kind) {
                            None => true,
                            Some(expected_sel) => match target_cfg.kind {
                                TargetKind::Agy
                                | TargetKind::Claude
                                | TargetKind::Codex
                                | TargetKind::Evener => {
                                    catalog_record_selector(&rec) != *expected_sel
                                }
                                TargetKind::Kimi | TargetKind::Qwen => {
                                    match adapter.status(
                                        target_id,
                                        &home,
                                        tack_id,
                                        &spec,
                                        None,
                                        working_state,
                                    ) {
                                        Ok(TargetStatus::Missing) => true,
                                        Ok(_) => false,
                                        Err(err) => {
                                            record_target_error(
                                                report,
                                                target_id,
                                                &err.to_string(),
                                            );
                                            failed_targets.insert(target_id.clone());
                                            false
                                        }
                                    }
                                }
                            },
                        }
                    } else {
                        false
                    }
                }
            };

            if !needs_migration_unwire || failed_targets.contains(target_id) {
                continue;
            }

            if options.dry_run {
                report.actions.push(SyncAction {
                    phase: 4,
                    kind: ActionKind::UnwireCatalogForMigration,
                    target_id: Some(target_id.clone()),
                    plugin_id: Some(tack_id.clone()),
                    description: format!(
                        "would unwire prior `{}` wiring on `{target_id}` before migrating `{tack_id}`",
                        rec.native_ids.plugin_id
                    ),
                    applied: false,
                    error: None,
                });
                continue;
            }

            let op = PendingOp {
                target_id: target_id.clone(),
                plugin_key: tack_id.clone(),
                action: "unwire_migration".to_string(),
                started_at: now_iso(),
            };
            working_state.begin_op(&ctx.paths.state_path, op)?;
            let b = ensure_backups(backups, &ctx.paths.backups_dir)?;
            let mut adapter_ctx = AdapterContext {
                paths: ctx.paths,
                guard,
                backups: b,
                runner: ctx.runner,
                state: working_state,
                non_interactive: options.non_interactive,
            };
            progress.update(&format!("Unwiring {tack_id} from {target_id}..."));
            let res = adapter.unwire(&mut adapter_ctx, target_id, &home, tack_id, &rec);
            drain_adapter_messages(working_state, report);
            match res {
                Ok(()) => {
                    working_state.checkpoint_record(
                        &ctx.paths.state_path,
                        target_id,
                        tack_id,
                        None,
                    )?;
                    report.actions.push(SyncAction {
                        phase: 4,
                        kind: ActionKind::UnwireCatalogForMigration,
                        target_id: Some(target_id.clone()),
                        plugin_id: Some(tack_id.clone()),
                        description: format!(
                            "unwired prior `{}` entry on `{target_id}` prior to migration",
                            rec.native_ids.plugin_id
                        ),
                        applied: true,
                        error: None,
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    record_target_error(report, target_id, &msg);
                    failed_ops.insert((target_id.clone(), tack_id.clone()));
                    report.actions.push(SyncAction {
                        phase: 4,
                        kind: ActionKind::UnwireCatalogForMigration,
                        target_id: Some(target_id.clone()),
                        plugin_id: Some(tack_id.clone()),
                        description: format!(
                            "failed unwiring prior `{}` entry on `{target_id}`",
                            rec.native_ids.plugin_id
                        ),
                        applied: false,
                        error: Some(msg),
                    });
                }
            }
        }
    }

    if just_bootstrapped {
        return Ok(());
    }

    // Phase 4B: Single-target removals and native disables on Primary targets.
    for tack_id in &plugin_ids {
        if !options.filter_plugins.is_empty() && !options.filter_plugins.contains(tack_id) {
            continue;
        }
        if plugin_root_unreadable.contains(tack_id) {
            continue;
        }
        let spec = match working_config.parsed().plugins.get(tack_id) {
            Some(s) => s.clone(),
            None => continue,
        };
        if !spec.is_enabled() {
            continue;
        }
        let detected_opt = detected_plugins.get(tack_id);

        for target_id in &target_ids {
            if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id) {
                continue;
            }
            if failed_targets.contains(target_id)
                || uninitialized_targets.contains(target_id)
                || failed_ops.contains(&(target_id.clone(), tack_id.clone()))
            {
                continue;
            }
            if !working_config
                .parsed()
                .target_accepts_plugin(target_id, tack_id)
            {
                continue;
            }
            let target_cfg = &working_config.parsed().targets[target_id];
            if target_cfg.role != TargetRole::Primary {
                continue;
            }
            if !is_natively_supported(&spec, detected_opt, target_cfg.kind) {
                continue;
            }
            if pending_op_keys.contains(&(target_id.clone(), tack_id.clone())) {
                continue;
            }
            let Some(rec) = working_state.record(target_id, tack_id) else {
                continue;
            };
            if !rec.owned_by_tack || rec.disposition != Disposition::ManagedActive {
                continue;
            }

            let adapter = ctx.adapters.get(target_cfg.kind)?;
            let home = target_cfg.expanded_home(ctx.user_home);
            let status = match adapter.status(
                target_id,
                &home,
                tack_id,
                &spec,
                detected_opt,
                working_state,
            ) {
                Ok(s) => s,
                Err(err) => {
                    record_target_error(report, target_id, &err.to_string());
                    failed_targets.insert(target_id.clone());
                    continue;
                }
            };

            let was_disabled = match status {
                TargetStatus::Missing => false,
                TargetStatus::Disabled => true,
                _ => continue,
            };

            if options.restore_missing && !was_disabled {
                continue;
            }

            if options.dry_run {
                let kind_word = if was_disabled { "disabled" } else { "missing" };
                report.warnings.push(format!(
                    "conflict detected: plugin `{tack_id}` is {kind_word} on primary target `{target_id}` (would prompt in interactive sync)"
                ));
                conflict_skip.insert((target_id.clone(), tack_id.clone()));
                continue;
            }

            if options.non_interactive {
                let kind_word = if was_disabled { "disabled" } else { "missing" };
                report.warnings.push(format!(
                    "plugin `{tack_id}` was {kind_word} on primary target `{target_id}`; skipping cross-target deletion in --non-interactive mode (use --restore-missing or run interactively)"
                ));
                conflict_skip.insert((target_id.clone(), tack_id.clone()));
                continue;
            }

            progress.pause();
            let resolution =
                prompt.resolve_single_target_conflict(tack_id, target_id, was_disabled)?;
            match resolution {
                ConflictResolution::RestoreToTarget => {}
                ConflictResolution::Skip => {
                    conflict_skip.insert((target_id.clone(), tack_id.clone()));
                }
                ConflictResolution::ExcludeTarget => {
                    working_config.add_exclude_target(tack_id, target_id)?;
                    *config_dirty = true;
                    report.actions.push(SyncAction {
                        phase: 4,
                        kind: ActionKind::ExcludeTargetInConfig,
                        target_id: Some(target_id.clone()),
                        plugin_id: Some(tack_id.clone()),
                        description: format!(
                            "added `{target_id}` to `[plugins.{tack_id}].exclude_targets`"
                        ),
                        applied: true,
                        error: None,
                    });
                }
                ConflictResolution::DisableEverywhere => {
                    if has_unfiltered_targets(working_config.parsed(), options) {
                        report.warnings.push(format!(
                            "refusing DisableEverywhere for `{tack_id}` while --target filter is active"
                        ));
                        conflict_skip.insert((target_id.clone(), tack_id.clone()));
                    } else {
                        working_config.set_plugin_enabled(tack_id, false)?;
                        *config_dirty = true;
                        report.actions.push(SyncAction {
                            phase: 4,
                            kind: ActionKind::DisableInConfig,
                            target_id: None,
                            plugin_id: Some(tack_id.clone()),
                            description: format!("set `[plugins.{tack_id}].enabled = false`"),
                            applied: true,
                            error: None,
                        });
                        break;
                    }
                }
                ConflictResolution::RemoveEverywhere => {
                    if has_unfiltered_targets(working_config.parsed(), options) {
                        report.warnings.push(format!(
                            "refusing RemoveEverywhere for `{tack_id}` while --target filter is active"
                        ));
                        conflict_skip.insert((target_id.clone(), tack_id.clone()));
                    } else {
                        for (tid, recs) in &working_state.records {
                            if let Some(r) = recs.get(tack_id)
                                && r.owned_by_tack
                                && r.disposition != Disposition::RetainedUnmanaged
                            {
                                unwire_queue.push((tid.clone(), tack_id.clone()));
                            }
                        }
                        remove_everywhere_ids.insert(tack_id.clone());
                        working_config.remove_plugin(tack_id)?;
                        *config_dirty = true;
                        report.actions.push(SyncAction {
                            phase: 4,
                            kind: ActionKind::RemoveFromConfig,
                            target_id: None,
                            plugin_id: Some(tack_id.clone()),
                            description: format!(
                                "removed `[plugins.{tack_id}]` from tack.toml across all targets"
                            ),
                            applied: true,
                            error: None,
                        });
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_phase5_convergence(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    guard: &SourceProtection,
    scanned_by_target: &BTreeMap<String, Vec<ScannedPlugin>>,
    detected_plugins: &BTreeMap<String, DetectedPlugin>,
    pending_clone_urls: &BTreeMap<String, String>,
    plugin_root_unreadable: &HashSet<String>,
    uninitialized_targets: &HashSet<String>,
    conflict_skip: &HashSet<(String, String)>,
    remove_everywhere_ids: &HashSet<String>,
    unwire_queue: &[(String, String)],
    failed_targets: &mut HashSet<String>,
    failed_ops: &mut HashSet<(String, String)>,
    config: &TackConfig,
    working_state: &mut TackState,
    backups: &mut Option<BackupSession>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    // 5A: Execute queued unwires from Phase 2 orphan resolution and Phase 4 RemoveEverywhere.
    for (target_id, plugin_key) in unwire_queue {
        if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id) {
            continue;
        }
        if !options.filter_plugins.is_empty() && !options.filter_plugins.contains(plugin_key) {
            continue;
        }
        if failed_targets.contains(target_id) {
            continue;
        }
        let Some(target_cfg) = config.targets.get(target_id) else {
            continue;
        };
        let Some(rec) = working_state.record(target_id, plugin_key).cloned() else {
            continue;
        };
        if !rec.owned_by_tack {
            continue;
        }

        if uninitialized_targets.contains(target_id)
            || rec.disposition == Disposition::SuspendedUnsupported
        {
            if !options.dry_run {
                working_state.checkpoint_record(
                    &ctx.paths.state_path,
                    target_id,
                    plugin_key,
                    None,
                )?;
            }
            continue;
        }

        if options.dry_run {
            report.actions.push(SyncAction {
                phase: 5,
                kind: ActionKind::UnwireOrphan,
                target_id: Some(target_id.clone()),
                plugin_id: Some(plugin_key.clone()),
                description: format!("would unwire `{plugin_key}` from `{target_id}`"),
                applied: false,
                error: None,
            });
            continue;
        }

        execute_unwire_step(
            ctx,
            options,
            guard,
            target_id,
            target_cfg,
            plugin_key,
            &rec,
            "unwire_orphan",
            None,
            ActionKind::UnwireOrphan,
            working_state,
            backups,
            failed_ops,
            report,
            progress,
        )?;
    }

    // 5B: Unwire owned_by_tack entries on targets where `target_accepts_plugin` became false
    //     (e.g., ExcludeTarget, removed from secondary allow_plugins, or added to ignore.plugins).
    let mut exclusion_unwires: Vec<(String, String, PluginRecord)> = Vec::new();
    for (target_id, recs) in &working_state.records {
        if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id) {
            continue;
        }
        if failed_targets.contains(target_id) || !config.targets.contains_key(target_id) {
            continue;
        }
        for (tack_id, rec) in recs {
            if !options.filter_plugins.is_empty() && !options.filter_plugins.contains(tack_id) {
                continue;
            }
            if !config.plugins.contains_key(tack_id) || remove_everywhere_ids.contains(tack_id) {
                continue;
            }
            if rec.owned_by_tack
                && rec.disposition != Disposition::RetainedUnmanaged
                && !config.target_accepts_plugin(target_id, tack_id)
            {
                exclusion_unwires.push((target_id.clone(), tack_id.clone(), rec.clone()));
            }
        }
    }

    for (target_id, tack_id, rec) in exclusion_unwires {
        let target_cfg = &config.targets[&target_id];
        if uninitialized_targets.contains(&target_id)
            || rec.disposition == Disposition::SuspendedUnsupported
        {
            if !options.dry_run {
                working_state.checkpoint_record(
                    &ctx.paths.state_path,
                    &target_id,
                    &tack_id,
                    None,
                )?;
            }
            continue;
        }
        if options.dry_run {
            report.actions.push(SyncAction {
                phase: 5,
                kind: ActionKind::UnwireOrphan,
                target_id: Some(target_id),
                plugin_id: Some(tack_id),
                description: "would unwire excluded plugin".to_string(),
                applied: false,
                error: None,
            });
            continue;
        }
        execute_unwire_step(
            ctx,
            options,
            guard,
            &target_id,
            target_cfg,
            &tack_id,
            &rec,
            "unwire_excluded",
            None,
            ActionKind::UnwireOrphan,
            working_state,
            backups,
            failed_ops,
            report,
            progress,
        )?;
    }

    // 5C: Converge accepted `(tack_id, target_id)` pairs.
    let converge_plugins: Vec<(&String, &PluginSpec)> = config
        .plugins
        .iter()
        .filter(|(tack_id, _)| {
            !remove_everywhere_ids.contains(*tack_id)
                && (options.filter_plugins.is_empty() || options.filter_plugins.contains(*tack_id))
                && !plugin_root_unreadable.contains(*tack_id)
        })
        .collect();
    let total_plugins = converge_plugins.len();
    for (idx, (tack_id, spec)) in converge_plugins.into_iter().enumerate() {
        progress.update(&format!(
            "Converging targets ({}/{total_plugins}: {tack_id})...",
            idx + 1
        ));

        if let Some(url) = pending_clone_urls.get(tack_id) {
            for (target_id, target_cfg) in &config.targets {
                if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id)
                {
                    continue;
                }
                if uninitialized_targets.contains(target_id)
                    || failed_targets.contains(target_id)
                    || !config.target_accepts_plugin(target_id, tack_id)
                {
                    continue;
                }
                let _ = target_cfg;
                report.actions.push(SyncAction {
                    phase: 5,
                    kind: ActionKind::WireSource,
                    target_id: Some(target_id.clone()),
                    plugin_id: Some(tack_id.clone()),
                    description: format!(
                        "would wire `{tack_id}` onto `{target_id}` (pending clone of {url})"
                    ),
                    applied: false,
                    error: None,
                });
            }
            continue;
        }

        let detected_opt = detected_plugins.get(tack_id);
        let desired_enabled = spec.is_enabled();

        for (target_id, target_cfg) in &config.targets {
            if !options.filter_targets.is_empty() && !options.filter_targets.contains(target_id) {
                continue;
            }
            if failed_targets.contains(target_id)
                || uninitialized_targets.contains(target_id)
                || failed_ops.contains(&(target_id.clone(), tack_id.clone()))
            {
                continue;
            }
            if !config.target_accepts_plugin(target_id, tack_id) {
                continue;
            }
            if conflict_skip.contains(&(target_id.clone(), tack_id.clone())) {
                continue;
            }

            let adapter = ctx.adapters.get(target_cfg.kind)?;
            let home = target_cfg.expanded_home(ctx.user_home);
            let prev_rec = working_state.record(target_id, tack_id).cloned();

            if !is_natively_supported(spec, detected_opt, target_cfg.kind) {
                if let Some(rec) = prev_rec
                    && rec.owned_by_tack
                    && rec.disposition != Disposition::SuspendedUnsupported
                    && rec.disposition != Disposition::RetainedUnmanaged
                {
                    if options.dry_run {
                        report.actions.push(SyncAction {
                            phase: 5,
                            kind: ActionKind::SuspendUnsupported,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(tack_id.clone()),
                            description: format!(
                                "would unwire `{tack_id}` on `{target_id}` and mark suspended_unsupported"
                            ),
                            applied: false,
                            error: None,
                        });
                    } else {
                        let mut suspended = rec.clone();
                        suspended.disposition = Disposition::SuspendedUnsupported;
                        execute_unwire_step(
                            ctx,
                            options,
                            guard,
                            target_id,
                            target_cfg,
                            tack_id,
                            &rec,
                            "suspend_unsupported",
                            Some(suspended),
                            ActionKind::SuspendUnsupported,
                            working_state,
                            backups,
                            failed_ops,
                            report,
                            progress,
                        )?;
                    }
                }
                continue;
            }

            let status = match adapter.status(
                target_id,
                &home,
                tack_id,
                spec,
                detected_opt,
                working_state,
            ) {
                Ok(s) => s,
                Err(err) => {
                    record_target_error(report, target_id, &err.to_string());
                    failed_targets.insert(target_id.clone());
                    continue;
                }
            };

            if status == TargetStatus::HookApprovalNeeded && desired_enabled {
                push_unique_message(
                    &mut report.notices,
                    format!("{target_id}: approve hooks for `{tack_id}` in Codex TUI"),
                );
            }

            match status {
                TargetStatus::Uninitialized | TargetStatus::Unsupported => continue,
                TargetStatus::Live(_)
                | TargetStatus::StagedCurrent
                | TargetStatus::Catalog(_)
                | TargetStatus::HookApprovalNeeded => {
                    if desired_enabled {
                        let needs_record_sync = match &prev_rec {
                            None => true,
                            Some(rec) => {
                                !rec.owned_by_tack
                                    || rec.disposition != Disposition::ManagedActive
                                    || detected_opt.is_some_and(|d| {
                                        rec.source_digest.as_deref() != Some(d.tree_digest.as_str())
                                    })
                                    || working_state.pending_ops().iter().any(|op| {
                                        op.target_id == *target_id && op.plugin_key == *tack_id
                                    })
                            }
                        };
                        if needs_record_sync && !options.dry_run {
                            let needs_wire_for_staged_or_qwen = (target_cfg.kind
                                == TargetKind::Qwen
                                && prev_rec
                                    .as_ref()
                                    .and_then(|r| r.native_ids.qwen_extension_id.as_ref())
                                    .is_none())
                                || (matches!(
                                    status,
                                    TargetStatus::StagedCurrent | TargetStatus::HookApprovalNeeded
                                ) && prev_rec
                                    .as_ref()
                                    .and_then(|r| r.installed_digest.as_ref())
                                    .is_none());
                            if needs_wire_for_staged_or_qwen {
                                execute_wire_step(
                                    ctx,
                                    options,
                                    guard,
                                    target_id,
                                    target_cfg,
                                    tack_id,
                                    spec,
                                    detected_opt,
                                    true,
                                    "wire_converge",
                                    working_state,
                                    backups,
                                    failed_ops,
                                    report,
                                    progress,
                                )?;
                            } else {
                                let converged = build_converged_active_record(
                                    target_id,
                                    target_cfg.kind,
                                    ctx.paths,
                                    tack_id,
                                    spec,
                                    detected_opt,
                                    prev_rec.as_ref(),
                                    scanned_by_target.get(target_id),
                                    working_state,
                                )?;
                                working_state.checkpoint_record(
                                    &ctx.paths.state_path,
                                    target_id,
                                    tack_id,
                                    Some(converged),
                                )?;
                            }
                        }
                    } else if options.dry_run {
                        report.actions.push(SyncAction {
                            phase: 5,
                            kind: ActionKind::DisablePlugin,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(tack_id.clone()),
                            description: format!("would disable `{tack_id}` on `{target_id}`"),
                            applied: false,
                            error: None,
                        });
                    } else if let Some(rec) = prev_rec {
                        execute_set_enabled_step(
                            ctx,
                            options,
                            guard,
                            target_id,
                            target_cfg,
                            tack_id,
                            &rec,
                            false,
                            working_state,
                            backups,
                            failed_ops,
                            report,
                            progress,
                        )?;
                    } else {
                        execute_wire_step(
                            ctx,
                            options,
                            guard,
                            target_id,
                            target_cfg,
                            tack_id,
                            spec,
                            detected_opt,
                            false,
                            "wire_disabled",
                            working_state,
                            backups,
                            failed_ops,
                            report,
                            progress,
                        )?;
                    }
                }
                TargetStatus::Disabled => {
                    if !desired_enabled {
                        if let Some(mut rec) = prev_rec {
                            let needs_sync = !rec.owned_by_tack
                                || rec.disposition != Disposition::ManagedDisabled
                                || working_state.pending_ops().iter().any(|op| {
                                    op.target_id == *target_id && op.plugin_key == *tack_id
                                });
                            if needs_sync && !options.dry_run {
                                rec.owned_by_tack = true;
                                rec.disposition = Disposition::ManagedDisabled;
                                working_state.checkpoint_record(
                                    &ctx.paths.state_path,
                                    target_id,
                                    tack_id,
                                    Some(rec),
                                )?;
                            }
                        } else if !options.dry_run {
                            execute_wire_step(
                                ctx,
                                options,
                                guard,
                                target_id,
                                target_cfg,
                                tack_id,
                                spec,
                                detected_opt,
                                false,
                                "wire_disabled",
                                working_state,
                                backups,
                                failed_ops,
                                report,
                                progress,
                            )?;
                        }
                    } else if options.dry_run {
                        report.actions.push(SyncAction {
                            phase: 5,
                            kind: ActionKind::EnablePlugin,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(tack_id.clone()),
                            description: format!("would enable `{tack_id}` on `{target_id}`"),
                            applied: false,
                            error: None,
                        });
                    } else {
                        // Task 7 Ruling: For source plugins, invoke `wire_source(..., true)` rather than
                        // `set_enabled(..., true)` so absent Codex Case A symlinks converge cleanly.
                        match spec {
                            PluginSpec::Source { .. } => {
                                execute_wire_step(
                                    ctx,
                                    options,
                                    guard,
                                    target_id,
                                    target_cfg,
                                    tack_id,
                                    spec,
                                    detected_opt,
                                    true,
                                    "wire_enable",
                                    working_state,
                                    backups,
                                    failed_ops,
                                    report,
                                    progress,
                                )?;
                            }
                            PluginSpec::Catalog { .. } => {
                                if let Some(rec) = prev_rec
                                    && rec.mode == SyncMode::Catalog
                                {
                                    execute_set_enabled_step(
                                        ctx,
                                        options,
                                        guard,
                                        target_id,
                                        target_cfg,
                                        tack_id,
                                        &rec,
                                        true,
                                        working_state,
                                        backups,
                                        failed_ops,
                                        report,
                                        progress,
                                    )?;
                                } else {
                                    execute_wire_step(
                                        ctx,
                                        options,
                                        guard,
                                        target_id,
                                        target_cfg,
                                        tack_id,
                                        spec,
                                        detected_opt,
                                        true,
                                        "wire_catalog",
                                        working_state,
                                        backups,
                                        failed_ops,
                                        report,
                                        progress,
                                    )?;
                                }
                            }
                        }
                    }
                }
                TargetStatus::Missing
                | TargetStatus::CacheStale
                | TargetStatus::SnapshotDrift(_) => {
                    let action_kind = match spec {
                        PluginSpec::Source { .. } => ActionKind::WireSource,
                        PluginSpec::Catalog { .. } => ActionKind::WireCatalog,
                    };
                    if options.dry_run {
                        report.actions.push(SyncAction {
                            phase: 5,
                            kind: action_kind,
                            target_id: Some(target_id.clone()),
                            plugin_id: Some(tack_id.clone()),
                            description: format!(
                                "would wire `{tack_id}` onto `{target_id}` (enabled={desired_enabled})"
                            ),
                            applied: false,
                            error: None,
                        });
                    } else {
                        execute_wire_step(
                            ctx,
                            options,
                            guard,
                            target_id,
                            target_cfg,
                            tack_id,
                            spec,
                            detected_opt,
                            desired_enabled,
                            match spec {
                                PluginSpec::Source { .. } => "wire_source",
                                PluginSpec::Catalog { .. } => "wire_catalog",
                            },
                            working_state,
                            backups,
                            failed_ops,
                            report,
                            progress,
                        )?;
                    }
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_wire_step(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    guard: &SourceProtection,
    target_id: &str,
    target_cfg: &TargetConfig,
    tack_id: &str,
    spec: &PluginSpec,
    detected_opt: Option<&DetectedPlugin>,
    enabled: bool,
    op_action: &str,
    working_state: &mut TackState,
    backups: &mut Option<BackupSession>,
    failed_ops: &mut HashSet<(String, String)>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    progress.update(&format!("Wiring {tack_id} onto {target_id}..."));
    let adapter = ctx.adapters.get(target_cfg.kind)?;
    let home = target_cfg.expanded_home(ctx.user_home);

    let op = PendingOp {
        target_id: target_id.to_string(),
        plugin_key: tack_id.to_string(),
        action: op_action.to_string(),
        started_at: now_iso(),
    };
    working_state.begin_op(&ctx.paths.state_path, op)?;

    let b = ensure_backups(backups, &ctx.paths.backups_dir)?;
    let mut adapter_ctx = AdapterContext {
        paths: ctx.paths,
        guard,
        backups: b,
        runner: ctx.runner,
        state: working_state,
        non_interactive: options.non_interactive,
    };

    let (action_kind, res) = match spec {
        PluginSpec::Source { .. } => {
            let det = detected_opt.ok_or_else(|| TackError::State {
                message: format!("missing detected plugin for source `{tack_id}`"),
            })?;
            (
                ActionKind::WireSource,
                adapter.wire_source(&mut adapter_ctx, target_id, &home, tack_id, det, enabled),
            )
        }
        PluginSpec::Catalog { catalog, .. } => {
            let selector = catalog
                .get(&target_cfg.kind)
                .ok_or_else(|| TackError::Config {
                    path: None,
                    message: format!(
                        "catalog plugin `{tack_id}` has no selector for `{}`",
                        target_cfg.kind
                    ),
                })?;
            (
                ActionKind::WireCatalog,
                adapter.wire_catalog(
                    &mut adapter_ctx,
                    target_id,
                    &home,
                    tack_id,
                    selector,
                    enabled,
                ),
            )
        }
    };
    drain_adapter_messages(working_state, report);

    match res {
        Ok(rec) => {
            working_state.checkpoint_record(
                &ctx.paths.state_path,
                target_id,
                tack_id,
                Some(rec),
            )?;
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!("wired `{tack_id}` onto `{target_id}` (enabled={enabled})"),
                applied: true,
                error: None,
            });
        }
        Err(err) => {
            let msg = err.to_string();
            record_target_error(report, target_id, &msg);
            failed_ops.insert((target_id.to_string(), tack_id.to_string()));
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!("failed wiring `{tack_id}` onto `{target_id}`"),
                applied: false,
                error: Some(msg),
            });
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_set_enabled_step(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    guard: &SourceProtection,
    target_id: &str,
    target_cfg: &TargetConfig,
    tack_id: &str,
    prev_rec: &PluginRecord,
    enabled: bool,
    working_state: &mut TackState,
    backups: &mut Option<BackupSession>,
    failed_ops: &mut HashSet<(String, String)>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    progress.update(&format!(
        "{} {tack_id} on {target_id}...",
        if enabled { "Enabling" } else { "Disabling" }
    ));
    let adapter = ctx.adapters.get(target_cfg.kind)?;
    let home = target_cfg.expanded_home(ctx.user_home);
    let op = PendingOp {
        target_id: target_id.to_string(),
        plugin_key: tack_id.to_string(),
        action: if enabled { "enable" } else { "disable" }.to_string(),
        started_at: now_iso(),
    };
    working_state.begin_op(&ctx.paths.state_path, op)?;

    let b = ensure_backups(backups, &ctx.paths.backups_dir)?;
    let mut adapter_ctx = AdapterContext {
        paths: ctx.paths,
        guard,
        backups: b,
        runner: ctx.runner,
        state: working_state,
        non_interactive: options.non_interactive,
    };

    let action_kind = if enabled {
        ActionKind::EnablePlugin
    } else {
        ActionKind::DisablePlugin
    };

    let res = adapter.set_enabled(
        &mut adapter_ctx,
        target_id,
        &home,
        tack_id,
        prev_rec,
        enabled,
    );
    drain_adapter_messages(working_state, report);

    match res {
        Ok(rec) => {
            working_state.checkpoint_record(
                &ctx.paths.state_path,
                target_id,
                tack_id,
                Some(rec),
            )?;
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!(
                    "{} `{tack_id}` on `{target_id}`",
                    if enabled { "enabled" } else { "disabled" }
                ),
                applied: true,
                error: None,
            });
        }
        Err(err) => {
            let msg = err.to_string();
            record_target_error(report, target_id, &msg);
            failed_ops.insert((target_id.to_string(), tack_id.to_string()));
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!(
                    "failed to {} `{tack_id}` on `{target_id}`",
                    if enabled { "enable" } else { "disable" }
                ),
                applied: false,
                error: Some(msg),
            });
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_unwire_step(
    ctx: &ReconcileContext<'_>,
    options: &SyncOptions,
    guard: &SourceProtection,
    target_id: &str,
    target_cfg: &TargetConfig,
    tack_id: &str,
    rec: &PluginRecord,
    op_action: &str,
    next_record: Option<PluginRecord>,
    action_kind: ActionKind,
    working_state: &mut TackState,
    backups: &mut Option<BackupSession>,
    failed_ops: &mut HashSet<(String, String)>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<()> {
    progress.update(&format!("Unwiring {tack_id} from {target_id}..."));
    let adapter = ctx.adapters.get(target_cfg.kind)?;
    let home = target_cfg.expanded_home(ctx.user_home);
    let op = PendingOp {
        target_id: target_id.to_string(),
        plugin_key: tack_id.to_string(),
        action: op_action.to_string(),
        started_at: now_iso(),
    };
    working_state.begin_op(&ctx.paths.state_path, op)?;

    let b = ensure_backups(backups, &ctx.paths.backups_dir)?;
    let mut adapter_ctx = AdapterContext {
        paths: ctx.paths,
        guard,
        backups: b,
        runner: ctx.runner,
        state: working_state,
        non_interactive: options.non_interactive,
    };

    let res = adapter.unwire(&mut adapter_ctx, target_id, &home, tack_id, rec);
    drain_adapter_messages(working_state, report);

    match res {
        Ok(()) => {
            working_state.checkpoint_record(
                &ctx.paths.state_path,
                target_id,
                tack_id,
                next_record,
            )?;
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!("unwired `{tack_id}` from `{target_id}`"),
                applied: true,
                error: None,
            });
        }
        Err(err) => {
            let msg = err.to_string();
            record_target_error(report, target_id, &msg);
            failed_ops.insert((target_id.to_string(), tack_id.to_string()));
            report.actions.push(SyncAction {
                phase: 5,
                kind: action_kind,
                target_id: Some(target_id.to_string()),
                plugin_id: Some(tack_id.to_string()),
                description: format!("failed unwiring `{tack_id}` from `{target_id}`"),
                applied: false,
                error: Some(msg),
            });
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_converged_active_record(
    target_id: &str,
    kind: TargetKind,
    paths: &TackPaths,
    tack_id: &str,
    spec: &PluginSpec,
    detected_opt: Option<&DetectedPlugin>,
    prev_rec: Option<&PluginRecord>,
    scanned_entries: Option<&Vec<ScannedPlugin>>,
    working_state: &mut TackState,
) -> Result<PluginRecord> {
    match spec {
        PluginSpec::Source { .. } => {
            let det = detected_opt.ok_or_else(|| TackError::State {
                message: format!("missing detected plugin for source `{tack_id}`"),
            })?;
            let (mode, native_ids, installed_digest) = match kind {
                TargetKind::Agy => {
                    let agy = det.agy.as_ref().unwrap();
                    (
                        SyncMode::LiveLink,
                        NativeIds {
                            plugin_id: agy.manifest_name.clone(),
                            marketplace_id: None,
                            dir_basename: Some(agy.dir_basename.clone()),
                            qwen_extension_id: None,
                        },
                        None,
                    )
                }
                TargetKind::Claude => {
                    let claude = det.claude.as_ref().unwrap();
                    let staged_mp = format!("tack-{tack_id}");
                    let scanned_mp = scanned_entries.and_then(|entries| {
                        entries
                            .iter()
                            .find(|s| s.native_id == claude.native_name)
                            .and_then(|s| {
                                split_optional_selector(&s.selector).map(|(_, mp)| mp.to_string())
                            })
                    });
                    let mp_name = if scanned_mp.as_deref() == Some(staged_mp.as_str())
                        || prev_rec.is_some_and(|r| r.mode == SyncMode::ClaudeStagedLocal)
                    {
                        staged_mp.clone()
                    } else {
                        scanned_mp
                            .or_else(|| claude.local_marketplace_name.clone())
                            .unwrap_or_else(|| staged_mp.clone())
                    };
                    let is_staged = mp_name == staged_mp;
                    let default_mp_source = if is_staged {
                        paths.claude_mp_dir.join(&mp_name)
                    } else {
                        det.plugin_root.clone()
                    };
                    acquire_source_marketplace(
                        working_state,
                        target_id,
                        tack_id,
                        &mp_name,
                        default_mp_source,
                    );
                    (
                        if is_staged {
                            SyncMode::ClaudeStagedLocal
                        } else {
                            SyncMode::LiveLink
                        },
                        NativeIds {
                            plugin_id: claude.native_name.clone(),
                            marketplace_id: Some(mp_name),
                            dir_basename: None,
                            qwen_extension_id: None,
                        },
                        prev_rec.and_then(|r| r.installed_digest.clone()),
                    )
                }
                TargetKind::Codex => {
                    let codex = det.codex.as_ref().unwrap();
                    match codex.mode {
                        crate::detect::CodexMode::SkillsLink { .. } => (
                            SyncMode::CodexSkillsLink,
                            NativeIds {
                                plugin_id: codex.native_name.clone(),
                                marketplace_id: None,
                                dir_basename: None,
                                qwen_extension_id: None,
                            },
                            None,
                        ),
                        crate::detect::CodexMode::StagedPlugin => {
                            let mp_name = format!("tack-{tack_id}");
                            acquire_source_marketplace(
                                working_state,
                                target_id,
                                tack_id,
                                &mp_name,
                                paths.codex_mp_dir.join(&mp_name),
                            );
                            (
                                SyncMode::CodexStagedLocal,
                                NativeIds {
                                    plugin_id: codex.native_name.clone(),
                                    marketplace_id: Some(mp_name),
                                    dir_basename: None,
                                    qwen_extension_id: None,
                                },
                                prev_rec.and_then(|r| r.installed_digest.clone()),
                            )
                        }
                    }
                }
                TargetKind::Evener => {
                    let evener = det.evener.as_ref().unwrap();
                    let wrapper_mp = format!("tack-{tack_id}");
                    let scanned_mp = scanned_entries.and_then(|entries| {
                        entries
                            .iter()
                            .find(|s| s.native_id == evener.native_name)
                            .and_then(|s| {
                                split_optional_selector(&s.selector).map(|(_, mp)| mp.to_string())
                            })
                    });
                    let prev_mp = prev_rec.and_then(|r| r.native_ids.marketplace_id.clone());
                    let mp_name = scanned_mp
                        .or(prev_mp)
                        .or_else(|| evener.local_marketplace_name.clone())
                        .unwrap_or_else(|| wrapper_mp.clone());
                    let default_mp_source = if mp_name == wrapper_mp {
                        paths.evener_mp_dir.join(&mp_name)
                    } else {
                        det.plugin_root.clone()
                    };
                    acquire_source_marketplace(
                        working_state,
                        target_id,
                        tack_id,
                        &mp_name,
                        default_mp_source,
                    );
                    (
                        SyncMode::LiveLink,
                        NativeIds {
                            plugin_id: evener.native_name.clone(),
                            marketplace_id: Some(mp_name),
                            dir_basename: None,
                            qwen_extension_id: None,
                        },
                        None,
                    )
                }
                TargetKind::Kimi => {
                    let kimi = det.kimi.as_ref().unwrap();
                    (
                        SyncMode::LiveLink,
                        NativeIds {
                            plugin_id: kimi.native_name.clone(),
                            marketplace_id: None,
                            dir_basename: None,
                            qwen_extension_id: None,
                        },
                        None,
                    )
                }
                TargetKind::Qwen => {
                    let qwen = det.qwen.as_ref().unwrap();
                    (
                        SyncMode::QwenLocalHybrid,
                        NativeIds {
                            plugin_id: qwen.native_name.clone(),
                            marketplace_id: None,
                            dir_basename: None,
                            qwen_extension_id: prev_rec
                                .and_then(|r| r.native_ids.qwen_extension_id.clone()),
                        },
                        Some(qwen.manifest_and_workflows_digest.clone()),
                    )
                }
            };
            Ok(PluginRecord {
                disposition: Disposition::ManagedActive,
                owned_by_tack: true,
                mode,
                native_ids,
                source_digest: Some(det.tree_digest.clone()),
                installed_digest,
            })
        }
        PluginSpec::Catalog { catalog, .. } => {
            let selector = catalog.get(&kind).ok_or_else(|| TackError::Config {
                path: None,
                message: format!("catalog plugin `{tack_id}` missing selector for `{kind}`"),
            })?;
            let (name, mp_opt) = match split_optional_selector(selector) {
                Some((n, mp)) if !n.is_empty() && !mp.is_empty() => {
                    (n.to_string(), Some(mp.to_string()))
                }
                _ => (selector.clone(), None),
            };
            let dir_basename = if kind == TargetKind::Agy {
                prev_rec
                    .and_then(|r| r.native_ids.dir_basename.clone())
                    .or_else(|| {
                        scanned_entries.and_then(|entries| {
                            entries
                                .iter()
                                .find(|s| s.selector == *selector || s.native_id == name)
                                .and_then(|s| s.dir_basename.clone())
                        })
                    })
            } else {
                None
            };
            if let Some(mp) = mp_opt.as_deref()
                && matches!(
                    kind,
                    TargetKind::Claude | TargetKind::Codex | TargetKind::Evener
                )
            {
                working_state.acquire_marketplace(target_id, mp, false, "", tack_id);
            }
            let plugin_id = if kind == TargetKind::Agy {
                selector.clone()
            } else {
                name
            };
            Ok(PluginRecord {
                disposition: Disposition::ManagedActive,
                owned_by_tack: true,
                mode: SyncMode::Catalog,
                native_ids: NativeIds {
                    plugin_id,
                    marketplace_id: mp_opt,
                    dir_basename,
                    qwen_extension_id: prev_rec
                        .and_then(|r| r.native_ids.qwen_extension_id.clone()),
                },
                source_digest: None,
                installed_digest: None,
            })
        }
    }
}

fn acquire_source_marketplace(
    working_state: &mut TackState,
    target_id: &str,
    tack_id: &str,
    mp_name: &str,
    default_source: PathBuf,
) {
    let existing = working_state.marketplace(target_id, mp_name);
    let mp_owned = existing
        .map(|m| m.owned_by_tack)
        .unwrap_or_else(|| mp_name.starts_with("tack-"));
    let mp_source = existing
        .map(|m| m.source.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| default_source.to_string_lossy().into_owned());
    working_state.acquire_marketplace(target_id, mp_name, mp_owned, &mp_source, tack_id);
}

fn validate_target_filters(config: &TackConfig, filter_targets: &[String]) -> Result<()> {
    for tid in filter_targets {
        if !config.targets.contains_key(tid) {
            return Err(TackError::Config {
                path: None,
                message: format!("unknown target `{tid}` in --target filter"),
            });
        }
    }
    Ok(())
}

fn has_unfiltered_targets(config: &TackConfig, options: &SyncOptions) -> bool {
    !options.filter_targets.is_empty()
        && config
            .targets
            .keys()
            .any(|t| !options.filter_targets.contains(t))
}

fn resolve_plugin_root(base: &Path, subpath: Option<&str>) -> Result<PathBuf> {
    match subpath {
        Some(sub) => safe_join_rel(base, sub).ok_or_else(|| TackError::InvalidPath {
            path: PathBuf::from(sub),
            reason: "invalid relative plugin subpath".to_string(),
        }),
        None => Ok(base.to_path_buf()),
    }
}

fn is_natively_supported(
    spec: &PluginSpec,
    detected: Option<&DetectedPlugin>,
    kind: TargetKind,
) -> bool {
    match spec {
        PluginSpec::Source { .. } => detected.is_some_and(|d| d.supports(kind)),
        PluginSpec::Catalog { catalog, .. } => catalog.contains_key(&kind),
    }
}

fn is_target_selector_ignored(
    config: &TackConfig,
    target_id: &str,
    scanned: &ScannedPlugin,
) -> bool {
    config.ignore.targets.get(target_id).is_some_and(|list| {
        list.iter()
            .any(|s| s == &scanned.selector || s == &scanned.native_id)
    })
}

fn is_secondary_allowlisted(
    target: &TargetConfig,
    config: &TackConfig,
    detected_plugins: &BTreeMap<String, DetectedPlugin>,
    scanned: &ScannedPlugin,
) -> bool {
    target.allow_plugins.iter().any(|allowed| {
        if allowed == &scanned.native_id || allowed == &scanned.selector {
            return true;
        }
        if let Some(det) = detected_plugins.get(allowed)
            && det.native_id(target.kind) == Some(scanned.native_id.as_str())
        {
            return true;
        }
        if let Some(PluginSpec::Catalog { catalog, .. }) = config.plugins.get(allowed)
            && let Some(sel) = catalog.get(&target.kind)
        {
            return sel == &scanned.selector
                || split_optional_selector(sel).is_some_and(|(n, _)| n == scanned.native_id);
        }
        false
    })
}

fn record_matches_scanned(rec: &PluginRecord, scanned: &ScannedPlugin) -> bool {
    if rec.native_ids.plugin_id == scanned.native_id || rec.native_ids.plugin_id == scanned.selector
    {
        return true;
    }
    if let Some(db) = rec.native_ids.dir_basename.as_deref()
        && scanned.dir_basename.as_deref() == Some(db)
    {
        return true;
    }
    if let Some(mp) = rec.native_ids.marketplace_id.as_deref()
        && format!("{}@{mp}", rec.native_ids.plugin_id) == scanned.selector
    {
        return true;
    }
    if let Some((name, _)) = split_optional_selector(&rec.native_ids.plugin_id)
        && name == scanned.native_id
    {
        return true;
    }
    false
}

fn matches_existing_config_plugin(
    config: &TackConfig,
    state: &TackState,
    detected_plugins: &BTreeMap<String, DetectedPlugin>,
    user_home: &Path,
    target_id: &str,
    kind: TargetKind,
    scanned: &ScannedPlugin,
) -> bool {
    for (tack_id, spec) in &config.plugins {
        if let Some(rec) = state.record(target_id, tack_id)
            && record_matches_scanned(rec, scanned)
        {
            return true;
        }
        if let Some(det) = detected_plugins.get(tack_id) {
            if det.native_id(kind) == Some(scanned.native_id.as_str()) {
                return true;
            }
            if kind == TargetKind::Agy
                && det.agy.as_ref().is_some_and(|a| {
                    Some(a.dir_basename.as_str()) == scanned.dir_basename.as_deref()
                })
            {
                return true;
            }
            if let ObservedOrigin::LocalPath(lp) = &scanned.origin
                && canonicalize_or_normalize(lp).is_ok_and(|c| c == det.plugin_root)
            {
                return true;
            }
        }
        match spec {
            PluginSpec::Catalog { catalog, .. } => {
                if let Some(sel) = catalog.get(&kind) {
                    if sel == &scanned.selector || sel == &scanned.native_id {
                        return true;
                    }
                    if let Some((name, _)) = split_optional_selector(sel)
                        && name == scanned.native_id
                    {
                        return true;
                    }
                }
            }
            PluginSpec::Source {
                path: Some(_),
                subpath,
                ..
            } => {
                if let ObservedOrigin::LocalPath(lp) = &scanned.origin
                    && let Some(base) = spec.expanded_path(user_home)
                    && let Ok(root) = resolve_plugin_root(&base, subpath.as_deref())
                    && canonicalize_or_normalize(&root).ok() == canonicalize_or_normalize(lp).ok()
                {
                    return true;
                }
            }
            PluginSpec::Source {
                git: Some(url),
                subpath,
                ..
            } => {
                if let ObservedOrigin::GitUrl {
                    url: obs_url,
                    subpath: obs_sub,
                    ..
                } = &scanned.origin
                {
                    let same_remote =
                        match (normalize_git_remote(url), normalize_git_remote(obs_url)) {
                            (Some(a), Some(b)) => a == b,
                            _ => url == obs_url,
                        };
                    if same_remote && subpath == obs_sub {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn find_state_record_for_scanned<'a>(
    state: &'a TackState,
    target_id: &str,
    scanned: &ScannedPlugin,
) -> Option<(String, &'a PluginRecord)> {
    let target_recs = state.target_records(target_id)?;
    if let Some(rec) = target_recs.get(&scanned.native_id)
        && record_matches_scanned(rec, scanned)
    {
        return Some((scanned.native_id.clone(), rec));
    }
    for (k, rec) in target_recs {
        if record_matches_scanned(rec, scanned) {
            return Some((k.clone(), rec));
        }
    }
    None
}

fn record_unmanaged_in_state(
    state: &mut TackState,
    target_id: &str,
    scanned: &ScannedPlugin,
    disposition: Disposition,
) -> bool {
    if let Some((existing_key, existing_rec)) =
        find_state_record_for_scanned(state, target_id, scanned)
    {
        if existing_rec.disposition == disposition && !existing_rec.owned_by_tack {
            return false;
        }
        if existing_rec.owned_by_tack || existing_rec.disposition == Disposition::RetainedUnmanaged
        {
            return false;
        }
        let mut next = existing_rec.clone();
        next.disposition = disposition;
        next.owned_by_tack = false;
        next.mode = SyncMode::Unmanaged;
        state
            .records
            .entry(target_id.to_string())
            .or_default()
            .insert(existing_key, next);
        return true;
    }

    let mp_opt = match &scanned.origin {
        ObservedOrigin::OfficialCatalog { marketplace, .. } => Some(marketplace.clone()),
        ObservedOrigin::GitUrl { marketplace, .. } => marketplace.clone(),
        _ => split_optional_selector(&scanned.selector).map(|(_, mp)| mp.to_string()),
    };

    let key = allocate_state_key(state, target_id, &scanned.native_id, &scanned.selector);
    state
        .records
        .entry(target_id.to_string())
        .or_default()
        .insert(
            key,
            PluginRecord {
                disposition,
                owned_by_tack: false,
                mode: SyncMode::Unmanaged,
                native_ids: NativeIds {
                    plugin_id: scanned.native_id.clone(),
                    marketplace_id: mp_opt,
                    dir_basename: scanned.dir_basename.clone(),
                    qwen_extension_id: None,
                },
                source_digest: None,
                installed_digest: None,
            },
        );
    true
}

fn allocate_state_key(
    state: &TackState,
    target_id: &str,
    native_id: &str,
    selector: &str,
) -> String {
    let existing = state.target_records(target_id);
    if existing.is_none_or(|m| !m.contains_key(native_id)) {
        return native_id.to_string();
    }
    if existing.is_none_or(|m| !m.contains_key(selector)) {
        return selector.to_string();
    }
    for idx in 2usize.. {
        let candidate = format!("{native_id}#{idx}");
        if existing.is_none_or(|m| !m.contains_key(&candidate)) {
            return candidate;
        }
    }
    unreachable!()
}

fn sanitize_base_tack_id(base: &str) -> Result<String> {
    let sanitized = if validate_identifier(base, "plugin id").is_ok() {
        base.to_string()
    } else {
        let s: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = s.trim_matches(['-', '.']);
        if trimmed.is_empty() {
            "plugin".to_string()
        } else {
            trimmed.to_string()
        }
    };
    validate_identifier(&sanitized, "plugin id")?;
    Ok(sanitized)
}

fn allocate_tack_id(config: &TackConfig, base: &str) -> Result<String> {
    let sanitized = sanitize_base_tack_id(base)?;

    if !config.plugins.contains_key(&sanitized) {
        return Ok(sanitized);
    }
    for idx in 2usize.. {
        let candidate = format!("{sanitized}-{idx}");
        if !config.plugins.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    unreachable!()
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

#[allow(clippy::too_many_arguments)]
fn adopt_local_checkout_entry(
    bound: &Path,
    guard: &SourceProtection,
    config: &TackConfig,
    user_home: &Path,
    scanned: &ScannedPlugin,
    extra_protected_roots: &mut Vec<PathBuf>,
    detected_plugins: &mut BTreeMap<String, DetectedPlugin>,
    report: &mut SyncReport,
    verb: &str,
) -> Result<Option<(String, PluginSpec, ActionKind, String)>> {
    if guard.is_inside_harness_managed(bound)? {
        return Ok(None);
    }
    let det = match detect_plugin(bound) {
        Ok(d) => d,
        Err(err) => {
            report.warnings.push(format!(
                "skipping adoption of `{}` at {}: {err}",
                scanned.selector,
                bound.display()
            ));
            return Ok(None);
        }
    };
    let tack_id = allocate_tack_id(config, &scanned.native_id)?;
    let path_str = format_path_for_config(&det.plugin_root, user_home);
    extra_protected_roots.push(det.plugin_root.clone());
    detected_plugins.insert(tack_id.clone(), det);
    Ok(Some((
        tack_id,
        PluginSpec::Source {
            path: Some(path_str.clone()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        },
        ActionKind::AdoptSource,
        format!("adopted `{}` {verb} {path_str}", scanned.selector),
    )))
}

#[allow(clippy::too_many_arguments)]
fn adopt_git_url_entry(
    url: &str,
    rev: Option<&str>,
    subpath: Option<&str>,
    options: &SyncOptions,
    defer_git_clones: bool,
    git_store: &GitStore,
    working_config: &TackConfig,
    scanned: &ScannedPlugin,
    extra_protected_roots: &mut Vec<PathBuf>,
    detected_plugins: &mut BTreeMap<String, DetectedPlugin>,
    pending_clone_urls: &mut BTreeMap<String, String>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<Option<(String, PluginSpec, ActionKind, String)>> {
    let tack_id = allocate_tack_id(working_config, &scanned.native_id)?;
    let rev_owned = rev.map(str::to_string);
    let subpath_owned = subpath.map(str::to_string);
    if options.dry_run || defer_git_clones {
        let existing_wt = git_store.existing_worktree_path(url, rev)?;
        return match existing_wt {
            Some(wt) => {
                let plugin_root = resolve_plugin_root(&wt, subpath)?;
                if let Ok(det) = detect_plugin(&plugin_root) {
                    extra_protected_roots.push(det.plugin_root.clone());
                    detected_plugins.insert(tack_id.clone(), det);
                }
                Ok(Some((
                    tack_id,
                    PluginSpec::Source {
                        path: None,
                        git: Some(url.to_string()),
                        rev: rev_owned,
                        subpath: subpath_owned,
                        enabled: true,
                        exclude_targets: Vec::new(),
                    },
                    ActionKind::AdoptSource,
                    format!("would adopt git plugin `{}` from {url}", scanned.selector),
                )))
            }
            None => {
                pending_clone_urls.insert(tack_id.clone(), url.to_string());
                Ok(Some((
                    tack_id,
                    PluginSpec::Source {
                        path: None,
                        git: Some(url.to_string()),
                        rev: rev_owned,
                        subpath: subpath_owned,
                        enabled: true,
                        exclude_targets: Vec::new(),
                    },
                    ActionKind::AdoptGitPendingClone,
                    format!(
                        "would adopt `{}` as git source (pending clone of {url})",
                        scanned.selector
                    ),
                )))
            }
        };
    }

    progress.update(&format!("Cloning {}...", scanned.native_id));
    match git_store.ensure_worktree(url, rev) {
        Ok(wt) => {
            extra_protected_roots.push(wt.clone());
            let plugin_root = resolve_plugin_root(&wt, subpath)?;
            match detect_plugin(&plugin_root) {
                Ok(det) => {
                    extra_protected_roots.push(det.plugin_root.clone());
                    detected_plugins.insert(tack_id.clone(), det);
                    Ok(Some((
                        tack_id,
                        PluginSpec::Source {
                            path: None,
                            git: Some(url.to_string()),
                            rev: rev_owned,
                            subpath: subpath_owned,
                            enabled: true,
                            exclude_targets: Vec::new(),
                        },
                        ActionKind::AdoptSource,
                        format!("adopted git plugin `{}` from {url}", scanned.selector),
                    )))
                }
                Err(err) => {
                    report.plugin_errors.insert(tack_id, err.to_string());
                    Ok(None)
                }
            }
        }
        Err(err) => {
            report.plugin_errors.insert(tack_id, err.to_string());
            Ok(None)
        }
    }
}

enum AmbiguousPlanDecision {
    UseLocal(PathBuf),
    UseRemote,
    DryRunDeferred,
}

fn choose_ambiguous_or_plan(
    options: &SyncOptions,
    prompt: &mut dyn PromptIo,
    plugin_name: &str,
    candidates: &[PathBuf],
    remote_url: Option<&str>,
    report: &mut SyncReport,
    progress: &mut dyn ProgressReporter,
) -> Result<AmbiguousPlanDecision> {
    if options.non_interactive {
        return Err(ambiguous_checkout_error(plugin_name, candidates));
    }
    if options.dry_run {
        let list: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
        report.warnings.push(format!(
            "ambiguous local checkout for `{plugin_name}` (would prompt to choose from: {})",
            list.join(", ")
        ));
        return Ok(AmbiguousPlanDecision::DryRunDeferred);
    }
    progress.pause();
    match prompt.choose_ambiguous_checkout(plugin_name, candidates, remote_url)? {
        Some(path) => Ok(AmbiguousPlanDecision::UseLocal(path)),
        None => Ok(AmbiguousPlanDecision::UseRemote),
    }
}

fn ambiguous_checkout_error(plugin_name: &str, candidates: &[PathBuf]) -> TackError {
    let list: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    TackError::Config {
        path: None,
        message: format!(
            "ambiguous local checkout for `{plugin_name}` in --non-interactive mode; candidates: {}",
            list.join(", ")
        ),
    }
}

fn catalog_record_selector(rec: &PluginRecord) -> String {
    if rec.native_ids.plugin_id.contains('@') {
        rec.native_ids.plugin_id.clone()
    } else if let Some(mp) = rec.native_ids.marketplace_id.as_deref() {
        format!("{}@{mp}", rec.native_ids.plugin_id)
    } else {
        rec.native_ids.plugin_id.clone()
    }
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

fn drain_adapter_messages(state: &mut TackState, report: &mut SyncReport) {
    for notice in state.take_notices() {
        push_unique_message(&mut report.notices, notice);
    }
    for warn in state.take_warnings() {
        push_unique_message(&mut report.warnings, warn);
    }
}

fn push_unique_message(dest: &mut Vec<String>, msg: String) {
    if !dest.iter().any(|existing| existing == &msg) {
        dest.push(msg);
    }
}

fn record_target_error(report: &mut SyncReport, target_id: &str, msg: &str) {
    report
        .target_errors
        .entry(target_id.to_string())
        .and_modify(|existing| {
            if !existing.contains(msg) {
                existing.push_str("; ");
                existing.push_str(msg);
            }
        })
        .or_insert_with(|| msg.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::detect_plugin;

    #[test]
    fn build_converged_active_record_uses_staged_marketplace_paths_without_prev_rec() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let paths = TackPaths::resolve(&home, None, None).unwrap();

        let repo = home.join("projects/staged-unit");
        std::fs::create_dir_all(repo.join(".claude-plugin")).unwrap();
        std::fs::write(
            repo.join(".claude-plugin/plugin.json"),
            r#"{"name":"staged-unit","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::create_dir_all(repo.join(".codex-plugin")).unwrap();
        std::fs::create_dir_all(repo.join("hooks")).unwrap();
        std::fs::write(
            repo.join(".codex-plugin/plugin.json"),
            r#"{"name":"staged-unit","version":"1.0.0","hooks":"./hooks/hooks.json"}"#,
        )
        .unwrap();
        std::fs::write(repo.join("hooks/hooks.json"), r#"{"hooks":{}}"#).unwrap();

        let det = detect_plugin(&repo).unwrap();
        let spec = PluginSpec::Source {
            path: Some("~/projects/staged-unit".to_string()),
            git: None,
            rev: None,
            subpath: None,
            enabled: true,
            exclude_targets: Vec::new(),
        };
        let mut state = TackState::load_or_new(&paths.state_path, &paths.config_path).unwrap();

        let claude_rec = build_converged_active_record(
            "claude",
            TargetKind::Claude,
            &paths,
            "staged-unit",
            &spec,
            Some(&det),
            None,
            None,
            &mut state,
        )
        .unwrap();
        assert_eq!(claude_rec.mode, SyncMode::ClaudeStagedLocal);
        assert_eq!(
            state
                .marketplace("claude", "tack-staged-unit")
                .map(|m| (m.owned_by_tack, m.source.clone())),
            Some((
                true,
                paths
                    .claude_mp_dir
                    .join("tack-staged-unit")
                    .to_string_lossy()
                    .into_owned()
            ))
        );

        let codex_rec = build_converged_active_record(
            "codex",
            TargetKind::Codex,
            &paths,
            "staged-unit",
            &spec,
            Some(&det),
            None,
            None,
            &mut state,
        )
        .unwrap();
        assert_eq!(codex_rec.mode, SyncMode::CodexStagedLocal);
        assert_eq!(
            state
                .marketplace("codex", "tack-staged-unit")
                .map(|m| (m.owned_by_tack, m.source.clone())),
            Some((
                true,
                paths
                    .codex_mp_dir
                    .join("tack-staged-unit")
                    .to_string_lossy()
                    .into_owned()
            ))
        );
    }
}
