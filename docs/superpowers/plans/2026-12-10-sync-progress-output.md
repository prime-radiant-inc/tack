# Sync Live Progress & Cleaner CLI Output Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add live TTY progress feedback during `tack` sync/init/add/update/status operations and replace the terse sync report with a clear summary that always reports status even when warnings are present.

**Architecture:** Introduce a `ProgressReporter` trait and `*_with_progress` entrypoints in `src/reconcile.rs` (keeping existing signatures intact via `NoopProgress`), populate `plugin_count`/`target_count` on `SyncReport`, and build a stdlib-only `TermProgress` TTY spinner plus pure `render_sync_report` formatter in `src/cli.rs`.

**Tech Stack:** Rust (edition 2024, stdlib `std::io::IsTerminal`, `std::thread`, `std::sync::{Arc, Condvar, Mutex}`).

**Spec:** [docs/superpowers/specs/2026-12-10-sync-progress-output-design.md](../specs/2026-12-10-sync-progress-output-design.md)

## Global Constraints

- **Public repository hygiene:** Never include personal paths, usernames, or private/internal repository or plugin names anywhere in source files, tests, docs, or commit messages.
- **No new Cargo dependencies:** Use only Rust stdlib (`IsTerminal`, `thread`, `Mutex`, `Condvar`) and existing dependencies.
- **Backwards compatibility:** Existing `reconcile_sync`, `bootstrap_init`, `bootstrap_init_with_template`, and `collect_status` signatures remain intact; `SyncReport`'s new fields use `#[serde(default)]`.
- **Non-TTY & JSON purity:** Non-TTY runs and `NO_COLOR` runs must emit zero ANSI escape sequences (`\x1b[`) and zero carriage-return spinner frames (`\r`); `tack status --json` must remain pure JSON on stdout with zero progress noise on stderr.
- **Verification floor:** Every task must leave `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` completely green.

## Review Focus

- **Up-to-date sync with warnings:** When `report.actions.is_empty()` and `!report.has_errors()` while `report.warnings` is non-empty, `render_sync_report` must still print the up-to-date summary line on stdout AND the grouped warnings on stderr. (Pinned in Task 2.)
- **Prompt collision safety:** Every interactive `PromptIo` call inside `reconcile_sync_with_progress` / `bootstrap_init_with_progress` must be preceded by `progress.pause()` so the TTY spinner line is cleared before prompting. (Pinned in Task 1.)
- **Non-TTY / `NO_COLOR` / `status --json` cleanliness:** Running the `tack` binary in a piped subprocess (non-TTY) and with `NO_COLOR=1` must emit zero `\x1b[` or `\r` bytes; `status --json` must emit valid JSON on stdout and no spinner text on stderr. (Pinned in Task 2.)
- **Spinner teardown on error (`Drop`):** Dropping `TermProgress` without calling `finish()` (e.g., on early `?` error) must cleanly stop and join the ticker thread without hanging. (Pinned in Task 2.)
- **Dry-run, config-saved-only, and error states:** `render_sync_report` must accurately distinguish dry-run up-to-date, dry-run planned actions, applied changes, `config_saved` with zero actions, and runs with target/plugin/action errors. (Pinned in Task 2.)

---

### Task 1: `ProgressReporter` Trait, `SyncReport` Counts & Reconcile Progress Hooks

**Files:**
- Modify: `src/reconcile.rs` (`ProgressReporter`, `NoopProgress`, `SyncReport`, `collect_status_with_progress`, `bootstrap_init_with_progress`, `bootstrap_init_with_template_and_progress`, `reconcile_sync_with_progress`)
- Test: `tests/reconcile_and_cli.rs`

**Interfaces:**
- Consumes: existing `ReconcileContext`, `SyncOptions`, `PromptIo`, `SyncReport`, `StatusMatrix`.
- Produces:
  - `pub trait ProgressReporter { fn update(&mut self, message: &str); fn pause(&mut self) {} fn finish(&mut self) {} }`
  - `#[derive(Debug, Clone, Default)] pub struct NoopProgress;`
  - `SyncReport::plugin_count: usize` (`#[serde(default)]`) and `SyncReport::target_count: usize` (`#[serde(default)]`)
  - `pub fn collect_status_with_progress(ctx: &ReconcileContext<'_>, config: &TackConfig, state: &TackState, filter_plugins: &[String], filter_targets: &[String], progress: &mut dyn ProgressReporter) -> Result<StatusMatrix>`
  - `pub fn bootstrap_init_with_progress(ctx: &ReconcileContext<'_>, options: &SyncOptions, prompt: &mut dyn PromptIo, progress: &mut dyn ProgressReporter) -> Result<SyncReport>`
  - `pub fn bootstrap_init_with_template_and_progress(ctx: &ReconcileContext<'_>, options: &SyncOptions, prompt: &mut dyn PromptIo, template_toml: &str, progress: &mut dyn ProgressReporter) -> Result<SyncReport>`
  - `pub fn reconcile_sync_with_progress(ctx: &ReconcileContext<'_>, options: &SyncOptions, prompt: &mut dyn PromptIo, progress: &mut dyn ProgressReporter) -> Result<SyncReport>`

- [ ] **Step 1: Write failing tests in `tests/reconcile_and_cli.rs`**

Add `test_reconcile_and_status_emit_progress_counts_and_pause_before_prompts`:
- Defines a `RecordingProgress` implementing `ProgressReporter` that records an ordered `Vec<String>` of `"update:<msg>"`, `"pause"`, and `"finish"` events, and a `PromptIo` double that shares an event log so tests verify `"pause"` strictly precedes every interactive prompt callback (`confirm_bootstrap`, `resolve_single_target_conflict`).
- Runs `reconcile_sync_with_progress` on an interactive sync with a configured source plugin and initialized targets:
  - Asserts `report.plugin_count >= 1` and `report.target_count >= 1`.
  - Asserts progress messages include target scanning (`"Scanning targets"`), source plugin checking (`"Checking source plugins"`), and converging (`"Converging targets"`), followed by `"finish"`.
- Triggers an interactive conflict prompt (missing plugin on one primary target) and asserts `"pause"` was recorded immediately before the `PromptIo::resolve_single_target_conflict` call.
- Runs `collect_status_with_progress` and asserts progress includes `"Checking status"` and `"finish"`.

- [ ] **Step 2: Run new test to verify it fails**

Run: `cargo test --test reconcile_and_cli test_reconcile_and_status_emit_progress`
Expected: FAIL to compile (`ProgressReporter`, `reconcile_sync_with_progress`, `collect_status_with_progress` not defined).

- [ ] **Step 3: Implement `ProgressReporter`, `NoopProgress`, `SyncReport` counts, and `*_with_progress` in `src/reconcile.rs`**

- Add `ProgressReporter` trait and `NoopProgress` struct.
- Add `#[serde(default)] pub plugin_count: usize` and `#[serde(default)] pub target_count: usize` to `SyncReport`.
- Implement `collect_status_with_progress`, `bootstrap_init_with_progress`, `bootstrap_init_with_template_and_progress`, and `reconcile_sync_with_progress`, having existing `collect_status`, `bootstrap_init`, `bootstrap_init_with_template`, and `reconcile_sync` delegate using `&mut NoopProgress`.
- Emit progress updates during target scanning (`scan_all_targets`), source detection (`detect_configured_source_plugins`), Phase 5 convergence (`run_phase5_convergence`), and status collection (`collect_status_with_progress`).
- Populate `report.plugin_count` and `report.target_count` (reflecting the active configured plugins/targets in scope after filters) in both `bootstrap_init_with_template_and_progress` and `reconcile_sync_with_progress`.
- Call `progress.pause()` immediately before every `prompt.*(...)` call (bootstrap confirmation, ambiguous checkout choice, catalog equivalents confirmation, single-target conflict resolution, manual TOML orphan resolution) and `progress.finish()` before returning `Ok(report)` / `Ok(matrix)`.

- [ ] **Step 4: Run full verification suite**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (all existing + new Task 1 tests pass with zero warnings).

- [ ] **Step 5: Commit**

```bash
git add src/reconcile.rs tests/reconcile_and_cli.rs
git commit -m "feat: add ProgressReporter hooks and summary counts to reconcile"
```

---

### Task 2: `TermProgress` TTY Spinner, Revamped Sync Report Formatting & CLI Wiring

**Files:**
- Modify: `src/cli.rs` (`TermProgress`, `render_sync_report`, `print_sync_report`, `cmd_sync`, `cmd_init`, `cmd_add`, `cmd_update`, `cmd_status`, `run_reconcile_sync`, unit tests in `src/cli.rs`)
- Test: `src/cli.rs` (unit tests), `tests/reconcile_and_cli.rs` (CLI subprocess tests)

**Interfaces:**
- Consumes: `ProgressReporter`, `SyncReport::{plugin_count, target_count}`, `reconcile_sync_with_progress`, `bootstrap_init_with_progress`, `collect_status_with_progress`.
- Produces:
  - `TermProgress` implementing `ProgressReporter` and `Drop` (TTY animated stderr spinner via 100ms ticker thread when `stderr.is_terminal()`, silent no-op when non-TTY, honors `NO_COLOR`, clears line atomically on `pause()`/`finish()`/`Drop`).
  - `render_sync_report(label: &str, report: &SyncReport, color: bool) -> (String, String)` (pure formatter used by `print_sync_report`).

- [ ] **Step 1: Write failing unit tests in `src/cli.rs` and integration test in `tests/reconcile_and_cli.rs`**

In `src/cli.rs` (`mod tests`), add unit tests:
1. `render_sync_report_prints_up_to_date_even_with_warnings_and_respects_color`:
   - Report with `actions: []`, `warnings: ["target `codex` plugin `demo` requires hook approval in Codex TUI"]`, `plugin_count: 15`, `target_count: 8`, `dry_run: false`.
   - With `color = false`: stdout contains `"everything up to date"`, `"(15 plugins across 8 targets)"`, and zero `\x1b[`; stderr contains `"Warnings:"` and the hook warning text and zero `\x1b[`.
   - With `color = true`: stdout contains ANSI escape `\x1b[` and `"everything up to date"`; stderr contains ANSI escape `\x1b[` and the hook warning.
2. `render_sync_report_covers_dry_run_applied_config_saved_and_errors`:
   - Dry-run with 0 actions → stdout contains `"[dry-run]"` and `"everything up to date"`.
   - Dry-run with 2 planned actions → stdout contains `"Dry run:"`, `"2 planned changes"`, `"→"`.
   - Applied 2 changes + `config_saved: true` → stdout contains `"2 changes"`, `"saved tack.toml"`, `"+"` (or `"✔"`).
   - `config_saved: true` with 0 actions → stdout contains `"saved tack.toml"` (does not claim `"everything up to date"`).
   - Report with `target_errors` and failed action → stdout contains `"finished with errors"`; stderr contains `"Errors:"` and error detail.
3. `term_progress_ticker_animates_pauses_and_stops_cleanly_on_drop`:
   - Constructs `TermProgress` backed by an internal test writer/TTY mode (`TermProgress::for_test(...)`), updates message, sleeps briefly so at least one spinner tick renders (`\r\x1b[2K` + Braille frame + message), calls `pause()` and verifies clear sequence, updates again, then drops without calling `finish()` and verifies the ticker thread exits promptly and writes final clear sequence.

In `tests/reconcile_and_cli.rs`, add `test_cli_sync_output_up_to_date_with_warnings_and_clean_non_tty`:
- Sets up a temp home with Codex Case B plugin (hooks unapproved → triggers `HookApprovalNeeded` warning on sync), runs `tack sync --non-interactive` with `NO_COLOR=1` and without `NO_COLOR` (piped subprocess = non-TTY):
  - Asserts stdout contains `"everything up to date"` and `"across"`, and contains zero `\x1b[` and zero `\r`.
  - Asserts stderr contains `"Warnings:"` and `"requires hook approval in Codex TUI"`, and contains zero `\x1b[` and zero `\r`.
- Runs `tack status --json` and asserts stdout parses as valid JSON and stderr contains zero `\x1b[` or `\r`.

- [ ] **Step 2: Run new tests to verify they fail**

Run: `cargo test --lib render_sync_report` and `cargo test --test reconcile_and_cli test_cli_sync_output_up_to_date_with_warnings`
Expected: FAIL.

- [ ] **Step 3: Implement `TermProgress`, `render_sync_report`, and CLI wiring in `src/cli.rs`**

- Implement `TermProgress` using `Arc<(Mutex<ProgressState>, Condvar)>` and a 100ms ticker thread spawned only when TTY is enabled (`stderr.is_terminal()` in production, or explicit test sink in `#[cfg(test)]`).
  - Braille frames `["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]`; truncate overly long messages gracefully if needed or write `\r\x1b[2K{styled_frame} {prefix}... {message}` and flush.
  - `pause()` acquires mutex, clears line if visible (`\r\x1b[2K`), sets `paused = true`, flushes.
  - `finish()` and `Drop` acquire mutex, set `stopped = true`, notify condvar, drop mutex, join thread handle (`take()`), and clear line if visible.
- Implement `render_sync_report(label: &str, report: &SyncReport, color: bool) -> (String, String)` per Spec §3.2; update `print_sync_report` to use `stdout().is_terminal() && no_color_absent()` for stdout and `stderr().is_terminal() && no_color_absent()` for stderr (or pass `stdout_color` and `stderr_color` separately—even cleaner if stdout is piped while stderr is a TTY!).
- Wire `TermProgress::stderr("Syncing")` into `run_reconcile_sync` (covering `cmd_sync`, `cmd_add`, `cmd_update`), `TermProgress::stderr("Initializing")` into `cmd_init`, and `TermProgress::stderr("Checking status")` into `cmd_status` when `!args.json`. Ensure `progress.finish()` runs before printing the report/matrix (and before printing `--dry-run` `proposed_toml` in `cmd_init`).

- [ ] **Step 4: Run full verification suite**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (zero warnings, all tests green).

- [ ] **Step 5: Commit**

```bash
git add src/cli.rs tests/reconcile_and_cli.rs
git commit -m "feat: add TTY progress spinner and clearer sync summary output"
```
