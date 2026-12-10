# Sync Live Progress & Cleaner CLI Output Design

**Date:** 2026-12-10
**Repository:** `tack` (`prime-radiant-inc/tack`)
**Scope:** Add live terminal progress feedback during `tack sync` / `init` / `add` / `update` / `status` and improve sync summary formatting so up-to-date runs with warnings still report a clear outcome.

---

## 1. Problem & Goals

### Problem
1. During `tack sync`, large plugin checkouts can take several seconds to scan and hash while printing nothing, making the command appear hung.
2. `print_sync_report` suppresses the `everything up to date` line whenever `report.warnings` is non-empty (`report.actions.is_empty() && report.warnings.is_empty()`), so a healthy sync with standing warnings (such as Codex hook-approval notices) prints only warnings with no outcome line.

### Goals
- Show an animated, single-line live progress indicator on `stderr` while scanning targets, checking source plugins, and converging targets—only when `stderr` is a TTY.
- Pause and clear the progress line cleanly before any interactive prompt and before printing the final report (including on early errors via `Drop`).
- Always print a clear final summary line in `sync` / `init` / `add` / `update` (including when warnings are present), with grouped warnings/errors and subtle ANSI color when `stdout`/`stderr` is a TTY and `NO_COLOR` is unset.
- Keep piped/non-TTY runs and `tack status --json` free of spinner frames and ANSI escape sequences.
- Add zero new third-party crate dependencies (use `std::io::IsTerminal` and `std::thread`).

### Non-Goals
- Changing plugin content-hashing or caching semantics.
- Changing `tack status --json` schema or breaking existing `reconcile_sync` / `bootstrap_init` / `collect_status` public Rust API signatures.

---

## 2. Approaches Considered

1. **Approach 1 (Approved): `ProgressReporter` trait + `_with_progress` entrypoints + stdlib `TermProgress` TTY ticker.**
   - Keeps existing `reconcile_sync`, `bootstrap_init`, and `collect_status` signatures untouched (delegating to `*_with_progress(..., &mut NoopProgress)`).
   - Uses a lightweight `Mutex`-guarded background thread only when `stderr.is_terminal()` so the spinner animates smoothly even during multi-second hashing, clears atomically on `pause()` before prompts, and joins cleanly on `finish()`/`Drop`.
   - Zero new Cargo dependencies.
2. **Approach 2 (Rejected): Add `indicatif` / `console` crates and pass a concrete progress bar into `ReconcileContext`.**
   - Adds external dependencies and breaks every existing caller/test constructing `ReconcileContext`.

---

## 3. Design Details

### 3.1 Reconcile Progress & Report Counts (`src/reconcile.rs`)
- Add `pub trait ProgressReporter`:
  - `fn update(&mut self, message: &str);`
  - `fn pause(&mut self) {}`
  - `fn finish(&mut self) {}`
- Add `#[derive(Debug, Clone, Default)] pub struct NoopProgress;` implementing `ProgressReporter`.
- Add `#[serde(default)] pub plugin_count: usize` and `#[serde(default)] pub target_count: usize` to `SyncReport` (populated with the in-scope configured plugin and target counts).
- Add:
  - `pub fn collect_status_with_progress(..., progress: &mut dyn ProgressReporter) -> Result<StatusMatrix>`
  - `pub fn bootstrap_init_with_progress(..., progress: &mut dyn ProgressReporter) -> Result<SyncReport>`
  - `pub fn bootstrap_init_with_template_and_progress(..., progress: &mut dyn ProgressReporter) -> Result<SyncReport>`
  - `pub fn reconcile_sync_with_progress(..., progress: &mut dyn ProgressReporter) -> Result<SyncReport>`
- Emit concise progress messages at natural boundaries:
  - Target scanning: `"Scanning targets (i/N: <target_id>)..."`
  - Source detection: `"Checking source plugins (i/N: <tack_id>)..."`
  - Phase 5 convergence: `"Converging targets (i/N: <tack_id>)..."` (and `"Wiring <tack_id> onto <target_id>..."` before mutations)
  - Status collection: `"Checking status (i/N: <tack_id>)..."`
- Call `progress.pause()` immediately before every `prompt.*(...)` invocation so interactive prompts never collide with the progress line.

### 3.2 TTY Progress & Report Formatting (`src/cli.rs`)
- **`TermProgress`:**
  - `TermProgress::stderr(prefix: &str)`: checks `std::io::stderr().is_terminal()` and `NO_COLOR`.
  - When TTY: spawns a 100ms ticker thread rendering `\r\x1b[2K<frame> <prefix>... <message>` (dim/cyan frame unless `NO_COLOR` is set) using Braille frames `⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏`.
  - `update(msg)` updates the active message under a `Mutex` and marks `paused = false`.
  - `pause()` locks the `Mutex`, writes `\r\x1b[2K` and flushes `stderr`, and sets `paused = true` so the ticker stays silent during interactive prompts.
  - `finish()` (also invoked by `Drop`) sets `stopped = true`, wakes/joins the ticker thread, and clears `\r\x1b[2K` on `stderr`.
  - When non-TTY: no-op (no thread spawned, zero control bytes written).
  - Wire `TermProgress` into `cmd_sync`, `cmd_init`, `cmd_add`, `cmd_update`, and `cmd_status` (only when `!args.json`).
- **Sync report rendering (`render_sync_report` + `print_sync_report`):**
  - Extract pure `render_sync_report(label: &str, report: &SyncReport, color: bool) -> (String, String)` returning `(stdout_text, stderr_text)` for clean unit testing alongside CLI integration tests.
  - Always emit an explicit outcome header on stdout:
    - Errors present: `✗ <Title> finished with errors (<N> change(s) applied)`
    - Dry-run & zero actions & `!config_saved`: `✔ [dry-run] Everything up to date (<P> plugins across <T> targets)`
    - Normal & zero actions & `!config_saved`: `✔ <Title> complete — everything up to date (<P> plugins across <T> targets)` (even when `report.warnings` is non-empty!)
    - Dry-run with actions: `→ Dry run: <N> planned change(s) across <T> target(s)`
    - Normal with actions (or `config_saved`): `✔ <Title>ed <N> change(s) across <T> target(s)` (or `✔ Saved tack.toml` when config saved with zero extra actions)
  - Action lines use clean symbols (`+` / `✔` applied, `→` planned dry-run, `·` skipped, `✗` failed) without noisy `phase 5:` prefixes.
  - Warnings appear under a blank-line-separated `⚠ Warnings:` section on stderr with `  • <warning>` bullets; errors appear under `✗ Errors:` on stderr.
  - ANSI colors are applied only when `color == true` (`is_terminal() && env::var_os("NO_COLOR").is_none()`).
