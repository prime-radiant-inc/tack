# Real-Harness End-to-End Test Suite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in (`#[ignore]`) real-CLI E2E test suite (`tests/e2e_real_harnesses.rs`) verifying `tack` against real installed `agy`, `claude`, `codex`, `evener`, `kimi`, and `qwen` CLIs in an isolated temporary `HOME`, plus document how to run it in `README.md`.

**Architecture:** `E2eEnv` creates a scrubbed temporary `HOME` (clearing `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`, `TACK_CONFIG`, `TACK_STATE`), discovers available real harness binaries (with `EVENER_BIN` override and `TACK_E2E_REQUIRE_ALL=1` strict gate), drives `CARGO_BIN_EXE_tack` across 4 end-to-end scenarios, and verifies results using each harness's real CLI inspection commands (`agy plugin list --json`, `claude plugin list --json`, `codex plugin marketplace list --json`, `evener plugin doctor`, `kimi doctor`, `qwen extensions list`).

**Tech Stack:** Rust (edition 2024, `tempfile`, `serde_json`, `std::process::Command`).

**Spec:** [docs/superpowers/specs/2026-12-10-e2e-real-harnesses-design.md](../specs/2026-12-10-e2e-real-harnesses-design.md)

## Global Constraints

- **Public repository hygiene:** Never include personal paths, usernames, or private/internal repository or plugin names anywhere in source files, tests, docs, or commit messages.
- **Host isolation:** Every spawned `tack` and harness subprocess MUST set `HOME`, `XDG_CONFIG_HOME`, and `XDG_DATA_HOME` into the test's `TempDir`, and explicitly `env_remove` `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`, `TACK_CONFIG`, `TACK_STATE`, and `GIT_CONFIG_GLOBAL` (or keep git identity local to test repos) so host configs are never read or mutated.
- **CI safety:** Every real-CLI E2E test MUST be annotated with `#[ignore = "requires real harness CLIs; run with --ignored"]` so stock `cargo test` passes with zero external CLI dependencies.
- **Strict verification:** Tests must verify outcomes through the real harness CLIs (not only `tack status`), and pass under `TACK_E2E_REQUIRE_ALL=1` with all 6 real CLIs.
- **Verification floor:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, AND `cargo test --test e2e_real_harnesses -- --ignored --nocapture` must all pass cleanly.

## Review Focus

- **Environment leak prevention:** Inherited `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`, `TACK_CONFIG`, or `TACK_STATE` could silently redirect a real CLI to the developer's live home; `E2eEnv` must scrub them on every subprocess. (Pinned in Task 1.)
- **Neutral CWD for real CLIs:** Running `codex` or `agy` inside the `tack` repo root can pick up repo-local configs; every subprocess must run from `tempdir/cwd`. (Pinned in Task 1.)
- **Evener `evener plugin doctor` strict validation:** Fixtures wired to Evener must have valid kebab-case plugin names, valid YAML skill frontmatter (`name` + `description`), and valid manifests so real `evener plugin doctor` reports `0 WARN, 0 FAIL`. (Pinned in Task 1.)
- **Qwen `extensions update` consent prompt & same-version edit:** Scenario 2 must actually bump `version` in `qwen-extension.json` (plus edit skill description so Qwen triggers its stdin consent prompt) and verify `tack sync` completes non-interactively without hanging! (Pinned in Task 1.)
- **`rm --keep-on` + `doctor --prune` worktree safety:** Scenario 4 must verify a `file://` git-backed plugin retained on Evener via `tack rm --keep-on evener` is NOT re-adopted on subsequent `tack sync`, stays `OK` in `evener plugin doctor`, and its worktree is NOT deleted by `tack doctor --prune`. (Pinned in Task 1.)

---

### Task 1: Implement `tests/e2e_real_harnesses.rs` & Document Running Real-CLI E2E Tests

**Files:**
- Create: `tests/e2e_real_harnesses.rs`
- Modify: `README.md` (short `## Testing` note documenting `cargo test` and `cargo test --test e2e_real_harnesses -- --ignored --nocapture`)

**Interfaces:**
- Consumes: `env!("CARGO_BIN_EXE_tack")`, real CLI binaries (`agy`, `claude`, `codex`, `evener` via `EVENER_BIN`/`PATH`, `kimi`, `qwen`).
- Produces: 4 `#[ignore]` integration tests in `tests/e2e_real_harnesses.rs`:
  1. `e2e_real_local_live_skills_plugin_and_secondary_allowlist`
  2. `e2e_real_staged_hooks_plugin_without_marketplace_and_qwen_version_update`
  3. `e2e_real_outbound_adoption_from_native_claude_install`
  4. `e2e_real_git_remote_update_toggle_restore_and_keep_on_prune`

- [ ] **Step 1: Implement `E2eEnv` harness, plugin fixture builders, real-CLI assertion helpers, and all 4 `#[ignore]` E2E tests in `tests/e2e_real_harnesses.rs`**

Key helpers in `tests/e2e_real_harnesses.rs`:
- `DiscoveredClis::detect()`: resolves `agy`, `claude`, `codex`, `kimi`, `qwen` on `PATH` and `evener` via `EVENER_BIN` env var or `PATH`; panics with clear list of missing binaries if `TACK_E2E_REQUIRE_ALL == "1"` and any is missing.
- `E2eEnv::new(include_secondary_claude: bool)`:
  - Creates `TempDir` with `home`, `cwd`, and initialized harness homes ONLY for discovered CLIs.
  - Writes `tack.toml` containing `[targets.<id>]` for each discovered CLI (plus optional `[targets.claude-work]` secondary profile with `allow_plugins = ["allowed-only"]`) and `local_search_roots = ["~/projects"]`.
  - Provides `run_tack(&[&str])`, `run_cli(program, &[&str], extra_env)` always scrubbing `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`, `TACK_CONFIG`, `TACK_STATE` and running in `self.cwd` with `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `NO_COLOR=1`.
  - Real-CLI verifier methods:
    - `assert_agy_plugin(name, expected_enabled: Option<bool>)` via `agy plugin list --json`
    - `assert_claude_plugin(home, name, expected_enabled: Option<bool>)` via `claude plugin list --json`
    - `assert_codex_case_a_symlink(name, expected_target: Option<&Path>)` and `assert_codex_staged_marketplace(tack_id, expected_present: bool)` via `codex plugin marketplace list --json`
    - `assert_evener_plugin_and_doctor(name, expected_enabled: Option<bool>)` via `evener plugin list` AND `evener plugin doctor` (asserting `0 WARN, 0 FAIL`!)
    - `assert_kimi_doctor_and_installed(name, expected_enabled: Option<bool>)` via `kimi doctor` + `installed.json`
    - `assert_qwen_extension(name, expected_present: bool)` via `qwen extensions list`
- Implement all 4 tests covering Spec §1 Scenarios 1–4 cleanly:
  1. `e2e_real_local_live_skills_plugin_and_secondary_allowlist`: adds a multi-harness skills-only plugin (`e2e-live-skill`) with `.claude-plugin/marketplace.json`, verifies all discovered real CLIs list it enabled, edits `skills/hello/SKILL.md` in place and asserts Codex symlink + Qwen symlink + Agy/Evener/Kimi paths immediately read the updated content without re-sync, verifies secondary `claude-work` does NOT have `e2e-live-skill`, and verifies `tack sync` reports `everything up to date` with zero warnings and zero errors.
  2. `e2e_real_staged_hooks_plugin_without_marketplace_and_qwen_version_update`: adds a hooks plugin (`e2e-staged-hooks`) WITHOUT `.claude-plugin/marketplace.json` (with `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json` + `hooks/hooks.json`, `qwen-extension.json`, `.antigravity-plugin/plugin.json`, `.kimi-plugin/plugin.json`, and valid `skills/hook-skill/SKILL.md`), verifies:
     - Claude staged `tack-e2e-staged-hooks` works in `claude plugin list --json`.
     - Codex Case B staged marketplace appears in `codex plugin marketplace list --json` and `tack sync` prints `ℹ Notes:` (`codex: approve hooks for \`e2e-staged-hooks\` in Codex TUI`) on stdout with zero `Warnings:` on stderr.
     - Evener 1-file wrapper `tack-e2e-staged-hooks` passes `evener plugin doctor` with `0 WARN, 0 FAIL`.
     - Bump `qwen-extension.json` version from `"0.1.0"` to `"0.2.0"` AND change `SKILL.md` description (which triggers Qwen's stdin consent check on `update`) + edit a file for Claude/Codex staged drift → `tack status --json` shows `cache-stale` on Claude/Codex/Qwen → `tack sync --non-interactive` refreshes all three without blocking and converges cleanly!
  3. `e2e_real_outbound_adoption_from_native_claude_install`: creates a local multi-harness plugin at `~/projects/e2e-adopted` with `.claude-plugin/marketplace.json`, installs it natively via real `claude plugin marketplace add --scope user` + `claude plugin install --scope user`, runs `tack sync --non-interactive`, and verifies `tack` adopts `e2e-adopted` into `tack.toml` and wires it onto all other discovered real CLIs (`agy`, `codex`, `evener`, `kimi`, `qwen`)!
  4. `e2e_real_git_remote_update_toggle_restore_and_keep_on_prune`: creates a local bare git repo (`file://<tmp>/remotes/e2e-git-plugin.git`) with commit v1 (`"0.1.0"`), runs `tack add <file_url> --no-prefer-local --non-interactive`, verifies all discovered real CLIs load v1; pushes commit v2 (`"0.2.0"`) to the bare repo and runs `tack update --non-interactive`, verifying fast-forward + refreshed version across real CLIs; sets `enabled = false` in `tack.toml` → `tack sync --non-interactive` → verifies disabled state in real CLIs (`claude`, `agy`, `evener`, `kimi`, `codex`), then re-enables → `tack sync --non-interactive`; uninstalls natively via real `claude plugin uninstall --scope user` → `tack sync --restore-missing --non-interactive` restores Claude cleanly; runs `tack rm e2e-git-plugin --keep-on evener --non-interactive` → verifies removed from all other real CLIs, stays intact & `0 WARN, 0 FAIL` in `evener plugin doctor`, is NOT re-adopted on next `tack sync --non-interactive`, and `tack doctor --prune --non-interactive` exits `0` while keeping the retained git worktree intact on disk!

- [ ] **Step 2: Document E2E testing briefly in `README.md`**

Add a concise `## Testing` section before `## License` showing `cargo test` and the opt-in real-CLI E2E command (`cargo test --test e2e_real_harnesses -- --ignored --nocapture`, noting `EVENER_BIN` and `TACK_E2E_REQUIRE_ALL=1`).

- [ ] **Step 3: Run standard checks AND the real-CLI E2E suite against all 6 real CLIs**

Run:
1. `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
2. `EVENER_BIN=/path/to/evener TACK_E2E_REQUIRE_ALL=1 cargo test --test e2e_real_harnesses -- --ignored --nocapture --test-threads=1`
Expected: All 4 real-CLI E2E tests PASS against all 6 real binaries (`agy`, `claude`, `codex`, `evener`, `kimi`, `qwen`) with zero failures!

- [ ] **Step 4: Commit**

```bash
git add tests/e2e_real_harnesses.rs README.md
git commit -m "test: add opt-in real-CLI end-to-end harness test suite"
```
