# Real-Harness End-to-End Test Suite Design

**Date:** 2026-12-10
**Repository:** `tack` (`prime-radiant-inc/tack`)
**Scope:** Add an opt-in (`#[ignore]`), hermetic, real-CLI end-to-end integration test suite (`tests/e2e_real_harnesses.rs`) that exercises the compiled `tack` binary against actual installed coding-agent CLIs (`agy`, `claude`, `codex`, `evener`, `kimi`, `qwen`) inside isolated temporary `HOME` directories.

---

## 1. Goals & Non-Goals

### Goals
- Prove `tack` works end-to-end against **real** harness CLIs (no fake CLI shims or mock runners) inside a completely isolated temporary `HOME` so a developer's real `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/evener`, `~/.kimi-code`, and `~/.qwen` are never touched.
- Cover all four high-value real-world workflows:
  1. **Live local skills-only plugin + secondary allowlist:** `tack add` → verify every real CLI lists/validates the live plugin (`agy plugin list --json`, `claude plugin list --json`, Codex Case A symlink, `evener plugin doctor`, `kimi doctor`, `qwen extensions list`) → edit `SKILL.md` in place → prove immediate live propagation without re-sync → prove secondary profile (`claude-work`) stays excluded.
  2. **Staged & manifest-free hooks plugin + Qwen version-bump update:** `tack add` a hooks plugin lacking `.claude-plugin/marketplace.json` → verify Claude `tack-*` staged fallback, Codex Case B staged marketplace + `ℹ Notes:` hook approval (and zero `⚠ Warnings:` on stderr), Evener 1-file `tack-*` wrapper (`evener plugin doctor` reports `OK: healthy` and `OK: loads cleanly`), and Qwen version-bump refresh (`qwen extensions update` via stdin `y\n`).
  3. **True two-way outbound adoption:** Install a plugin natively using a real CLI (`claude plugin install --scope user`) → run `tack sync --non-interactive` → verify `tack` adopts the plugin into `tack.toml` and fans it out to the other real harnesses.
  4. **Git remote lifecycle (`update`, toggle, conflict restore, `rm --keep-on`, `doctor --prune`):** Create a local bare `file://` git repository → `tack add <url>` → push a new commit to the bare repo → `tack update` fast-forwards and refreshes staged harnesses → disable & re-enable via `tack.toml` + `tack sync` → uninstall natively with `claude plugin uninstall` + recover with `tack sync --restore-missing` → `tack rm --keep-on evener` unwinds all other harnesses while keeping Evener intact (`retained_unmanaged`, not re-adopted on next sync) → `tack doctor --prune` exits cleanly while preserving retained worktrees.
- Stay CI-safe by marking tests `#[ignore]` so `cargo test` stays hermetic and fast on hosts without harness CLIs, while allowing developers to run `cargo test --test e2e_real_harnesses -- --ignored --nocapture --test-threads=1`.
- Support partial-environment runs gracefully (discover each binary on `PATH`, plus optional `EVENER_BIN` override for `evener`, skipping unconfigured harnesses) while supporting strict mode (`TACK_E2E_REQUIRE_ALL=1`) that fails immediately if any of the 6 CLIs is missing.

### Non-Goals
- Never run LLM API calls or require OAuth tokens inside `tests/e2e_real_harnesses.rs`.
- Never mutate the host user's real `$HOME` or real harness configs.
- Never hardcode personal paths or private repository names.

---

## 2. Architecture

### Isolated `E2eEnv` (`tests/e2e_real_harnesses.rs`)
- Creates a `tempfile::TempDir` with `home = tempdir.join("home")` and initializes only the harness home directories whose real binaries are discovered:
  - `agy` (`PATH`): `<home>/.gemini/config`
  - `claude` (`PATH`): `<home>/.claude` + secondary `<home>/.claude-work`
  - `codex` (`PATH`): `<home>/.codex`
  - `evener` (`EVENER_BIN` or `PATH`): `<home>/.config/evener/plugins`
  - `kimi` (`PATH`): `<home>/.kimi-code/plugins`
  - `qwen` (`PATH`): `<home>/.qwen/extensions`
- Spawns `env!("CARGO_BIN_EXE_tack")` with `HOME=<temp_home>`, `XDG_CONFIG_HOME=<temp_home>/.config`, `XDG_DATA_HOME=<temp_home>/.local/share`, and `NO_COLOR=1`, clearing any inherited `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`, `TACK_CONFIG`, `TACK_STATE` env vars so nothing can leak into the caller's real environment!
- Invokes each real harness CLI from a neutral working directory (`tempdir/cwd`) with the same scrubbed env (`HOME`, `XDG_CONFIG_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `QWEN_HOME`) to verify actual native CLI state—not just raw JSON files on disk.
- If `TACK_E2E_REQUIRE_ALL=1`, fails loudly if any of the 6 binaries is absent; otherwise runs against whichever real CLIs are present (skipping gracefully if zero are installed).
