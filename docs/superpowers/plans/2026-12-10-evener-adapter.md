# Evener Harness Adapter & Live-Run Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add first-class Evener (`kind = "evener"`) harness support to `tack` using live in-place directory wiring under `<home>/plugins/.lock`, and fix obsolete `PendingOp` retention and Codex Case A shadowing drift.

**Architecture:** `TargetKind::Evener` and `EvenerSupport` extend `tack`'s core config/detection layer to match Evener's exact manifest fallback and strict kebab-case rules. `EvenerAdapter` performs `.lock`-synchronized atomic JSON updates (`known_marketplaces.json`, `installed_plugins.json`) with 1-file wrapper marketplaces in `~/.local/share/tack/evener-marketplaces/tack-<tack_id>/` when needed, shelling out to `evener plugin install --yes` with `XDG_CONFIG_HOME` only for `catalog` plugins. Two targeted fixes in `src/reconcile.rs` and `src/adapters/codex.rs` eliminate stale `PendingOp` warnings and Codex Case A `SnapshotDrift` loops.

**Tech Stack:** Rust (edition 2024, `serde`, `serde_json`, `toml_edit`, `clap`, `chrono`, `libc` `flock`, `tempfile`).

**Spec:** [docs/superpowers/specs/2026-12-10-evener-adapter-design.md](../specs/2026-12-10-evener-adapter-design.md)

## Global Constraints

- **Public repository hygiene:** Never include personal paths, usernames, or private/internal repository or plugin names anywhere in source files, tests, docs, or commit messages.
- **No manifest synthesis:** `tack` only wires Evener when `.claude-plugin/plugin.json` or `.codex-plugin/plugin.json` natively declares a strict kebab-case (`^[a-z0-9]+(-[a-z0-9]+)*$`) plugin name and is not excluded in `everyharness.yaml`.
- **Store safety & locking:** Mutating `EvenerAdapter` operations must acquire `TackLock::acquire_exclusive` on `<home>/plugins/.lock`, write JSON atomically through `BackupSession::atomic_write` (preserving symlinks and existing file modes, default `0o644`), always write `installed_plugins.json` at `"version": 2`, never modify `store-format.json`, and never delete source checkouts or Evener `cache/` directories.
- **Read-only purity:** `is_initialized`, `scan`, `status`, `tack status`, `tack doctor` (without `--prune`), and `--dry-run` must never create directories, write files, or acquire locks.
- **Verification floor:** Every task must leave `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` completely green.

## Review Focus

- **Non-kebab manifest name (`.claude-plugin/plugin.json` with `"name": "my_plugin"`):** Evener requires `^[a-z0-9]+(-[a-z0-9]+)*$` while Claude allows underscores; `detect_plugin` must yield `evener: None` without erroring Claude, and must not fall back to `.codex-plugin/plugin.json` when `.claude-plugin/plugin.json` exists. (Pinned in Task 1.)
- **Malformed `.claude-plugin/plugin.json` beside valid `.codex-plugin/plugin.json`:** Evener never falls back on malformed JSON; `detect_evener` must fail rather than loading `.codex-plugin/plugin.json`. (Pinned in Task 1.)
- **Concurrent `<home>/plugins/.lock` contention + `evener plugin doctor` invariants (`autoUpgrade: false`, synced `version`):** `EvenerAdapter` must wait cleanly on `plugins/.lock`, force `autoUpgrade: false` on live in-place installs while preserving `autoUpgrade` on `set_enabled`, and flag `version` mismatch as `SnapshotDrift`. (Pinned in Task 2.)
- **Custom Evener target `home` not ending in `/evener` during `wire_catalog`:** Because `evener` derives its store as `$XDG_CONFIG_HOME/evener/plugins`, `wire_catalog` must reject non-`/evener` target homes with `TackError::Config` instead of writing into the wrong store, while `wire_source`/`set_enabled`/`unwire` work for any home path. (Pinned in Task 2.)
- **Codex Case A non-tack shadowing plugin + non-symlink skill dir fail-closed, and obsolete `PendingOp` clearing respecting filters/unreadable plugins:** `CodexAdapter::wire_case_a` must remove shadowing `[plugins."<native>@<other_mp>"]` without removing user-owned `[marketplaces.<other_mp>]` and fail closed before editing `config.toml` if `<skills>/<native>` is a regular directory; `reconcile_sync` must clear obsolete `PendingOp` entries on `Unsupported` without clearing filtered or unreadable plugins. (Pinned in Task 3.)

---

### Task 1: Core Evener Plumbing & Strict Manifest Detection

**Files:**
- Modify: `src/paths.rs` (`TackPaths`)
- Modify: `src/config.rs` (`TargetKind`)
- Modify: `src/catalog.rs` (`curated_equivalents`)
- Modify: `src/detect.rs` (`EvenerManifestFlavor`, `EvenerSupport`, `is_evener_kebab_case`, `validate_evener_marketplace_name`, `DetectedPlugin`, `detect_plugin`, `detect_manifest_names`)
- Modify: `src/reconcile.rs` (`build_source_protection`, `build_converged_active_record` match arms for `TargetKind::Evener` so crate compiles cleanly)
- Modify: `src/cli.rs` (`collect_active_worktrees`, `find_broken_target_symlinks` match arms for `TargetKind::Evener` so crate compiles cleanly)
- Test: `tests/safety_and_state.rs`, `tests/detect_and_git.rs`

**Interfaces:**
- Consumes: `crate::paths::validate_identifier`, `crate::config::TargetKind`, `crate::detect::DetectedPlugin`.
- Produces:
  - `TackPaths::evener_mp_dir: PathBuf` (`data_dir.join("evener-marketplaces")`)
  - `TargetKind::Evener` (`as_str() -> "evener"`, `FromStr`, `Display`)
  - `curated_equivalents("linear"|"slack"|"github")` containing `(TargetKind::Evener, "<name>@claude-plugins-official")`
  - `pub enum EvenerManifestFlavor { Claude, Codex }`
  - `pub struct EvenerSupport { pub native_name: String, pub version: Option<String>, pub flavor: EvenerManifestFlavor, pub local_marketplace_name: Option<String> }`
  - `pub fn is_evener_kebab_case(name: &str) -> bool`
  - `pub fn validate_evener_marketplace_name(name: &str, label: &str) -> Result<()>`
  - `DetectedPlugin::evener: Option<EvenerSupport>`, `DetectedPlugin::supports(TargetKind::Evener)`, `DetectedPlugin::native_id(TargetKind::Evener)`

- [ ] **Step 1: Write failing tests in `tests/safety_and_state.rs` and `tests/detect_and_git.rs`**

In `tests/safety_and_state.rs`, add `test_evener_paths_and_target_kind_config` asserting:
- `TackPaths::resolve(&home, None, None)` sets `paths.evener_mp_dir == home.join(".local/share/tack/evener-marketplaces")`.
- `"evener".parse::<TargetKind>() == Ok(TargetKind::Evener)` and `TargetKind::Evener.as_str() == "evener"`.
- Parsing `tack.toml` with `[targets.evener]` (`kind = "evener"`, `home = "~/.config/evener"`, `role = "primary"`) and `[plugins.linear.catalog]` (`evener = "linear@claude-plugins-official"`) succeeds and round-trips through `ConfigDoc`.

In `tests/detect_and_git.rs`, update `test_catalog_official_ids_and_curated_equivalents` to assert `TargetKind::Evener` selectors for `linear`, `slack`, `github` (`<name>@claude-plugins-official`) and `suggest_catalog_equivalents` including `TargetKind::Evener` when configured. Add `test_detect_evener_manifests_fallback_kebab_excludes_and_marketplaces` asserting:
1. Plugin with both `.claude-plugin/plugin.json` (`"name": "my-tool"`, `"version": "1.2.3"`) and `.codex-plugin/plugin.json` (`"name": "other-name"`) detects `EvenerManifestFlavor::Claude` with `native_name == "my-tool"`, `version == Some("1.2.3")`.
2. Plugin with only `.codex-plugin/plugin.json` (`"name": "codex-only"`) detects `EvenerManifestFlavor::Codex` with `native_name == "codex-only"`.
3. Plugin with malformed `.claude-plugin/plugin.json` AND valid `.codex-plugin/plugin.json` returns `Err` from `detect_plugin` (does not fall back to Codex).
4. Plugin with valid `.claude-plugin/plugin.json` (`"name": "my_underscore_tool"`) AND valid `.codex-plugin/plugin.json` (`"name": "my-kebab-tool"`) succeeds `detect_plugin` with `claude: Some(...)` and `evener: None` (non-kebab does not break Claude and does not fall back to Codex).
5. `everyharness.yaml` `exclude: [evener]` yields `evener: None` while keeping `claude: Some(...)`; `exclude: [claude-code]` with `.claude-plugin/plugin.json` yields `evener: None`; `exclude: [codex]` with codex-only manifest yields `evener: None`.
6. `.claude-plugin/marketplace.json` with valid Evener name `"my-mp"` and `"source": "./"` (or `{"source": "directory", "path": "./", "rel": true}`) sets `local_marketplace_name == Some("my-mp")`; marketplace names `".staging"`, `".old"`, or `"bad@mp"` yield `local_marketplace_name == None`; Claude/Codex `"source": {"source": "local", "path": "./"}` yields `local_marketplace_name == None` for Evener.
7. `is_evener_kebab_case` accepts `"a"`, `"superpowers"`, `"my-plugin-2"` and rejects `""`, `"My-Plugin"`, `"my_plugin"`, `"-lead"`, `"trail-"`, `"double--dash"`.
8. `validate_evener_marketplace_name` rejects `".staging"`, `".old"`, `"foo@bar"`, `"../x"`, `"-flag"`, and accepts `"tack-superpowers"`.

- [ ] **Step 2: Run new tests to verify they fail**

Run: `cargo test --test safety_and_state test_evener_paths_and_target_kind_config` and `cargo test --test detect_and_git test_detect_evener`
Expected: FAIL to compile (`TargetKind::Evener`, `evener_mp_dir`, `EvenerSupport` not defined).

- [ ] **Step 3: Implement plumbing & detection across `paths.rs`, `config.rs`, `catalog.rs`, `detect.rs`, and exhaustive `TargetKind::Evener` arms in `reconcile.rs` & `cli.rs`**

- `src/paths.rs`: add `pub evener_mp_dir: PathBuf` initialized to `data_dir.join("evener-marketplaces")`.
- `src/config.rs`: add `TargetKind::Evener` variant (`"evener"` in `as_str`, `FromStr`, and error message).
- `src/catalog.rs`: add `(TargetKind::Evener, "<name>@claude-plugins-official")` to `curated_equivalents` for `"linear"`, `"slack"`, `"github"`.
- `src/detect.rs`:
  - Add `const EXCLUDE_TOKEN_EVENER: &str = "evener";` and `const EVENER_RESERVED_MARKETPLACE_NAMES: [&str; 2] = [".staging", ".old"];`.
  - Add `EvenerManifestFlavor`, `EvenerSupport`, `is_evener_kebab_case`, `validate_evener_marketplace_name`, `detect_evener`, `read_local_evener_marketplace`, `is_evener_local_root_source`.
  - Check `.claude-plugin/plugin.json` existence with `std::fs::symlink_metadata(&claude_path)`: `Ok(_)` means present (never fall back to Codex); `Err(NotFound)` falls back to `.codex-plugin/plugin.json`; other I/O error returns `Err(TackError::IoAt { .. })`.
  - Wire `evener: Option<EvenerSupport>` into `DetectedPlugin`, `supports`, `native_id`, `detect_plugin`, and `detect_manifest_names`.
- `src/reconcile.rs`:
  - `build_source_protection`: push `home.join("plugins")` for `TargetKind::Evener` and push `paths.evener_mp_dir.clone()`.
  - `build_converged_active_record`: handle `TargetKind::Evener` for `Source` (`SyncMode::LiveLink`, marketplace lookup from `scanned_entries` → `prev_rec` → `evener.local_marketplace_name` → `tack-{tack_id}`, acquiring marketplace refcount) and add `TargetKind::Evener` to the `Catalog` marketplace refcount arm (`matches!(kind, TargetKind::Claude | TargetKind::Codex | TargetKind::Evener)`).
- `src/cli.rs`:
  - `collect_active_worktrees`: add `TargetKind::Evener` arm reading `<home>/plugins/installed_plugins.json` (`installPath`) and `<home>/plugins/known_marketplaces.json` (`installLocation` and `source.path`), pushing any worktree roots under `canon_worktrees` and recording parse errors to `errors` (fail-closed for `doctor --prune`).
  - `find_broken_target_symlinks`: add `TargetKind::Evener` to the no-symlink arm.

- [ ] **Step 4: Run full verification suite**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (all existing + new Task 1 tests pass with zero warnings).

- [ ] **Step 5: Commit**

```bash
git add src/paths.rs src/config.rs src/catalog.rs src/detect.rs src/reconcile.rs src/cli.rs tests/safety_and_state.rs tests/detect_and_git.rs
git commit -m "feat: add Evener target kind, paths, catalog, and manifest detection"
```

---

### Task 2: `EvenerAdapter` Implementation & Direct Adapter Tests

**Files:**
- Create: `src/adapters/evener.rs` (`EvenerAdapter`)
- Modify: `src/adapters/mod.rs` (`pub mod evener;`)
- Modify: `tests/common/mod.rs` (`evener_home()`, `init_evener()`, `evener_home().join("plugins")` in `source_protection`)
- Test: `tests/adapters_direct.rs`

**Interfaces:**
- Consumes: `TackPaths::evener_mp_dir`, `TargetKind::Evener`, `EvenerSupport`, `is_evener_kebab_case`, `validate_evener_marketplace_name`, `TackLock::acquire_exclusive`, `BackupSession::atomic_write`, `adapters::{read_optional_json_object, write_json_atomic, remove_path_with_guard, require_initialized, split_catalog_selector, split_optional_selector, would_release_marketplace, abs_env_path, normalize_safe_subpath, safe_join_rel}`, `catalog::is_official_catalog`.
- Produces:
  - `pub struct EvenerAdapter;` implementing `TargetAdapter` (`kind() -> TargetKind::Evener`).

- [ ] **Step 1: Add test helpers in `tests/common/mod.rs` and write failing `EvenerAdapter` tests in `tests/adapters_direct.rs`**

In `tests/common/mod.rs`:
- Add `pub fn evener_home(&self) -> PathBuf { self.home.join(".config/evener") }`.
- Add `pub fn init_evener(&self) -> PathBuf` creating `<evener_home>/plugins`.
- Add `self.evener_home().join("plugins")` and `self.paths.evener_mp_dir.clone()` (plus `claude_mp_dir`/`codex_mp_dir`/`qwen_sources_dir` if helpful, definitely `evener_home().join("plugins")` and `evener_mp_dir`) to `source_protection()`.

In `tests/adapters_direct.rs`, add comprehensive tests for `EvenerAdapter`:
1. `test_evener_uninitialized_and_empty_json`: missing `~/.config/evener` returns `is_initialized == false`, `scan == []`, `status == Uninitialized`, `wire_source` fails without creating `~/.config/evener`; initialized dir with 0-byte `installed_plugins.json` and `known_marketplaces.json` scans cleanly as `[]` and reports `Missing`.
2. `test_evener_scan_classifies_in_place_catalog_git_and_harness_local`: verifies `ObservedOrigin::LocalPath` for in-place directory installs outside `<home>/plugins/`, `ObservedOrigin::OfficialCatalog` for `linear@claude-plugins-official`, `ObservedOrigin::GitUrl` for `github`, `url`, `git-subdir`, and relative-in-git-marketplace entries (preserving `ref` and `subpath`), and `ObservedOrigin::HarnessLocal` for orphan cache entries; verifies last-`@` splitting and `enabled: false`.
3. `test_evener_wire_source_direct_directory_and_wrapper_fallback`:
   - Plugin with clean `.claude-plugin/marketplace.json` (`"name": "acme-dev"`, `"source": "./"`) wires via `DirectDirectory` (`known_marketplaces["acme-dev"]` points to `plugin_root`, `installed_plugins["my-tool@acme-dev"]` has `installPath == plugin_root`, `version == "1.0.0"`, `autoUpgrade == false`, `source == {"source": "directory", "path": "./", "rel": true}`), `status == Live(plugin_root)`, zero subprocess invocations.
   - Plugin without `.claude-plugin/marketplace.json` (and codex-only plugin with only `.codex-plugin/plugin.json`) wires via `WrapperDirectory` (`~/.local/share/tack/evener-marketplaces/tack-<tack_id>/.claude-plugin/marketplace.json` contains `"source": {"source": "directory", "path": "<canon_root>"}`; `known_marketplaces["tack-<tack_id>"]` points to wrapper dir; `installed_plugins["<native>@tack-<tack_id>"]` has `installPath == canon_root`, `autoUpgrade == false`), `status == Live(canon_root)`, zero subprocess invocations.
   - Marketplace name collision (existing `known_marketplaces["acme-dev"]` points to a different directory or git repo) falls back cleanly to `tack-<tack_id>` wrapper without overwriting the user's `acme-dev` marketplace.
4. `test_evener_wire_source_migrates_cached_install_and_syncs_version_and_autoupgrade`:
   - Pre-existing cached entry `superpowers@superpowers-marketplace` with `installPath` in `<home>/plugins/cache/...`, `autoUpgrade: true`, `installedAt: "2026-01-01T00:00:00Z"`, plus `store-format.json` (`{"version":1,"managed_content":"clean"}`) and user-owned `superpowers-marketplace` in `known_marketplaces.json`.
   - `status` reports `SnapshotDrift`.
   - `wire_source` migrates to live in-place selector, removes old selector, preserves `installedAt`, sets `autoUpgrade: false`, preserves `superpowers-marketplace` in `known_marketplaces.json`, leaves old `cache/` directory and `store-format.json` untouched!
   - Bumping `"version"` in `plugin.json` from `"1.0.0"` to `"1.1.0"` makes `status` return `SnapshotDrift`; re-running `wire_source` updates `installed_plugins.json` `version` to `"1.1.0"` and `status` returns `Live`.
5. `test_evener_wire_source_respects_store_flock_contention`:
   - Spawns a thread holding `TackLock::acquire_exclusive(&evener_home.join("plugins/.lock"))` for 150ms while writing a sentinel marketplace entry before releasing; main thread runs `wire_source` concurrently and verifies both entries survive cleanly in `known_marketplaces.json` (proving `wire_source` waited on `.lock` before reading/writing).
6. `test_evener_set_enabled_and_unwire_preserve_fields_and_cache`:
   - `set_enabled(..., false)` and `set_enabled(..., true)` toggle `enabled` and bump `lastUpdated` while preserving `autoUpgrade: true` (on a catalog entry), `installedAt`, `gitCommitSha`, `source`, and `note`.
   - `unwire` removes selector from `installed_plugins.json`, releases tack-owned wrapper marketplace + deletes `evener-marketplaces/tack-<tack_id>`, never deletes `plugin_root` or `cache/`, and never removes user-owned or repointed marketplaces.
7. `test_evener_wire_catalog_uses_xdg_config_home_and_rejects_non_evener_home`:
   - With `RecordingRunner` simulating `evener plugin install --yes linear@claude-plugins-official` writing to `$XDG_CONFIG_HOME/evener/plugins/installed_plugins.json`, verifies `CommandSpec` has `program == "evener"`, `args == ["plugin", "install", "--yes", "linear@claude-plugins-official"]`, `env == [("XDG_CONFIG_HOME", home.parent())]`, neutral CWD == `empty_cwd`, `enabled == false` toggles `enabled` post-install, and `status` returns `Catalog("linear@claude-plugins-official")` / `Disabled`.
   - With a custom home path not ending in `/evener` (e.g., `home.join(".evener-custom")`), `wire_catalog` returns `Err(TackError::Config { .. })` without spawning `evener`, whereas `wire_source` succeeds on that same custom home path.
8. `test_evener_source_protection_and_identifier_validation`:
   - Rejects wiring a source checkout located inside `<home>/plugins/` or `evener-marketplaces/`.
   - Rejects invalid `tack_id` (e.g., `"../bad"`, `"bad@id"` producing invalid marketplace name).

- [ ] **Step 2: Run new tests to verify they fail**

Run: `cargo test --test adapters_direct test_evener`
Expected: FAIL to compile (`tack::adapters::evener` not found).

- [ ] **Step 3: Implement `EvenerAdapter` in `src/adapters/evener.rs` and export in `src/adapters/mod.rs`**

Implement `EvenerAdapter` per Spec §4.2:
- `is_initialized`: `home.is_dir()`.
- `load_installed_plugins(path)` / `load_known_marketplaces(path)`: 0-byte / missing safe; validate `version` is `1` or `2` if present, `plugins` is object of arrays of objects.
- `choose_source_wiring_mode(canon_root, tack_id, evener, known_marketplaces)`:
  - `wrapper_mp = format!("tack-{tack_id}")`; validate via `validate_evener_marketplace_name(&wrapper_mp, ...)`.
  - Prefer `DirectDirectory { mp_name }` when `evener.local_marketplace_name` is `Some(mp)`, `mp != wrapper_mp`, passes `validate_evener_marketplace_name`, and `known_marketplaces.get(mp)` is absent or points to `canon_root` as a `directory` marketplace.
  - Otherwise `WrapperDirectory { mp_name: wrapper_mp }`.
- Write wrapper `.claude-plugin/marketplace.json` atomically (`atomic_write_no_backup`, `0o644`) only when content changed, with `"name"`, `"owner": {"name": "tack"}`, and `"plugins": [{"name": native_name, "source": {"source": "directory", "path": canon_root_str}}]`.
- Acquire `TackLock::acquire_exclusive(&store_lock_path(home))` for `wire_source`, `set_enabled`, `unwire`, and the post-install toggle in `wire_catalog`.
- Never delete `installPath`, never delete `cache/` directories, never modify `store-format.json`.
- Use `Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)` for timestamps; default missing manifest `version` to `"unknown"` (matching Evener's `computeVersion`).

- [ ] **Step 4: Run full verification suite**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (all existing + new `EvenerAdapter` tests pass).

- [ ] **Step 5: Commit**

```bash
git add src/adapters/evener.rs src/adapters/mod.rs tests/common/mod.rs tests/adapters_direct.rs
git commit -m "feat: implement EvenerAdapter with lock-guarded live in-place wiring"
```

---

### Task 3: Reconcile/CLI/Docs Integration & Live-Run Bug Fixes

**Files:**
- Modify: `src/reconcile.rs` (`DEFAULT_BOOTSTRAP_TOML`, `AdapterRegistry::with_kimi_adapter`, stale `PendingOp` cleanup in `reconcile_sync`)
- Modify: `src/adapters/codex.rs` (`wire_case_a`, `cleanup_shadowing_case_b_entries`)
- Modify: `src/cli.rs` (`Cli` about, `AddArgs::evener`, `build_catalog_add_spec`, `cmd_doctor` binary list)
- Modify: `README.md`
- Test: `tests/adapters_staged.rs`, `tests/reconcile_and_cli.rs`

**Interfaces:**
- Consumes: `crate::adapters::evener::EvenerAdapter`, `TargetKind::Evener`, `TackPaths::evener_mp_dir`.
- Produces:
  - `AdapterRegistry::new()` registers `EvenerAdapter` for `TargetKind::Evener`.
  - `DEFAULT_BOOTSTRAP_TOML` includes `[targets.evener]` (`kind = "evener"`, `home = "~/.config/evener"`, `role = "primary"`).
  - `tack add --catalog <id> --evener <selector>` CLI flag.
  - Bug Fix A: `reconcile_sync` clears obsolete `PendingOp` entries on `Unsupported`/`Excluded`/removed targets & plugins while respecting filters and unreadable plugins.
  - Bug Fix B: `CodexAdapter::wire_case_a` removes shadowing non-tack cached plugin entries (`[plugins."<native>@<other_mp>"]` + cache dir) while preserving user-owned `[marketplaces.<other_mp>]` and failing closed before editing `config.toml` if a non-symlink skill dir exists.

- [ ] **Step 1: Write failing tests in `tests/adapters_staged.rs` and `tests/reconcile_and_cli.rs`**

In `tests/adapters_staged.rs`, add `test_codex_case_a_cleans_shadowing_non_tack_plugin_and_preserves_user_marketplace`:
- Sets up Codex home with a user-owned `[marketplaces.user-dev]` (`source_type = "git"`), a shadowing cached plugin `[plugins."skills-only@user-dev"]` (`enabled = true`) plus `<CODEX_HOME>/plugins/cache/user-dev/skills-only/1.0.0/...`, and another unrelated plugin `[plugins."other@user-dev"]`.
- Verifies `status` reports `SnapshotDrift`.
- Runs `wire_source` for Case A skills-only plugin `skills-only` (`enabled = true`).
- Verifies:
  - `[plugins."skills-only@user-dev"]` is removed from `config.toml` and `<CODEX_HOME>/plugins/cache/user-dev/skills-only` is removed.
  - `[marketplaces.user-dev]` and `[plugins."other@user-dev"]` remain intact in `config.toml`.
  - `<CODEX_HOME>/skills/skills-only` symlink points to `<plugin_root>/skills`.
  - Subsequent `status` returns `TargetStatus::Live(plugin_root)` (zero `SnapshotDrift` loop!).
- Also tests fail-closed safety: when a regular non-symlink directory exists at `<CODEX_HOME>/skills/skills-only` alongside `[plugins."skills-only@user-dev"]`, `wire_source` returns `Err(TackError::InvalidPath { .. })` and leaves `[plugins."skills-only@user-dev"]` untouched in `config.toml`.

In `tests/reconcile_and_cli.rs`, add two tests:
1. `test_reconcile_clears_obsolete_pending_ops_when_unsupported_respecting_filters`:
   - Creates `state.json` containing pending ops for:
     - `(agy, github, "wire_catalog")` where `tack.toml` has `[plugins.github]` (`kind = "catalog"`) with ONLY `claude` (no `agy` entry — now `Unsupported`) and NO `state.record("agy", "github")`.
     - `(agy, other_plugin, "wire_source")` where `other_plugin` is filtered out during `--plugin github` sync.
     - `(agy, broken_source, "wire_source")` where `broken_source` points to a nonexistent path (`plugin_root_unreadable`).
   - Runs `reconcile_sync` with `filter_plugins: vec!["github"]`: asserts `(agy, github)` is cleared while `(agy, other_plugin)` and `(agy, broken_source)` remain in `pending_ops`.
   - Runs full unfiltered `reconcile_sync`: asserts `(agy, broken_source)` STILL remains (unreadable source not falsely treated as unsupported), while a healthy `Unsupported` source plugin (no native manifest for `agy`) with a pending op and `rec == None` IS cleared.
2. `test_evener_end_to_end_cli_init_sync_add_rm_and_doctor`:
   - Initializes fake `evener` home (`~/.config/evener/plugins`) with one pre-existing in-place plugin and one cached plugin (plus fake `evener` executable on `PATH` handling `plugin install --yes <selector>`).
   - Runs `tack init --non-interactive` (verifying `[targets.evener]` in generated `tack.toml` and adoption of the in-place plugin), `tack sync --non-interactive` (migrating cached plugin to live in-place), `tack add --catalog linear --evener linear@claude-plugins-official --non-interactive`, `tack status --json` (verifying `live` for source plugin and `catalog` for `linear` on `evener`), `tack rm <source> --keep-on evener --non-interactive` (verifying `evener` stays intact and `retained_unmanaged`), and `tack doctor --prune` (verifying a git-backed worktree wired live into Evener is preserved as active and not pruned).

- [ ] **Step 2: Run new tests to verify they fail**

Run: `cargo test --test adapters_staged test_codex_case_a_cleans_shadowing` and `cargo test --test reconcile_and_cli test_reconcile_clears_obsolete_pending_ops` and `cargo test --test reconcile_and_cli test_evener_end_to_end`
Expected: FAIL.

- [ ] **Step 3: Implement integration & both live-run bug fixes**

- `src/reconcile.rs`:
  - Import `EvenerAdapter` and register `reg.register(Box::new(EvenerAdapter));` in `AdapterRegistry::with_kimi_adapter`.
  - Add `[targets.evener]` block (`kind = "evener"`, `home = "~/.config/evener"`, `role = "primary"`) to `DEFAULT_BOOTSTRAP_TOML`.
  - Update post-Phase-5 stale `PendingOp` cleanup per Spec §4.4: skip `filter_plugins` mismatches, `uninitialized_targets`, `plugin_root_unreadable`, and `pending_clone_urls`; clear deduplicated `(target_id, plugin_key)` pairs when target was removed (`rec.is_none()`), plugin was removed (`rec.is_none()`), target no longer accepts plugin (`rec.is_none_or(|r| !r.owned_by_tack)`), or `!is_natively_supported(...)` and `rec.is_none_or(|r| !r.owned_by_tack || matches!(r.disposition, Disposition::SuspendedUnsupported | Disposition::RetainedUnmanaged))`.
- `src/adapters/codex.rs`:
  - In `wire_case_a`: check that `link_path` is not a blocking non-symlink entry (`ensure_codex_skill_path_is_absent_or_symlink`) BEFORE calling `cleanup_shadowing_case_b_entries` and mutating `config.toml`.
  - Rename `cleanup_tack_case_b_entries` to `cleanup_shadowing_case_b_entries` and include any `[plugins."<p_name>@<mp_name>"]` where `p_name == native_name`, `mp_name` is valid identifier, `!IGNORED_MARKETPLACES.contains(&mp_name)`, and `mp_name != REMOTE_CURATED_MARKETPLACE`, setting `allow_unstated_tack_mp: mp_name == own_tack_mp` so user-owned `[marketplaces.<mp_name>]` is never deleted.
- `src/cli.rs`:
  - Update `Cli` `about` string to include `evener`.
  - Add `#[arg(long, value_name = "SELECTOR", requires = "catalog")] pub evener: Option<String>` to `AddArgs`, wire `(TargetKind::Evener, &args.evener)` into `build_catalog_add_spec`, and include `--evener` in the missing-flag error message.
  - Add `"evener"` to `cmd_doctor`'s binary check array.
- `README.md`:
  - Add Evener row to Supported Harnesses table, `--evener <sel>` to `tack add --catalog`, and `[targets.evener]` + `evener = "linear@claude-plugins-official"` to the example `tack.toml`.

- [ ] **Step 4: Run full verification suite & check for any existing test regressions**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS (zero warnings, all tests green).

- [ ] **Step 5: Commit**

```bash
git add src/reconcile.rs src/adapters/codex.rs src/cli.rs README.md tests/adapters_staged.rs tests/reconcile_and_cli.rs
git commit -m "feat: integrate Evener adapter and fix stale pending ops and Codex Case A drift"
```
