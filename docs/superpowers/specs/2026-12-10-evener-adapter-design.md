# Evener Harness Adapter & Live-Run Fixes Design

**Date:** 2026-12-10
**Repository:** `tack` (`prime-radiant-inc/tack`)
**Scope:** Add first-class [Evener](https://prime-radiant-inc.github.io/evener/) harness support (`kind = "evener"`) and fix two reconciliation/adapter bugs discovered during real-world multi-harness syncs.

---

## 1. Goals & Non-Goals

### Goals
- Support Evener (`kind = "evener"`, default home `~/.config/evener`) as a first-class `tack` target alongside `agy`, `claude`, `codex`, `kimi`, and `qwen`.
- Keep **all** source plugins wired **100% live in place** on Evener (zero snapshot copying, zero `cache-stale`), whether or not the repository ships `.claude-plugin/marketplace.json` and whether it declares `.claude-plugin/plugin.json` or `.codex-plugin/plugin.json`.
- Stay fully compatible with Evener's native store invariants (`plugins/.lock` `flock` locking, schema v2 `installed_plugins.json` and `known_marketplaces.json`, `store-format.json`, retained cache revisions, and `evener plugin doctor`).
- Support vendor catalog plugins on Evener (`claude-plugins-official` for `linear`, `slack`, `github`) via `evener plugin install --yes <selector>` with `XDG_CONFIG_HOME`.
- Fix two bugs observed during live multi-harness runs:
  1. Clear obsolete `PendingOp` journal entries when a previously failing `(target, plugin)` becomes `Unsupported`, `Excluded`, or removed from `tack.toml`.
  2. Clean up pre-existing non-tack Codex cached plugin entries (`[plugins."<native>@<other_mp>"]`) that shadow a Codex Case A skill symlink, while preserving user-owned `[marketplaces.<other_mp>]`.

### Non-Goals
- Never synthesize manifests across harnesses.
- Never delete Evener's `cache/` revisions or modify `store-format.json` (Evener retains old cache revisions for cold/resumable sessions and owns cache GC).
- Never require the `evener` binary on `$PATH` for source wiring, status inspection, enable/disable toggling, or unwiring.

---

## 2. Evener Plugin Store Contract

Verified directly against Evener's plugin manager (`internal/plugins/` and `agent/plugin/`):

- **Store root:** `$XDG_CONFIG_HOME/evener/plugins/` (default `~/.config/evener/plugins/`).
- **Files:** `installed_plugins.json`, `known_marketplaces.json`, `.lock`, `store-format.json`, `cache/`, `marketplaces/`, `bundled/`.
- **Concurrency:** Evener guards all mutating store operations with an exclusive `flock(LOCK_EX)` on `<home>/plugins/.lock`. Read-only listings (`List`) read JSON without taking the lock.
- **Registry schema (`installed_plugins.json`, schema version 2):**
  ```json
  {
    "version": 2,
    "plugins": {
      "<plugin>@<marketplace>": [
        {
          "installPath": "/abs/path/to/plugin",
          "version": "1.0.0",
          "gitCommitSha": "...",
          "installedAt": "2026-12-10T00:00:00.000Z",
          "lastUpdated": "2026-12-10T00:00:00.000Z",
          "enabled": true,
          "autoUpgrade": false,
          "source": { "source": "directory", "path": "./", "rel": true }
        }
      ]
    }
  }
  ```
  Keys split on the **last** `@`. Evener accepts schema versions `1` and `2` on read and always saves version `2`.
- **Marketplaces schema (`known_marketplaces.json`):**
  ```json
  {
    "<marketplace>": {
      "source": { "source": "directory", "path": "/abs/path" },
      "installLocation": "/abs/path",
      "lastUpdated": "2026-12-10T00:00:00.000Z"
    }
  }
  ```
  Marketplace names must not contain `@` and must not equal Evener's internal scratch names `.staging` or `.old`.
- **Live in-place resolution:** When a marketplace's `source.source == "directory"`, Evener serves a plugin directly in place without copying into `cache/` in two cases:
  1. The catalog entry's `source` is relative (`"./"` → `{"source": "directory", "path": "./", "rel": true}`), resolved against `marketplace.installLocation`.
  2. The catalog entry's `source` is an explicit directory (`{"source": "directory", "path": "/abs/path/to/plugin"}`), served directly from `source.path`.
- **Manifest contract:** Evener loads `<plugin_root>/.claude-plugin/plugin.json` first and falls back to `<plugin_root>/.codex-plugin/plugin.json` **only when `.claude-plugin/plugin.json` does not exist** (never on malformed JSON or invalid name). `manifest.name` must match strict kebab-case `^[a-z0-9]+(-[a-z0-9]+)*$`.
- **Doctor compatibility:** `evener plugin doctor` checks that:
  - `installPath` exists and is a directory;
  - `entry.version` matches `plugin.json`'s `version` when `plugin.json` sets one (`"unknown"` if absent);
  - `entry.autoUpgrade` is `false` for in-place directory installs (otherwise warns `auto_upgrade_in_place`);
  - Every directory marketplace's `<installLocation>/.claude-plugin/marketplace.json` parses cleanly.

---

## 3. Architecture & Approved Approach

### Options Considered
1. **Approach 1 (Approved): Direct `.lock`-guarded atomic JSON for source/toggle/unwire + `evener` CLI only for `catalog` installs.**
   - Acquires `<home>/plugins/.lock` via `TackLock::acquire_exclusive`, reads/updates `known_marketplaces.json` and `installed_plugins.json` through `BackupSession::atomic_write`, and wires every source plugin live in place (direct directory marketplace when clean, or a 1-file wrapper at `~/.local/share/tack/evener-marketplaces/tack-<tack_id>/.claude-plugin/marketplace.json`).
   - Works even when `evener` is not on `$PATH` (common during local/hub development), matches `AgyAdapter` and `KimiAdapter`, avoids subprocess overhead, and keeps every source plugin `Live(plugin_root)` with zero `cache-stale`.
   - Uses `evener plugin install --yes <selector>` with `XDG_CONFIG_HOME=<home.parent()>` only when wiring remote `catalog` plugins.
2. **Approach 2 (Rejected): Shell out to `evener plugin` for all operations.**
   - Fails completely whenever `evener` is not installed on `$PATH`, cannot target arbitrary non-`/evener` home paths for source installs, and still requires generating wrapper marketplaces for plugins without `.claude-plugin/marketplace.json`.

---

## 4. Component Design

### 4.1 Core Plumbing (`paths`, `config`, `catalog`, `detect`)
- **`src/paths.rs`:** Add `pub evener_mp_dir: PathBuf` (`data_dir.join("evener-marketplaces")`) to `TackPaths`.
- **`src/config.rs`:** Add `TargetKind::Evener` (`"evener"`).
- **`src/catalog.rs`:** Seed `(TargetKind::Evener, "<name>@claude-plugins-official")` in `curated_equivalents` for `"linear"`, `"slack"`, and `"github"` (matching Evener's default seeded `claude-plugins-official` marketplace).
- **`src/detect.rs`:**
  - Add `EvenerManifestFlavor { Claude, Codex }` and `EvenerSupport { native_name, version, flavor, local_marketplace_name }`.
  - Add `pub fn is_evener_kebab_case(name: &str) -> bool` (`^[a-z0-9]+(-[a-z0-9]+)*$`) and `pub fn validate_evener_marketplace_name(name: &str, label: &str) -> Result<()>` (`validate_identifier` + rejects `@`, `.staging`, `.old`).
  - `detect_evener(canon_root, excludes)`:
    1. Return `Ok(None)` if `excludes.contains("evener")`.
    2. Check `.claude-plugin/plugin.json` presence via `symlink_metadata`:
       - If present: return `Ok(None)` if `excludes.contains("claude-code")`; parse JSON (propagating JSON error without falling back to Codex); if `name` is missing/non-string/not `is_evener_kebab_case`, return `Ok(None)` so non-kebab plugins stay supported on Claude while showing `Unsupported` on Evener.
       - If absent (`NotFound`): check `.codex-plugin/plugin.json`; if absent or `excludes.contains("codex")`, return `Ok(None)`; parse JSON; if `name` fails `is_evener_kebab_case`, return `Ok(None)`.
    3. Read `local_marketplace_name` from `.claude-plugin/marketplace.json` only if its `name` passes `validate_evener_marketplace_name` and it contains an entry for `native_name` with an Evener-valid root source (`"."` / `"./"` bare string, or `{"source": "directory", "path": "."|"./", "rel": true}`).
  - Add `pub evener: Option<EvenerSupport>` to `DetectedPlugin`, update `supports()`, `native_id()`, and `detect_manifest_names()`.

### 4.2 `EvenerAdapter` (`src/adapters/evener.rs`)
- **`kind()`:** `TargetKind::Evener`.
- **`is_initialized(home)`:** `home.is_dir()` (never creates directories).
- **`scan(target_id, home, state)`:**
  - Read-only (no lock). Parses `installed_plugins.json` (0-byte safe; supports schema v1/v2) and `known_marketplaces.json` (0-byte safe).
  - Splits keys on last `@`, reads `enabled` (default `true`).
  - Origin classification:
    1. `is_official_catalog(mp)` → `ObservedOrigin::OfficialCatalog`.
    2. Absolute `installPath` outside `<home>/plugins/` → `ObservedOrigin::LocalPath(install_path)` (covers both user-added in-place directory installs and tack-wired live installs).
    3. `entry.source` (or `known_marketplaces[mp].source` when `entry.source.rel == true`):
       - `github` / `url` / `git-subdir` → `ObservedOrigin::GitUrl { url, rev, subpath, marketplace }`.
       - `directory` resolving outside `<home>/plugins/` → `ObservedOrigin::LocalPath`.
    4. Fallback → `ObservedOrigin::HarnessLocal`.
- **`status(target_id, home, tack_id, spec, detected, state)`:**
  - Read-only (no lock).
  - `PluginSpec::Source`:
    - Chooses `DirectDirectory { mp_name }` when `evener.local_marketplace_name` exists, `!= "tack-<tack_id>"`, and `known_marketplaces[mp_name]` is absent or already a `directory` marketplace pointing at `canon_root`; otherwise `WrapperDirectory { mp_name: "tack-<tack_id>" }`.
    - Verifies `installed_plugins[expected_selector]` exists, no shadowing selector for the same `native_name` exists, `installPath` canonicalizes to `canon_root`, `known_marketplaces[expected_mp]` is a `directory` marketplace pointing to `canon_root` (direct) or `<evener_mp_dir>/tack-<tack_id>` whose `.claude-plugin/marketplace.json` points to `canon_root` (wrapper), `autoUpgrade` is not `true`, and `version` matches `evener.version` when specified. Any mismatch returns `SnapshotDrift` (or `Missing` if absent with no shadow).
    - Returns `Live(det.plugin_root)` if `enabled`, else `Disabled`.
  - `PluginSpec::Catalog`:
    - Requires `catalog.get(&TargetKind::Evener)` selector (`<plugin>@<mp>`). Returns `Missing` if absent, `Catalog(selector)` if enabled, `Disabled` if disabled.
- **`wire_source(ctx, target_id, home, tack_id, detected, enabled)`:**
  - Enforces `require_initialized`, `validate_identifier(tack_id)`, `is_evener_kebab_case(&evener.native_name)`, and `SourceProtection` (rejects `<home>/plugins`, `ctx.paths.evener_mp_dir`, and `ctx.guard.is_inside_harness_managed`).
  - Acquires exclusive `flock` on `<home>/plugins/.lock`.
  - Loads `known_marketplaces.json` and `installed_plugins.json` under the lock.
  - For `WrapperDirectory`, writes 1-file `<evener_mp_dir>/tack-<tack_id>/.claude-plugin/marketplace.json` atomically (`mode 0o644`) with `{"source": "directory", "path": "<canon_root>"}`.
  - Upserts `known_marketplaces[mp_name]` (`source: directory`, `installLocation`, `lastUpdated`) and writes `known_marketplaces.json` via `BackupSession::atomic_write` (default mode `0o644`).
  - Upserts `installed_plugins.plugins[new_selector]` (`version: 2`, `installPath: canon_root`, `version: evener.version.unwrap_or("unknown")`, preserving `installedAt` from existing/migrated entry, `lastUpdated: now`, `enabled`, `autoUpgrade: false`, `source`), removes duplicate/shadowing selectors for the same `native_name` (and prior tracked selector if changed) without deleting any `cache/` dirs, and writes `installed_plugins.json` via `BackupSession::atomic_write` (`0o644`).
  - Releases dropped tack-owned marketplaces (removing from `known_marketplaces.json` and deleting `evener_mp_dir/tack-*` when zero consumers remain; never deleting user-owned marketplaces).
  - Acquires marketplace refcount in `ctx.state` after disk writes succeed and returns `PluginRecord { mode: SyncMode::LiveLink, owned_by_tack: true, .. }`.
- **`wire_catalog(ctx, target_id, home, tack_id, selector, enabled)`:**
  - Validates `<plugin>@<mp>` (`validate_identifier`, `validate_evener_marketplace_name`).
  - If not already in `installed_plugins.json`: requires `abs_home.file_name() == Some("evener")` and `parent()` so `XDG_CONFIG_HOME=<parent>` targets `<home>/plugins` accurately; invokes `evener plugin install --yes <selector>` in `ctx.paths.empty_cwd`; verifies presence in `installed_plugins.json`.
  - Under `<home>/plugins/.lock`, updates `enabled` if needed (preserving `autoUpgrade` and other fields).
  - Acquires non-tack marketplace refcount (`owned_by_tack = false`) and returns `PluginRecord { mode: SyncMode::Catalog, .. }`.
- **`set_enabled(ctx, target_id, home, tack_id, record, enabled)`:**
  - Under `<home>/plugins/.lock`, updates `enabled` and `lastUpdated` in `installed_plugins.json`, preserving all other fields (including `autoUpgrade`, `installedAt`, `source`, `gitCommitSha`, `note`).
- **`unwire(ctx, target_id, home, tack_id, record)`:**
  - Under `<home>/plugins/.lock`, removes selector from `installed_plugins.json` without deleting `installPath` or `cache/`.
  - Releases marketplace refcount; if tack-owned with zero remaining consumers (and not repointed by the user for non-`tack-` names), removes from `known_marketplaces.json` and removes `evener_mp_dir/tack-*` wrapper dir via `remove_path_with_guard`.

### 4.3 Reconcile, CLI, and Docs Integration
- **`src/reconcile.rs`:**
  - Add `[targets.evener]` (`kind = "evener"`, `home = "~/.config/evener"`, `role = "primary"`) to `DEFAULT_BOOTSTRAP_TOML`.
  - Register `EvenerAdapter` in `AdapterRegistry::with_kimi_adapter`.
  - Add `TargetKind::Evener` (`<home>/plugins` + `paths.evener_mp_dir`) to `build_source_protection`.
  - Handle `TargetKind::Evener` in `build_converged_active_record` (both `Source` as `SyncMode::LiveLink` and `Catalog` marketplace refcounting).
- **`src/cli.rs`:**
  - Update `Cli` description, add `--evener <SELECTOR>` to `AddArgs` and `build_catalog_add_spec`.
  - Add `"evener"` to `cmd_doctor` binary probe list.
  - Add `TargetKind::Evener` to `collect_active_worktrees` (scanning `installed_plugins.json` `installPath` and `known_marketplaces.json` `installLocation` / `source.path`, failing closed on parse error) and `find_broken_target_symlinks`.
- **`README.md`:** Document Evener in the Supported Harnesses table, `tack add --catalog`, and example config.

### 4.4 Live-Run Bug Fixes
1. **Stale `PendingOp` cleanup (`src/reconcile.rs`):**
   - In `reconcile_sync`'s post-Phase-5 stale `PendingOp` sweep:
     - Respect `options.filter_plugins` (in addition to `options.filter_targets`) and skip plugins in `plugin_root_unreadable` or `pending_clone_urls` or targets in `uninitialized_targets`.
     - Treat a `PendingOp` as resolved when:
       - the target is no longer in `config.targets` and `rec.is_none()`; OR
       - `!in_config` and `rec.is_none()`; OR
       - `!target_accepts_plugin` and `rec.is_none_or(|r| !r.owned_by_tack)`; OR
       - `!is_natively_supported(...)` and `rec.is_none_or(|r| !r.owned_by_tack || matches!(r.disposition, Disposition::SuspendedUnsupported | Disposition::RetainedUnmanaged))`.
     - Deduplicate `(target_id, plugin_key)` pairs before checkpointing.
2. **Codex Case A shadowing cached plugin cleanup (`src/adapters/codex.rs`):**
   - In `CodexAdapter::wire_case_a`:
     - Validate that `<CODEX_HOME>/skills/<native_name>` is not a blocking non-symlink entry **before** mutating `config.toml` (fail closed without dropping existing config if a non-symlink skill dir blocks Case A).
     - Extend `cleanup_tack_case_b_entries` (renamed `cleanup_shadowing_case_b_entries`) to remove **all** non-ignored shadowing `[plugins."<native_name>@<mp>"]` entries (matching `find_other_non_ignored_selector`: excluding `openai-bundled`, `openai-primary-runtime`, `openai-curated-remote`) and their `<CODEX_HOME>/plugins/cache/<mp>/<native_name>` cache dirs.
     - Set `allow_unstated_tack_mp: mp_name == own_tack_mp` so `would_release_marketplace` **never** deletes user-owned `[marketplaces.<other_mp>]` entries or non-tack marketplace dirs.

---

## 5. Verification Strategy

- **Unit & Integration Tests:**
  - `tests/safety_and_state.rs`: `TackPaths::evener_mp_dir`, `TargetKind::Evener` parsing/serialization/config validation.
  - `tests/detect_and_git.rs`: `EvenerSupport` (`.claude-plugin` priority, `.codex-plugin` fallback only when Claude manifest absent, malformed Claude manifest does not fall back, non-kebab name returns `evener: None` without erroring Claude, `everyharness.yaml` exclusions for `evener`/`claude-code`/`codex`, Evener marketplace validation rejecting `@`/`.staging`/`.old` and `"source": "local"`), `curated_equivalents` for Evener.
  - `tests/adapters_direct.rs`: Comprehensive `EvenerAdapter` suite (uninitialized home, 0-byte JSON, scan origin classification, direct directory vs 1-file wrapper mode, migration from cached marketplace preserving `installedAt` and forcing `autoUpgrade: false`, `version` mismatch drift & sync, real multi-thread `.lock` contention, `wire_catalog` with `XDG_CONFIG_HOME` & non-`/evener` home rejection, `set_enabled` preserving `autoUpgrade`, `unwire` preserving live source & cache while releasing tack wrapper, `SourceProtection`).
  - `tests/adapters_staged.rs`: Regression test for Codex Case A removing shadowing non-tack cached plugin while preserving user-owned `[marketplaces.<other_mp>]`, plus fail-closed guard when a non-symlink skill directory exists.
  - `tests/reconcile_and_cli.rs`: End-to-end Evener lifecycle (`init`, `add --catalog --evener`, `status`, `sync`, `rm --keep-on`, `doctor` worktree protection) + regression test clearing obsolete `PendingOp` when a previously failing catalog/source plugin becomes `Unsupported`.
- **Quality & Release Hygiene:**
  - `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
  - Public-repository hygiene scan confirming zero private or personal references.
  - Live `cargo install --path .`, `[targets.evener]` integration, and verified `tack sync` + `tack status`.
