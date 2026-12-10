# tack

`tack` keeps coding-agent plugins wired live and synchronized across multiple AI CLI harnesses from a single `tack.toml` file.

## Why

Switching between coding-agent harnesses splits your plugins across incompatible stores. Each CLI keeps its own manifest format, cache directory, and enabled state. Install a plugin in one harness and the others fall behind; edit a local checkout and cached copies go stale; install a first-party integration like GitHub or Linear and each vendor publishes it under a different marketplace name.

`tack` manages them from one `~/.config/tack/tack.toml`. It wires source plugins live wherever a harness accepts paths or symlinks; where a harness requires isolation, it stages content-hashed copies. Using 3-way reconciliation across `tack.toml`, `state.json`, and live harness configs, it adopts new primary installs and flags single-harness removals or disables before propagating changes.

## How It Resolves Plugins

During `tack init` and `tack sync`, `tack` classifies every plugin on a primary harness and resolves it into one canonical entry:

- **Official vendor catalogs (such as `github`, `linear`, and `slack`):** Each vendor ships the same integration under its own marketplace ID—for example, `github@claude-plugins-official` in Claude Code and `github@openai-curated` in Codex, or `linear@antigravity-plugins-partners`, `linear@claude-plugins-official`, and `linear@openai-curated`. When `tack` finds an install from a recognized official catalog (`claude-plugins-official`, `openai-curated`, `antigravity-plugins-official`, or `antigravity-plugins-partners`), it checks a curated equivalence table (`github`, `linear`, `slack`). It merges any counterparts already installed under one `[plugins.<id>]` entry and proposes the matching official selectors for your other configured harnesses:

  ```toml
  [plugins.github]
  kind = "catalog"
  enabled = true

  [plugins.github.catalog]
  claude = "github@claude-plugins-official"
  codex = "github@openai-curated"
  ```

  Interactive runs ask you to confirm before adding new cross-vendor mappings. Under `--non-interactive`, `tack` records only the installed selectors and warns about unconfirmed equivalents. For catalog plugins outside the curated table (such as `rust-analyzer-lsp` or `codex-security`), `tack` adopts the installed selector and lets you add other harness equivalents with `tack add --catalog` or directly in `tack.toml`.

- **Local checkouts and third-party git marketplaces:** When a harness holds a cached copy from a third-party git marketplace, `tack` reads the marketplace metadata for the upstream git URL and optional subpath, then searches `local_search_roots` in strict order:
  1. A local directory already wired live on another primary target.
  2. A local git checkout whose normalized `origin` remote (`https`, `ssh`, or `owner/repo`) and subpath match, breaking ties in favor of a single non-worktree checkout matching the repository name.
  3. A manifest-name scan—auto-binding when no remote URL is present, and prompting before binding across remotes.

  If resolution is ambiguous, `tack` prompts you to pick a checkout (or use the remote URL) instead of guessing. When a unique checkout binds, `tack` wires it live; otherwise it clones the repository into a managed bare repo and per-ref worktree under `~/.local/share/tack/`.

- **Harness-local plugins:** Built-ins, remote-only app entries (such as `openai-curated-remote`), and snapshots with no external source stay `retained_unmanaged`; `tack` leaves them untouched.

## Supported Harnesses

| Harness | Target `kind` | Default home | Source wiring |
|---|---|---|---|
| Antigravity (`agy`) | `agy` | `~/.gemini` | Expanded absolute path in `config/plugins.json` + `config/config.json` |
| Claude Code (`claude`) | `claude` | `~/.claude` | Direct live directory marketplace, or content-hashed local staging (`tack-<id>`) when `marketplace.json` is absent or collides |
| Codex CLI (`codex`) | `codex` | `~/.codex` | Live `<home>/skills/<native_name>` symlink for skills-only plugins; content-hashed `tack-<id>` staged marketplace + hook-trust check for hooks/MCP/apps |
| Evener (`evener`) | `evener` | `~/.config/evener` | Live in-place directory wiring under `plugins/.lock` (direct directory marketplace, or 1-file `tack-<id>` wrapper when `marketplace.json` is absent or collides) |
| Kimi Code (`kimi`) | `kimi` | `~/.kimi-code` | In-place patch of `plugins/installed.json` (`local-path`) preserving MCP capabilities; defers `managed/` pruning while Kimi runs |
| Qwen Code (`qwen`) | `qwen` | `~/.qwen` | Permanent `qwen-sources/<id>` staging + live runtime symlinks + real `workflows/`; preserves `extension-store/state.json` activation policies |

`tack` also supports multiple profiles of the same harness (for example, `claude` as `primary` and `claude-work` as `secondary` with an explicit `allow_plugins` allowlist).

## Install

Requires Rust `1.98+` (edition 2024) on macOS or Linux.

```bash
git clone https://github.com/prime-radiant-inc/tack.git
cd tack
cargo install --path .
```

## Quick Start

```bash
# Preview what tack discovers across your installed harnesses (writes nothing)
tack init --dry-run

# Create ~/.config/tack/tack.toml and baseline state interactively
tack init

# Inspect the plugins x targets matrix (add --json for machine-readable output)
tack status

# Preview or apply two-way synchronization across harnesses
tack sync --dry-run
tack sync
```

## Commands

- `tack init [--dry-run] [--non-interactive]` — Scan installed harnesses and generate an initial `~/.config/tack/tack.toml` and baseline state.
- `tack status [--json] [--plugin <id>] [--target <id>]` — Show the verification matrix across configured targets (`live`, `staged-current`, `catalog`, `cache-stale`, `hook-approval-needed`, `snapshot-drift`, `disabled`, `missing`, `unsupported`, `excluded`).
- `tack sync [--dry-run] [--non-interactive] [--restore-missing] [--plugin <id>] [--target <id>]` — Reconcile `tack.toml`, `state.json`, and native harness configs using 3-way reconciliation: adopts new primary installs, resolves single-target removals/disables, and converges targets.
- `tack add <path-or-git-url> [--name <id>] [--ref <rev>] [--subpath <rel>] [--disabled] [--no-sync]` — Register a local checkout or remote git repository and sync it.
- `tack add --catalog <id> [--claude <sel>] [--codex <sel>] [--agy <sel>] [--evener <sel>] [--kimi <sel>] [--qwen <sel>]` — Map vendor-official catalog equivalents under one plugin ID.
- `tack rm <id> [--keep-on <target>...]` — Unwire a plugin from tack-managed targets and remove it from `tack.toml`; `--keep-on` leaves specified targets intact and records them `retained_unmanaged` so future syncs do not re-adopt them.
- `tack update [<id>...]` — Fetch and fast-forward tack-managed git worktrees (respecting pinned tags and commit SHAs) and refresh staged targets.
- `tack doctor [--prune]` — Check config/state health, incomplete operations, broken symlinks, orphaned Kimi snapshots, unreferenced git worktrees, and backup retention; `--prune` cleans safe stale artifacts.

Global options: `--config <PATH>` (`TACK_CONFIG`) and `--state <PATH>` (`TACK_STATE`).

## Configuration

`tack` stores desired state in `~/.config/tack/tack.toml` and preserves comments and key order via `toml_edit`.

```toml
version = 1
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

# Secondary profiles only receive allowlisted plugins; pre-existing
# non-allowlisted installs stay untouched as retained_unmanaged.
# [targets.claude-work]
# kind = "claude"
# home = "~/.claude-work"
# role = "secondary"
# allow_plugins = ["superpowers"]

[plugins.superpowers]
kind = "source"
path = "~/projects/superpowers"
enabled = true

[plugins.linear]
kind = "catalog"
enabled = true

[plugins.linear.catalog]
agy = "linear@antigravity-plugins-partners"
claude = "linear@claude-plugins-official"
codex = "linear@openai-curated"
evener = "linear@claude-plugins-official"
```

## Safety Guarantees

- **Strict native manifests:** `tack` never synthesizes manifests across harnesses; targets without a native manifest (or excluded in `everyharness.yaml`) show `unsupported`.
- **Source protection:** `tack` refuses to delete any path overlapping a configured or adopted plugin checkout, refuses to adopt paths inside harness-managed directories, and refuses to delete non-symlink directories under `<CODEX_HOME>/skills/`.
- **Atomic, symlink- and mode-preserving writes:** Edits follow symlinks (for dotfile managers), snapshot pre-edit copies under `~/.local/share/tack/backups/` (retaining the newest 20), preserve `0600` modes, `fsync`, and rename atomically.
- **Per-step checkpointing and locking:** Mutating commands hold an exclusive `flock` on `~/.local/share/tack/tack.lock` and checkpoint config-scoped state after each `(target, plugin)` mutation. Read-only commands (`status`, `doctor`, `--dry-run`) perform zero writes and acquire no lock.
- **User scope and data preservation:** Project-scoped installs stay untouched, Claude uninstalls always pass `--keep-data`, and Qwen's `extension-store/state.json` is never written directly.

## License

MIT — see [LICENSE](LICENSE).
