# tack

`tack` keeps coding-agent plugins wired live and synchronized across multiple AI CLI harnesses from a single `tack.toml` file.

## Supported Harnesses

| Harness | Target `kind` | Default home | Source wiring |
|---|---|---|---|
| Antigravity (`agy`) | `agy` | `~/.gemini` | Expanded absolute path in `config/plugins.json` + `config/config.json` |
| Claude Code (`claude`) | `claude` | `~/.claude` | Direct live directory marketplace, or content-hashed local staging (`tack-<id>`) when `marketplace.json` is absent or collides |
| Codex CLI (`codex`) | `codex` | `~/.codex` | Live `<home>/skills/<native_name>` symlink for skills-only plugins; content-hashed `tack-<id>` staged marketplace + hook-trust check for hooks/MCP/apps |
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
- `tack add --catalog <id> [--claude <sel>] [--codex <sel>] [--agy <sel>] [--kimi <sel>] [--qwen <sel>]` — Map vendor-official catalog equivalents under one plugin ID.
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
```

## Safety Guarantees

- **Strict native manifests:** `tack` never synthesizes manifests across harnesses; targets without a native manifest (or excluded in `everyharness.yaml`) show `unsupported`.
- **Source protection:** `tack` refuses to delete any path overlapping a configured or adopted plugin checkout, refuses to adopt paths inside harness-managed directories, and refuses to delete non-symlink directories under `<CODEX_HOME>/skills/`.
- **Atomic, symlink- and mode-preserving writes:** Edits follow symlinks (for dotfile managers), snapshot pre-edit copies under `~/.local/share/tack/backups/` (retaining the newest 20), preserve `0600` modes, `fsync`, and rename atomically.
- **Per-step checkpointing and locking:** Mutating commands hold an exclusive `flock` on `~/.local/share/tack/tack.lock` and checkpoint config-scoped state after each `(target, plugin)` mutation. Read-only commands (`status`, `doctor`, `--dry-run`) perform zero writes and acquire no lock.
- **User scope and data preservation:** Project-scoped installs stay untouched, Claude uninstalls always pass `--keep-data`, and Qwen's `extension-store/state.json` is never written directly.

## License

MIT — see [LICENSE](LICENSE).
