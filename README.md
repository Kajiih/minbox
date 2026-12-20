# minbox

Deterministic-first Gmail filter compiler, stateful inbox curator, and read-only taxonomy auditor written in pure Rust.

`minbox` unifies Layer 1 declarative Gmail filters and Layer 2A non-destructive stateful sweeps under one 4-facet taxonomy (`@/` status, `kind/` form, `circle/` social/org group, `topic/` subject) across both `gogcli` (`gog`) personal accounts and Workspace `gmail` CLI profiles.

## Installation

```bash
# PyPI (cp310-abi3 native wheel)
uv tool install minbox

# crates.io
cargo install minbox

# Prebuilt binaries via cargo-binstall (or GitHub Releases)
cargo binstall minbox
```

## Features

- **Declarative Layer 1 filter compiler (`rules`)**: leaf-extends-base TOML overlays with `builtin:default` taxonomy, diamond DAG deduplication, `exclude_rules` expansion, budget-aware splitting (`<= 1,200` chars, `<= 20` atoms, `1` user label/filter, `<= 1,000` total / `<= 20` forwarding), offline `rules test`, saved-search `implies` expansion (`rules queries`), live blast-radius `rules simulate`, and rename-first cap-safe `rules diff` / `rules apply`.
- **Non-destructive Layer 2A sweeps (`sweep`)**:
  - `calendar_dedup`: supersedes older `(UID, RECURRENCE-ID)` RFC 5545 calendar revisions while preserving replies and starred messages.
  - `docs_resolved`: marks purely resolved document comment notifications `@/done` (excluding Drive shares, open signals, and `@handle` mentions).
  - `archive_read`: archives read ephemeral inbox mail after `archive_read_age_hours`, honoring user-curated `@/` statuses and `@/todo`.
  - `thread_continuity`: propagates `circle/` and `topic/` tags across active threads from non-quarantined donors.
  - `resolvers`: generic two-pass external state resolver protocol (NDJSON v1 over stdio) with an unbounded All-Mail security-alert guard before non-`closed_fixed` closures.
- **Transactional SQLite WAL ledger (`sync`, `undo`, `reconcile`, `status`)**: POSIX `O_NOFOLLOW`/`0o700`/`0o600` confinement, single-writer advisory lock, write-ahead `pending -> applied/reverted/failed` ledger, self-echo suppression, `RevertKey` decision memory, and atomic `heartbeat.json`.
- **Read-only weekly auditor (`audit`)**: cross-account human contact graph, deterministic copy-pasteable TOML rule proposals with blast-radius and 2-undo guards, dead-rule detection, and taxonomy density health checks.

## Commands

| Command | Mode | Description |
| :--- | :--- | :--- |
| `minbox rules test` | Offline | Compile all accounts, validate budgets/lints, and run declarative `[[tests]]`. |
| `minbox rules queries` | Offline | Emit expanded Gmail search queries for `implies` umbrella labels. |
| `minbox rules diff` | Read-only live | Preview rename-first label changes and canonical filter diffs. |
| `minbox rules apply [--dry-run] [--remove-labels]` | Live write | Apply labels and interleaved filter updates safely under Gmail caps. |
| `minbox rules simulate [--rule <id>]` | Read-only live | Run live Gmail search counts and sample subjects for compiled rules. |
| `minbox sync [--backfill <Nd\|Nm\|Ny>]` | Read-only Gmail | Sync labels, incremental history cursors, and user feedback into SQLite. |
| `minbox sweep [--dry-run]` | Live write | Run enabled Layer 2A sweeps and commit grouped write-ahead label updates. |
| `minbox undo <run_id> [--dry-run] [--force]` | Live write | Revert applied label mutations from a prior run with drift guards. |
| `minbox reconcile [--dry-run]` | Live write | Resolve lingering `pending` ledger rows against live Gmail labels. |
| `minbox audit` | Read-only local | Run weekly deterministic rule proposals, dead-rule, and taxonomy health audit. |
| `minbox status [--limit N]` | Read-only local | Show sync cursor lag, heartbeat health, pending count, and recent runs. |

All commands accept `--config <PATH>` (default `$XDG_CONFIG_HOME/minbox/config.toml`) and `--json`.

## Quickstart Configuration

```toml
extends = ["builtin:default"]
profile_name = "personal"
ai_policy = "off"

[transport]
kind = "gog"

[[accounts]]
id = "main"
email = "me@example.com"

[[labels]]
name = "topic/rust"
scope_note = "Rust crates and releases"

[[rules]]
id = "rust_newsletters"
[rules.match]
from = "newsletter@example.com"
[rules.action]
add_labels = ["kind/newsletter", "topic/rust", "@/fyi"]
archive = true

[[tests]]
name = "rust_newsletter_routes_and_archives"
from = "newsletter@example.com"
expect_labels = ["kind/newsletter", "topic/rust", "@/fyi"]
expect_archive = true
```

## External Resolver NDJSON v1 Contract

Resolvers declared under `[[resolvers]]` are executed directly via `argv` (no shell) and exchange newline-delimited JSON frames (`<= 1 MiB` per line) over `stdin`/`stdout`:

1. Handshake: `{"protocol_version":1,"op":"hello"}` -> `{"protocol_version":1}`
2. Batch lookup: `{"protocol_version":1,"op":"resolve_batch","ids":["12345"]}` -> `{"protocol_version":1,"items":{"12345":{"state":"open","assigned_to_me":false,"priority":"P2"}}}`
   - Allowed `state` values: `open`, `closed_fixed`, `closed_other` (any other or missing state fails closed as `unknown`).
3. Shutdown: `{"protocol_version":1,"op":"shutdown"}`

## License

MIT — see [LICENSE](LICENSE).
