//! Command-line interface parsing and EPIPE-safe dispatch.

omnicoach_arch::architecture_component!(Cli);

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::{Parser, Subcommand};

use crate::codec::load_profile_config;
use crate::compile::{build_implied_queries, run_offline_tests};
use crate::domain::{AccountId, CancelToken, MessageId, ProfileConfig};
use crate::engine::{
    RulesApplyOptions, UndoFilter, run_audit, run_reconcile, run_rules_apply, run_rules_diff,
    run_rules_simulate, run_status, run_sweep, run_sync, run_undo,
};
use crate::locate::HostPaths;
use crate::report::{
    AccountCompileSummary, OutputFormat, format_audit_report, format_implied_queries,
    format_reconcile_outcome, format_rule_test_report, format_rules_apply, format_rules_diff,
    format_rules_simulate, format_status_snapshot, format_sweep_outcome, format_sync_outcome,
    format_undo_outcome, write_line_epipe_safe,
};

const EXIT_OK: u8 = 0;
const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_INTERRUPTED: u8 = 130;
const DEFAULT_STATUS_RUN_LIMIT: usize = 10;

/// Runs the `minbox` CLI from `args` and returns a process exit code.
#[must_use]
pub fn run_from_args<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_from_args_with_interrupt(args, || false)
}

/// Runs the `minbox` CLI from `args`, sharing `interrupt_flag` with `CancelToken` across every
/// subprocess, sync, and sweep loop so host signals (`SIGINT`/`SIGTERM`) cancel cooperatively.
#[must_use]
pub fn run_from_args_with_interrupt_flag<I, T>(args: I, interrupt_flag: Arc<AtomicBool>) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cancel = CancelToken::from_shared(interrupt_flag);
    if cancel.is_cancelled() {
        return EXIT_INTERRUPTED;
    }

    let parsed = match CliArgs::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => return emit_clap_error(&error),
    };

    let format = if parsed.json {
        OutputFormat::Json
    } else {
        OutputFormat::Plain
    };

    match dispatch(parsed, format, &cancel) {
        Ok(code) => code,
        Err(_) if cancel.is_cancelled() => EXIT_INTERRUPTED,
        Err(message) => {
            let _ = write_line_epipe_safe(io::stderr(), &format!("error: {message}"));
            EXIT_FAILURE
        }
    }
}

/// Runs the `minbox` CLI from `args`, polling `should_interrupt` before dispatch.
#[must_use]
pub fn run_from_args_with_interrupt<I, T, F>(args: I, mut should_interrupt: F) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    F: FnMut() -> bool,
{
    let flag = Arc::new(AtomicBool::new(should_interrupt()));
    run_from_args_with_interrupt_flag(args, flag)
}

#[derive(Debug, Parser)]
#[command(name = env!("CARGO_PKG_NAME"), bin_name = env!("CARGO_PKG_NAME"), version, about)]
struct CliArgs {
    /// Path to leaf TOML profile configuration (defaults to `$XDG_CONFIG_HOME/minbox/config.toml`).
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run deterministic Layer 2A sweeps and apply grouped write-ahead label mutations.
    Sweep {
        /// Preview planned sweep mutations without locking SQLite or mutating Gmail.
        #[arg(long)]
        dry_run: bool,
    },
    /// Hydrate local metadata, history cursors, and feedback mirror without mutating Gmail.
    Sync {
        /// Optional window override (e.g., `14d`, `30d`) forcing a bounded backfill search.
        #[arg(long, value_name = "WINDOW")]
        backfill: Option<String>,
    },
    /// Revert applied label mutations recorded under a prior run ID.
    Undo {
        /// Run ID to revert.
        run_id: String,
        /// Optional account filter.
        #[arg(long)]
        account: Option<String>,
        /// Optional message ID filter.
        #[arg(long = "msg-id")]
        message_id: Option<String>,
        /// Optional sweep name filter.
        #[arg(long)]
        sweep: Option<String>,
        /// Bypass drift checks and strip conflicting `@/` statuses.
        #[arg(long)]
        force: bool,
        /// Preview planned reverts without mutating Gmail or SQLite.
        #[arg(long)]
        dry_run: bool,
    },
    /// Resolve lingering `pending` ledger rows against live Gmail labels (`applied` vs. `failed`).
    Reconcile {
        /// Preview reconciliation outcomes without updating SQLite.
        #[arg(long)]
        dry_run: bool,
    },
    /// Compile, test, diff, apply, simulate, and query declarative Layer 1 filter rules and labels.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Run read-only weekly audit (deterministic TOML rule proposals, dead rules, TaxoAdapt health).
    Audit,
    /// Show sync cursor lag, heartbeat health, lingering `pending` count, and recent runs.
    Status {
        /// Maximum recent runs to display.
        #[arg(long, default_value_t = DEFAULT_STATUS_RUN_LIMIT)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
enum RulesAction {
    /// Compile rules for every profile account and run offline declarative `[[tests]]`.
    Test,
    /// Show live label and filter diff against Gmail without mutating anything.
    Diff,
    /// Apply label renames/updates/creates and cap-safe filter sync to Gmail.
    Apply {
        /// Preview planned changes without mutating Gmail.
        #[arg(long)]
        dry_run: bool,
        /// Allow deleting unmanaged user labels children-first after filter sync.
        #[arg(long)]
        remove_labels: bool,
    },
    /// Run a read-only live Gmail search preview for compiled rules (including `raw_query`).
    Simulate {
        /// Optional rule ID filter.
        #[arg(long)]
        rule: Option<String>,
    },
    /// Print Gmail saved-search queries expanding every taxonomy `implies` umbrella label.
    Queries,
}

fn dispatch(args: CliArgs, format: OutputFormat, cancel: &CancelToken) -> Result<u8, String> {
    if cancel.is_cancelled() {
        return Ok(EXIT_INTERRUPTED);
    }
    let host = HostPaths::from_env().map_err(|error| error.to_string())?;
    let config_path = args.config.unwrap_or_else(|| host.default_config_path());
    let profile = load_profile_config(&config_path, &host).map_err(|error| error.to_string())?;

    if cancel.is_cancelled() {
        return Ok(EXIT_INTERRUPTED);
    }

    match args.command {
        Command::Sweep { dry_run } => {
            let outcome = run_sweep(&profile, &host, dry_run, cancel)?;
            let rendered =
                format_sweep_outcome(&outcome, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(if outcome.failed == 0 && outcome.pending == 0 {
                EXIT_OK
            } else {
                EXIT_FAILURE
            })
        }
        Command::Sync { backfill } => {
            let outcome = run_sync(&profile, &host, backfill.as_deref(), cancel)?;
            let rendered =
                format_sync_outcome(&outcome, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        Command::Undo {
            run_id,
            account,
            message_id,
            sweep,
            force,
            dry_run,
        } => {
            let filter = UndoFilter {
                account: account
                    .as_deref()
                    .map(AccountId::parse)
                    .transpose()
                    .map_err(|error| error.to_string())?,
                message_id: message_id
                    .as_deref()
                    .map(MessageId::parse)
                    .transpose()
                    .map_err(|error| error.to_string())?,
                sweep,
                force,
                dry_run,
            };
            let outcome = run_undo(&profile, &host, &run_id, &filter, cancel)?;
            let rendered =
                format_undo_outcome(&outcome, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(if outcome.failed_or_pending == 0 {
                EXIT_OK
            } else {
                EXIT_FAILURE
            })
        }
        Command::Reconcile { dry_run } => {
            let outcome = run_reconcile(&profile, &host, dry_run, cancel)?;
            let rendered =
                format_reconcile_outcome(&outcome, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(if outcome.still_pending == 0 {
                EXIT_OK
            } else {
                EXIT_FAILURE
            })
        }
        Command::Audit => {
            let report = run_audit(&profile, &host)?;
            let rendered =
                format_audit_report(&report, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        Command::Status { limit } => {
            let snapshot = run_status(&profile, &host, limit)?;
            let rendered =
                format_status_snapshot(&snapshot, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        Command::Rules { action } => dispatch_rules(action, &profile, format, cancel),
    }
}

fn dispatch_rules(
    action: RulesAction,
    profile: &ProfileConfig,
    format: OutputFormat,
    cancel: &CancelToken,
) -> Result<u8, String> {
    match action {
        RulesAction::Test => run_rules_test_cmd(profile, format),
        RulesAction::Queries => {
            let rows = build_implied_queries(&profile.vocab);
            let rendered =
                format_implied_queries(&rows, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        RulesAction::Diff => {
            let diffs = run_rules_diff(profile, cancel)?;
            let rendered = format_rules_diff(&diffs, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        RulesAction::Apply {
            dry_run,
            remove_labels,
        } => {
            let summary = run_rules_apply(
                profile,
                RulesApplyOptions {
                    dry_run,
                    remove_labels,
                },
                cancel,
            )?;
            let rendered =
                format_rules_apply(&summary, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
        RulesAction::Simulate { rule } => {
            let rows = run_rules_simulate(profile, rule.as_deref(), cancel)?;
            let rendered =
                format_rules_simulate(&rows, format).map_err(|error| error.to_string())?;
            emit_stdout(&rendered)?;
            Ok(EXIT_OK)
        }
    }
}

fn run_rules_test_cmd(profile: &ProfileConfig, format: OutputFormat) -> Result<u8, String> {
    let report = run_offline_tests(profile).map_err(|error| error.to_string())?;
    let summaries: Vec<AccountCompileSummary> = report
        .account_filter_counts
        .iter()
        .map(|(account, filter_count)| AccountCompileSummary {
            account: account.clone(),
            filter_count: *filter_count,
        })
        .collect();
    let rendered =
        format_rule_test_report(&report, &summaries, format).map_err(|error| error.to_string())?;
    emit_stdout(&rendered)?;
    Ok(if report.is_ok() {
        EXIT_OK
    } else {
        EXIT_FAILURE
    })
}

fn emit_stdout(text: &str) -> Result<(), String> {
    write_line_epipe_safe(io::stdout(), text).map_err(|error| error.to_string())
}

fn emit_clap_error(error: &clap::Error) -> u8 {
    let rendered = error.to_string();
    let write_result = if error.use_stderr() {
        io::stderr().write_all(rendered.as_bytes())
    } else {
        io::stdout().write_all(rendered.as_bytes())
    };
    if let Err(io_error) = write_result {
        if io_error.kind() == io::ErrorKind::BrokenPipe {
            return EXIT_OK;
        }
        return EXIT_FAILURE;
    }
    u8::try_from(error.exit_code()).unwrap_or(EXIT_USAGE)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn cli_handles_help_version_and_unknown_subcommand() {
        assert_eq!(run_from_args(["minbox", "--version"]), EXIT_OK);
        assert_eq!(run_from_args(["minbox", "--help"]), EXIT_OK);
        assert_eq!(run_from_args(["minbox", "unknown-subcommand"]), EXIT_USAGE);
    }

    #[test]
    fn cli_returns_sigint_code_when_interrupted() {
        let code = run_from_args_with_interrupt(["minbox", "rules", "test"], || true);
        assert_eq!(code, EXIT_INTERRUPTED);
    }

    #[test]
    fn cli_runs_rules_test_queries_and_cold_start_status() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("profile.toml");
        let state_dir = dir.path().join("state");
        let fixture = format!(
            concat!(
                "extends = [\"builtin:default\"]\n",
                "profile_name = \"demo\"\n",
                "state_dir = \"{}\"\n",
                "[transport]\n",
                "kind = \"gog\"\n",
                "[[accounts]]\n",
                "id = \"main\"\n",
                "email = \"me@example.com\"\n",
                "[[labels]]\n",
                "name = \"topic/platform\"\n",
                "scope_note = \"Platform umbrella\"\n",
                "[[labels]]\n",
                "name = \"topic/evals\"\n",
                "scope_note = \"Model evaluations\"\n",
                "implies = [\"topic/platform\"]\n",
                "[[rules]]\n",
                "id = \"eval_reports\"\n",
                "[rules.match]\n",
                "from = \"evals-bot@example.com\"\n",
                "[rules.action]\n",
                "add_labels = [\"topic/evals\", \"@/fyi\"]\n",
                "archive = true\n",
                "[[tests]]\n",
                "name = \"eval_bot_routes_to_evals\"\n",
                "from = \"evals-bot@example.com\"\n",
                "expect_labels = [\"topic/evals\", \"@/fyi\"]\n",
                "expect_archive = true\n",
            ),
            state_dir.display()
        );
        fs::write(&config_path, fixture).unwrap();
        let path = config_path.to_str().unwrap();

        assert_eq!(
            run_from_args(["minbox", "--config", path, "rules", "test", "--json"]),
            EXIT_OK
        );
        assert_eq!(
            run_from_args(["minbox", "--config", path, "rules", "queries", "--json"]),
            EXIT_OK
        );
        assert_eq!(
            run_from_args(["minbox", "--config", path, "status", "--json"]),
            EXIT_OK
        );
        assert_eq!(
            run_from_args(["minbox", "--config", path, "audit", "--json"]),
            EXIT_OK
        );
    }
}
