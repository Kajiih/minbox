//! Plain-text and EPIPE-safe structured JSON reporting across rules, sync, undo, reconcile, and status.

omnicoach_arch::architecture_component!(Report);

use std::collections::BTreeMap;
use std::io;

use jiff::Timestamp;
use serde::Serialize;

use crate::compile::{AccountRulesDiff, ImpliedQueryRow, RuleTestReport};
use crate::domain::{
    AccountId, AuditReport, EpochSecs, LabelName, ReconcileOutcome, RulesApplySummary,
    RulesSimulateRow, StatusSnapshot, SweepOutcome, SyncOutcome, UndoOutcome,
};

/// Output serialization format selected at the CLI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable plain text.
    Plain,
    /// Machine-readable JSON object.
    Json,
}

/// Summary of compiled filter counts per account shown alongside `rules test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCompileSummary {
    /// Account identifier.
    pub account: AccountId,
    /// Number of compiled Gmail filters.
    pub filter_count: usize,
}

/// Renders a [`RuleTestReport`] and per-account compiled counts in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_rule_test_report(
    report: &RuleTestReport,
    accounts: &[AccountCompileSummary],
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_rule_test_plain(report, accounts)),
        OutputFormat::Json => {
            let payload = RuleTestJson {
                ok: report.is_ok(),
                total_tests: report.total_tests,
                passed: report.passed,
                failed: report.failures.len(),
                skipped_untestable_rules: &report.skipped_untestable_rules,
                accounts: accounts
                    .iter()
                    .map(|item| AccountSummaryJson {
                        account: item.account.as_str(),
                        compiled_filters: item.filter_count,
                    })
                    .collect(),
                failures: report
                    .failures
                    .iter()
                    .map(|failure| RuleFailureJson {
                        test_name: &failure.test_name,
                        detail: &failure.detail,
                    })
                    .collect(),
            };
            serde_json::to_string_pretty(&payload)
        }
    }
}

/// Renders `implies`-expanded Gmail saved-search queries in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_implied_queries(
    rows: &[ImpliedQueryRow],
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_implied_queries_plain(rows)),
        OutputFormat::Json => {
            let payload: Vec<ImpliedQueryJson<'_>> = rows
                .iter()
                .map(|row| ImpliedQueryJson {
                    label: row.label.as_str(),
                    implied_by: row.implied_by.iter().map(LabelName::as_str).collect(),
                    query: &row.query,
                })
                .collect();
            serde_json::to_string_pretty(&payload)
        }
    }
}

/// Renders per-account Layer 1 label and filter diffs in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_rules_diff(
    diffs: &[AccountRulesDiff],
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_rules_diff_plain(diffs)),
        OutputFormat::Json => {
            let payload: Vec<AccountDiffJson<'_>> = diffs
                .iter()
                .map(|diff| AccountDiffJson {
                    account: diff.account.as_str(),
                    labels_rename: diff.labels.renames.len(),
                    labels_update: diff.labels.updates.len(),
                    labels_create: diff.labels.creates.len(),
                    labels_delete_candidates: diff.labels.deletes.len(),
                    filters_create: diff.filters.to_create.len(),
                    filters_delete: diff.filters.to_delete.len(),
                    filters_unchanged: diff.filters.unchanged_count,
                    renames: diff
                        .labels
                        .renames
                        .iter()
                        .map(|rename| LabelRenameJson {
                            from: rename.from.as_str(),
                            to: rename.to.name.as_str(),
                        })
                        .collect(),
                    updates: diff
                        .labels
                        .updates
                        .iter()
                        .map(|update| update.spec.name.as_str())
                        .collect(),
                    creates: diff
                        .labels
                        .creates
                        .iter()
                        .map(|spec| spec.name.as_str())
                        .collect(),
                    deletes: diff
                        .labels
                        .deletes
                        .iter()
                        .map(|deletion| deletion.name.as_str())
                        .collect(),
                    filters_to_create: diff
                        .filters
                        .to_create
                        .iter()
                        .map(filter_summary_json)
                        .collect(),
                    filters_to_delete: diff
                        .filters
                        .to_delete
                        .iter()
                        .map(|live| filter_summary_json(&live.filter))
                        .collect(),
                    warnings: &diff.labels.warnings,
                })
                .collect();
            serde_json::to_string_pretty(&payload)
        }
    }
}

/// Renders [`RulesApplySummary`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_rules_apply(
    summary: &RulesApplySummary,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format!(
            "rules apply (dry_run={}): labels renamed={} updated={} created={} deleted={}; filters created={} deleted={}",
            summary.dry_run,
            summary.labels_renamed,
            summary.labels_updated,
            summary.labels_created,
            summary.labels_deleted,
            summary.filters_created,
            summary.filters_deleted,
        )),
        OutputFormat::Json => serde_json::to_string_pretty(&RulesApplyJson {
            dry_run: summary.dry_run,
            labels_renamed: summary.labels_renamed,
            labels_updated: summary.labels_updated,
            labels_created: summary.labels_created,
            labels_deleted: summary.labels_deleted,
            filters_created: summary.filters_created,
            filters_deleted: summary.filters_deleted,
        }),
    }
}

/// Renders live blast-radius [`RulesSimulateRow`] previews in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_rules_simulate(
    rows: &[RulesSimulateRow],
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_rules_simulate_plain(rows)),
        OutputFormat::Json => {
            let payload: Vec<SimulateRowJson<'_>> = rows
                .iter()
                .map(|row| SimulateRowJson {
                    account: row.account.as_str(),
                    rule_ids: &row.rule_ids,
                    query: &row.query,
                    matched_count: row.matched_count,
                    truncated: row.truncated,
                    sample_subjects: &row.sample_subjects,
                })
                .collect();
            serde_json::to_string_pretty(&payload)
        }
    }
}

/// Renders [`SyncOutcome`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_sync_outcome(
    outcome: &SyncOutcome,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_sync_plain(outcome)),
        OutputFormat::Json => serde_json::to_string_pretty(&SyncJson {
            run_id: &outcome.run_id,
            accounts: outcome
                .accounts
                .iter()
                .map(|item| AccountSyncJson {
                    account: item.account.as_str(),
                    mode: item.mode.as_str(),
                    labels_synced: item.labels_synced,
                    messages_upserted: item.messages_upserted,
                    feedback_events_recorded: item.feedback_events_recorded,
                    pending_auto_promoted: item.pending_auto_promoted,
                    latest_history_id: item.latest_history_id,
                })
                .collect(),
        }),
    }
}

/// Renders [`UndoOutcome`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_undo_outcome(
    outcome: &UndoOutcome,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => {
            let mut lines = vec![format!(
                "undo {} (run={}): reverted={} skipped={} failed_or_pending={}",
                outcome.target_run_id,
                outcome.undo_run_id,
                outcome.reverted,
                outcome.skipped,
                outcome.failed_or_pending
            )];
            lines.extend(outcome.notes.iter().cloned());
            Ok(lines.join("\n"))
        }
        OutputFormat::Json => serde_json::to_string_pretty(&UndoJson {
            target_run_id: &outcome.target_run_id,
            undo_run_id: &outcome.undo_run_id,
            reverted: outcome.reverted,
            skipped: outcome.skipped,
            failed_or_pending: outcome.failed_or_pending,
            notes: &outcome.notes,
        }),
    }
}

/// Renders [`ReconcileOutcome`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_reconcile_outcome(
    outcome: &ReconcileOutcome,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format!(
            "reconcile (dry_run={}): inspected={} promoted_applied={} marked_failed={} still_pending={}",
            outcome.dry_run,
            outcome.inspected,
            outcome.promoted_applied,
            outcome.marked_failed,
            outcome.still_pending
        )),
        OutputFormat::Json => serde_json::to_string_pretty(&ReconcileJson {
            dry_run: outcome.dry_run,
            inspected: outcome.inspected,
            promoted_applied: outcome.promoted_applied,
            marked_failed: outcome.marked_failed,
            still_pending: outcome.still_pending,
        }),
    }
}

/// Renders cold-start-safe [`StatusSnapshot`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_status_snapshot(
    snapshot: &StatusSnapshot,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_status_plain(snapshot)),
        OutputFormat::Json => serde_json::to_string_pretty(&StatusJson {
            profile_name: &snapshot.profile_name,
            database_exists: snapshot.database_exists,
            pending_mutations: snapshot.pending_mutations,
            accounts: snapshot
                .accounts
                .iter()
                .map(|row| AccountStatusJson {
                    account: row.account.as_str(),
                    email: &row.email,
                    last_history_id: row.last_history_id,
                    last_sync_at: row.last_sync_at.map(format_epoch_rfc3339),
                    cached_messages: row.cached_messages,
                    cached_user_labels: row.cached_user_labels,
                })
                .collect(),
            recent_runs: snapshot
                .recent_runs
                .iter()
                .map(|run| RunSummaryJson {
                    run_id: &run.run_id,
                    command: &run.command,
                    started_at: format_epoch_rfc3339(run.started_at),
                    finished_at: run.finished_at.map(format_epoch_rfc3339),
                    applied_count: run.applied_count,
                    pending_count: run.pending_count,
                    failed_count: run.failed_count,
                    reverted_count: run.reverted_count,
                })
                .collect(),
            heartbeat: snapshot.heartbeat.as_ref().map(|hb| HeartbeatJson {
                last_run_id: &hb.last_run_id,
                command: &hb.command,
                finished_at: format_epoch_rfc3339(hb.finished_at),
                ok: hb.ok,
                applied_count: hb.applied_count,
                pending_count: hb.pending_count,
            }),
        }),
    }
}

/// Renders [`SweepOutcome`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_sweep_outcome(
    outcome: &SweepOutcome,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_sweep_plain(outcome)),
        OutputFormat::Json => serde_json::to_string_pretty(&SweepJson {
            run_id: &outcome.run_id,
            dry_run: outcome.dry_run,
            planned: outcome.planned,
            applied: outcome.applied,
            failed: outcome.failed,
            pending: outcome.pending,
            created_labels: outcome
                .created_labels
                .iter()
                .map(LabelName::as_str)
                .collect(),
            counts_by_sweep: &outcome.counts_by_sweep,
            planned_mutations: outcome
                .planned_mutations
                .iter()
                .map(|item| PlannedMutationJson {
                    account: item.account.as_str(),
                    message_id: item.message_id.as_str(),
                    sweep: &item.sweep,
                    add_labels: item.add_labels.iter().map(LabelName::as_str).collect(),
                    remove_labels: item.remove_labels.iter().map(LabelName::as_str).collect(),
                    reason: &item.reason,
                })
                .collect(),
            warnings: &outcome.warnings,
        }),
    }
}

/// Renders read-only weekly [`AuditReport`] in plain text or JSON.
///
/// # Errors
///
/// Returns `serde_json::Error` only if JSON serialization fails.
pub fn format_audit_report(
    report: &AuditReport,
    format: OutputFormat,
) -> Result<String, serde_json::Error> {
    match format {
        OutputFormat::Plain => Ok(format_audit_plain(report)),
        OutputFormat::Json => serde_json::to_string_pretty(&AuditJson {
            total_messages_analyzed: report.total_messages_analyzed,
            active_user_label_count: report.active_user_label_count,
            unmapped_density_bps: report.unmapped_density_bps,
            dead_rule_ids: &report.dead_rule_ids,
            warnings: &report.warnings,
            rule_proposals: report
                .rule_proposals
                .iter()
                .map(|proposal| RuleProposalJson {
                    account: proposal.account.as_str(),
                    matcher_kind: proposal.matcher_kind.as_str(),
                    matcher_value: &proposal.matcher_value,
                    match_count: proposal.match_count,
                    read_percent: proposal.read_percent,
                    toml_snippet: &proposal.toml_snippet,
                })
                .collect(),
            label_densities: report
                .label_densities
                .iter()
                .map(|row| LabelDensityJson {
                    label: row.label.as_str(),
                    message_count: row.message_count,
                    share_bps: row.share_bps,
                    status: row.status.as_str(),
                })
                .collect(),
        }),
    }
}

/// Writes `text` with a trailing newline to `writer`, treating `BrokenPipe` (`EPIPE`) as success.
///
/// # Errors
///
/// Propagates non-`BrokenPipe` I/O errors.
pub fn write_line_epipe_safe(mut writer: impl io::Write, text: &str) -> io::Result<()> {
    let result = writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.write_all(b"\n"));
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error),
    }
}

fn format_rule_test_plain(report: &RuleTestReport, accounts: &[AccountCompileSummary]) -> String {
    let mut lines = Vec::new();
    for item in accounts {
        lines.push(format!(
            "account {}: {} compiled filter(s)",
            item.account, item.filter_count
        ));
    }
    if !report.skipped_untestable_rules.is_empty() {
        lines.push(format!(
            "skipped untestable_offline rules: {}",
            report.skipped_untestable_rules.join(", ")
        ));
    }
    for failure in &report.failures {
        lines.push(format!("FAIL {}: {}", failure.test_name, failure.detail));
    }
    let status = if report.is_ok() { "PASS" } else { "FAIL" };
    lines.push(format!(
        "{status}: {}/{} offline rule test(s) passed",
        report.passed, report.total_tests
    ));
    lines.join("\n")
}

fn format_implied_queries_plain(rows: &[ImpliedQueryRow]) -> String {
    if rows.is_empty() {
        return "No `implies` taxonomy umbrella queries declared.".to_owned();
    }
    rows.iter()
        .map(|row| format!("{}\t{}", row.label, row.query))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_rules_diff_plain(diffs: &[AccountRulesDiff]) -> String {
    let mut lines = Vec::new();
    for diff in diffs {
        lines.push(format!(
            "account {}: labels (+{} ~{} rename={} -{}) | filters (+{} -{} ={})",
            diff.account,
            diff.labels.creates.len(),
            diff.labels.updates.len(),
            diff.labels.renames.len(),
            diff.labels.deletes.len(),
            diff.filters.to_create.len(),
            diff.filters.to_delete.len(),
            diff.filters.unchanged_count,
        ));
        for rename in &diff.labels.renames {
            lines.push(format!("  R label: {} -> {}", rename.from, rename.to.name));
        }
        for update in &diff.labels.updates {
            lines.push(format!("  ~ label: {}", update.spec.name));
        }
        for spec in &diff.labels.creates {
            lines.push(format!("  + label: {}", spec.name));
        }
        for deletion in &diff.labels.deletes {
            lines.push(format!("  - label (candidate): {}", deletion.name));
        }
        for filter in &diff.filters.to_create {
            lines.push(format!("  + filter: {}", format_filter_one_line(filter)));
        }
        for live in &diff.filters.to_delete {
            lines.push(format!(
                "  - filter [{}]: {}",
                live.id,
                format_filter_one_line(&live.filter)
            ));
        }
        for warning in &diff.labels.warnings {
            lines.push(format!("  WARN: {warning}"));
        }
    }
    lines.join("\n")
}

fn format_rules_simulate_plain(rows: &[RulesSimulateRow]) -> String {
    if rows.is_empty() {
        return "No matching rules to simulate.".to_owned();
    }
    let mut lines = Vec::new();
    for row in rows {
        let suffix = if row.truncated { "+" } else { "" };
        lines.push(format!(
            "[{}] {} -> {}{} hit(s) | {}",
            row.account,
            row.rule_ids.join(","),
            row.matched_count,
            suffix,
            row.query
        ));
        for subject in &row.sample_subjects {
            lines.push(format!("    sample: {subject}"));
        }
    }
    lines.join("\n")
}

fn format_sync_plain(outcome: &SyncOutcome) -> String {
    let mut lines = vec![format!("sync run {}:", outcome.run_id)];
    for item in &outcome.accounts {
        lines.push(format!(
            "  {} ({}): labels={} msgs={} feedback={} auto_promoted_pending={} hid={:?}",
            item.account,
            item.mode,
            item.labels_synced,
            item.messages_upserted,
            item.feedback_events_recorded,
            item.pending_auto_promoted,
            item.latest_history_id,
        ));
    }
    lines.join("\n")
}

fn format_status_plain(snapshot: &StatusSnapshot) -> String {
    let mut lines = vec![format!(
        "profile {} (db_initialized={}, pending_mutations={})",
        snapshot.profile_name, snapshot.database_exists, snapshot.pending_mutations
    )];
    if let Some(heartbeat) = &snapshot.heartbeat {
        lines.push(format!(
            "last_heartbeat: {} ({}) at {} ok={} applied={} pending={}",
            heartbeat.last_run_id,
            heartbeat.command,
            format_epoch_rfc3339(heartbeat.finished_at),
            heartbeat.ok,
            heartbeat.applied_count,
            heartbeat.pending_count
        ));
    }
    for account in &snapshot.accounts {
        let synced = account
            .last_sync_at
            .map_or_else(|| "never".to_owned(), format_epoch_rfc3339);
        lines.push(format!(
            "  account {} ({}): hid={:?} synced={} cached_msgs={} labels={}",
            account.account,
            account.email,
            account.last_history_id,
            synced,
            account.cached_messages,
            account.cached_user_labels,
        ));
    }
    if !snapshot.recent_runs.is_empty() {
        lines.push("recent_runs:".to_owned());
        for run in &snapshot.recent_runs {
            let finished = run
                .finished_at
                .map_or_else(|| "in_progress".to_owned(), format_epoch_rfc3339);
            lines.push(format!(
                "  {} ({}) started={} finished={} applied={} pending={} failed={} reverted={}",
                run.run_id,
                run.command,
                format_epoch_rfc3339(run.started_at),
                finished,
                run.applied_count,
                run.pending_count,
                run.failed_count,
                run.reverted_count,
            ));
        }
    }
    lines.join("\n")
}

fn format_epoch_rfc3339(epoch: EpochSecs) -> String {
    Timestamp::from_second(epoch.as_i64())
        .map_or_else(|_| epoch.as_i64().to_string(), |ts| ts.to_string())
}

fn format_sweep_plain(outcome: &SweepOutcome) -> String {
    let mut lines = vec![format!(
        "sweep {} (dry_run={}): planned={} applied={} failed={} pending={}",
        outcome.run_id,
        outcome.dry_run,
        outcome.planned,
        outcome.applied,
        outcome.failed,
        outcome.pending
    )];
    for (sweep_name, count) in &outcome.counts_by_sweep {
        lines.push(format!("  {sweep_name}: {count}"));
    }
    for planned in &outcome.planned_mutations {
        let adds = planned
            .add_labels
            .iter()
            .map(LabelName::as_str)
            .collect::<Vec<_>>()
            .join(",");
        let removes = planned
            .remove_labels
            .iter()
            .map(LabelName::as_str)
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!(
            "  [{}/{}] {} +[{}] -[{}] ({})",
            planned.account, planned.message_id, planned.sweep, adds, removes, planned.reason
        ));
    }
    for warning in &outcome.warnings {
        lines.push(format!("  WARN: {warning}"));
    }
    lines.join("\n")
}

fn format_audit_plain(report: &AuditReport) -> String {
    let mut lines = vec![format!(
        "audit: messages={} active_labels={} unmapped={}.{}% dead_rules={} proposals={}",
        report.total_messages_analyzed,
        report.active_user_label_count,
        report.unmapped_density_bps / 100,
        (report.unmapped_density_bps % 100) / 10,
        report.dead_rule_ids.len(),
        report.rule_proposals.len(),
    )];
    for warning in &report.warnings {
        lines.push(format!("  WARN: {warning}"));
    }
    if !report.dead_rule_ids.is_empty() {
        lines.push(format!("dead rules: {}", report.dead_rule_ids.join(", ")));
    }
    for proposal in &report.rule_proposals {
        lines.push(format!(
            "proposal [{}] {}={} (count={}, read={}%):\n{}",
            proposal.account,
            proposal.matcher_kind,
            proposal.matcher_value,
            proposal.match_count,
            proposal.read_percent,
            proposal.toml_snippet
        ));
    }
    lines.join("\n")
}

#[derive(Serialize)]
struct RuleTestJson<'a> {
    ok: bool,
    total_tests: usize,
    passed: usize,
    failed: usize,
    skipped_untestable_rules: &'a [String],
    accounts: Vec<AccountSummaryJson<'a>>,
    failures: Vec<RuleFailureJson<'a>>,
}

#[derive(Serialize)]
struct AccountSummaryJson<'a> {
    account: &'a str,
    compiled_filters: usize,
}

#[derive(Serialize)]
struct RuleFailureJson<'a> {
    test_name: &'a str,
    detail: &'a str,
}

#[derive(Serialize)]
struct ImpliedQueryJson<'a> {
    label: &'a str,
    implied_by: Vec<&'a str>,
    query: &'a str,
}

#[derive(Serialize)]
struct AccountDiffJson<'a> {
    account: &'a str,
    labels_rename: usize,
    labels_update: usize,
    labels_create: usize,
    labels_delete_candidates: usize,
    filters_create: usize,
    filters_delete: usize,
    filters_unchanged: usize,
    renames: Vec<LabelRenameJson<'a>>,
    updates: Vec<&'a str>,
    creates: Vec<&'a str>,
    deletes: Vec<&'a str>,
    filters_to_create: Vec<FilterSummaryJson<'a>>,
    filters_to_delete: Vec<FilterSummaryJson<'a>>,
    warnings: &'a [String],
}

#[derive(Serialize)]
struct LabelRenameJson<'a> {
    from: &'a str,
    to: &'a str,
}

#[derive(Serialize)]
struct FilterSummaryJson<'a> {
    query: String,
    add_labels: Vec<&'a str>,
    remove_labels: Vec<&'a str>,
    forward: Option<&'a str>,
    source_rule_ids: &'a [String],
}

fn filter_summary_json(filter: &crate::domain::CompiledFilter) -> FilterSummaryJson<'_> {
    FilterSummaryJson {
        query: filter.criteria.to_search_query(),
        add_labels: filter
            .action
            .add_labels
            .iter()
            .map(LabelName::as_str)
            .collect(),
        remove_labels: filter
            .action
            .remove_labels
            .iter()
            .map(LabelName::as_str)
            .collect(),
        forward: filter
            .action
            .forward
            .as_ref()
            .map(crate::domain::EmailAddress::as_str),
        source_rule_ids: &filter.source_rule_ids,
    }
}

fn format_filter_one_line(filter: &crate::domain::CompiledFilter) -> String {
    let adds = filter
        .action
        .add_labels
        .iter()
        .map(LabelName::as_str)
        .collect::<Vec<_>>()
        .join(",");
    let removes = filter
        .action
        .remove_labels
        .iter()
        .map(LabelName::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{} => +[{}] -[{}]",
        filter.criteria.to_search_query(),
        adds,
        removes
    )
}

#[derive(Serialize)]
struct RulesApplyJson {
    dry_run: bool,
    labels_renamed: usize,
    labels_updated: usize,
    labels_created: usize,
    labels_deleted: usize,
    filters_created: usize,
    filters_deleted: usize,
}

#[derive(Serialize)]
struct SimulateRowJson<'a> {
    account: &'a str,
    rule_ids: &'a [String],
    query: &'a str,
    matched_count: usize,
    truncated: bool,
    sample_subjects: &'a [String],
}

#[derive(Serialize)]
struct SyncJson<'a> {
    run_id: &'a str,
    accounts: Vec<AccountSyncJson<'a>>,
}

#[derive(Serialize)]
struct AccountSyncJson<'a> {
    account: &'a str,
    mode: &'a str,
    labels_synced: usize,
    messages_upserted: usize,
    feedback_events_recorded: usize,
    pending_auto_promoted: usize,
    latest_history_id: Option<u64>,
}

#[derive(Serialize)]
struct UndoJson<'a> {
    target_run_id: &'a str,
    undo_run_id: &'a str,
    reverted: usize,
    skipped: usize,
    failed_or_pending: usize,
    notes: &'a [String],
}

#[derive(Serialize)]
struct ReconcileJson {
    dry_run: bool,
    inspected: usize,
    promoted_applied: usize,
    marked_failed: usize,
    still_pending: usize,
}

#[derive(Serialize)]
struct StatusJson<'a> {
    profile_name: &'a str,
    database_exists: bool,
    pending_mutations: usize,
    accounts: Vec<AccountStatusJson<'a>>,
    recent_runs: Vec<RunSummaryJson<'a>>,
    heartbeat: Option<HeartbeatJson<'a>>,
}

#[derive(Serialize)]
struct AccountStatusJson<'a> {
    account: &'a str,
    email: &'a str,
    last_history_id: Option<u64>,
    last_sync_at: Option<String>,
    cached_messages: usize,
    cached_user_labels: usize,
}

#[derive(Serialize)]
struct RunSummaryJson<'a> {
    run_id: &'a str,
    command: &'a str,
    started_at: String,
    finished_at: Option<String>,
    applied_count: usize,
    pending_count: usize,
    failed_count: usize,
    reverted_count: usize,
}

#[derive(Serialize)]
struct HeartbeatJson<'a> {
    last_run_id: &'a str,
    command: &'a str,
    finished_at: String,
    ok: bool,
    applied_count: usize,
    pending_count: usize,
}

#[derive(Serialize)]
struct SweepJson<'a> {
    run_id: &'a str,
    dry_run: bool,
    planned: usize,
    applied: usize,
    failed: usize,
    pending: usize,
    created_labels: Vec<&'a str>,
    counts_by_sweep: &'a BTreeMap<String, usize>,
    planned_mutations: Vec<PlannedMutationJson<'a>>,
    warnings: &'a [String],
}

#[derive(Serialize)]
struct PlannedMutationJson<'a> {
    account: &'a str,
    message_id: &'a str,
    sweep: &'a str,
    add_labels: Vec<&'a str>,
    remove_labels: Vec<&'a str>,
    reason: &'a str,
}

#[derive(Serialize)]
struct AuditJson<'a> {
    total_messages_analyzed: usize,
    active_user_label_count: usize,
    unmapped_density_bps: u32,
    dead_rule_ids: &'a [String],
    warnings: &'a [String],
    rule_proposals: Vec<RuleProposalJson<'a>>,
    label_densities: Vec<LabelDensityJson<'a>>,
}

#[derive(Serialize)]
struct RuleProposalJson<'a> {
    account: &'a str,
    matcher_kind: &'a str,
    matcher_value: &'a str,
    match_count: usize,
    read_percent: u8,
    toml_snippet: &'a str,
}

#[derive(Serialize)]
struct LabelDensityJson<'a> {
    label: &'a str,
    message_count: usize,
    share_bps: u32,
    status: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;

    impl io::Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_line_treats_epipe_as_ok() {
        assert!(write_line_epipe_safe(BrokenPipeWriter, "hello").is_ok());
    }

    #[test]
    fn formats_diff_status_simulate_and_sweep_item_details() {
        let account = AccountId::parse("corp").unwrap();
        let diff = AccountRulesDiff {
            account: account.clone(),
            labels: crate::compile::LabelDiff {
                renames: vec![crate::compile::LabelRenameOp {
                    label_id: crate::domain::AccountLabelId::parse("L1").unwrap(),
                    from: LabelName::parse("topic/old").unwrap(),
                    to: crate::domain::LabelSpec {
                        name: LabelName::parse("topic/new").unwrap(),
                        scope_note: String::new(),
                        color: None,
                        label_list_visibility: None,
                        message_list_visibility: None,
                        implies: vec![],
                        renamed_from: None,
                        lazy: false,
                    },
                }],
                ..crate::compile::LabelDiff::default()
            },
            filters: crate::compile::FilterDiff::default(),
            live_filter_count: 0,
            live_forwarding_count: 0,
        };
        let status = StatusSnapshot {
            profile_name: "demo".to_owned(),
            database_exists: true,
            accounts: vec![],
            pending_mutations: 0,
            recent_runs: vec![crate::domain::RunSummary {
                run_id: "sweep-42".to_owned(),
                command: "sweep".to_owned(),
                started_at: EpochSecs::from_secs(1_700_000_000),
                finished_at: Some(EpochSecs::from_secs(1_700_000_005)),
                applied_count: 3,
                pending_count: 0,
                failed_count: 0,
                reverted_count: 0,
            }],
            heartbeat: None,
        };
        let simulate = vec![RulesSimulateRow {
            account: account.clone(),
            rule_ids: vec!["r1".to_owned()],
            query: "from:a@example.com".to_owned(),
            matched_count: 1,
            truncated: false,
            sample_subjects: vec!["Sample Alert".to_owned()],
        }];
        let sweep = SweepOutcome {
            run_id: "dry-run".to_owned(),
            dry_run: true,
            planned: 1,
            planned_mutations: vec![crate::domain::PlannedMutationSummary {
                account,
                message_id: crate::domain::MessageId::parse("m1").unwrap(),
                sweep: "docs_comments".to_owned(),
                add_labels: vec![LabelName::parse("@/done").unwrap()],
                remove_labels: vec![LabelName::parse("INBOX").unwrap()],
                reason: "resolved".to_owned(),
            }],
            ..SweepOutcome::default()
        };

        let diff_plain = format_rules_diff(&[diff], OutputFormat::Plain).unwrap();
        let status_plain = format_status_snapshot(&status, OutputFormat::Plain).unwrap();
        let simulate_plain = format_rules_simulate(&simulate, OutputFormat::Plain).unwrap();
        let sweep_plain = format_sweep_outcome(&sweep, OutputFormat::Plain).unwrap();

        assert!(diff_plain.contains("topic/old -> topic/new"));
        assert!(status_plain.contains("sweep-42"));
        assert!(simulate_plain.contains("Sample Alert"));
        assert!(sweep_plain.contains("docs_comments"));
    }
}
