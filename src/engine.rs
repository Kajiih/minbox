//! Imperative orchestrator bridging `Store`, `Adapter`, `Codec`, `Locate`, `Compile`, `Sweep`, and `Audit`.

omnicoach_arch::architecture_component!(Engine);

mod audit;
mod curate;
mod rules_apply;
mod sync;
mod tx;

use crate::adapter::build_transport;
use crate::codec::decode_heartbeat;
use crate::compile::AccountRulesDiff;
use crate::domain::{
    AiPolicy, AuditReport, CancelToken, ProfileConfig, ReconcileOutcome, RulesApplySummary,
    RulesSimulateRow, StatusSnapshot, SweepOutcome, SyncOutcome, UndoOutcome,
};
use crate::locate::HostPaths;
use crate::store::{LockedTxnStore, ReadOnlyStore};

pub use self::rules_apply::RulesApplyOptions;
pub use self::tx::UndoFilter;

/// Runs `minbox sweep` (or cold-start-safe read-only `sweep --dry-run`).
///
/// # Errors
///
/// Returns a descriptive error on policy, lock, store, transport, or cancellation failures.
pub fn run_sweep(
    profile: &ProfileConfig,
    host: &HostPaths,
    dry_run: bool,
    cancel: &CancelToken,
) -> Result<SweepOutcome, String> {
    ensure_v01_ai_policy(profile)?;
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    let transport = build_transport(&profile.transport, &profile.accounts);
    if dry_run {
        let reader = ReadOnlyStore::open_or_empty(&state_dir, &profile.profile_name)
            .map_err(|error| error.to_string())?;
        curate::sweep_dry_run(profile, &reader, transport.as_ref(), cancel)
    } else {
        let mut store = LockedTxnStore::open(&state_dir, &profile.profile_name)
            .map_err(|error| error.to_string())?;
        curate::sweep_live(profile, &mut store, transport.as_ref(), cancel)
    }
}

/// Runs `minbox audit` strictly read-only against cached SQLite state (cold-start safe).
///
/// # Errors
///
/// Returns a descriptive error on policy, store, or rule-simplification failures.
pub fn run_audit(profile: &ProfileConfig, host: &HostPaths) -> Result<AuditReport, String> {
    ensure_v01_ai_policy(profile)?;
    audit::run_audit_report(profile, host)
}

/// Opens a cold-start-safe read-only store and decodes the profile's operational [`StatusSnapshot`].
///
/// # Errors
///
/// Returns a descriptive error if SQLite open, profile verification, or heartbeat decoding fails.
pub fn run_status(
    profile: &ProfileConfig,
    host: &HostPaths,
    run_limit: usize,
) -> Result<StatusSnapshot, String> {
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    let reader = ReadOnlyStore::open_or_empty(&state_dir, &profile.profile_name)
        .map_err(|error| error.to_string())?;
    let snapshot = reader
        .status_snapshot(run_limit)
        .map_err(|error| error.to_string())?;
    let heartbeat = snapshot
        .heartbeat_bytes
        .as_deref()
        .map(|bytes| {
            decode_heartbeat(bytes).map_err(|error| format!("corrupt heartbeat.json: {error}"))
        })
        .transpose()?;
    Ok(StatusSnapshot {
        profile_name: profile.profile_name.clone(),
        database_exists: snapshot.database_exists,
        accounts: snapshot.accounts,
        pending_mutations: snapshot.pending_mutations,
        recent_runs: snapshot.recent_runs,
        heartbeat,
    })
}

/// Runs `minbox sync` against the profile's configured transport and locked SQLite store.
///
/// # Errors
///
/// Returns a descriptive error on policy, lock, store, transport, or cancellation failures.
pub fn run_sync(
    profile: &ProfileConfig,
    host: &HostPaths,
    backfill_window: Option<&str>,
    cancel: &CancelToken,
) -> Result<SyncOutcome, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    let mut store = LockedTxnStore::open(&state_dir, &profile.profile_name)
        .map_err(|error| error.to_string())?;
    sync::sync_profile(
        profile,
        &mut store,
        transport.as_ref(),
        backfill_window,
        cancel,
    )
}

/// Runs `minbox undo` (read-only when `filter.dry_run`, locked write-ahead otherwise).
///
/// # Errors
///
/// Returns a descriptive error on policy, lock, store, transport, or cancellation failures.
pub fn run_undo(
    profile: &ProfileConfig,
    host: &HostPaths,
    target_run_id: &str,
    filter: &UndoFilter,
    cancel: &CancelToken,
) -> Result<UndoOutcome, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    if filter.dry_run {
        let reader = ReadOnlyStore::open_or_empty(&state_dir, &profile.profile_name)
            .map_err(|error| error.to_string())?;
        return tx::undo_run_dry_run(&reader, transport.as_ref(), target_run_id, filter, cancel);
    }
    let mut store = LockedTxnStore::open(&state_dir, &profile.profile_name)
        .map_err(|error| error.to_string())?;
    tx::undo_run(
        profile,
        &mut store,
        transport.as_ref(),
        target_run_id,
        filter,
        cancel,
    )
}

/// Runs `minbox reconcile` (read-only when `dry_run`, locked write-ahead otherwise).
///
/// # Errors
///
/// Returns a descriptive error on policy, lock, store, transport, or cancellation failures.
pub fn run_reconcile(
    profile: &ProfileConfig,
    host: &HostPaths,
    dry_run: bool,
    cancel: &CancelToken,
) -> Result<ReconcileOutcome, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    if dry_run {
        let reader = ReadOnlyStore::open_or_empty(&state_dir, &profile.profile_name)
            .map_err(|error| error.to_string())?;
        return tx::reconcile_pending_dry_run(&reader, transport.as_ref(), cancel);
    }
    let mut store = LockedTxnStore::open(&state_dir, &profile.profile_name)
        .map_err(|error| error.to_string())?;
    tx::reconcile_pending(profile, &mut store, transport.as_ref(), false, cancel)
}

/// Runs `minbox rules diff` read-only against the profile's live Gmail transport.
///
/// # Errors
///
/// Returns a descriptive error on policy, rule compilation, or transport failures.
pub fn run_rules_diff(
    profile: &ProfileConfig,
    cancel: &CancelToken,
) -> Result<Vec<AccountRulesDiff>, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    rules_apply::diff_profile_rules(profile, transport.as_ref(), cancel)
}

/// Runs `minbox rules apply` against the profile's live Gmail transport.
///
/// # Errors
///
/// Returns a descriptive error on policy, rule compilation, budget overflow, or transport failures.
pub fn run_rules_apply(
    profile: &ProfileConfig,
    options: RulesApplyOptions,
    cancel: &CancelToken,
) -> Result<RulesApplySummary, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    rules_apply::apply_profile_rules(profile, transport.as_ref(), options, cancel)
}

/// Runs `minbox rules simulate` read-only against live Gmail search.
///
/// # Errors
///
/// Returns a descriptive error on policy, rule compilation, or transport failures.
pub fn run_rules_simulate(
    profile: &ProfileConfig,
    rule_filter: Option<&str>,
    cancel: &CancelToken,
) -> Result<Vec<RulesSimulateRow>, String> {
    ensure_v01_ai_policy(profile)?;
    let transport = build_transport(&profile.transport, &profile.accounts);
    let _ = profile
        .authorize_ai(transport.ai_eligibility())
        .map_err(|error| error.to_string())?;
    rules_apply::simulate_profile_rules(profile, transport.as_ref(), rule_filter, cancel)
}

fn ensure_v01_ai_policy(profile: &ProfileConfig) -> Result<(), String> {
    if profile.ai_policy != AiPolicy::Off {
        return Err(format!(
            "ai_policy = `{}` is not yet implemented in v0.1; set `ai_policy = \"off\"`",
            profile.ai_policy.as_str()
        ));
    }
    Ok(())
}
