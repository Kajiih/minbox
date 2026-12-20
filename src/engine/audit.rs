//! Read-only weekly audit orchestration loading cached SQLite metadata without mutating disk.

use crate::audit::build_audit_report;
use crate::domain::{AuditReport, ProfileConfig};
use crate::locate::HostPaths;
use crate::store::ReadOnlyStore;

/// Runs `minbox audit` strictly read-only against `<state_dir>/state.db` (cold-start safe).
///
/// # Errors
///
/// Returns a descriptive error on policy, SQLite, or rule-simplification failures.
pub fn run_audit_report(profile: &ProfileConfig, host: &HostPaths) -> Result<AuditReport, String> {
    let _ = profile
        .authorize_ai(profile.transport_ai_eligibility())
        .map_err(|error| error.to_string())?;
    let state_dir = host.resolve_state_dir(&profile.profile_name, profile.state_dir.as_deref());
    let reader = ReadOnlyStore::open_or_empty(&state_dir, &profile.profile_name)
        .map_err(|error| error.to_string())?;
    let messages = reader
        .load_all_messages()
        .map_err(|error| error.to_string())?;
    let feedback = reader
        .load_feedback_events()
        .map_err(|error| error.to_string())?;
    let reverted = reader
        .load_reverted_keys()
        .map_err(|error| error.to_string())?;

    build_audit_report(profile, &messages, &feedback, &reverted).map_err(|error| error.to_string())
}
