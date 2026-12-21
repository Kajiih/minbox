//! Pure Layer 2B read-only weekly audit, contact graph, rule proposer, dead-rule detector, and TaxoAdapt analyzer.

omnicoach_arch::architecture_component!(Audit);

mod contact;
mod dead;
mod propose;
mod taxonomy;

use std::collections::BTreeSet;

use crate::domain::{
    AuditReport, DomainError, FeedbackEvent, MessageMeta, ProfileConfig, RevertKey,
};

/// Builds a complete read-only weekly [`AuditReport`] from cached mailbox metadata, feedback
/// events, and ledger revert history.
///
/// # Errors
///
/// Returns [`DomainError`] if Layer 1 rule simplification fails during dead-rule detection.
pub fn build_audit_report(
    profile: &ProfileConfig,
    messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
    reverted: &BTreeSet<RevertKey>,
) -> Result<AuditReport, DomainError> {
    let contacts = contact::build_contact_graph(profile, messages);
    let rule_proposals = propose::propose_rules(profile, messages, feedback, reverted, &contacts);
    let dead_rule_ids = dead::detect_dead_rules(profile, messages)?;
    let taxonomy_audit = taxonomy::audit_taxonomy(profile, messages);

    Ok(AuditReport {
        total_messages_analyzed: messages.len(),
        active_user_label_count: taxonomy_audit.active_user_label_count,
        unmapped_density_bps: taxonomy_audit.unmapped_density_bps,
        rule_proposals,
        dead_rule_ids,
        label_densities: taxonomy_audit.label_densities,
        warnings: taxonomy_audit.warnings,
    })
}
