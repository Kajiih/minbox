//! TaxoAdapt taxonomy health audit (label density, unmapped density, 5% floor, and 24-label cap).

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{LabelDensityRow, LabelDensityStatus, LabelName, MessageMeta, ProfileConfig};

const MAX_ACTIVE_LABELS_BUDGET: usize = 24;
const LOW_DENSITY_FLOOR_BPS: u32 = 500;
const HIGH_UNMAPPED_DENSITY_BPS: u32 = 2_000;
const BPS_SCALE: usize = 10_000;
const MAX_BPS: u32 = 10_000;

/// Output of [`audit_taxonomy`] feeding [`crate::domain::AuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaxonomyAudit {
    /// Distinct active non-system user labels observed across cached messages.
    pub active_user_label_count: usize,
    /// Basis-point share (`0..=10_000`) of non-sent active messages carrying zero user labels.
    pub unmapped_density_bps: u32,
    /// Per-label density diagnostics sorted by volume descending.
    pub label_densities: Vec<LabelDensityRow>,
    /// High-level TaxoAdapt health warnings.
    pub warnings: Vec<String>,
}

/// Evaluates TaxoAdapt density, unmapped-message share, `< 5%` sparsity, and active label budget.
#[must_use]
pub fn audit_taxonomy(profile: &ProfileConfig, messages: &[MessageMeta]) -> TaxonomyAudit {
    let mut counts: BTreeMap<LabelName, usize> = BTreeMap::new();
    for spec in profile.vocab.iter() {
        if !spec.lazy {
            counts.insert(spec.name.clone(), 0);
        }
    }

    let mut active_user_labels = BTreeSet::new();
    let mut active_message_total = 0usize;
    let mut unmapped_total = 0usize;

    for message in messages {
        if message.is_sent() || message.is_trash_or_spam() {
            continue;
        }
        active_message_total += 1;
        let mut has_user_label = false;
        for label in &message.label_names {
            if label.is_system() {
                continue;
            }
            has_user_label = true;
            active_user_labels.insert(label.clone());
            *counts.entry(label.clone()).or_insert(0) += 1;
        }
        if !has_user_label {
            unmapped_total += 1;
        }
    }

    let unmapped_density_bps = compute_bps(unmapped_total, active_message_total);
    let mut label_densities: Vec<LabelDensityRow> = counts
        .into_iter()
        .map(|(label, message_count)| {
            let share_bps = compute_bps(message_count, active_message_total);
            let status = if message_count == 0 {
                LabelDensityStatus::Empty
            } else if share_bps < LOW_DENSITY_FLOOR_BPS {
                LabelDensityStatus::Below5Pct
            } else {
                LabelDensityStatus::Healthy
            };
            LabelDensityRow {
                label,
                message_count,
                share_bps,
                status,
            }
        })
        .collect();
    label_densities.sort_by(|left, right| {
        right
            .message_count
            .cmp(&left.message_count)
            .then_with(|| left.label.cmp(&right.label))
    });

    let mut warnings = Vec::new();
    let active_user_label_count = active_user_labels.len();
    if active_user_label_count > MAX_ACTIVE_LABELS_BUDGET {
        warnings.push(format!(
            "active user labels ({active_user_label_count}) exceed {MAX_ACTIVE_LABELS_BUDGET}-label complexity budget"
        ));
    }
    if active_message_total > 0 && unmapped_density_bps > HIGH_UNMAPPED_DENSITY_BPS {
        warnings.push(format!(
            "unmapped message density ({}.{:02}%) exceeds 20.00% threshold",
            unmapped_density_bps / 100,
            unmapped_density_bps % 100
        ));
    }

    TaxonomyAudit {
        active_user_label_count,
        unmapped_density_bps,
        label_densities,
        warnings,
    }
}

fn compute_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = numerator.saturating_mul(BPS_SCALE) / denominator;
    u32::try_from(scaled.min(BPS_SCALE)).unwrap_or(MAX_BPS)
}

#[cfg(test)]
mod tests {
    use crate::domain::{
        AccountConfig, AccountId, AiPolicy, EmailAddress, EpochSecs, FacetVocab, MessageId,
        SweepSettings, ThreadId, TransportKind,
    };

    use super::*;

    #[test]
    fn flags_high_unmapped_density_and_classifies_label_shares() {
        let profile = ProfileConfig {
            profile_name: "demo".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("main").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::builtin_default(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        };
        let make_row = |id: &str, labels: &[&str]| MessageMeta {
            account: AccountId::parse("main").unwrap(),
            id: MessageId::parse(id).unwrap(),
            thread_id: ThreadId::parse("thr-1").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(1_700_000_000),
            from: None,
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: false,
            calendar_token: None,
            subject: "Subject".to_owned(),
            snippet: String::new(),
            label_names: labels
                .iter()
                .map(|raw| LabelName::parse(raw).unwrap())
                .collect(),
        };
        let messages = vec![
            make_row("m1", &["INBOX", "@/fyi"]),
            make_row("m2", &["INBOX"]),
            make_row("m3", &["INBOX"]),
            make_row("m4", &["INBOX"]),
        ];

        let audit = audit_taxonomy(&profile, &messages);
        assert_eq!(audit.active_user_label_count, 1);
        assert_eq!(audit.unmapped_density_bps, 7_500);
        assert_eq!(audit.warnings.len(), 1);
        assert!(audit.warnings[0].contains("75.00%"));
    }

    #[test]
    fn classifies_below_5pct_healthy_and_warns_above_24_active_labels() {
        let mut specs: Vec<crate::domain::LabelSpec> = (0..25)
            .map(|index| crate::domain::LabelSpec {
                name: LabelName::parse(&format!("topic/t{index}")).unwrap(),
                scope_note: "Topic".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: None,
                lazy: false,
            })
            .collect();
        specs.push(crate::domain::LabelSpec {
            name: LabelName::parse("@/fyi").unwrap(),
            scope_note: "FYI".to_owned(),
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
            implies: vec![],
            renamed_from: None,
            lazy: false,
        });
        let profile = ProfileConfig {
            profile_name: "demo".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("main").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab: FacetVocab::from_specs(specs).unwrap(),
            rules: vec![],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        };
        let messages: Vec<MessageMeta> = (0..25)
            .map(|index| MessageMeta {
                account: AccountId::parse("main").unwrap(),
                id: MessageId::parse(&format!("m{index}")).unwrap(),
                thread_id: ThreadId::parse("thr").unwrap(),
                history_id: None,
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: None,
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: None,
                subject: "Subj".to_owned(),
                snippet: String::new(),
                label_names: BTreeSet::from([
                    LabelName::parse(&format!("topic/t{index}")).unwrap(),
                    LabelName::parse("@/fyi").unwrap(),
                ]),
            })
            .collect();

        let audit = audit_taxonomy(&profile, &messages);
        let sparse = audit
            .label_densities
            .iter()
            .find(|row| row.label.as_str() == "topic/t0")
            .unwrap();
        let dense = audit
            .label_densities
            .iter()
            .find(|row| row.label.as_str() == "@/fyi")
            .unwrap();

        assert_eq!(sparse.status, LabelDensityStatus::Below5Pct);
        assert_eq!(dense.status, LabelDensityStatus::Healthy);
        assert_eq!(audit.active_user_label_count, 26);
        assert!(
            audit
                .warnings
                .iter()
                .any(|warning| warning.contains("exceed 24-label complexity budget"))
        );
    }
}
