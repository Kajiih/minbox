//! Type-restricted thread-continuity propagation (`circle/` and `topic/` facets only).

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, ActionKind, LabelName, MessageMeta, RevertKey, ThreadId, ValidatedMutation,
};

/// Canonical ledger sweep identifier for `circle/` and `topic/` thread continuity.
pub const SWEEP_THREAD_CONTINUITY: &str = "thread_continuity";

/// Propagates only `circle/` and `topic/` facets (`LabelName::non_status_facet`) across
/// messages sharing `(AccountId, ThreadId)`, skipping `TRASH`, `SPAM`, and `@/quarantine` donors.
#[must_use]
pub fn plan_thread_continuity(
    messages: &[MessageMeta],
    reverted: &BTreeSet<RevertKey>,
) -> Vec<ValidatedMutation> {
    let mut by_thread: BTreeMap<(&AccountId, &ThreadId), Vec<&MessageMeta>> = BTreeMap::new();
    for message in messages {
        by_thread
            .entry((&message.account, &message.thread_id))
            .or_default()
            .push(message);
    }

    let mut mutations = Vec::new();
    for thread_messages in by_thread.into_values() {
        if thread_messages.len() < 2 {
            continue;
        }
        let mut donor_facets = BTreeSet::new();
        for message in &thread_messages {
            if message.is_trash_or_spam() || message.is_quarantined() {
                continue;
            }
            for label in &message.label_names {
                if label.non_status_facet().is_some() {
                    donor_facets.insert(label.clone());
                }
            }
        }
        if donor_facets.is_empty() {
            continue;
        }

        for target in thread_messages {
            if target.is_trash_or_spam() || target.is_quarantined() {
                continue;
            }
            let missing: BTreeSet<LabelName> = donor_facets
                .difference(&target.label_names)
                .cloned()
                .collect();
            if missing.is_empty() {
                continue;
            }
            let revert_key = RevertKey {
                account: target.account.clone(),
                message_id: target.id.clone(),
                sweep: SWEEP_THREAD_CONTINUITY.to_owned(),
                action_kind: ActionKind::Tag,
            };
            if reverted.contains(&revert_key) {
                continue;
            }
            if let Ok(mutation) = ValidatedMutation::new(
                target.scoped_id(),
                missing,
                BTreeSet::new(),
                SWEEP_THREAD_CONTINUITY.to_owned(),
                ActionKind::Tag,
                format!("thread {} circle/topic continuity", target.thread_id),
            ) {
                mutations.push(mutation);
            }
        }
    }
    mutations
}

#[cfg(test)]
mod tests {
    use crate::domain::{EpochSecs, MessageId};

    use super::*;

    fn thread_message(id: &str, labels: &[&str]) -> MessageMeta {
        MessageMeta {
            account: AccountId::parse("corp").unwrap(),
            id: MessageId::parse(id).unwrap(),
            thread_id: ThreadId::parse("thr-42").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(1_700_000_000),
            from: None,
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: false,
            calendar_token: None,
            subject: "Design thread".to_owned(),
            snippet: String::new(),
            label_names: labels
                .iter()
                .map(|raw| LabelName::parse(raw).unwrap())
                .collect(),
        }
    }

    #[test]
    fn propagates_circle_and_topic_only_and_ignores_quarantined_or_trashed_donors() {
        let donor = thread_message(
            "m1",
            &["topic/evals", "circle/team", "@/todo", "kind/alert"],
        );
        let quarantined = thread_message("m2", &["topic/spam-noise", "@/quarantine"]);
        let target = thread_message("m3", &["INBOX"]);

        let planned = plan_thread_continuity(&[donor, quarantined, target], &BTreeSet::new());
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].target().id.as_str(), "m3");
        assert_eq!(
            planned[0].add_labels(),
            &BTreeSet::from([
                LabelName::parse("circle/team").unwrap(),
                LabelName::parse("topic/evals").unwrap(),
            ])
        );
    }
}
