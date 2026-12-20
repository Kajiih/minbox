//! Post-read ephemeral inbox archival (`archive_read`) respecting user-curated statuses and `@/todo`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::domain::{
    ActionKind, EpochSecs, FeedbackEvent, FeedbackEventType, LABEL_STATUS_DONE, LabelName,
    MessageMeta, RevertKey, ScopedMessageId, StatusPolicy, ValidatedMutation,
    plan_status_transition,
};

/// Canonical ledger sweep identifier for post-read ephemeral archival.
pub const SWEEP_ARCHIVE_READ: &str = "archive_read";

const LIFECYCLE_POLICY: StatusPolicy = StatusPolicy {
    protect_curated: true,
    protect_todo: true,
};

/// Plans `@/done -INBOX` archival for read, non-starred, non-sent inbox messages whose post-read
/// age exceeds `archive_read_age` and whose `@/` status permits archival.
#[must_use]
pub fn plan_archive_read(
    messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
    now: EpochSecs,
    archive_read_age: Duration,
    reverted: &BTreeSet<RevertKey>,
) -> Vec<ValidatedMutation> {
    let Ok(done_label) = LabelName::parse(LABEL_STATUS_DONE) else {
        return Vec::new();
    };
    let mut read_observed: BTreeMap<ScopedMessageId, EpochSecs> = BTreeMap::new();
    for event in feedback {
        if event.event_type == FeedbackEventType::Read {
            let key = ScopedMessageId {
                account: event.account.clone(),
                id: event.message_id.clone(),
            };
            read_observed
                .entry(key)
                .and_modify(|ts| {
                    if event.observed_at.as_i64() > ts.as_i64() {
                        *ts = event.observed_at;
                    }
                })
                .or_insert(event.observed_at);
        }
    }
    let mut mutations = Vec::new();
    for message in messages {
        if !message.in_inbox()
            || message.is_unread()
            || message.is_starred()
            || message.is_sent()
            || message.is_trash_or_spam()
            || message.is_quarantined()
            || message.internal_date.as_i64() <= 0
            || !LIFECYCLE_POLICY.allows_transition(&message.label_names)
        {
            continue;
        }
        let baseline = match read_observed.get(&message.scoped_id()) {
            Some(&read_at) if read_at.as_i64() > message.internal_date.as_i64() => read_at,
            _ => message.internal_date,
        };
        if baseline.elapsed_until(now) < archive_read_age {
            continue;
        }
        let revert_key = RevertKey {
            account: message.account.clone(),
            message_id: message.id.clone(),
            sweep: SWEEP_ARCHIVE_READ.to_owned(),
            action_kind: ActionKind::Archive,
        };
        if reverted.contains(&revert_key) {
            continue;
        }
        let reason = format!(
            "read inbox message older than {}h",
            archive_read_age.as_secs() / 3_600
        );
        if let Some(mutation) = plan_status_transition(
            message,
            &done_label,
            false,
            true,
            SWEEP_ARCHIVE_READ,
            ActionKind::Archive,
            reason,
        ) {
            mutations.push(mutation);
        }
    }
    mutations
}

#[cfg(test)]
mod tests {
    use crate::domain::{AccountId, MessageId, ThreadId};

    use super::*;

    fn make_meta(id: &str, age: Duration, labels: &[&str]) -> MessageMeta {
        let offset = i64::try_from(age.as_secs()).unwrap_or(0);
        MessageMeta {
            account: AccountId::parse("main").unwrap(),
            id: MessageId::parse(id).unwrap(),
            thread_id: ThreadId::parse("thr-1").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(1_700_000_000 - offset),
            from: None,
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: false,
            calendar_token: None,
            subject: "FYI".to_owned(),
            snippet: String::new(),
            label_names: labels
                .iter()
                .map(|raw| LabelName::parse(raw).unwrap())
                .collect(),
        }
    }

    #[test]
    fn archives_old_read_mail_while_protecting_unread_todo_and_curated() {
        let now = EpochSecs::from_secs(1_700_000_000);
        let threshold = Duration::from_hours(48);
        let sample_age = Duration::from_hours(72);
        let eligible = make_meta("m1", sample_age, &["INBOX"]);
        let unread = make_meta("m2", sample_age, &["INBOX", "UNREAD"]);
        let todo = make_meta("m3", sample_age, &["INBOX", "@/todo"]);
        let waiting = make_meta("m4", sample_age, &["INBOX", "@/waiting"]);

        let planned = plan_archive_read(
            &[eligible, unread, todo, waiting],
            &[],
            now,
            threshold,
            &BTreeSet::new(),
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].target().id.as_str(), "m1");
        assert!(
            planned[0]
                .add_labels()
                .contains(&LabelName::parse("@/done").unwrap())
        );
    }
}
