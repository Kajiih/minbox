//! Deterministic resolved document-comment archival (`docs_resolved`) scoped strictly to comment senders.

use std::collections::BTreeSet;

use crate::domain::{
    ActionKind, EmailAddress, LABEL_STATUS_DONE, LabelName, MessageFull, MessageMeta, RevertKey,
    StatusPolicy, ValidatedMutation, contains_handle_mention, plan_status_transition,
};

/// Canonical ledger sweep identifier for resolved document comments.
pub const SWEEP_DOCS_RESOLVED: &str = "docs_resolved";

const DOCS_POLICY: StatusPolicy = StatusPolicy {
    protect_curated: true,
    protect_todo: true,
};

const DRIVE_SHARE_PREFIX: &str = "drive-shares-";

const OPEN_SIGNALS: [&str; 11] = [
    "reopened",
    "re-opened",
    "assigned to you",
    "mentioned you",
    "added a comment",
    "replied to a comment",
    "new comment",
    "commented on",
    "replied",
    "suggested",
    "new suggestion",
];

const RESOLVED_SIGNALS: [&str; 5] = [
    "marked as resolved",
    "resolved this comment",
    "comment resolved",
    "marked the suggestion as accepted",
    "marked the suggestion as rejected",
];

/// Returns `true` when `meta` originates from one of the configured `doc_comment_senders`
/// (and never from `drive-shares-*` document-share notifications).
#[must_use]
pub fn is_doc_comment_message(meta: &MessageMeta, doc_comment_senders: &[EmailAddress]) -> bool {
    let Some(sender) = &meta.from else {
        return false;
    };
    if sender.as_str().starts_with(DRIVE_SHARE_PREFIX) {
        return false;
    }
    doc_comment_senders.contains(sender)
}

/// Plans `@/done -INBOX` closures for purely resolved document-comment notifications,
/// stripping echoed document titles and guarding against open signals or `@mentions`.
#[must_use]
pub fn plan_docs_resolved(
    messages: &[MessageFull],
    doc_comment_senders: &[EmailAddress],
    my_handles: &[String],
    reverted: &BTreeSet<RevertKey>,
) -> Vec<ValidatedMutation> {
    if doc_comment_senders.is_empty() {
        return Vec::new();
    }
    let Ok(done_label) = LabelName::parse(LABEL_STATUS_DONE) else {
        return Vec::new();
    };

    let mut mutations = Vec::new();
    for full in messages {
        if !full.meta.in_inbox()
            || full.meta.is_sent()
            || full.meta.is_starred()
            || full.meta.is_trash_or_spam()
            || full.meta.is_quarantined()
            || !is_doc_comment_message(&full.meta, doc_comment_senders)
            || !DOCS_POLICY.allows_transition(&full.meta.label_names)
        {
            continue;
        }
        let revert_key = RevertKey {
            account: full.meta.account.clone(),
            message_id: full.meta.id.clone(),
            sweep: SWEEP_DOCS_RESOLVED.to_owned(),
            action_kind: ActionKind::Close,
        };
        if reverted.contains(&revert_key) {
            continue;
        }

        let cleaned = strip_echoed_title(&full.body.plain_text, &full.meta.subject);
        let lower = cleaned.to_ascii_lowercase();
        let has_open_signal = OPEN_SIGNALS.iter().any(|phrase| lower.contains(phrase))
            || contains_handle_mention(&cleaned, my_handles);
        let has_resolved_signal = RESOLVED_SIGNALS.iter().any(|phrase| lower.contains(phrase));

        if has_resolved_signal
            && !has_open_signal
            && let Some(mutation) = plan_status_transition(
                &full.meta,
                &done_label,
                false,
                true,
                SWEEP_DOCS_RESOLVED,
                ActionKind::Close,
                "resolved document comment notification".to_owned(),
            )
        {
            mutations.push(mutation);
        }
    }
    mutations
}

/// Strips echoed document title lines matching `subject` (e.g., `"Doc Title - comment"`) using
/// explicit Rust line boundaries rather than PCRE lookarounds.
fn strip_echoed_title(body: &str, subject: &str) -> String {
    let title = subject
        .rsplit_once(" - ")
        .map_or(subject, |(head, _)| head)
        .trim()
        .to_ascii_lowercase();
    let mut kept = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if !title.is_empty() && trimmed.to_ascii_lowercase() == title {
            continue;
        }
        kept.push(line);
    }
    kept.join("\n")
}

#[cfg(test)]
mod tests {
    use crate::domain::{AccountId, EpochSecs, MessageBody, MessageId, ThreadId};

    use super::*;

    fn make_doc_message(id: &str, sender: &str, subject: &str, body: &str) -> MessageFull {
        MessageFull {
            meta: MessageMeta {
                account: AccountId::parse("corp").unwrap(),
                id: MessageId::parse(id).unwrap(),
                thread_id: ThreadId::parse("thr-1").unwrap(),
                history_id: None,
                internal_date: EpochSecs::from_secs(1_700_000_000),
                from: Some(EmailAddress::parse(sender).unwrap()),
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: None,
                subject: subject.to_owned(),
                snippet: String::new(),
                label_names: BTreeSet::from([
                    LabelName::parse("INBOX").unwrap(),
                    LabelName::parse("kind/doc").unwrap(),
                ]),
            },
            body: MessageBody {
                plain_text: body.to_owned(),
                ics: None,
                ics_attachment_ids: vec![],
                ics_parse_failed_closed: false,
            },
        }
    }

    #[test]
    fn closes_resolved_comment_and_protects_drive_shares_and_mentions() {
        let senders = vec![EmailAddress::parse("comments-noreply@docs.google.com").unwrap()];
        let handles = vec!["alice".to_owned()];

        let resolved = make_doc_message(
            "m1",
            "comments-noreply@docs.google.com",
            "Design Doc - comment",
            "Design Doc\nBob marked as resolved.",
        );
        let mentioned = make_doc_message(
            "m2",
            "comments-noreply@docs.google.com",
            "Design Doc - comment",
            "Bob marked as resolved, cc @alice please verify",
        );
        let share = make_doc_message(
            "m3",
            "drive-shares-dm-noreply@google.com",
            "Shared: Design Doc",
            "marked as resolved",
        );

        let planned = plan_docs_resolved(
            &[resolved, mentioned, share],
            &senders,
            &handles,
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
