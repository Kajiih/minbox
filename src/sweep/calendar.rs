//! Deterministic Calendar revision deduplication (`(AccountId, UID, RECURRENCE-ID)`).

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, ActionKind, CalendarNotificationToken, IcsMethod, LABEL_STATUS_DONE, LabelName,
    MessageFull, MessageMeta, RevertKey, StatusPolicy, ValidatedMutation, plan_status_transition,
};

/// Canonical ledger sweep identifier for Calendar deduplication.
pub const SWEEP_CALENDAR_DEDUP: &str = "calendar_dedup";

const CALENDAR_POLICY: StatusPolicy = StatusPolicy {
    protect_curated: true,
    protect_todo: true,
};

const REPLY_OR_FORWARD_PREFIXES: [&str; 6] = ["re", "fw", "fwd", "tr", "odp", "pd"];

/// Returns `true` when `meta` requires a `format=full` fetch (`60` quota units) to extract
/// `(UID, RECURRENCE-ID, SEQUENCE)` from `invite.ics`.
///
/// Bare RSVP notifications are skipped via `X-Google-Calendar-Notification` (zero full fetches).
#[must_use]
pub fn needs_full_calendar(meta: &MessageMeta) -> bool {
    if !meta.in_inbox()
        || meta.is_sent()
        || meta.is_trash_or_spam()
        || meta.is_quarantined()
        || has_reply_or_forward_prefix(&meta.subject)
    {
        return false;
    }
    meta.calendar_token
        .is_none_or(|token| !is_rsvp_token(token))
}

/// Plans `@/done -INBOX` closures for superseded Calendar event revisions sharing
/// `(AccountId, UID, RECURRENCE-ID)`.
#[must_use]
pub fn plan_calendar_dedup(
    messages: &[MessageFull],
    reverted: &BTreeSet<RevertKey>,
) -> Vec<ValidatedMutation> {
    let Ok(done_label) = LabelName::parse(LABEL_STATUS_DONE) else {
        return Vec::new();
    };
    let mut groups: BTreeMap<EventGroupKey, Vec<&MessageFull>> = BTreeMap::new();
    for full in messages {
        if full.body.ics_parse_failed_closed
            || full.meta.is_sent()
            || full.meta.is_trash_or_spam()
            || full.meta.is_quarantined()
            || full.meta.calendar_token.is_some_and(is_rsvp_token)
            || has_reply_or_forward_prefix(&full.meta.subject)
        {
            continue;
        }
        let Some(ics) = &full.body.ics else {
            continue;
        };
        if !matches!(ics.method, IcsMethod::Request | IcsMethod::Cancel) {
            continue;
        }
        groups
            .entry(EventGroupKey {
                account: full.meta.account.clone(),
                uid: ics.uid.clone(),
                recurrence_id: ics.recurrence_id.clone(),
            })
            .or_default()
            .push(full);
    }

    let mut mutations = Vec::new();
    for mut entries in groups.into_values() {
        if entries.len() < 2 {
            continue;
        }
        entries.sort_by(|left, right| revision_rank(right).cmp(&revision_rank(left)));
        let winner = entries[0];
        let winner_seq = winner.body.ics.as_ref().map_or(0, |ics| ics.sequence);

        for loser in entries.into_iter().skip(1) {
            if !loser.meta.in_inbox()
                || loser.meta.is_starred()
                || loser.meta.calendar_token == Some(CalendarNotificationToken::RsvpWithNote)
                || !CALENDAR_POLICY.allows_transition(&loser.meta.label_names)
            {
                continue;
            }
            let revert_key = RevertKey {
                account: loser.meta.account.clone(),
                message_id: loser.meta.id.clone(),
                sweep: SWEEP_CALENDAR_DEDUP.to_owned(),
                action_kind: ActionKind::Close,
            };
            if reverted.contains(&revert_key) {
                continue;
            }
            let reason = format!(
                "superseded calendar revision by {} (seq {winner_seq})",
                winner.meta.id
            );
            if let Some(mutation) = plan_status_transition(
                &loser.meta,
                &done_label,
                false,
                true,
                SWEEP_CALENDAR_DEDUP,
                ActionKind::Close,
                reason,
            ) {
                mutations.push(mutation);
            }
        }
    }
    mutations
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EventGroupKey {
    account: AccountId,
    uid: String,
    recurrence_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RevisionRank<'a> {
    sequence: u32,
    is_cancel: bool,
    internal_date_epoch: i64,
    message_id: &'a str,
}

fn revision_rank(full: &MessageFull) -> RevisionRank<'_> {
    let (sequence, is_cancel) = full.body.ics.as_ref().map_or((0, false), |ics| {
        (ics.sequence, ics.method == IcsMethod::Cancel)
    });
    RevisionRank {
        sequence,
        is_cancel,
        internal_date_epoch: full.meta.internal_date.as_i64(),
        message_id: full.meta.id.as_str(),
    }
}

const fn is_rsvp_token(token: CalendarNotificationToken) -> bool {
    matches!(
        token,
        CalendarNotificationToken::RsvpAccepted
            | CalendarNotificationToken::RsvpDeclined
            | CalendarNotificationToken::RsvpTentative
            | CalendarNotificationToken::RsvpWithNote
            | CalendarNotificationToken::RsvpProposeNewTime
            | CalendarNotificationToken::RoomAccepted
            | CalendarNotificationToken::RoomDeclined
    )
}

fn has_reply_or_forward_prefix(subject: &str) -> bool {
    let trimmed = subject.trim_start();
    let Some((prefix, _)) = trimmed.split_once(':') else {
        return false;
    };
    let normalized = prefix.trim().to_ascii_lowercase();
    REPLY_OR_FORWARD_PREFIXES.contains(&normalized.as_str())
}

#[cfg(test)]
mod tests {
    use crate::domain::{EpochSecs, IcsEvent, MessageBody, MessageId, ThreadId};

    use super::*;

    fn make_cal_message(
        id: &str,
        subject: &str,
        seq: u32,
        method: IcsMethod,
        recurrence: Option<&str>,
        labels: &[&str],
    ) -> MessageFull {
        MessageFull {
            meta: MessageMeta {
                account: AccountId::parse("corp").unwrap(),
                id: MessageId::parse(id).unwrap(),
                thread_id: ThreadId::parse("thr-1").unwrap(),
                history_id: None,
                internal_date: EpochSecs::from_secs(1_700_000_000 + i64::from(seq) * 60),
                from: None,
                to: vec![],
                delivered_to: None,
                list_id: None,
                has_list_unsubscribe: false,
                calendar_token: Some(CalendarNotificationToken::TimeOrRecurrenceUpdated),
                subject: subject.to_owned(),
                snippet: String::new(),
                label_names: labels
                    .iter()
                    .map(|raw| LabelName::parse(raw).unwrap())
                    .collect(),
            },
            body: MessageBody {
                plain_text: String::new(),
                ics: Some(IcsEvent {
                    method,
                    uid: "evt-1@google.com".to_owned(),
                    sequence: seq,
                    recurrence_id: recurrence.map(str::to_owned),
                    dtstart: None,
                }),
                ics_attachment_ids: vec![],
                ics_parse_failed_closed: false,
            },
        }
    }

    #[test]
    fn supersedes_lower_sequence_while_preserving_reply_and_different_recurrence() {
        let older = make_cal_message("m1", "Weekly Sync", 1, IcsMethod::Request, None, &["INBOX"]);
        let newer = make_cal_message("m2", "Weekly Sync", 2, IcsMethod::Cancel, None, &["INBOX"]);
        let reply = make_cal_message(
            "m3",
            "Odp: Weekly Sync",
            0,
            IcsMethod::Request,
            None,
            &["INBOX"],
        );
        let other_inst = make_cal_message(
            "m4",
            "Weekly Sync",
            0,
            IcsMethod::Request,
            Some("20261221T100000Z"),
            &["INBOX"],
        );

        let planned = plan_calendar_dedup(&[older, newer, reply, other_inst], &BTreeSet::new());
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].target().id.as_str(), "m1");
        assert!(
            planned[0]
                .add_labels()
                .contains(&LabelName::parse("@/done").unwrap())
        );
        assert!(
            planned[0]
                .remove_labels()
                .contains(&LabelName::parse("INBOX").unwrap())
        );
    }

    #[test]
    fn needs_full_skips_bare_rsvps_and_fetches_event_updates() {
        let mut rsvp = make_cal_message(
            "r1",
            "Accepted: Sync",
            0,
            IcsMethod::Reply,
            None,
            &["INBOX"],
        );
        rsvp.meta.calendar_token = Some(CalendarNotificationToken::RsvpAccepted);
        let update = make_cal_message(
            "u1",
            "Updated: Sync",
            1,
            IcsMethod::Request,
            None,
            &["INBOX"],
        );

        assert!(!needs_full_calendar(&rsvp.meta));
        assert!(needs_full_calendar(&update.meta));
    }
}
