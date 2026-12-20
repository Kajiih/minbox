//! Pure 2-pass external-state resolver sweep planner (Pass 1 All-Mail security guard, Pass 2 close/promote).

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, ActionKind, ExternalItemState, LABEL_STATUS_DONE, LABEL_STATUS_FYI,
    LABEL_STATUS_TODO, LabelName, MessageFull, MessageMeta, ResolverSpec, RevertKey,
    ScopedMessageId, StatusPolicy, ValidatedMutation, contains_handle_mention,
    plan_status_transition,
};

const RESOLVER_CLOSE_POLICY: StatusPolicy = StatusPolicy {
    protect_curated: true,
    protect_todo: false,
};

const RESOLVER_PROMOTE_POLICY: StatusPolicy = StatusPolicy {
    protect_curated: true,
    protect_todo: true,
};

/// Unbounded All-Mail Gmail search query planned in Pass 1 to detect historical security/alert
/// mail before allowing `ClosedOther` closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertQueryPlan {
    /// Target account identifier.
    pub account: AccountId,
    /// External item identifier extracted from `Subject:`.
    pub item_id: String,
    /// Unbounded All-Mail Gmail query checking protected security senders and alert labels.
    pub query: String,
}

/// Borrowed inputs for Pass 2 external-resolver planning.
pub struct ResolverPlanContext<'a> {
    /// Declarative resolver configuration.
    pub spec: &'a ResolverSpec,
    /// Mailbox owner handles eligible for unquoted `@mention` promotion.
    pub my_handles: &'a [String],
    /// Resolved states returned by the NDJSON v1 resolver.
    pub states: &'a BTreeMap<String, ExternalItemState>,
    /// `(AccountId, item_id)` pairs confirmed to have historical security/alert messages.
    pub security_blocked_ids: &'a BTreeSet<(AccountId, String)>,
    /// Messages already promoted once by this resolver sweep.
    pub promoted_ids: &'a BTreeSet<ScopedMessageId>,
    /// Reverted decision keys that must not be re-applied.
    pub reverted: &'a BTreeSet<RevertKey>,
}

/// Returns the canonical ledger sweep identifier for `spec` (`resolver:<name>`).
#[must_use]
pub fn resolver_sweep_name(spec: &ResolverSpec) -> String {
    format!("resolver:{}", spec.name)
}

/// Extracts the external item ID from `subject` using `spec.id_pattern`, rejecting IDs containing
/// quotes or control characters so Pass 1 Gmail queries stay injection-safe.
#[must_use]
pub fn extract_item_id(spec: &ResolverSpec, subject: &str) -> Option<String> {
    let candidate = spec.id_pattern.capture_first(subject)?;
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed.contains(['"', '\\']) || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Pass 1: generates unbounded All-Mail security-alert search queries for every `(account, item_id)`
/// whose resolved state is [`ExternalItemState::ClosedOther`].
#[must_use]
pub fn plan_historical_alert_queries(
    spec: &ResolverSpec,
    messages: &[MessageMeta],
    states: &BTreeMap<String, ExternalItemState>,
) -> Vec<AlertQueryPlan> {
    let mut alert_clauses = Vec::new();
    for sender in &spec.security_senders {
        alert_clauses.push(format!("from:{}", sender.as_str()));
    }
    for label in &spec.security_alert_labels {
        alert_clauses.push(label.as_gmail_query_term());
    }
    if alert_clauses.is_empty() {
        return Vec::new();
    }
    let guard_clause = if alert_clauses.len() == 1 {
        alert_clauses.remove(0)
    } else {
        format!("({})", alert_clauses.join(" OR "))
    };

    let mut seen = BTreeSet::new();
    let mut queries = Vec::new();
    for message in messages {
        let Some(item_id) = extract_item_id(spec, &message.subject) else {
            continue;
        };
        if states.get(&item_id) != Some(&ExternalItemState::ClosedOther) {
            continue;
        }
        if seen.insert((message.account.clone(), item_id.clone())) {
            queries.push(AlertQueryPlan {
                account: message.account.clone(),
                item_id: item_id.clone(),
                query: format!("in:anywhere \"{item_id}\" {guard_clause}"),
            });
        }
    }
    queries
}

/// Pass 2: plans `Close` (`ClosedFixed` / unprotected `ClosedOther`) and at-most-once `Promote`
/// (`Open` with `assigned_to_me` or unquoted `@mention`) mutations.
#[must_use]
pub fn plan_resolver_actions(
    messages: &[MessageFull],
    context: &ResolverPlanContext<'_>,
) -> Vec<ValidatedMutation> {
    let Ok(done_label) = LabelName::parse(LABEL_STATUS_DONE) else {
        return Vec::new();
    };
    let Ok(todo_label) = LabelName::parse(LABEL_STATUS_TODO) else {
        return Vec::new();
    };
    let sweep_name = resolver_sweep_name(context.spec);
    let mut mutations = Vec::new();

    for full in messages {
        if full.meta.is_sent()
            || full.meta.is_starred()
            || full.meta.is_trash_or_spam()
            || full.meta.is_quarantined()
        {
            continue;
        }
        let Some(item_id) = extract_item_id(context.spec, &full.meta.subject) else {
            continue;
        };
        let state = context
            .states
            .get(&item_id)
            .unwrap_or(&ExternalItemState::Unknown);

        match state {
            ExternalItemState::ClosedFixed => {
                if let Some(mutation) = maybe_plan_close(
                    &full.meta,
                    &done_label,
                    &sweep_name,
                    format!("item {item_id} closed_fixed"),
                    context.reverted,
                ) {
                    mutations.push(mutation);
                }
            }
            ExternalItemState::ClosedOther => {
                let blocked_historically = context
                    .security_blocked_ids
                    .contains(&(full.meta.account.clone(), item_id.clone()));
                if blocked_historically || message_has_security_flag(&full.meta, context.spec) {
                    continue;
                }
                if let Some(mutation) = maybe_plan_close(
                    &full.meta,
                    &done_label,
                    &sweep_name,
                    format!("item {item_id} closed_other"),
                    context.reverted,
                ) {
                    mutations.push(mutation);
                }
            }
            ExternalItemState::Open { assigned_to_me, .. } => {
                if let Some(mutation) = maybe_plan_promote(
                    full,
                    &item_id,
                    *assigned_to_me,
                    &todo_label,
                    &sweep_name,
                    context,
                ) {
                    mutations.push(mutation);
                }
            }
            ExternalItemState::Unknown => {}
        }
    }

    mutations
}

fn maybe_plan_close(
    meta: &MessageMeta,
    done_label: &LabelName,
    sweep_name: &str,
    reason: String,
    reverted: &BTreeSet<RevertKey>,
) -> Option<ValidatedMutation> {
    if !meta.in_inbox() && meta.label_names.contains(done_label) {
        return None;
    }
    if !RESOLVER_CLOSE_POLICY.allows_transition(&meta.label_names) {
        return None;
    }
    let revert_key = RevertKey {
        account: meta.account.clone(),
        message_id: meta.id.clone(),
        sweep: sweep_name.to_owned(),
        action_kind: ActionKind::Close,
    };
    if reverted.contains(&revert_key) {
        return None;
    }
    plan_status_transition(
        meta,
        done_label,
        false,
        true,
        sweep_name,
        ActionKind::Close,
        reason,
    )
}

fn maybe_plan_promote(
    full: &MessageFull,
    item_id: &str,
    assigned_to_me: bool,
    todo_label: &LabelName,
    sweep_name: &str,
    context: &ResolverPlanContext<'_>,
) -> Option<ValidatedMutation> {
    let meta = &full.meta;
    if meta.in_inbox()
        || !meta.is_unread()
        || !meta.has_label_str(LABEL_STATUS_FYI)
        || !RESOLVER_PROMOTE_POLICY.allows_transition(&meta.label_names)
        || context.promoted_ids.contains(&meta.scoped_id())
        || sender_is_muted_or_self(meta, context.spec)
    {
        return None;
    }
    let revert_key = RevertKey {
        account: meta.account.clone(),
        message_id: meta.id.clone(),
        sweep: sweep_name.to_owned(),
        action_kind: ActionKind::Promote,
    };
    if context.reverted.contains(&revert_key) {
        return None;
    }

    let unquoted = extract_unquoted_comment(&full.body.plain_text, context.spec);
    let mentioned = contains_handle_mention(&unquoted, context.my_handles);
    if !assigned_to_me && !mentioned {
        return None;
    }

    let trigger = if assigned_to_me && mentioned {
        "assigned_to_me and @mention"
    } else if assigned_to_me {
        "assigned_to_me"
    } else {
        "unquoted @mention"
    };
    plan_status_transition(
        meta,
        todo_label,
        true,
        false,
        sweep_name,
        ActionKind::Promote,
        format!("open item {item_id} promoted ({trigger})"),
    )
}

fn message_has_security_flag(meta: &MessageMeta, spec: &ResolverSpec) -> bool {
    let sender_flagged = meta
        .from
        .as_ref()
        .is_some_and(|sender| spec.security_senders.contains(sender));
    let label_flagged = spec
        .security_alert_labels
        .iter()
        .any(|label| meta.label_names.contains(label));
    sender_flagged || label_flagged
}

fn sender_is_muted_or_self(meta: &MessageMeta, spec: &ResolverSpec) -> bool {
    let Some(sender) = &meta.from else {
        return false;
    };
    if spec.muted_senders.contains(sender) || spec.self_senders.contains(sender) {
        return true;
    }
    if let Some((local, _)) = sender.as_str().split_once('@')
        && let Some((_, subaddress)) = local.split_once('+')
    {
        let lower_sub = subaddress.to_ascii_lowercase();
        if spec.muted_subaddress_tokens.iter().any(|token| {
            let trimmed = token.trim();
            !trimmed.is_empty() && lower_sub.contains(&trimmed.to_ascii_lowercase())
        }) {
            return true;
        }
    }
    false
}

fn extract_unquoted_comment(body: &str, spec: &ResolverSpec) -> String {
    let normalized_body = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut cut_at = normalized_body.len();
    for marker in &spec.footer_markers {
        let normalized_marker = marker.replace("\r\n", "\n").replace('\r', "\n");
        if !normalized_marker.is_empty()
            && let Some(position) = normalized_body.find(normalized_marker.as_str())
        {
            cut_at = cut_at.min(position);
        }
    }
    let without_footer = &normalized_body[..cut_at];
    let unquoted: String = without_footer
        .lines()
        .filter(|line| !line.trim_start().starts_with('>'))
        .collect::<Vec<_>>()
        .join("\n");

    match &spec.comment_header_pattern {
        Some(pattern) => pattern
            .find_spans(&unquoted)
            .into_iter()
            .next()
            .map_or_else(String::new, |span| unquoted[span.end..].to_owned()),
        None => unquoted,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::domain::{
        CompiledPattern, EmailAddress, EpochSecs, MessageBody, MessageId, ThreadId,
    };

    use super::*;

    fn sample_spec() -> ResolverSpec {
        ResolverSpec {
            name: "tracker".to_owned(),
            argv: vec!["/bin/true".to_owned()],
            query: "label:topic/dev".to_owned(),
            id_pattern: CompiledPattern::new(r"\[#(\d{4,})\]").unwrap(),
            comment_header_pattern: Some(CompiledPattern::new(r"(?m)^Comment #\d+:\s*$").unwrap()),
            footer_markers: vec!["-- \nFooter".to_owned()],
            muted_senders: vec![],
            muted_subaddress_tokens: vec!["autobot".to_owned()],
            self_senders: vec![EmailAddress::parse("me@example.com").unwrap()],
            security_senders: vec![EmailAddress::parse("sec-alerts@example.com").unwrap()],
            security_alert_labels: vec![LabelName::parse("kind/alert").unwrap()],
            timeout: Duration::from_secs(10),
        }
    }

    fn make_message(
        id: &str,
        subject: &str,
        sender: &str,
        labels: &[&str],
        body: &str,
    ) -> MessageFull {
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
                label_names: labels
                    .iter()
                    .map(|raw| LabelName::parse(raw).unwrap())
                    .collect(),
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
    fn pass1_generates_all_mail_security_guard_only_for_closed_other() {
        let spec = sample_spec();
        let closed_other = make_message("m1", "Task [#10001]", "bot@example.com", &["INBOX"], "");
        let closed_fixed = make_message("m2", "Task [#10002]", "bot@example.com", &["INBOX"], "");
        let states = BTreeMap::from([
            ("10001".to_owned(), ExternalItemState::ClosedOther),
            ("10002".to_owned(), ExternalItemState::ClosedFixed),
        ]);

        let queries =
            plan_historical_alert_queries(&spec, &[closed_other.meta, closed_fixed.meta], &states);
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].item_id, "10001");
        assert!(queries[0].query.contains("in:anywhere"));
        assert!(queries[0].query.contains("label:kind/alert"));
    }

    #[test]
    fn pass2_blocks_security_closed_other_and_promotes_unquoted_mentions_only() {
        let spec = sample_spec();
        let account = AccountId::parse("corp").unwrap();
        let blocked = make_message("m1", "Task [#10001]", "bot@example.com", &["INBOX"], "");
        let fixed_todo = make_message(
            "m2",
            "Task [#10002]",
            "bot@example.com",
            &["INBOX", "@/todo"],
            "",
        );
        let quoted_body = concat!(
            "Comment #2:\n",
            "> @alice earlier\n",
            "Just closing loop.\n",
            "-- \n",
            "Footer @alice",
        );
        let quoted_only = make_message(
            "m3",
            "Task [#10003]",
            "human@example.com",
            &["UNREAD", "@/fyi"],
            quoted_body,
        );
        let mention_body = concat!(
            "Comment #3:\n",
            "Hey @alice can you take a look?\n",
            "-- \n",
            "Footer",
        );
        let live_mention = make_message(
            "m4",
            "Task [#10003]",
            "human@example.com",
            &["UNREAD", "@/fyi"],
            mention_body,
        );
        let muted_bot = make_message(
            "m5",
            "Task [#10003]",
            "tracker+autobot@example.com",
            &["UNREAD", "@/fyi"],
            concat!("Comment #4:\n", "Ping @alice"),
        );
        let states = BTreeMap::from([
            ("10001".to_owned(), ExternalItemState::ClosedOther),
            ("10002".to_owned(), ExternalItemState::ClosedFixed),
            (
                "10003".to_owned(),
                ExternalItemState::Open {
                    assigned_to_me: false,
                    priority: "P2".to_owned(),
                },
            ),
        ]);
        let security_blocked = BTreeSet::from([(account, "10001".to_owned())]);
        let handles = vec!["alice".to_owned()];
        let promoted = BTreeSet::new();
        let reverted = BTreeSet::new();
        let context = ResolverPlanContext {
            spec: &spec,
            my_handles: &handles,
            states: &states,
            security_blocked_ids: &security_blocked,
            promoted_ids: &promoted,
            reverted: &reverted,
        };

        let planned = plan_resolver_actions(
            &[blocked, fixed_todo, quoted_only, live_mention, muted_bot],
            &context,
        );
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].target().id.as_str(), "m2");
        assert_eq!(planned[0].action_kind(), ActionKind::Close);
        assert_eq!(planned[1].target().id.as_str(), "m4");
    }
}
