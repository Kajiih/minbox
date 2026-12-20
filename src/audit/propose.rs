//! Deterministic read-only Layer 1 rule proposer (`from` and `list`) with blast-radius and 2-undo guards.

use std::collections::{BTreeMap, BTreeSet};

use crate::compile::message_matches_any_rule;
use crate::domain::{
    AccountId, FeedbackEvent, FeedbackEventType, MessageMeta, ProfileConfig, RevertKey,
    RuleMatcherKind, RuleProposal, ScopedMessageId, ThreadId, is_curated_status, is_todo_status,
};

use super::contact::{ContactGraph, looks_automated};

const MIN_SUPPORT_COUNT: usize = 3;
const MAX_PROPOSALS: usize = 20;
const MAX_ALLOWED_UNDOS: usize = 2;
const PERCENT_SCALE: usize = 100;
const MAX_PERCENT: u8 = 100;
const LABEL_KIND_ALERT: &str = "kind/alert";

/// Proposes copy-pasteable TOML Layer 1 rules for recurring non-human senders and mailing lists
/// with zero starred/replied/rescued/alert blast-radius collisions and fewer than 2 historical undos.
#[must_use]
pub fn propose_rules(
    profile: &ProfileConfig,
    messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
    reverted: &BTreeSet<RevertKey>,
    contacts: &ContactGraph,
) -> Vec<RuleProposal> {
    let engaged_messages = collect_engaged_messages(feedback);
    let replied_threads = collect_replied_threads(messages, feedback);
    let reverted_messages: BTreeMap<ScopedMessageId, usize> = count_reverts_by_message(reverted);

    let mut buckets: BTreeMap<CandidateKey, Vec<&MessageMeta>> = BTreeMap::new();
    let mut all_by_sender: BTreeMap<(AccountId, String), Vec<&MessageMeta>> = BTreeMap::new();
    for message in messages {
        if message.is_sent() || message.is_trash_or_spam() || message.is_quarantined() {
            continue;
        }
        if let Some(sender) = &message.from {
            all_by_sender
                .entry((message.account.clone(), sender.as_str().to_owned()))
                .or_default()
                .push(message);
        }
        // Prefer canonical `list` over `from` when `List-Id` is present so one list does not emit
        // two overlapping rule candidates.
        if let Some(list_id) = &message.list_id
            && !list_id.trim().is_empty()
        {
            buckets
                .entry(CandidateKey {
                    account: message.account.clone(),
                    matcher_kind: RuleMatcherKind::List,
                    matcher_value: list_id.trim().to_ascii_lowercase(),
                })
                .or_default()
                .push(message);
        } else if let Some(sender) = &message.from {
            buckets
                .entry(CandidateKey {
                    account: message.account.clone(),
                    matcher_kind: RuleMatcherKind::From,
                    matcher_value: sender.as_str().to_owned(),
                })
                .or_default()
                .push(message);
        }
    }

    let mut proposals = Vec::new();
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    let guards = SafetyGuardContext {
        profile,
        contacts,
        engaged_messages: &engaged_messages,
        replied_threads: &replied_threads,
        reverted_messages: &reverted_messages,
    };
    for (key, group) in buckets {
        if group.len() < MIN_SUPPORT_COUNT {
            continue;
        }
        let blast_group: &[&MessageMeta] = match key.matcher_kind {
            RuleMatcherKind::From => all_by_sender
                .get(&(key.account.clone(), key.matcher_value.clone()))
                .map_or(group.as_slice(), Vec::as_slice),
            RuleMatcherKind::List => group.as_slice(),
        };
        if !passes_safety_guards(&key, blast_group, &guards) {
            continue;
        }
        let read_count = blast_group
            .iter()
            .filter(|message| !message.is_unread())
            .count();
        let read_percent = compute_percent(read_count, blast_group.len());
        let toml_snippet = render_toml_snippet(&key, read_percent, &mut used_ids);
        proposals.push(RuleProposal {
            account: key.account,
            matcher_kind: key.matcher_kind,
            matcher_value: key.matcher_value,
            match_count: blast_group.len(),
            read_percent,
            toml_snippet,
        });
    }

    proposals.sort_by(|left, right| {
        right
            .match_count
            .cmp(&left.match_count)
            .then_with(|| left.matcher_value.cmp(&right.matcher_value))
    });
    proposals.truncate(MAX_PROPOSALS);
    proposals
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CandidateKey {
    account: AccountId,
    matcher_kind: RuleMatcherKind,
    matcher_value: String,
}

struct SafetyGuardContext<'a> {
    profile: &'a ProfileConfig,
    contacts: &'a ContactGraph,
    engaged_messages: &'a BTreeSet<ScopedMessageId>,
    replied_threads: &'a BTreeSet<(AccountId, ThreadId)>,
    reverted_messages: &'a BTreeMap<ScopedMessageId, usize>,
}

fn passes_safety_guards(
    key: &CandidateKey,
    group: &[&MessageMeta],
    guards: &SafetyGuardContext<'_>,
) -> bool {
    let mut undo_total = 0usize;
    let mut has_uncovered_unlabeled_candidate = false;
    let mut looks_bulk = key.matcher_kind == RuleMatcherKind::List;

    for message in group {
        let scoped = message.scoped_id();
        if message.is_starred()
            || guards.engaged_messages.contains(&scoped)
            || guards
                .replied_threads
                .contains(&(message.account.clone(), message.thread_id.clone()))
            || message.has_label_str(LABEL_KIND_ALERT)
            || message
                .label_names
                .iter()
                .any(|label| is_todo_status(label) || is_curated_status(label))
        {
            return false;
        }
        if let Some(sender) = &message.from {
            if guards.contacts.is_human_contact(sender) {
                return false;
            }
            if looks_automated(sender) {
                looks_bulk = true;
            }
        }
        if message.has_list_unsubscribe || message.list_id.is_some() {
            looks_bulk = true;
        }
        let has_user_label = message.label_names.iter().any(|label| !label.is_system());
        if !has_user_label && !message_matches_any_rule(guards.profile, message) {
            has_uncovered_unlabeled_candidate = true;
        }
        undo_total += guards.reverted_messages.get(&scoped).copied().unwrap_or(0);
    }

    has_uncovered_unlabeled_candidate && looks_bulk && undo_total < MAX_ALLOWED_UNDOS
}

fn collect_replied_threads(
    messages: &[MessageMeta],
    feedback: &[FeedbackEvent],
) -> BTreeSet<(AccountId, ThreadId)> {
    let mut threads = BTreeSet::new();
    let mut thread_by_message: BTreeMap<ScopedMessageId, ThreadId> = BTreeMap::new();
    for message in messages {
        thread_by_message.insert(message.scoped_id(), message.thread_id.clone());
        if message.is_sent() && !message.is_trash_or_spam() {
            threads.insert((message.account.clone(), message.thread_id.clone()));
        }
    }
    for event in feedback {
        if event.event_type == FeedbackEventType::Replied {
            let key = ScopedMessageId {
                account: event.account.clone(),
                id: event.message_id.clone(),
            };
            if let Some(thread_id) = thread_by_message.get(&key) {
                threads.insert((event.account.clone(), thread_id.clone()));
            }
        }
    }
    threads
}

fn collect_engaged_messages(feedback: &[FeedbackEvent]) -> BTreeSet<ScopedMessageId> {
    feedback
        .iter()
        .filter(|event| {
            matches!(
                event.event_type,
                FeedbackEventType::Starred
                    | FeedbackEventType::Replied
                    | FeedbackEventType::RescuedInbox
            )
        })
        .map(|event| ScopedMessageId {
            account: event.account.clone(),
            id: event.message_id.clone(),
        })
        .collect()
}

fn count_reverts_by_message(reverted: &BTreeSet<RevertKey>) -> BTreeMap<ScopedMessageId, usize> {
    let mut counts = BTreeMap::new();
    for key in reverted {
        let scoped = ScopedMessageId {
            account: key.account.clone(),
            id: key.message_id.clone(),
        };
        *counts.entry(scoped).or_insert(0) += 1;
    }
    counts
}

fn compute_percent(numerator: usize, denominator: usize) -> u8 {
    if denominator == 0 {
        return 0;
    }
    let scaled = numerator.saturating_mul(PERCENT_SCALE) / denominator;
    u8::try_from(scaled.min(PERCENT_SCALE)).unwrap_or(MAX_PERCENT)
}

fn render_toml_snippet(
    key: &CandidateKey,
    read_percent: u8,
    used_ids: &mut BTreeSet<String>,
) -> String {
    let raw_slug = sanitize_rule_slug(&key.matcher_value);
    let base_slug = if raw_slug.is_empty() {
        "candidate".to_owned()
    } else {
        raw_slug
    };
    let account_slug = sanitize_rule_slug(key.account.as_str());
    let base_id = format!("proposed_{account_slug}_{base_slug}");
    let mut rule_id = base_id.clone();
    let mut suffix = 2usize;
    while !used_ids.insert(rule_id.clone()) {
        rule_id = format!("{base_id}_{suffix}");
        suffix += 1;
    }
    let label = if read_percent <= 25 {
        "kind/notification"
    } else {
        "kind/newsletter"
    };
    let escaped_val = escape_toml_basic_string(&key.matcher_value);
    let escaped_account = escape_toml_basic_string(key.account.as_str());
    format!(
        concat!(
            "[[rules]]\n",
            "id = \"{rule_id}\"\n",
            "accounts = [\"{escaped_account}\"]\n",
            "[rules.match]\n",
            "{matcher_kind} = \"{escaped_val}\"\n",
            "[rules.action]\n",
            "add_labels = [\"{label}\", \"@/fyi\"]\n",
            "archive = true"
        ),
        rule_id = rule_id,
        escaped_account = escaped_account,
        matcher_kind = key.matcher_kind.as_str(),
        escaped_val = escaped_val,
        label = label,
    )
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for character in raw.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", control as u32);
            }
            other => out.push(other),
        }
    }
    out
}

fn sanitize_rule_slug(raw: &str) -> String {
    let mut slug = String::new();
    let mut previous_underscore = false;
    for character in raw.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
            previous_underscore = false;
        } else if !previous_underscore && !slug.is_empty() {
            slug.push('_');
            previous_underscore = true;
        }
        if slug.len() >= 32 {
            break;
        }
    }
    slug.trim_end_matches('_').to_owned()
}

#[cfg(test)]
mod tests {
    use crate::domain::{
        AccountConfig, ActionKind, AiPolicy, EmailAddress, EpochSecs, FacetVocab, LabelName,
        MessageId, SweepSettings, ThreadId, TransportKind,
    };

    use super::*;

    fn test_profile() -> ProfileConfig {
        ProfileConfig {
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
        }
    }

    fn bulk_message(id: &str, sender: &str, labels: &[&str]) -> MessageMeta {
        MessageMeta {
            account: AccountId::parse("main").unwrap(),
            id: MessageId::parse(id).unwrap(),
            thread_id: ThreadId::parse("thr-1").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(1_700_000_000),
            from: Some(EmailAddress::parse(sender).unwrap()),
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: true,
            calendar_token: None,
            subject: "Weekly digest".to_owned(),
            snippet: String::new(),
            label_names: labels
                .iter()
                .map(|raw| LabelName::parse(raw).unwrap())
                .collect(),
        }
    }

    #[test]
    fn proposes_unlabeled_bulk_sender_and_suppresses_after_two_undos() {
        let profile = test_profile();
        let account = AccountId::parse("main").unwrap();
        let messages = vec![
            bulk_message("m1", "noreply@digest.example.com", &["INBOX", "UNREAD"]),
            bulk_message("m2", "noreply@digest.example.com", &["INBOX", "UNREAD"]),
            bulk_message("m3", "noreply@digest.example.com", &["INBOX", "UNREAD"]),
        ];
        let contacts = ContactGraph::default();

        let proposed = propose_rules(&profile, &messages, &[], &BTreeSet::new(), &contacts);
        let reverted = BTreeSet::from([
            RevertKey {
                account: account.clone(),
                message_id: MessageId::parse("m1").unwrap(),
                sweep: "archive_read".to_owned(),
                action_kind: ActionKind::Archive,
            },
            RevertKey {
                account,
                message_id: MessageId::parse("m2").unwrap(),
                sweep: "archive_read".to_owned(),
                action_kind: ActionKind::Archive,
            },
        ]);
        let suppressed = propose_rules(&profile, &messages, &[], &reverted, &contacts);

        assert_eq!(proposed.len(), 1);
        assert!(
            proposed[0]
                .toml_snippet
                .contains("noreply@digest.example.com")
        );
        assert_eq!(suppressed, Vec::new());
    }

    #[test]
    fn suppresses_replied_threads_and_senders_who_also_send_alerts() {
        let profile = test_profile();
        let account = AccountId::parse("main").unwrap();
        let mut alert_message =
            bulk_message("m_alert", "mixed@example.com", &["INBOX", "kind/alert"]);
        alert_message.list_id = Some("alerts.example.com".to_owned());
        let mut replied_one = bulk_message("m_rep1", "replied@example.com", &["INBOX"]);
        replied_one.thread_id = ThreadId::parse("thr-replied").unwrap();
        let mut replied_two = bulk_message("m_rep2", "replied@example.com", &["INBOX"]);
        replied_two.thread_id = ThreadId::parse("thr-replied").unwrap();
        let mut replied_three = bulk_message("m_rep3", "replied@example.com", &["INBOX"]);
        replied_three.thread_id = ThreadId::parse("thr-replied").unwrap();
        let messages = vec![
            bulk_message("m_mix1", "mixed@example.com", &["INBOX", "UNREAD"]),
            bulk_message("m_mix2", "mixed@example.com", &["INBOX", "UNREAD"]),
            bulk_message("m_mix3", "mixed@example.com", &["INBOX", "UNREAD"]),
            alert_message,
            replied_one,
            replied_two,
            replied_three,
        ];
        let feedback = vec![FeedbackEvent {
            account,
            message_id: MessageId::parse("m_rep1").unwrap(),
            history_id: 10,
            event_type: FeedbackEventType::Replied,
            detail: String::new(),
            observed_at: EpochSecs::from_secs(1_700_000_050),
        }];

        let proposed = propose_rules(
            &profile,
            &messages,
            &feedback,
            &BTreeSet::new(),
            &ContactGraph::default(),
        );
        assert_eq!(proposed, Vec::new());
    }
}
