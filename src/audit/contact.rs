//! Exact-address human contact graph across profile accounts (anti-bot and anti-list filtered).

use std::collections::BTreeSet;

use crate::domain::{AccountId, EmailAddress, MessageMeta, ProfileConfig, ThreadId};

const AUTOMATED_LOCAL_TOKENS: [&str; 8] = [
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
    "notification",
    "automated",
    "drive-shares-",
];

/// Exact-address set of human correspondents across all accounts in a profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactGraph {
    human_addresses: BTreeSet<EmailAddress>,
}

impl ContactGraph {
    /// Returns `true` when `address` is a verified human correspondent in this profile.
    #[must_use]
    pub fn is_human_contact(&self, address: &EmailAddress) -> bool {
        self.human_addresses.contains(address)
    }
}

/// Builds a [`ContactGraph`] from sent recipients and replied-to non-automated thread senders.
#[must_use]
pub fn build_contact_graph(profile: &ProfileConfig, messages: &[MessageMeta]) -> ContactGraph {
    let mut own_addresses = BTreeSet::new();
    for account in &profile.accounts {
        own_addresses.insert(account.email.clone());
        for alias in &account.aliases {
            own_addresses.insert(alias.clone());
        }
    }

    let mut replied_threads: BTreeSet<(&AccountId, &ThreadId)> = BTreeSet::new();
    let mut human_addresses = BTreeSet::new();

    for message in messages {
        if message.is_sent() && !message.is_trash_or_spam() {
            replied_threads.insert((&message.account, &message.thread_id));
            for recipient in &message.to {
                if !own_addresses.contains(recipient) && !looks_automated(recipient) {
                    human_addresses.insert(recipient.clone());
                }
            }
        }
    }

    for message in messages {
        if message.is_sent()
            || message.is_trash_or_spam()
            || message.has_list_unsubscribe
            || message.list_id.is_some()
        {
            continue;
        }
        if !replied_threads.contains(&(&message.account, &message.thread_id)) {
            continue;
        }
        if let Some(sender) = &message.from
            && !own_addresses.contains(sender)
            && !looks_automated(sender)
        {
            human_addresses.insert(sender.clone());
        }
    }

    ContactGraph { human_addresses }
}

/// Returns `true` when `address` matches common automated/no-reply local-part markers.
#[must_use]
pub fn looks_automated(address: &EmailAddress) -> bool {
    let local = address
        .as_str()
        .split_once('@')
        .map_or(address.as_str(), |(head, _)| head);
    AUTOMATED_LOCAL_TOKENS
        .iter()
        .any(|token| local.contains(token))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::domain::{
        AccountConfig, AiPolicy, EpochSecs, FacetVocab, LabelName, MessageId, SweepSettings,
        TransportKind,
    };

    use super::*;

    fn test_profile() -> ProfileConfig {
        ProfileConfig {
            profile_name: "personal".to_owned(),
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

    #[test]
    fn includes_replied_human_senders_and_excludes_noreply_and_lists() {
        let profile = test_profile();
        let incoming_human = MessageMeta {
            account: AccountId::parse("main").unwrap(),
            id: MessageId::parse("m1").unwrap(),
            thread_id: ThreadId::parse("thr-1").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(100),
            from: Some(EmailAddress::parse("colleague@example.com").unwrap()),
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: false,
            calendar_token: None,
            subject: "Coffee".to_owned(),
            snippet: String::new(),
            label_names: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
        };
        let sent_reply = MessageMeta {
            id: MessageId::parse("m2").unwrap(),
            from: Some(EmailAddress::parse("me@example.com").unwrap()),
            to: vec![EmailAddress::parse("noreply@shop.example.com").unwrap()],
            label_names: BTreeSet::from([LabelName::parse("SENT").unwrap()]),
            ..incoming_human.clone()
        };
        let list_reply = MessageMeta {
            id: MessageId::parse("m3").unwrap(),
            from: Some(EmailAddress::parse("digest@news.example.com").unwrap()),
            has_list_unsubscribe: true,
            label_names: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            ..incoming_human.clone()
        };

        let graph = build_contact_graph(&profile, &[incoming_human, sent_reply, list_reply]);
        assert!(graph.is_human_contact(&EmailAddress::parse("colleague@example.com").unwrap()));
        assert!(!graph.is_human_contact(&EmailAddress::parse("noreply@shop.example.com").unwrap()));
        assert!(!graph.is_human_contact(&EmailAddress::parse("digest@news.example.com").unwrap()));
    }
}
