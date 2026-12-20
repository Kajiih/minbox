//! Dead-rule detector identifying Layer 1 rules with zero hits across cached mailbox messages.

use std::collections::BTreeSet;

use crate::compile::count_rule_hits_on_messages;
use crate::domain::{AccountId, DomainError, MessageMeta, ProfileConfig};

/// Returns sorted IDs of declarative Layer 1 rules that matched zero cached messages
/// (skipping `untestable_offline` rules, cold-start empty caches, and rules scoped solely to
/// accounts that have zero cached messages).
///
/// # Errors
///
/// Returns [`DomainError`] if Layer 1 rule simplification fails.
pub fn detect_dead_rules(
    profile: &ProfileConfig,
    messages: &[MessageMeta],
) -> Result<Vec<String>, DomainError> {
    if messages.is_empty() {
        return Ok(Vec::new());
    }
    let cached_accounts: BTreeSet<&AccountId> =
        messages.iter().map(|message| &message.account).collect();
    let hits = count_rule_hits_on_messages(profile, messages)?;
    let mut dead: Vec<String> = hits
        .into_iter()
        .filter_map(|(rule_id, count)| {
            if count > 0 {
                return None;
            }
            let applies_to_cached_account = profile
                .rules
                .iter()
                .find(|rule| rule.id == rule_id)
                .is_some_and(|rule| {
                    cached_accounts
                        .iter()
                        .any(|account| rule.accounts.matches(account))
                });
            applies_to_cached_account.then_some(rule_id)
        })
        .collect();
    dead.sort();
    Ok(dead)
}

#[cfg(test)]
mod tests {
    use crate::domain::{
        AccountConfig, AccountScope, AiPolicy, EmailAddress, EpochSecs, FacetVocab, FilterAction,
        FilterAtom, FilterDelivery, FilterExpr, ImportanceAction, LabelName, MessageId, RuleSpec,
        SweepSettings, ThreadId, TransportKind,
    };

    use super::*;

    #[test]
    fn dead_rules_skip_accounts_without_cached_messages() {
        let corp = AccountId::parse("corp").unwrap();
        let personal = AccountId::parse("personal").unwrap();
        let make_rule = |id: &str, account: &AccountId, sender: &str| RuleSpec {
            id: id.to_owned(),
            description: id.to_owned(),
            accounts: AccountScope::Only(vec![account.clone()]),
            expr: FilterExpr::Atom(FilterAtom::From(sender.to_owned())),
            exclude_rules: vec![],
            action: FilterAction {
                add_labels: vec![LabelName::parse("@/fyi").unwrap()],
                delivery: FilterDelivery::KeepInInbox,
                importance: ImportanceAction::Unchanged,
                mark_read: false,
                star: false,
                never_spam: false,
                forward: None,
            },
            untestable_offline: false,
        };
        let profile = ProfileConfig {
            profile_name: "demo".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![
                AccountConfig {
                    id: corp.clone(),
                    email: EmailAddress::parse("work@example.com").unwrap(),
                    aliases: vec![],
                },
                AccountConfig {
                    id: personal.clone(),
                    email: EmailAddress::parse("home@example.com").unwrap(),
                    aliases: vec![],
                },
            ],
            vocab: FacetVocab::builtin_default(),
            rules: vec![
                make_rule("corp_hit", &corp, "hit@example.com"),
                make_rule("corp_dead", &corp, "miss@example.com"),
                make_rule("personal_uncached", &personal, "home-miss@example.com"),
            ],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        };
        let cached = vec![MessageMeta {
            account: corp,
            id: MessageId::parse("m1").unwrap(),
            thread_id: ThreadId::parse("t1").unwrap(),
            history_id: None,
            internal_date: EpochSecs::from_secs(1_700_000_000),
            from: Some(EmailAddress::parse("hit@example.com").unwrap()),
            to: vec![],
            delivered_to: None,
            list_id: None,
            has_list_unsubscribe: false,
            calendar_token: None,
            subject: "Matched".to_owned(),
            snippet: String::new(),
            label_names: BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
        }];

        let dead = detect_dead_rules(&profile, &cached).unwrap();
        assert_eq!(dead, vec!["corp_dead".to_owned()]);
    }
}
