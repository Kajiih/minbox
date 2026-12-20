//! Conflict-safe composition of orthogonal sweep mutations targeting the same [`ScopedMessageId`].

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{ActionKind, LabelName, MutationSource, ScopedMessageId, ValidatedMutation};

/// Output of [`compose_mutations`] combining orthogonal mutations and failing closed on conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComposeResult {
    /// Merged non-conflicting [`ValidatedMutation`]s ready for transactional execution.
    pub mutations: Vec<ValidatedMutation>,
    /// Diagnostic warnings describing any conflicting mutations dropped fail-closed.
    pub warnings: Vec<String>,
}

/// Composes `candidates` per [`ScopedMessageId`], merging orthogonal label sets and failing closed
/// with a warning whenever two sweeps conflict (`add ∩ remove != ∅` or competing `@/` statuses).
#[must_use]
pub fn compose_mutations(candidates: Vec<ValidatedMutation>) -> ComposeResult {
    let mut grouped: BTreeMap<ScopedMessageId, Vec<ValidatedMutation>> = BTreeMap::new();
    for candidate in candidates {
        grouped
            .entry(candidate.target().clone())
            .or_default()
            .push(candidate);
    }

    let mut result = ComposeResult::default();
    for (target, mut batch) in grouped {
        if batch.len() == 1 {
            if let Some(single) = batch.pop() {
                result.mutations.push(single);
            }
            continue;
        }
        match merge_for_target(&target, &batch) {
            Ok(merged) => result.mutations.push(merged),
            Err(warning) => result.warnings.push(warning),
        }
    }
    result
}

fn merge_for_target(
    target: &ScopedMessageId,
    batch: &[ValidatedMutation],
) -> Result<ValidatedMutation, String> {
    let mut combined_add: BTreeSet<LabelName> = BTreeSet::new();
    let mut combined_remove: BTreeSet<LabelName> = BTreeSet::new();
    let mut added_status: Option<LabelName> = None;
    let mut sweeps: Vec<&str> = Vec::new();
    let mut sources: Vec<MutationSource> = Vec::new();
    let mut reasons: Vec<&str> = Vec::new();
    let mut chosen_kind = ActionKind::Tag;

    for mutation in batch {
        if combined_add
            .intersection(mutation.remove_labels())
            .next()
            .is_some()
            || combined_remove
                .intersection(mutation.add_labels())
                .next()
                .is_some()
        {
            return Err(format!(
                "conflict on {}/{}: overlapping add/remove labels across sweeps `{}` and `{}`; failing closed",
                target.account,
                target.id,
                sweeps.join("+"),
                mutation.sweep(),
            ));
        }

        if let Some(next_status) = mutation.add_labels().iter().find(|label| label.is_status()) {
            if let Some(existing_status) = &added_status
                && existing_status != next_status
            {
                return Err(format!(
                    "conflict on {}/{}: competing `@/` statuses `{existing_status}` vs `{next_status}` across sweeps `{}` and `{}`; failing closed",
                    target.account,
                    target.id,
                    sweeps.join("+"),
                    mutation.sweep(),
                ));
            }
            added_status = Some(next_status.clone());
        }

        combined_add.extend(mutation.add_labels().iter().cloned());
        combined_remove.extend(mutation.remove_labels().iter().cloned());
        if !sweeps.contains(&mutation.sweep()) {
            sweeps.push(mutation.sweep());
        }
        for source in mutation.sources() {
            if !sources.contains(source) {
                sources.push(source.clone());
            }
        }
        reasons.push(mutation.reason());
        if action_priority(mutation.action_kind()) > action_priority(chosen_kind) {
            chosen_kind = mutation.action_kind();
        }
    }

    ValidatedMutation::with_sources(
        target.clone(),
        combined_add,
        combined_remove,
        sweeps.join("+"),
        chosen_kind,
        sources,
        reasons.join("; "),
    )
    .map_err(|error| {
        format!(
            "conflict on {}/{}: composed mutation violated invariant ({error}); failing closed",
            target.account, target.id
        )
    })
}

const fn action_priority(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Tag => 1,
        ActionKind::Archive => 2,
        ActionKind::Close => 3,
        ActionKind::Promote => 4,
        ActionKind::Undo => 5,
    }
}

#[cfg(test)]
mod tests {
    use crate::domain::{AccountId, MessageId};

    use super::*;

    fn target(id: &str) -> ScopedMessageId {
        ScopedMessageId {
            account: AccountId::parse("corp").unwrap(),
            id: MessageId::parse(id).unwrap(),
        }
    }

    #[test]
    fn merges_orthogonal_tag_and_archive_on_same_message() {
        let tag = ValidatedMutation::new(
            target("m1"),
            BTreeSet::from([LabelName::parse("topic/dev").unwrap()]),
            BTreeSet::new(),
            "thread_continuity".to_owned(),
            ActionKind::Tag,
            "thread tag".to_owned(),
        )
        .unwrap();
        let archive = ValidatedMutation::new(
            target("m1"),
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "archive_read".to_owned(),
            ActionKind::Archive,
            "read >48h".to_owned(),
        )
        .unwrap();

        let composed = compose_mutations(vec![tag, archive]);
        assert_eq!(composed.mutations.len(), 1);
        assert_eq!(composed.warnings, Vec::<String>::new());
        assert_eq!(
            composed.mutations[0].add_labels(),
            &BTreeSet::from([
                LabelName::parse("@/done").unwrap(),
                LabelName::parse("topic/dev").unwrap(),
            ])
        );
        assert_eq!(composed.mutations[0].action_kind(), ActionKind::Archive);
    }

    #[test]
    fn fails_closed_with_warning_on_conflicting_status_or_inbox_mutations() {
        let close = ValidatedMutation::new(
            target("m2"),
            BTreeSet::from([LabelName::parse("@/done").unwrap()]),
            BTreeSet::from([LabelName::parse("INBOX").unwrap()]),
            "archive_read".to_owned(),
            ActionKind::Archive,
            "archive".to_owned(),
        )
        .unwrap();
        let promote = ValidatedMutation::new(
            target("m2"),
            BTreeSet::from([
                LabelName::parse("@/todo").unwrap(),
                LabelName::parse("INBOX").unwrap(),
            ]),
            BTreeSet::new(),
            "resolver:tracker".to_owned(),
            ActionKind::Promote,
            "mention".to_owned(),
        )
        .unwrap();

        let composed = compose_mutations(vec![close, promote]);
        assert_eq!(composed.mutations, Vec::new());
        assert_eq!(composed.warnings.len(), 1);
        assert!(composed.warnings[0].contains("failing closed"));
    }
}
