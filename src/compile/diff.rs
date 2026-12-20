//! Rename-first label diff, canonical server-ID-free filter diff, and cap-safe interleaved apply plans.

use std::collections::{BTreeMap, BTreeSet};

use crate::domain::{
    AccountId, AccountLabelId, CompiledFilter, DomainError, FacetVocab, GMAIL_MAX_FILTERS,
    GMAIL_MAX_FORWARDING_FILTERS, LabelName, LabelSpec, LiveFilter, LiveLabel,
    TransportCapabilities,
};

/// Complete per-account Layer 1 diff combining ordered label and canonical filter changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRulesDiff {
    /// Target account identifier.
    pub account: AccountId,
    /// Ordered label synchronization diff.
    pub labels: LabelDiff,
    /// Canonical server-ID-free filter diff.
    pub filters: FilterDiff,
    /// Total live filter count prior to apply.
    pub live_filter_count: usize,
    /// Total live forwarding filter count prior to apply.
    pub live_forwarding_count: usize,
}

/// One in-place label rename planned before label creations and filter sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRenameOp {
    /// Existing account-local label ID.
    pub label_id: AccountLabelId,
    /// Previous canonical label name.
    pub from: LabelName,
    /// Desired target label specification.
    pub to: LabelSpec,
}

/// One in-place label metadata update (color and/or visibility).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelUpdateOp {
    /// Existing account-local label ID.
    pub label_id: AccountLabelId,
    /// Target specification to apply.
    pub spec: LabelSpec,
}

/// One user label deletion candidate (only executed when `--remove-labels` is passed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDeleteOp {
    /// Account-local label ID to delete.
    pub label_id: AccountLabelId,
    /// Canonical label name.
    pub name: LabelName,
}

/// Ordered label synchronization plan (`renames` -> `updates` -> `creates` parents-first -> `deletes` children-first).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LabelDiff {
    /// In-place renames (`renamed_from`).
    pub renames: Vec<LabelRenameOp>,
    /// In-place color/visibility updates.
    pub updates: Vec<LabelUpdateOp>,
    /// New labels sorted ascending by path depth (parents first).
    pub creates: Vec<LabelSpec>,
    /// Unmanaged live user labels sorted descending by depth (children first, excluding parents of kept labels).
    pub deletes: Vec<LabelDeleteOp>,
    /// Capability degradation warnings (e.g., transport lacks color/visibility/rename support).
    pub warnings: Vec<String>,
}

/// One step in a cap-safe filter synchronization schedule keeping peak live count `<= 1,000`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterApplyStep {
    /// Create a batch of compiled filters.
    Create(Vec<CompiledFilter>),
    /// Delete a batch of obsolete live filters by server ID.
    Delete(Vec<LiveFilter>),
}

/// Server-ID-free canonical diff between desired compiled filters and live Gmail filters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterDiff {
    /// Filters present in desired config but absent live.
    pub to_create: Vec<CompiledFilter>,
    /// Live filters absent from desired config.
    pub to_delete: Vec<LiveFilter>,
    /// Count of identical live filters left untouched.
    pub unchanged_count: usize,
}

impl FilterDiff {
    /// Schedules create/delete chunks so live counts never exceed [`GMAIL_MAX_FILTERS`] or
    /// [`GMAIL_MAX_FORWARDING_FILTERS`], preferring create-before-delete when headroom exists.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::FilterBudgetExceeded`] if the final total or forwarding count exceeds
    /// Gmail's hard limits.
    pub fn apply_schedule(
        &self,
        account: &str,
        live_count: usize,
        live_forwarding_count: usize,
    ) -> Result<Vec<FilterApplyStep>, DomainError> {
        let final_count = live_count
            .saturating_add(self.to_create.len())
            .saturating_sub(self.to_delete.len());
        if final_count > GMAIL_MAX_FILTERS {
            return Err(DomainError::FilterBudgetExceeded {
                account: account.to_owned(),
                count: final_count,
                limit: GMAIL_MAX_FILTERS,
                kind: "total",
            });
        }
        let create_forwarding = self
            .to_create
            .iter()
            .filter(|filter| filter.action.forward.is_some())
            .count();
        let delete_forwarding = self
            .to_delete
            .iter()
            .filter(|live| live.filter.action.forward.is_some())
            .count();
        let final_forwarding = live_forwarding_count
            .saturating_add(create_forwarding)
            .saturating_sub(delete_forwarding);
        if final_forwarding > GMAIL_MAX_FORWARDING_FILTERS {
            return Err(DomainError::FilterBudgetExceeded {
                account: account.to_owned(),
                count: final_forwarding,
                limit: GMAIL_MAX_FORWARDING_FILTERS,
                kind: "forwarding",
            });
        }

        if self.to_create.is_empty() && self.to_delete.is_empty() {
            return Ok(Vec::new());
        }

        let forwarding_fits_before_delete =
            live_forwarding_count.saturating_add(create_forwarding) <= GMAIL_MAX_FORWARDING_FILTERS;
        if live_count.saturating_add(self.to_create.len()) <= GMAIL_MAX_FILTERS
            && forwarding_fits_before_delete
        {
            let mut steps = Vec::new();
            if !self.to_create.is_empty() {
                steps.push(FilterApplyStep::Create(self.to_create.clone()));
            }
            if !self.to_delete.is_empty() {
                steps.push(FilterApplyStep::Delete(self.to_delete.clone()));
            }
            return Ok(steps);
        }

        Ok(interleave_filter_steps(
            &self.to_create,
            &self.to_delete,
            live_count,
            live_forwarding_count,
        ))
    }
}

/// Computes a rename-first, capability-aware [`LabelDiff`] between desired `vocab` (plus labels
/// actively referenced by compiled `desired_filters`) and live Gmail labels.
///
/// Declared `lazy = true` vocabulary labels that already exist live on Gmail are preserved (never
/// scheduled for deletion) and still receive color/visibility updates when supported.
#[must_use]
pub fn diff_labels(
    vocab: &FacetVocab,
    desired_filters: &[CompiledFilter],
    live_labels: &[LiveLabel],
    capabilities: TransportCapabilities,
) -> LabelDiff {
    let required_labels = collect_referenced_user_labels(desired_filters);
    let live_by_name: BTreeMap<&LabelName, &LiveLabel> = live_labels
        .iter()
        .filter(|label| label.is_user)
        .map(|label| (&label.name, label))
        .collect();
    let desired_specs = select_active_desired_labels(vocab, &required_labels, &live_by_name);

    let mut diff = LabelDiff::default();
    let mut handled_live_names: BTreeSet<LabelName> = BTreeSet::new();
    let renamed_targets = plan_label_renames(
        vocab,
        &desired_specs,
        &live_by_name,
        capabilities,
        &mut handled_live_names,
        &mut diff,
    );
    plan_label_updates_and_creates(
        vocab,
        &desired_specs,
        &live_by_name,
        &renamed_targets,
        capabilities,
        &mut handled_live_names,
        &mut diff,
    );
    plan_label_deletes(
        vocab,
        &desired_specs,
        live_labels,
        &handled_live_names,
        capabilities,
        &mut diff,
    );

    diff
}

/// Projects planned [`LabelRenameOp`]s onto a copy of `live_labels` so preview filter diffs
/// canonicalize live filters against post-rename label names without phantom churn.
#[must_use]
pub fn project_renamed_live_labels(
    live_labels: &[LiveLabel],
    renames: &[LabelRenameOp],
) -> Vec<LiveLabel> {
    if renames.is_empty() {
        return live_labels.to_vec();
    }
    let by_id: BTreeMap<&AccountLabelId, &LabelName> = renames
        .iter()
        .map(|rename| (&rename.label_id, &rename.to.name))
        .collect();
    live_labels
        .iter()
        .map(|label| {
            let mut copy = label.clone();
            if let Some(new_name) = by_id.get(&label.id) {
                copy.name = (*new_name).clone();
            }
            copy
        })
        .collect()
}

/// Computes a canonical server-ID-free [`FilterDiff`] between compiled desired filters and live
/// filters, folding unsupported criteria fields when the transport lacks structured flags.
#[must_use]
pub fn diff_filters(
    desired: &[CompiledFilter],
    live: &[LiveFilter],
    capabilities: TransportCapabilities,
) -> FilterDiff {
    let normalize = |criteria: &crate::domain::CompiledCriteria| {
        if capabilities.supports_structured_filter_criteria {
            criteria.clone()
        } else {
            criteria.fold_unsupported_structured_fields()
        }
    };

    let mut live_buckets: BTreeMap<
        (
            crate::domain::CompiledCriteria,
            crate::domain::CompiledAction,
        ),
        Vec<&LiveFilter>,
    > = BTreeMap::new();
    for entry in live {
        let key = (
            normalize(&entry.filter.criteria),
            entry.filter.action.clone(),
        );
        live_buckets.entry(key).or_default().push(entry);
    }

    let mut to_create = Vec::new();
    let mut unchanged_count = 0usize;
    for filter in desired {
        let key = (normalize(&filter.criteria), filter.action.clone());
        if let Some(matches) = live_buckets.get_mut(&key)
            && !matches.is_empty()
        {
            matches.remove(0);
            unchanged_count += 1;
        } else {
            to_create.push(filter.clone());
        }
    }

    let mut to_delete: Vec<LiveFilter> = live_buckets.into_values().flatten().cloned().collect();
    to_delete.sort_by(|left, right| left.id.cmp(&right.id));

    FilterDiff {
        to_create,
        to_delete,
        unchanged_count,
    }
}

fn interleave_filter_steps(
    to_create: &[CompiledFilter],
    to_delete: &[LiveFilter],
    live_count: usize,
    live_forwarding_count: usize,
) -> Vec<FilterApplyStep> {
    let mut steps = Vec::new();
    // Order obsolete forwarding filters first so deleting them frees forwarding slots early.
    let mut remaining_delete: Vec<LiveFilter> = to_delete.to_vec();
    remaining_delete.sort_by_key(|live| live.filter.action.forward.is_none());
    let mut remaining_create: Vec<CompiledFilter> = to_create.to_vec();
    remaining_create.sort_by_key(|filter| filter.action.forward.is_some());

    let mut current_live = live_count;
    let mut current_forwarding = live_forwarding_count;
    let mut create_index = 0usize;
    let mut delete_index = 0usize;

    while create_index < remaining_create.len() || delete_index < remaining_delete.len() {
        let total_headroom = GMAIL_MAX_FILTERS.saturating_sub(current_live);
        let forwarding_headroom = GMAIL_MAX_FORWARDING_FILTERS.saturating_sub(current_forwarding);

        let mut creatable = 0usize;
        let mut used_forwarding = 0usize;
        for candidate in &remaining_create[create_index..] {
            if creatable >= total_headroom {
                break;
            }
            let needs_forwarding = usize::from(candidate.action.forward.is_some());
            if used_forwarding + needs_forwarding > forwarding_headroom {
                break;
            }
            creatable += 1;
            used_forwarding += needs_forwarding;
        }

        if creatable > 0 {
            let chunk = remaining_create[create_index..create_index + creatable].to_vec();
            create_index += creatable;
            current_live += creatable;
            current_forwarding += used_forwarding;
            steps.push(FilterApplyStep::Create(chunk));
        } else if delete_index < remaining_delete.len() {
            let left_creates = remaining_create.len() - create_index;
            let left_deletes = remaining_delete.len() - delete_index;
            let delete_count = if left_creates == 0 {
                left_deletes
            } else {
                left_creates.clamp(1, left_deletes)
            };
            let chunk = remaining_delete[delete_index..delete_index + delete_count].to_vec();
            let freed_forwarding = chunk
                .iter()
                .filter(|live| live.filter.action.forward.is_some())
                .count();
            delete_index += delete_count;
            current_live = current_live.saturating_sub(delete_count);
            current_forwarding = current_forwarding.saturating_sub(freed_forwarding);
            steps.push(FilterApplyStep::Delete(chunk));
        } else {
            break;
        }
    }
    steps
}

fn plan_label_renames(
    vocab: &FacetVocab,
    desired_specs: &BTreeMap<LabelName, LabelSpec>,
    live_by_name: &BTreeMap<&LabelName, &LiveLabel>,
    capabilities: TransportCapabilities,
    handled_live_names: &mut BTreeSet<LabelName>,
    diff: &mut LabelDiff,
) -> BTreeSet<LabelName> {
    let mut renamed_targets = BTreeSet::new();
    let mut explicit_old_names = BTreeSet::new();
    for spec in desired_specs.values() {
        if let Some(old_name) = &spec.renamed_from {
            explicit_old_names.insert(old_name.clone());
        }
    }

    let mut parent_renames: Vec<(LabelName, LabelName)> = Vec::new();
    for spec in desired_specs.values() {
        let Some(old_name) = &spec.renamed_from else {
            continue;
        };
        let Some(old_live) = live_by_name.get(old_name) else {
            continue;
        };
        if live_by_name.contains_key(&spec.name) {
            diff.warnings.push(format!(
                "both `{old_name}` and rename target `{}` exist live; skipping rename and protecting `{old_name}` from deletion",
                spec.name
            ));
            handled_live_names.insert(old_name.clone());
            continue;
        }
        if capabilities.supports_label_rename {
            diff.renames.push(LabelRenameOp {
                label_id: old_live.id.clone(),
                from: old_name.clone(),
                to: spec.clone(),
            });
            handled_live_names.insert(old_name.clone());
            renamed_targets.insert(spec.name.clone());
            parent_renames.push((old_name.clone(), spec.name.clone()));
        } else {
            handled_live_names.insert(old_name.clone());
            diff.warnings.push(format!(
                "transport does not support in-place label rename `{old_name}` -> `{}`; will create `{}` instead and keep `{old_name}`",
                spec.name, spec.name
            ));
        }
    }

    // Expand parent renames to live descendants (`old/sub -> new/sub`) unless already explicitly renamed.
    for (old_parent, new_parent) in &parent_renames {
        let prefix = format!("{}/", old_parent.as_str());
        for (live_name, live_label) in live_by_name {
            let Some(suffix) = live_name.as_str().strip_prefix(&prefix) else {
                continue;
            };
            if explicit_old_names.contains(*live_name) || handled_live_names.contains(*live_name) {
                continue;
            }
            let Ok(child_target) = LabelName::parse(&format!("{}/{suffix}", new_parent.as_str()))
            else {
                continue;
            };
            if live_by_name.contains_key(&child_target) {
                handled_live_names.insert((*live_name).clone());
                continue;
            }
            let child_spec = vocab
                .get(&child_target)
                .cloned()
                .unwrap_or_else(|| bare_ancestor_spec(child_target.clone()));
            diff.renames.push(LabelRenameOp {
                label_id: live_label.id.clone(),
                from: (*live_name).clone(),
                to: child_spec,
            });
            handled_live_names.insert((*live_name).clone());
            renamed_targets.insert(child_target);
        }
    }

    diff.renames.sort_by(|left, right| {
        left.from
            .depth()
            .cmp(&right.from.depth())
            .then_with(|| left.from.cmp(&right.from))
    });
    renamed_targets
}

fn plan_label_updates_and_creates(
    vocab: &FacetVocab,
    desired_specs: &BTreeMap<LabelName, LabelSpec>,
    live_by_name: &BTreeMap<&LabelName, &LiveLabel>,
    renamed_targets: &BTreeSet<LabelName>,
    capabilities: TransportCapabilities,
    handled_live_names: &mut BTreeSet<LabelName>,
    diff: &mut LabelDiff,
) {
    let mut color_warned = false;
    let mut visibility_warned = false;
    let mut planned_creates: BTreeMap<LabelName, LabelSpec> = BTreeMap::new();

    for spec in desired_specs.values() {
        if renamed_targets.contains(&spec.name) {
            ensure_missing_ancestors(
                vocab,
                &spec.name,
                live_by_name,
                renamed_targets,
                &mut planned_creates,
            );
            continue;
        }
        if let Some(live) = live_by_name.get(&spec.name) {
            handled_live_names.insert(spec.name.clone());
            let color_differs = spec.color.is_some() && spec.color != live.color;
            let visibility_differs = (spec.label_list_visibility.is_some()
                && spec.label_list_visibility != live.label_list_visibility)
                || (spec.message_list_visibility.is_some()
                    && spec.message_list_visibility != live.message_list_visibility);
            if color_differs && !capabilities.supports_label_color && !color_warned {
                diff.warnings.push(
                    "transport does not support label colors; skipping color updates".to_owned(),
                );
                color_warned = true;
            }
            if visibility_differs && !capabilities.supports_label_visibility && !visibility_warned {
                diff.warnings.push(
                    "transport does not support label visibility; skipping visibility updates"
                        .to_owned(),
                );
                visibility_warned = true;
            }
            let can_apply_color = color_differs && capabilities.supports_label_color;
            let can_apply_visibility = visibility_differs && capabilities.supports_label_visibility;
            if can_apply_color || can_apply_visibility {
                diff.updates.push(LabelUpdateOp {
                    label_id: live.id.clone(),
                    spec: spec.clone(),
                });
            }
        } else {
            ensure_missing_ancestors(
                vocab,
                &spec.name,
                live_by_name,
                renamed_targets,
                &mut planned_creates,
            );
            planned_creates.insert(spec.name.clone(), spec.clone());
        }
    }

    diff.creates = planned_creates.into_values().collect();
    diff.creates.sort_by(|left, right| {
        left.name
            .depth()
            .cmp(&right.name.depth())
            .then_with(|| left.name.cmp(&right.name))
    });
}

fn ensure_missing_ancestors(
    vocab: &FacetVocab,
    target: &LabelName,
    live_by_name: &BTreeMap<&LabelName, &LiveLabel>,
    renamed_targets: &BTreeSet<LabelName>,
    planned_creates: &mut BTreeMap<LabelName, LabelSpec>,
) {
    for ancestor in target.ancestors() {
        if !live_by_name.contains_key(&ancestor)
            && !renamed_targets.contains(&ancestor)
            && !planned_creates.contains_key(&ancestor)
        {
            let ancestor_spec = vocab
                .get(&ancestor)
                .cloned()
                .unwrap_or_else(|| bare_ancestor_spec(ancestor.clone()));
            planned_creates.insert(ancestor, ancestor_spec);
        }
    }
}

fn plan_label_deletes(
    vocab: &FacetVocab,
    desired_specs: &BTreeMap<LabelName, LabelSpec>,
    live_labels: &[LiveLabel],
    handled_live_names: &BTreeSet<LabelName>,
    capabilities: TransportCapabilities,
    diff: &mut LabelDiff,
) {
    let mut keep_ancestors: BTreeSet<LabelName> = BTreeSet::new();
    for name in desired_specs.keys() {
        keep_ancestors.insert(name.clone());
        for ancestor in name.ancestors() {
            keep_ancestors.insert(ancestor);
        }
    }
    for live in live_labels.iter().filter(|label| label.is_user) {
        if vocab.contains(&live.name) {
            keep_ancestors.insert(live.name.clone());
            for ancestor in live.name.ancestors() {
                keep_ancestors.insert(ancestor);
            }
        }
    }

    for live in live_labels.iter().filter(|label| label.is_user) {
        if handled_live_names.contains(&live.name) || keep_ancestors.contains(&live.name) {
            continue;
        }
        diff.deletes.push(LabelDeleteOp {
            label_id: live.id.clone(),
            name: live.name.clone(),
        });
    }
    diff.deletes.sort_by(|left, right| {
        right
            .name
            .depth()
            .cmp(&left.name.depth())
            .then_with(|| left.name.cmp(&right.name))
    });
    if !diff.deletes.is_empty() && !capabilities.supports_label_delete {
        diff.warnings.push(format!(
            "transport does not support deleting {} unmanaged label(s)",
            diff.deletes.len()
        ));
    }
}

const fn bare_ancestor_spec(name: LabelName) -> LabelSpec {
    LabelSpec {
        name,
        scope_note: String::new(),
        color: None,
        label_list_visibility: None,
        message_list_visibility: None,
        implies: Vec::new(),
        renamed_from: None,
        lazy: true,
    }
}

fn collect_referenced_user_labels(filters: &[CompiledFilter]) -> BTreeSet<LabelName> {
    let mut referenced = BTreeSet::new();
    for filter in filters {
        for label in &filter.action.add_labels {
            if !label.is_system() {
                referenced.insert(label.clone());
            }
        }
    }
    referenced
}

fn select_active_desired_labels(
    vocab: &FacetVocab,
    referenced: &BTreeSet<LabelName>,
    live_by_name: &BTreeMap<&LabelName, &LiveLabel>,
) -> BTreeMap<LabelName, LabelSpec> {
    let mut selected = BTreeMap::new();
    for spec in vocab.iter() {
        let has_live_rename_source = spec
            .renamed_from
            .as_ref()
            .is_some_and(|old| live_by_name.contains_key(old));
        if !spec.lazy
            || referenced.contains(&spec.name)
            || has_live_rename_source
            || live_by_name.contains_key(&spec.name)
        {
            selected.insert(spec.name.clone(), spec.clone());
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use crate::domain::{CompiledAction, CompiledCriteria};

    use super::*;

    fn full_caps() -> TransportCapabilities {
        TransportCapabilities {
            supports_label_color: true,
            supports_label_visibility: true,
            supports_label_rename: true,
            supports_label_delete: true,
            supports_filter_crud: true,
            supports_history_label_deltas: true,
            supports_structured_filter_criteria: true,
        }
    }

    #[test]
    fn label_diff_plans_rename_before_create_and_protects_kept_parents() {
        let vocab = FacetVocab::from_specs([
            LabelSpec {
                name: LabelName::parse("topic/security").unwrap(),
                scope_note: "Security notices".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: Some(LabelName::parse("topic/security-ops").unwrap()),
                lazy: false,
            },
            LabelSpec {
                name: LabelName::parse("circle/eng/alpha").unwrap(),
                scope_note: "Alpha team".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: None,
                lazy: false,
            },
            LabelSpec {
                name: LabelName::parse("topic/finance").unwrap(),
                scope_note: "Finance".to_owned(),
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
                implies: vec![],
                renamed_from: None,
                lazy: true,
            },
        ])
        .unwrap();
        let live = vec![
            LiveLabel {
                id: AccountLabelId::parse("Label_1").unwrap(),
                name: LabelName::parse("topic/security-ops").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
            LiveLabel {
                id: AccountLabelId::parse("Label_2").unwrap(),
                name: LabelName::parse("circle/eng").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
            LiveLabel {
                id: AccountLabelId::parse("Label_3").unwrap(),
                name: LabelName::parse("obsolete/child").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
            LiveLabel {
                id: AccountLabelId::parse("Label_4").unwrap(),
                name: LabelName::parse("topic/finance").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
        ];

        let diff = diff_labels(&vocab, &[], &live, full_caps());
        let create_names: Vec<&str> = diff.creates.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(diff.renames.len(), 1);
        assert_eq!(create_names, vec!["circle", "topic", "circle/eng/alpha"]);
        assert_eq!(diff.deletes.len(), 1);
        assert_eq!(diff.deletes[0].name.as_str(), "obsolete/child");
    }

    #[test]
    fn lazy_label_with_absent_renamed_from_is_not_created_eagerly() {
        let vocab = FacetVocab::from_specs([LabelSpec {
            name: LabelName::parse("topic/new").unwrap(),
            scope_note: "Lazy topic".to_owned(),
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
            implies: vec![],
            renamed_from: Some(LabelName::parse("topic/old").unwrap()),
            lazy: true,
        }])
        .unwrap();

        let diff = diff_labels(&vocab, &[], &[], full_caps());
        assert_eq!(diff.renames, Vec::new());
        assert_eq!(diff.creates, Vec::new());
        assert_eq!(diff.deletes, Vec::new());
    }

    #[test]
    fn parent_rename_expands_to_live_descendants_parents_first() {
        let vocab = FacetVocab::from_specs([LabelSpec {
            name: LabelName::parse("topic/new").unwrap(),
            scope_note: "Renamed parent".to_owned(),
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
            implies: vec![],
            renamed_from: Some(LabelName::parse("topic/old").unwrap()),
            lazy: false,
        }])
        .unwrap();
        let live = vec![
            LiveLabel {
                id: AccountLabelId::parse("L_parent").unwrap(),
                name: LabelName::parse("topic/old").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
            LiveLabel {
                id: AccountLabelId::parse("L_child").unwrap(),
                name: LabelName::parse("topic/old/sub").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
        ];

        let diff = diff_labels(&vocab, &[], &live, full_caps());
        let pairs: Vec<(&str, &str)> = diff
            .renames
            .iter()
            .map(|op| (op.from.as_str(), op.to.name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("topic/old", "topic/new"),
                ("topic/old/sub", "topic/new/sub")
            ]
        );
        assert_eq!(diff.deletes, Vec::new());
    }

    #[test]
    fn diff_filters_folds_structured_fields_and_deduplicates_live_duplicates() {
        let desired = vec![CompiledFilter {
            criteria: CompiledCriteria {
                from: Some("alerts@example.com".to_owned()),
                negated_query: Some("noise".to_owned()),
                exclude_chats: true,
                ..CompiledCriteria::default()
            },
            action: CompiledAction {
                add_labels: BTreeSet::from([LabelName::parse("kind/alert").unwrap()]),
                ..CompiledAction::default()
            },
            source_rule_ids: vec!["r1".to_owned()],
        }];
        let folded_live_filter = CompiledFilter {
            criteria: CompiledCriteria {
                from: Some("alerts@example.com".to_owned()),
                query: Some("-(noise) -is:chat".to_owned()),
                ..CompiledCriteria::default()
            },
            action: CompiledAction {
                add_labels: BTreeSet::from([LabelName::parse("kind/alert").unwrap()]),
                ..CompiledAction::default()
            },
            source_rule_ids: vec![],
        };
        let live = vec![
            LiveFilter {
                id: "f1".to_owned(),
                filter: folded_live_filter.clone(),
            },
            LiveFilter {
                id: "f2".to_owned(),
                filter: folded_live_filter,
            },
        ];
        let mut caps = full_caps();
        caps.supports_structured_filter_criteria = false;

        let diff = diff_filters(&desired, &live, caps);
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.to_create, Vec::new());
        assert_eq!(diff.to_delete.len(), 1);
        assert_eq!(diff.to_delete[0].id, "f2");
    }

    #[test]
    fn filter_diff_interleaves_chunks_under_20_forwarding_cap() {
        let to_create: Vec<CompiledFilter> = (0..4)
            .map(|index| CompiledFilter {
                criteria: CompiledCriteria {
                    from: Some(format!("new-fwd-{index}@example.com")),
                    ..CompiledCriteria::default()
                },
                action: CompiledAction {
                    forward: Some(
                        crate::domain::EmailAddress::parse(&format!("dest-{index}@example.com"))
                            .unwrap(),
                    ),
                    ..CompiledAction::default()
                },
                source_rule_ids: vec![format!("fwd_new_{index}")],
            })
            .collect();
        let to_delete: Vec<LiveFilter> = (0..4)
            .map(|index| LiveFilter {
                id: format!("fwd_old_{index}"),
                filter: CompiledFilter {
                    criteria: CompiledCriteria {
                        from: Some(format!("old-fwd-{index}@example.com")),
                        ..CompiledCriteria::default()
                    },
                    action: CompiledAction {
                        forward: Some(
                            crate::domain::EmailAddress::parse(&format!(
                                "old-dest-{index}@example.com"
                            ))
                            .unwrap(),
                        ),
                        ..CompiledAction::default()
                    },
                    source_rule_ids: vec![],
                },
            })
            .collect();
        let diff = FilterDiff {
            to_create,
            to_delete,
            unchanged_count: 18,
        };

        let schedule = diff.apply_schedule("corp", 20, 18).unwrap();
        assert_eq!(schedule.len(), 4);
        assert!(matches!(&schedule[0], FilterApplyStep::Create(batch) if batch.len() == 2));
        assert!(matches!(&schedule[1], FilterApplyStep::Delete(batch) if batch.len() == 2));
        assert!(matches!(&schedule[3], FilterApplyStep::Delete(batch) if batch.len() == 2));
    }

    #[test]
    fn filter_diff_interleaves_chunks_when_create_plus_live_exceeds_1000() {
        let to_create: Vec<CompiledFilter> = (0..10)
            .map(|index| CompiledFilter {
                criteria: CompiledCriteria {
                    from: Some(format!("new-{index}@example.com")),
                    ..CompiledCriteria::default()
                },
                action: CompiledAction::default(),
                source_rule_ids: vec![format!("new_{index}")],
            })
            .collect();
        let to_delete: Vec<LiveFilter> = (0..10)
            .map(|index| LiveFilter {
                id: format!("old_{index}"),
                filter: CompiledFilter {
                    criteria: CompiledCriteria {
                        from: Some(format!("old-{index}@example.com")),
                        ..CompiledCriteria::default()
                    },
                    action: CompiledAction::default(),
                    source_rule_ids: vec![],
                },
            })
            .collect();
        let diff = FilterDiff {
            to_create,
            to_delete,
            unchanged_count: 985,
        };

        let schedule = diff.apply_schedule("corp", 995, 0).unwrap();
        assert_eq!(schedule.len(), 4);
        assert!(matches!(&schedule[0], FilterApplyStep::Create(batch) if batch.len() == 5));
        assert!(matches!(&schedule[1], FilterApplyStep::Delete(batch) if batch.len() == 5));
        assert!(matches!(&schedule[3], FilterApplyStep::Delete(batch) if batch.len() == 5));
    }
}
