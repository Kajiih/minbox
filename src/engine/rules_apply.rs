//! Rename-first, cap-safe Layer 1 label & filter diff, apply, and live blast-radius simulation.

use std::collections::BTreeSet;

use crate::compile::{
    AccountRulesDiff, FilterApplyStep, compile_account_filters, diff_filters, diff_labels,
    project_renamed_live_labels,
};
use crate::domain::{
    CancelToken, MailboxTransport, ProfileConfig, RulesApplySummary, RulesSimulateRow,
};

const SIMULATE_SAMPLE_LIMIT: usize = 50;
const SIMULATE_SUBJECT_PREVIEW: usize = 5;

/// Options controlling `minbox rules apply`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RulesApplyOptions {
    /// Print planned actions without mutating Gmail.
    pub dry_run: bool,
    /// Allow deleting unmanaged user labels children-first after filter sync.
    pub remove_labels: bool,
}

/// Computes live label and filter diffs for every account in `profile` without mutating Gmail.
///
/// # Errors
///
/// Returns an error if rule compilation or transport queries fail.
pub fn diff_profile_rules(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    cancel: &CancelToken,
) -> Result<Vec<AccountRulesDiff>, String> {
    let capabilities = transport.capabilities();
    let mut diffs = Vec::with_capacity(profile.accounts.len());
    for account_config in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let plan = compile_account_filters(profile, &account_config.id)
            .map_err(|error| error.to_string())?;
        let live_labels = transport
            .list_labels(&account_config.id, cancel)
            .map_err(|error| error.to_string())?;
        let label_diff = diff_labels(&profile.vocab, &plan.filters, &live_labels, capabilities);
        // Project planned renames onto a preview copy of live labels so filters pointing at
        // renamed label IDs do not report phantom delete+create churn during diff / dry-run.
        let projected_labels = project_renamed_live_labels(&live_labels, &label_diff.renames);
        let live_filters = transport
            .list_filters(&account_config.id, &projected_labels, cancel)
            .map_err(|error| error.to_string())?;
        let filter_diff = diff_filters(&plan.filters, &live_filters, capabilities);
        let live_forwarding_count = live_filters
            .iter()
            .filter(|entry| entry.filter.action.forward.is_some())
            .count();
        diffs.push(AccountRulesDiff {
            account: account_config.id.clone(),
            labels: label_diff,
            filters: filter_diff,
            live_filter_count: live_filters.len(),
            live_forwarding_count,
        });
    }
    Ok(diffs)
}

/// Applies Layer 1 labels and filters in strict rename-first, cap-safe order:
/// 1a. Label renames + color/visibility updates (`update_label`).
/// 1b. Truly new labels parents-first (`create_label`).
/// 2. Interleaved filter creates/deletes staying `<= 1,000` live filters.
/// 3. Removed user labels children-first (only when `options.remove_labels` is `true`).
///
/// # Errors
///
/// Returns an error on compilation, budget overflow, transport failure, or cancellation.
pub fn apply_profile_rules(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    options: RulesApplyOptions,
    cancel: &CancelToken,
) -> Result<RulesApplySummary, String> {
    let diffs = diff_profile_rules(profile, transport, cancel)?;
    let capabilities = transport.capabilities();
    let mut outcome = RulesApplySummary {
        dry_run: options.dry_run,
        ..RulesApplySummary::default()
    };
    if options.remove_labels
        && !capabilities.supports_label_delete
        && diffs.iter().any(|diff| !diff.labels.deletes.is_empty())
    {
        return Err(
            "transport does not support deleting labels; re-run without `--remove-labels`"
                .to_owned(),
        );
    }
    if options.dry_run {
        for account_diff in &diffs {
            let _ = account_diff
                .filters
                .apply_schedule(
                    account_diff.account.as_str(),
                    account_diff.live_filter_count,
                    account_diff.live_forwarding_count,
                )
                .map_err(|error| error.to_string())?;
            outcome.labels_renamed += account_diff.labels.renames.len();
            outcome.labels_updated += account_diff.labels.updates.len();
            outcome.labels_created += account_diff.labels.creates.len();
            if options.remove_labels && capabilities.supports_label_delete {
                outcome.labels_deleted += account_diff.labels.deletes.len();
            }
            outcome.filters_created += account_diff.filters.to_create.len();
            outcome.filters_deleted += account_diff.filters.to_delete.len();
        }
        return Ok(outcome);
    }

    for account_diff in &diffs {
        cancel.check().map_err(|error| error.to_string())?;
        apply_single_account_rules(
            profile,
            transport,
            account_diff,
            options,
            capabilities,
            cancel,
            &mut outcome,
        )?;
    }

    Ok(outcome)
}

fn apply_single_account_rules(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    account_diff: &AccountRulesDiff,
    options: RulesApplyOptions,
    capabilities: crate::domain::TransportCapabilities,
    cancel: &CancelToken,
    outcome: &mut RulesApplySummary,
) -> Result<(), String> {
    let account = &account_diff.account;
    let plan = compile_account_filters(profile, account).map_err(|error| error.to_string())?;

    apply_account_labels(
        profile,
        transport,
        account_diff,
        &plan.filters,
        capabilities,
        cancel,
        outcome,
    )?;

    // Step 2: Re-fetch labels and filters after step 1 so filters pointing at in-place renamed
    // label IDs match without duplicate-creation HTTP 400 errors.
    let fresh_labels = transport
        .list_labels(account, cancel)
        .map_err(|error| error.to_string())?;
    let fresh_filters = transport
        .list_filters(account, &fresh_labels, cancel)
        .map_err(|error| error.to_string())?;
    let fresh_filter_diff = diff_filters(&plan.filters, &fresh_filters, capabilities);
    let fresh_forwarding_count = fresh_filters
        .iter()
        .filter(|entry| entry.filter.action.forward.is_some())
        .count();

    let schedule = fresh_filter_diff
        .apply_schedule(
            account.as_str(),
            fresh_filters.len(),
            fresh_forwarding_count,
        )
        .map_err(|error| error.to_string())?;
    for step in schedule {
        cancel.check().map_err(|error| error.to_string())?;
        match step {
            FilterApplyStep::Create(batch) => {
                for filter in &batch {
                    let _ = transport
                        .create_filter(account, filter, &fresh_labels, cancel)
                        .map_err(|error| error.to_string())?;
                    outcome.filters_created += 1;
                }
            }
            FilterApplyStep::Delete(batch) => {
                for live_filter in &batch {
                    transport
                        .delete_filter(account, &live_filter.id, cancel)
                        .map_err(|error| error.to_string())?;
                    outcome.filters_deleted += 1;
                }
            }
        }
    }

    // Step 3: Recompute deletion candidates from fresh post-rename labels so kept children
    // whose IDs survived a parent rename are never deleted.
    if options.remove_labels && capabilities.supports_label_delete {
        let final_label_diff =
            diff_labels(&profile.vocab, &plan.filters, &fresh_labels, capabilities);
        for deletion in &final_label_diff.deletes {
            transport
                .delete_label(account, &deletion.label_id, cancel)
                .map_err(|error| error.to_string())?;
            outcome.labels_deleted += 1;
        }
    }
    Ok(())
}

fn apply_account_labels(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    account_diff: &AccountRulesDiff,
    desired_filters: &[crate::domain::CompiledFilter],
    capabilities: crate::domain::TransportCapabilities,
    cancel: &CancelToken,
    outcome: &mut RulesApplySummary,
) -> Result<(), String> {
    let account = &account_diff.account;
    // Step 1a: Create any missing parent ancestors needed by rename targets first, then
    // execute renames parents-first while re-fetching live labels so recursive child renames
    // performed by Gmail are observed before creating or deleting anything.
    let rename_ancestors: BTreeSet<_> = account_diff
        .labels
        .renames
        .iter()
        .flat_map(|rename| rename.to.name.ancestors())
        .collect();
    for spec in &account_diff.labels.creates {
        if rename_ancestors.contains(&spec.name) {
            let _ = transport
                .create_label(account, spec, cancel)
                .map_err(|error| error.to_string())?;
            outcome.labels_created += 1;
        }
    }
    for rename in &account_diff.labels.renames {
        let current_labels = transport
            .list_labels(account, cancel)
            .map_err(|error| error.to_string())?;
        let already_renamed = current_labels
            .iter()
            .any(|live| live.id == rename.label_id && live.name == rename.to.name);
        if already_renamed {
            continue;
        }
        let _ = transport
            .update_label(account, &rename.label_id, &rename.to, cancel)
            .map_err(|error| error.to_string())?;
        outcome.labels_renamed += 1;
    }

    // Step 1b: Re-fetch live labels after renames and recompute remaining updates/creates so
    // recursively renamed child labels are never re-created or dropped.
    let post_rename_labels = transport
        .list_labels(account, cancel)
        .map_err(|error| error.to_string())?;
    let post_rename_diff = diff_labels(
        &profile.vocab,
        desired_filters,
        &post_rename_labels,
        capabilities,
    );
    for update in &post_rename_diff.updates {
        let _ = transport
            .update_label(account, &update.label_id, &update.spec, cancel)
            .map_err(|error| error.to_string())?;
        outcome.labels_updated += 1;
    }
    for spec in &post_rename_diff.creates {
        let _ = transport
            .create_label(account, spec, cancel)
            .map_err(|error| error.to_string())?;
        outcome.labels_created += 1;
    }
    Ok(())
}

/// Runs a live read-only Gmail search preview for every compiled rule (including `RawQuery` rules).
///
/// # Errors
///
/// Returns an error if rule compilation or Gmail search fails.
pub fn simulate_profile_rules(
    profile: &ProfileConfig,
    transport: &dyn MailboxTransport,
    rule_filter: Option<&str>,
    cancel: &CancelToken,
) -> Result<Vec<RulesSimulateRow>, String> {
    let mut rows = Vec::new();
    for account_config in &profile.accounts {
        cancel.check().map_err(|error| error.to_string())?;
        let plan = compile_account_filters(profile, &account_config.id)
            .map_err(|error| error.to_string())?;
        let live_labels = transport
            .list_labels(&account_config.id, cancel)
            .map_err(|error| error.to_string())?;

        for filter in &plan.filters {
            if let Some(wanted) = rule_filter
                && !filter.source_rule_ids.iter().any(|id| id == wanted)
            {
                continue;
            }
            let query = filter.criteria.to_search_query();
            let search = transport
                .search_ids(&account_config.id, &query, SIMULATE_SAMPLE_LIMIT, cancel)
                .map_err(|error| error.to_string())?;
            let preview_ids: Vec<_> = search
                .message_ids
                .iter()
                .take(SIMULATE_SUBJECT_PREVIEW)
                .cloned()
                .collect();
            let sample_subjects = if preview_ids.is_empty() {
                Vec::new()
            } else {
                transport
                    .fetch_metadata(&account_config.id, &preview_ids, &live_labels, cancel)
                    .map_err(|error| error.to_string())?
                    .into_iter()
                    .map(|meta| meta.subject)
                    .collect()
            };
            rows.push(RulesSimulateRow {
                account: account_config.id.clone(),
                rule_ids: filter.source_rule_ids.clone(),
                query,
                matched_count: search.message_ids.len(),
                truncated: search.truncated,
                sample_subjects,
            });
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use crate::adapter::fake::FakeMailboxTransport;
    use crate::domain::{
        AccountConfig, AccountId, AccountLabelId, AccountScope, AiPolicy, EmailAddress, FacetVocab,
        FilterAction, FilterAtom, FilterDelivery, FilterExpr, LabelName, LabelSpec, LiveLabel,
        RuleSpec, SweepSettings, TransportKind,
    };

    use super::*;

    #[test]
    fn apply_converges_to_zero_post_apply_diff_with_in_place_rename() {
        let vocab = FacetVocab::from_specs([LabelSpec {
            name: LabelName::parse("topic/security").unwrap(),
            scope_note: "Security notices".to_owned(),
            color: None,
            label_list_visibility: None,
            message_list_visibility: None,
            implies: vec![],
            renamed_from: Some(LabelName::parse("topic/security-ops").unwrap()),
            lazy: false,
        }])
        .unwrap();
        let profile = ProfileConfig {
            profile_name: "corp".to_owned(),
            state_dir: None,
            transport: TransportKind::Gog {
                bin: None,
                disabled_commands: vec![],
            },
            ai_policy: AiPolicy::Off,
            enable_direct_trash: false,
            accounts: vec![AccountConfig {
                id: AccountId::parse("corp").unwrap(),
                email: EmailAddress::parse("me@example.com").unwrap(),
                aliases: vec![],
            }],
            vocab,
            rules: vec![RuleSpec {
                id: "sec".to_owned(),
                description: "Security".to_owned(),
                accounts: AccountScope::All,
                expr: FilterExpr::Atom(FilterAtom::From("sec@example.com".to_owned())),
                exclude_rules: vec![],
                action: FilterAction {
                    add_labels: vec![LabelName::parse("topic/security").unwrap()],
                    delivery: FilterDelivery::Archive,
                    ..FilterAction::default()
                },
                untestable_offline: false,
            }],
            tests: vec![],
            sweeps: SweepSettings::default(),
            resolvers: vec![],
        };

        let account = AccountId::parse("corp").unwrap();
        let transport = FakeMailboxTransport::new();
        transport.seed_label(
            &account,
            LiveLabel {
                id: AccountLabelId::parse("Label_1").unwrap(),
                name: LabelName::parse("topic/security-ops").unwrap(),
                is_user: true,
                color: None,
                label_list_visibility: None,
                message_list_visibility: None,
            },
        );

        let cancel = CancelToken::new();
        let applied = apply_profile_rules(
            &profile,
            &transport,
            RulesApplyOptions {
                dry_run: false,
                remove_labels: false,
            },
            &cancel,
        )
        .unwrap();
        let post_diff = diff_profile_rules(&profile, &transport, &cancel).unwrap();

        assert_eq!(applied.labels_renamed, 1);
        assert_eq!(applied.filters_created, 1);
        assert_eq!(post_diff[0].labels, crate::compile::LabelDiff::default());
        assert_eq!(
            post_diff[0].filters,
            crate::compile::FilterDiff {
                unchanged_count: 1,
                ..crate::compile::FilterDiff::default()
            }
        );
    }
}
