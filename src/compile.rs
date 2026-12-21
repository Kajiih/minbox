//! Pure Layer 1 filter compiler, canonical diff engine, and offline simulator.

omnicoach_arch::architecture_component!(Compile);

mod diff;
mod simplify;
mod simulate;
mod split;

pub use self::diff::{
    AccountRulesDiff, FilterApplyStep, diff_filters, diff_labels, project_renamed_live_labels,
};
#[cfg(test)]
pub use self::diff::{FilterDiff, LabelDiff, LabelRenameOp};
pub use self::simulate::{
    ImpliedQueryRow, RuleTestReport, build_implied_queries, count_rule_hits_on_messages,
    message_matches_any_rule, run_offline_tests,
};
pub use self::split::compile_account_filters;
