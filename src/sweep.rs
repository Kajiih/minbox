//! Pure Layer 2A deterministic stateful sweep planners and conflict-safe mutation composition.

omnicoach_arch::architecture_component!(Sweep);

mod calendar;
mod compose;
mod docs;
mod lifecycle;
mod resolver;
mod thread;

pub use self::calendar::{needs_full_calendar, plan_calendar_dedup};
pub use self::compose::compose_mutations;
pub use self::docs::{is_doc_comment_message, plan_docs_resolved};
pub use self::lifecycle::plan_archive_read;
pub use self::resolver::{
    ResolverPlanContext, extract_item_id, plan_historical_alert_queries, plan_resolver_actions,
    resolver_sweep_name,
};
pub use self::thread::plan_thread_continuity;
