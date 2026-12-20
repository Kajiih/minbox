//! Capability-split, serde-free SQLite WAL store, POSIX confinement, advisory lock, and ledger.

architecture_component!(Store);

mod confinement;
mod handle;
mod history;
mod ledger;
mod lock;
mod schema;

pub use self::handle::{LockedTxnStore, ReadOnlyStore};
pub use self::schema::now_epoch_secs;
