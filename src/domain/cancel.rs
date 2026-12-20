//! Cooperative cancellation token polled across long-running loops.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::error::DomainError;

/// Shared cooperative cancellation flag polled by compilation, sync, and sweep loops.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    /// Creates an uncancelled token for unit tests.
    #[cfg(test)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a token backed by a caller-supplied atomic signal flag (e.g., `SIGINT`/`SIGTERM`).
    #[must_use]
    pub const fn from_shared(flag: Arc<AtomicBool>) -> Self {
        Self { flag }
    }

    /// Returns `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    /// Returns `Err(DomainError::Cancelled)` if cancellation has been requested.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Cancelled`] once the underlying atomic flag is set.
    pub fn check(&self) -> Result<(), DomainError> {
        if self.is_cancelled() {
            Err(DomainError::Cancelled)
        } else {
            Ok(())
        }
    }
}
