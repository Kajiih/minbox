//! Non-blocking single-writer advisory lock using `std::fs::File::try_lock`.

use std::fs::File;
use std::path::Path;

use rustix::fd::BorrowedFd;

use super::confinement::open_or_create_private_rw;

const LOCK_FILE_NAME: &str = "state.lock";

/// Exclusive advisory lock guard held by [`super::handle::LockedTxnStore`].
#[derive(Debug)]
pub struct AdvisoryLock {
    _file: File,
}

impl AdvisoryLock {
    /// Acquires a non-blocking exclusive advisory lock on `<state_dir>/state.lock`.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string if another writer holds the lock or the lock file
    /// cannot be opened safely.
    pub fn try_acquire(dir_fd: BorrowedFd<'_>, dir_path: &Path) -> Result<Self, String> {
        let file = open_or_create_private_rw(dir_fd, dir_path, LOCK_FILE_NAME)?;
        file.try_lock().map_err(|error| {
            format!(
                "another minbox writer holds `{}`: {error}",
                dir_path.join(LOCK_FILE_NAME).display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use rustix::fd::AsFd as _;
    use tempfile::tempdir;

    use crate::store::confinement::ensure_confined_dir;

    use super::*;

    #[test]
    fn second_writer_fails_fast_while_first_holds_lock() {
        let dir = tempdir().unwrap();
        let dir_fd = ensure_confined_dir(dir.path()).unwrap();
        let _first = AdvisoryLock::try_acquire(dir_fd.as_fd(), dir.path()).unwrap();
        let second = AdvisoryLock::try_acquire(dir_fd.as_fd(), dir.path());

        assert!(second.is_err());
    }

    #[test]
    fn lock_can_be_reacquired_after_guard_is_dropped() {
        let dir = tempdir().unwrap();
        let dir_fd = ensure_confined_dir(dir.path()).unwrap();
        let first = AdvisoryLock::try_acquire(dir_fd.as_fd(), dir.path()).unwrap();
        drop(first);

        assert!(AdvisoryLock::try_acquire(dir_fd.as_fd(), dir.path()).is_ok());
    }
}
