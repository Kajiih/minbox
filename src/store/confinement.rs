//! POSIX `O_NOFOLLOW` / `0o600` confinement, atomic writes, `fsync`, and `UID 0` safety guards.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    FileType, Mode, OFlags, Stat, fchmod, fstat, fsync, open, openat, renameat, unlinkat,
};
use rustix::process::geteuid;
use sha2::{Digest as _, Sha256};

const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const MODE_PERMISSION_MASK: u32 = 0o7777;
const SHA256_DIGEST_LEN: usize = 32;
const MAX_STATE_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Opens an existing `dir` read-only with `O_NOFOLLOW | O_DIRECTORY` and `UID 0` verification
/// (`Ok(None)` on `ENOENT`), ensuring read-only operations never traverse symlinks.
///
/// # Errors
///
/// Returns a descriptive error string if `dir` is a symlink, not a directory, or violates `UID 0`
/// confinement.
pub fn open_confined_dir_readonly(dir: &Path) -> Result<Option<OwnedFd>, String> {
    let dir_fd = match open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(format!(
                "cannot open state dir `{}`: {error}",
                dir.display()
            ));
        }
    };
    let stat = fstat(&dir_fd)
        .map_err(|error| format!("cannot stat state dir `{}`: {error}", dir.display()))?;
    verify_uid_when_root(&stat, dir)?;
    Ok(Some(dir_fd))
}

/// Ensures `dir` exists as a real non-symlink directory (`0o700`), rejecting root-on-user misuse.
///
/// # Errors
///
/// Returns a descriptive error string if the directory cannot be created, is a symlink, or
/// violates `UID 0` ownership confinement.
pub fn ensure_confined_dir(dir: &Path) -> Result<OwnedFd, String> {
    fs::create_dir_all(dir)
        .map_err(|error| format!("cannot create state dir `{}`: {error}", dir.display()))?;
    let dir_fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("cannot open state dir `{}`: {error}", dir.display()))?;
    let stat = fstat(&dir_fd)
        .map_err(|error| format!("cannot stat state dir `{}`: {error}", dir.display()))?;
    verify_uid_when_root(&stat, dir)?;
    fchmod_fd(dir_fd.as_fd(), PRIVATE_DIR_MODE, dir)?;
    Ok(dir_fd)
}

/// Atomically writes `bytes` to `file_name` inside confined `dir_fd` (`0o600`, `O_NOFOLLOW`, `fsync`, `renameat`).
///
/// # Errors
///
/// Returns a descriptive error string on filesystem or permission failures.
pub fn write_atomic_private(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<[u8; SHA256_DIGEST_LEN], String> {
    let digest = sha256_bytes(bytes);
    let temp_name = format!(
        ".{file_name}.tmp-{}-{:02x}{:02x}{:02x}{:02x}",
        std::process::id(),
        digest[0],
        digest[1],
        digest[2],
        digest[3]
    );
    let temp_fd = openat(
        dir_fd,
        &temp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix_mode(PRIVATE_FILE_MODE),
    )
    .map_err(|error| {
        format!(
            "cannot create temp file `{}`: {error}",
            dir_path.join(&temp_name).display()
        )
    })?;

    let temp_path = dir_path.join(&temp_name);
    let write_outcome = (|| -> Result<(), String> {
        fchmod_fd(temp_fd.as_fd(), PRIVATE_FILE_MODE, &temp_path)?;
        let mut file = File::from(temp_fd);
        file.write_all(bytes)
            .map_err(|error| format!("cannot write `{}`: {error}", temp_path.display()))?;
        fsync_fd(file.as_fd(), &temp_path)?;
        Ok(())
    })();

    if let Err(error) = write_outcome {
        let _ = unlinkat(dir_fd, &temp_name, rustix::fs::AtFlags::empty());
        return Err(error);
    }

    if let Err(error) = renameat(dir_fd, &temp_name, dir_fd, file_name) {
        let _ = unlinkat(dir_fd, &temp_name, rustix::fs::AtFlags::empty());
        return Err(format!(
            "cannot rename `{}` into `{}`: {error}",
            temp_path.display(),
            dir_path.join(file_name).display()
        ));
    }
    fsync_fd(dir_fd, dir_path)?;
    Ok(digest)
}

/// Result of reading an optional private state file under `O_NOFOLLOW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateFileRead {
    /// File does not exist (`ENOENT`).
    Missing,
    /// Regular file read cleanly within the `16 MiB` limit.
    Present(Vec<u8>),
}

/// Reads an optional private file (`O_NOFOLLOW`) capped at `16 MiB`.
///
/// # Errors
///
/// Returns a descriptive error string on symlink (`ELOOP`), oversize file, or I/O error.
pub fn read_optional_private(path: &Path) -> Result<PrivateFileRead, String> {
    let owned_fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(PrivateFileRead::Missing),
        Err(error) => return Err(format!("cannot open `{}`: {error}", path.display())),
    };
    let stat =
        fstat(&owned_fd).map_err(|error| format!("cannot stat `{}`: {error}", path.display()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    let file = File::from(owned_fd);
    let mut bytes = Vec::new();
    let cap = (MAX_STATE_FILE_BYTES as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read `{}`: {error}", path.display()))?;
    if bytes.len() > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "`{}` exceeds {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        ));
    }
    Ok(PrivateFileRead::Present(bytes))
}

/// Checks whether `path` is a regular non-symlink file suitable for read-only opening (`Ok(false)`
/// on `ENOENT`, `Err` on symlink, non-regular file, or permission error).
///
/// # Errors
///
/// Returns a descriptive error string on symlink (`ELOOP`), non-regular file, or OS error.
pub fn check_regular_file_no_follow(path: &Path) -> Result<bool, String> {
    let owned_fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(error) => return Err(format!("cannot open `{}`: {error}", path.display())),
    };
    let stat =
        fstat(&owned_fd).map_err(|error| format!("cannot stat `{}`: {error}", path.display()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    Ok(true)
}

/// Opens or creates a `0o600` regular file inside `dir_fd` with `O_NOFOLLOW | O_CLOEXEC`.
///
/// # Errors
///
/// Returns a descriptive error string if the path is a symlink or cannot be opened/created.
pub fn open_or_create_private_rw(
    dir_fd: BorrowedFd<'_>,
    dir_path: &Path,
    file_name: &str,
) -> Result<File, String> {
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let target = dir_path.join(file_name);
    for _ in 0..8 {
        match openat(dir_fd, file_name, flags, Mode::empty()) {
            Ok(fd) => {
                let stat = fstat(&fd)
                    .map_err(|error| format!("cannot stat `{}`: {error}", target.display()))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(format!("`{}` is not a regular file", target.display()));
                }
                fchmod_fd(fd.as_fd(), PRIVATE_FILE_MODE, &target)?;
                return Ok(File::from(fd));
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(format!("cannot open `{}`: {error}", target.display())),
        }
        match openat(
            dir_fd,
            file_name,
            flags | OFlags::CREATE | OFlags::EXCL,
            rustix_mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => {
                fchmod_fd(fd.as_fd(), PRIVATE_FILE_MODE, &target)?;
                return Ok(File::from(fd));
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(format!("cannot create `{}`: {error}", target.display())),
        }
    }
    Err(format!(
        "exhausted retries opening `{}`",
        PathBuf::from(&target).display()
    ))
}

fn sha256_bytes(bytes: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn verify_uid_when_root(stat: &Stat, path: &Path) -> Result<(), String> {
    if geteuid().is_root() && stat.st_uid != 0 {
        return Err(format!(
            "refusing to operate as root on non-root state dir `{}` (uid {})",
            path.display(),
            stat.st_uid
        ));
    }
    Ok(())
}

fn fchmod_fd(fd: BorrowedFd<'_>, bits: u32, path: &Path) -> Result<(), String> {
    fchmod(fd, rustix_mode(bits)).map_err(|error| {
        format!(
            "cannot chmod `0o{bits:04o}` on `{}`: {error}",
            path.display()
        )
    })
}

fn fsync_fd(fd: BorrowedFd<'_>, path: &Path) -> Result<(), String> {
    loop {
        match fsync(fd) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(format!("fsync failed on `{}`: {error}", path.display())),
        }
    }
}

const fn rustix_mode(bits: u32) -> Mode {
    #[cfg(target_os = "macos")]
    #[expect(clippy::cast_possible_truncation, reason = "macOS mode_t is u16")]
    let raw = (bits & MODE_PERMISSION_MASK) as u16;
    #[cfg(not(target_os = "macos"))]
    let raw = bits & MODE_PERMISSION_MASK;
    Mode::from_bits_truncate(raw)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn atomic_private_write_and_read_round_trip() {
        let dir = tempdir().unwrap();
        let dir_fd = ensure_confined_dir(dir.path()).unwrap();
        let digest = write_atomic_private(
            dir_fd.as_fd(),
            dir.path(),
            "heartbeat.json",
            b"{\"ok\":true}\n",
        )
        .unwrap();
        let read_back = read_optional_private(&dir.path().join("heartbeat.json")).unwrap();

        assert_eq!(
            read_back,
            PrivateFileRead::Present(b"{\"ok\":true}\n".to_vec())
        );
        assert_eq!(digest, sha256_bytes(b"{\"ok\":true}\n"));
    }

    #[test]
    fn read_optional_private_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        fs::write(&target, b"data").unwrap();
        symlink(&target, &link).unwrap();

        assert!(read_optional_private(&link).is_err());
    }
}
