//! One process per account database.
//!
//! Two processes that change protocol state through the same database
//! overwrite each other's sessions (the last write wins, and later messages
//! fail to decrypt), and two WebSocket connections for one device evict each
//! other. A process that connects to the service or changes protocol state
//! therefore holds an [`InstanceLock`] for as long as it runs. Read-only
//! commands do not take it.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::error::{Result, StoreError};

/// An exclusive advisory lock on `<database>.lock`, released when dropped
/// (or when the process exits, however it exits).
#[derive(Debug)]
pub struct InstanceLock {
    path: PathBuf,
    // Held open: closing the file releases the lock.
    _file: File,
}

impl InstanceLock {
    /// Take the lock for the database at `db_path`, or fail at once with
    /// [`StoreError::InUse`] if another process holds it.
    pub fn acquire(db_path: &Path) -> Result<Self> {
        let mut path = db_path.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let file = crate::files::private_open_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        if !try_lock_exclusive(&file)? {
            return Err(StoreError::InUse(path));
        }
        Ok(Self { path, _file: file })
    }

    /// The lock file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Try to take an exclusive `flock` without waiting. `Ok(false)` means
/// another open file description (in this or another process) holds it.
#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;

    // SAFETY: `flock` only reads the descriptor, which `file` keeps open
    // for the duration of the call.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Without `flock` (not a supported platform today), no lock is taken.
#[cfg(not(unix))]
fn try_lock_exclusive(_file: &File) -> std::io::Result<bool> {
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("signal-rs-lock-{name}-{}.db", std::process::id()))
    }

    #[test]
    fn a_second_holder_is_refused_until_the_first_is_dropped() {
        let path = db_path("second");
        let first = InstanceLock::acquire(&path).unwrap();
        match InstanceLock::acquire(&path) {
            Err(StoreError::InUse(lock)) => assert_eq!(lock, first.path()),
            other => panic!("expected InUse, got {other:?}"),
        }
        drop(first);
        let again = InstanceLock::acquire(&path).unwrap();
        let _ = std::fs::remove_file(again.path());
    }

    #[test]
    fn locks_for_different_databases_are_independent() {
        let (a, b) = (db_path("a"), db_path("b"));
        let first = InstanceLock::acquire(&a).unwrap();
        let second = InstanceLock::acquire(&b).unwrap();
        let _ = std::fs::remove_file(first.path());
        let _ = std::fs::remove_file(second.path());
    }
}
