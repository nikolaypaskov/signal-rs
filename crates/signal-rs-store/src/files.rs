//! Directories and files that only the account owner can read.
//!
//! On Unix, directories are created with mode 0700 and files with 0600; the
//! database's WAL and shared-memory files take the database file's mode. On
//! other platforms these are ordinary file operations.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

/// Create `path` and any missing parents, readable by the owner only. An
/// existing directory is left as it is (it may be one the user chose).
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Options for opening a file that, if created, only its owner can read.
pub fn private_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Write `contents` to `path`, replacing it, readable by the owner only.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut file = private_open_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    // The mode applies only to a file this call created.
    restrict(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Create `path` empty if it does not exist, and make it readable by the
/// owner only either way.
pub(crate) fn create_private_file(path: &Path) -> io::Result<()> {
    private_open_options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    restrict(path)
}

/// Make an existing file readable by the owner only; a missing file is fine.
pub(crate) fn restrict(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
