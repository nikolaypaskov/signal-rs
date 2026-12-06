//! Passphrases that cannot fail silently, and files only the owner can read.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use signal_rs_store::{Database, StoreError};

/// A directory of its own under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("signal-rs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A plaintext SQLite database holding one row, as older builds wrote them.
fn plaintext_db(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('hello');")
        .unwrap();
}

#[test]
fn an_empty_passphrase_is_refused() {
    let dir = TempDir::new("empty-passphrase");
    let path = dir.0.join("account.db");
    assert!(matches!(
        Database::open(&path, ""),
        Err(StoreError::EmptyPassphrase)
    ));
    assert!(matches!(
        Database::open_exclusive(&path, ""),
        Err(StoreError::EmptyPassphrase)
    ));
    assert!(!path.exists(), "nothing is created");

    plaintext_db(&path);
    assert!(matches!(
        Database::encrypt_existing(&path, ""),
        Err(StoreError::EmptyPassphrase)
    ));
    assert!(!Database::is_encrypted(&path).unwrap());
}

#[test]
fn a_wrong_passphrase_is_reported_for_a_file() {
    let dir = TempDir::new("wrong-passphrase");
    let path = dir.0.join("account.db");
    let db = Database::open(&path, "right").unwrap();
    db.set_kv_string("probe", "kept").unwrap();
    drop(db);

    assert!(matches!(
        Database::open(&path, "wrong"),
        Err(StoreError::WrongPassphrase)
    ));
    let db = Database::open(&path, "right").unwrap();
    assert_eq!(db.get_kv_string("probe").unwrap().as_deref(), Some("kept"));
}

#[test]
fn encrypt_existing_handles_quotes_and_a_stale_copy() {
    // A quote in the directory name and in the passphrase.
    let dir = TempDir::new("it's-encrypting");
    let path = dir.0.join("account.db");
    plaintext_db(&path);
    // Left by an interrupted attempt.
    let stale = path.with_extension("db.encrypting");
    std::fs::write(&stale, b"not a database").unwrap();

    Database::encrypt_existing(&path, "pa'ss").unwrap();

    assert!(Database::is_encrypted(&path).unwrap());
    assert!(!stale.exists());
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "key", "pa'ss").unwrap();
    let x: String = conn
        .query_row("SELECT x FROM t", [], |row| row.get(0))
        .unwrap();
    assert_eq!(x, "hello");
    drop(conn);
    assert!(matches!(
        Database::open(&path, "other"),
        Err(StoreError::WrongPassphrase)
    ));
    Database::open(&path, "pa'ss").unwrap();
}

#[test]
fn a_failed_encryption_leaves_the_original() {
    let dir = TempDir::new("failed-encryption");
    let path = dir.0.join("account.db");
    std::fs::write(&path, b"this is not an SQLite database at all").unwrap();

    assert!(Database::encrypt_existing(&path, "pass").is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"this is not an SQLite database at all"
    );
    assert!(!path.with_extension("db.encrypting").exists());
}

#[cfg(unix)]
mod permissions {
    use super::*;
    use signal_rs_store::files;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    #[test]
    fn a_new_account_is_owner_only() {
        let dir = TempDir::new("new-account-modes");
        let data = dir.0.join("data").join("signal-rs");
        files::create_private_dir(&data).unwrap();
        assert_eq!(mode(&data), 0o700);
        assert_eq!(mode(&dir.0.join("data")), 0o700);

        let path = data.join("account.db");
        let db = Database::open_exclusive(&path, "pass").unwrap();
        db.set_kv_string("probe", "x").unwrap();
        for file in [
            path.clone(),
            sidecar(&path, "-wal"),
            sidecar(&path, "-shm"),
            sidecar(&path, ".lock"),
        ] {
            assert_eq!(mode(&file), 0o600, "{}", file.display());
        }
    }

    #[test]
    fn an_existing_database_is_made_owner_only() {
        let dir = TempDir::new("existing-modes");
        let path = dir.0.join("account.db");
        drop(Database::open(&path, "pass").unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        drop(Database::open(&path, "pass").unwrap());
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn an_encrypted_copy_and_an_export_are_owner_only() {
        let dir = TempDir::new("copy-modes");
        let path = dir.0.join("account.db");
        plaintext_db(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        Database::encrypt_existing(&path, "pass").unwrap();
        assert_eq!(mode(&path), 0o600);

        let export = dir.0.join("backup.json");
        std::fs::write(&export, b"old").unwrap();
        std::fs::set_permissions(&export, std::fs::Permissions::from_mode(0o644)).unwrap();
        files::write_private_file(&export, b"{\"messages\":[]}").unwrap();
        assert_eq!(mode(&export), 0o600);
        assert_eq!(std::fs::read(&export).unwrap(), b"{\"messages\":[]}");
    }
}
