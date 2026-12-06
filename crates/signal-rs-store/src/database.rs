//! Database connection manager.
//!
//! Wraps a `rusqlite::Connection` and provides migration support
//! plus key-value helpers for account state persistence.

use std::fs;
use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use tracing::{debug, info, warn};

use crate::error::{Result, StoreError};
use crate::migrations::MIGRATIONS;

/// The SQLite database connection manager.
///
/// Holds a single connection and provides methods for opening, migrating,
/// and executing queries.
pub struct Database {
    /// The underlying SQLite connection.
    conn: Connection,
    /// The account's instance lock, for a database opened with
    /// [`Database::open_exclusive`]. Declared after `conn`, so the connection
    /// is closed before the lock is released.
    _instance_lock: Option<crate::InstanceLock>,
}

impl Database {
    /// Open (or create) an encrypted database at the given file path.
    ///
    /// Issues `PRAGMA key` as the first statement after opening, then verifies
    /// the passphrase by reading from the database. Returns `WrongPassphrase`
    /// if the key is incorrect.
    pub fn open(path: &Path, passphrase: &str) -> Result<Self> {
        Self::open_with_lock(path, passphrase, None)
    }

    /// Open the database as the one process that may change it.
    ///
    /// Takes the account's [`InstanceLock`](crate::InstanceLock) first and
    /// fails at once with [`StoreError::InUse`] if another process holds it.
    /// The lock is held until the returned `Database` is dropped. Use this
    /// in any process that connects to the service or changes protocol
    /// state; read-only tools can use [`Database::open`].
    pub fn open_exclusive(path: &Path, passphrase: &str) -> Result<Self> {
        let lock = crate::InstanceLock::acquire(path)?;
        Self::open_with_lock(path, passphrase, Some(lock))
    }

    fn open_with_lock(
        path: &Path,
        passphrase: &str,
        lock: Option<crate::InstanceLock>,
    ) -> Result<Self> {
        debug!(?path, "opening encrypted database");
        if passphrase.is_empty() {
            return Err(StoreError::EmptyPassphrase);
        }
        // SQLite gives the WAL and shared-memory files the database file's
        // mode, so making it owner-only covers all three (existing ones too).
        crate::files::create_private_file(path)?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            crate::files::restrict(Path::new(&sidecar))?;
        }
        let conn = Connection::open(path)?;
        Self::apply_key(&conn, passphrase)?;
        let db = Self {
            conn,
            _instance_lock: lock,
        };
        db.configure_pragmas()?;
        db.migrate()?;
        Ok(db)
    }

    /// Open an in-memory encrypted database (useful for testing).
    ///
    /// Uses a fixed `"test"` passphrase so existing test call sites don't
    /// need to change.
    pub fn open_in_memory() -> Result<Self> {
        debug!("opening in-memory database");
        let conn = Connection::open_in_memory()?;
        Self::apply_key(&conn, "test")?;
        let db = Self {
            conn,
            _instance_lock: None,
        };
        db.configure_pragmas()?;
        db.migrate()?;
        Ok(db)
    }

    /// An in-memory database with only the migrations up to `version`
    /// applied, to test upgrading from it.
    #[cfg(test)]
    pub(crate) fn in_memory_at_version(version: u32) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::apply_key(&conn, "test")?;
        let db = Self {
            conn,
            _instance_lock: None,
        };
        db.configure_pragmas()?;
        let count = MIGRATIONS
            .iter()
            .take_while(|&&(v, _)| v <= version)
            .count();
        db.apply_migrations(&MIGRATIONS[..count])?;
        Ok(db)
    }

    /// Check whether a database file is unencrypted (plaintext SQLite).
    ///
    /// A standard SQLite file starts with the 16-byte header `"SQLite format 3\0"`.
    /// An encrypted (SQLCipher) file will have different leading bytes.
    /// Returns `false` for non-existent files.
    pub fn is_encrypted(path: &Path) -> std::io::Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let mut file = fs::File::open(path)?;
        let mut header = [0u8; 16];
        let n = file.read(&mut header)?;
        if n < 16 {
            // Too small to be a valid SQLite file — treat as encrypted/unknown.
            return Ok(true);
        }
        Ok(&header != b"SQLite format 3\0")
    }

    /// Encrypt an existing plaintext database file in place.
    ///
    /// Uses SQLCipher's `sqlcipher_export()` to copy the plaintext database
    /// into a new encrypted file next to it, checks that the copy opens with
    /// `passphrase`, then replaces the original. A copy left by an
    /// interrupted attempt is discarded first; on failure the original is
    /// untouched.
    pub fn encrypt_existing(path: &Path, passphrase: &str) -> Result<()> {
        if passphrase.is_empty() {
            return Err(StoreError::EmptyPassphrase);
        }
        let encrypted_path = path.with_extension("db.encrypting");
        let target = encrypted_path.to_str().ok_or_else(|| {
            StoreError::InvalidData(format!(
                "database path is not valid UTF-8: {}",
                encrypted_path.display()
            ))
        })?;
        remove_if_exists(&encrypted_path)?;

        let result = (|| -> Result<()> {
            crate::files::create_private_file(&encrypted_path)?;
            let plain_conn = Connection::open(path)?;
            // Bound, not spliced into the SQL: the path and the passphrase
            // may contain quotes.
            plain_conn.execute(
                "ATTACH DATABASE ?1 AS encrypted KEY ?2",
                rusqlite::params![target, passphrase],
            )?;
            plain_conn.execute_batch("SELECT sqlcipher_export('encrypted');")?;
            plain_conn.execute_batch("DETACH DATABASE encrypted;")?;
            // Closing checkpoints the plaintext WAL into the old file.
            drop(plain_conn);

            let check = Connection::open(&encrypted_path)?;
            Self::apply_key(&check, passphrase)?;
            drop(check);
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&encrypted_path);
            return Err(e);
        }

        // A plaintext WAL left beside the new file would be read as its own.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            remove_if_exists(Path::new(&sidecar))?;
        }
        fs::rename(&encrypted_path, path)?;
        Ok(())
    }

    /// Return a reference to the underlying connection.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Run all pending migrations.
    ///
    /// Each migration and the version bump that records it run in one
    /// `BEGIN IMMEDIATE` transaction, so a migration that stops midway (an
    /// error, a crash, a full disk) leaves the database as it was. A database
    /// whose schema is newer than this build knows is refused.
    pub fn migrate(&self) -> Result<()> {
        self.apply_migrations(MIGRATIONS)
    }

    /// Apply the migrations in `migrations` (ascending versions) that the
    /// database does not have yet.
    fn apply_migrations(&self, migrations: &[(u32, &str)]) -> Result<()> {
        self.ensure_version_table()?;
        let supported = migrations.last().map_or(0, |&(version, _)| version);
        let current = self.get_schema_version()?;
        debug!(
            current_version = current,
            target_version = supported,
            "checking migrations"
        );
        if current > supported {
            return Err(StoreError::SchemaTooNew {
                found: current,
                supported,
            });
        }

        // Rebuilding a table means dropping it, which with foreign keys on
        // would run the ON DELETE actions of the tables that refer to it (and
        // delete every reaction with the messages). `PRAGMA foreign_keys` has
        // no effect inside a transaction, so it is switched off around the
        // migrations, each migration is checked with foreign_key_check before
        // it commits, and it is switched back on whatever happens.
        self.conn.pragma_update(None, "foreign_keys", false)?;
        let result = self.apply_pending_migrations(migrations, current);
        let restored = self.conn.pragma_update(None, "foreign_keys", true);
        result?;
        restored?;

        if current < supported {
            info!(version = supported, "database migration complete");
        }
        Ok(())
    }

    fn apply_pending_migrations(&self, migrations: &[(u32, &str)], current: u32) -> Result<()> {
        for &(version, sql) in migrations {
            if version <= current {
                continue;
            }
            // Dropping the transaction without committing rolls it back.
            let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
            // Another process may have applied it while we waited for the lock.
            if self.get_schema_version()? >= version {
                continue;
            }
            info!(version, "applying migration");
            tx.execute_batch(sql).map_err(|e| {
                StoreError::Migration(format!("failed to apply migration v{version}: {e}"))
            })?;
            let violations: i64 =
                tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })?;
            if violations > 0 {
                return Err(StoreError::Migration(format!(
                    "migration v{version} would leave {violations} broken foreign key references"
                )));
            }
            self.set_schema_version(version)?;
            tx.commit()?;
        }

        Ok(())
    }

    /// Run `f` as one unit of work: everything it writes is committed when
    /// it returns `Ok`, and rolled back when it returns `Err` or panics.
    ///
    /// At the top level this is a `BEGIN IMMEDIATE` transaction, which takes
    /// the write lock at once, so no other connection can change what `f`
    /// reads before `f` writes. Called inside another unit of work, it is a
    /// savepoint: its own failure rolls back only its own writes, and the
    /// outer unit decides whether everything is committed.
    pub fn write_transaction<T, E>(
        &self,
        f: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E>
    where
        E: From<StoreError>,
    {
        let unit = UnitOfWork::begin(&self.conn)?;
        let value = f()?;
        unit.commit()?;
        Ok(value)
    }

    // -- Crypto state purge -------------------------------------------------

    /// Delete all sessions, pre-keys, signed pre-keys, kyber pre-keys, and
    /// sender keys.  Also resets the next-ID counters so fresh keys start at 1.
    ///
    /// Preserves account credentials, identity key pairs, contacts, messages,
    /// groups, and all other non-crypto state.
    pub fn purge_crypto_state(&self) -> Result<()> {
        self.write_transaction(|| {
            self.conn.execute_batch(
                "DELETE FROM session;
                 DELETE FROM pre_key;
                 DELETE FROM signed_pre_key;
                 DELETE FROM kyber_pre_key;
                 DELETE FROM sender_key;
                 DELETE FROM sender_key_shared;",
            )?;
            // Reset pre-key ID counters so the next upload starts fresh.
            self.delete_kv("next_pre_key_id")?;
            self.delete_kv("next_signed_pre_key_id")?;
            self.delete_kv("next_kyber_pre_key_id")?;
            Ok(())
        })
    }

    // -- Key-Value helpers --------------------------------------------------

    /// Get a string value from the key_value table.
    pub fn get_kv_string(&self, key: &str) -> Result<Option<String>> {
        let result =
            self.conn
                .query_row("SELECT value FROM key_value WHERE key = ?1", [key], |row| {
                    row.get::<_, String>(0)
                });
        match result {
            Ok(val) => Ok(Some(val)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Set a string value in the key_value table.
    pub fn set_kv_string(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO key_value (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, value],
        )?;
        Ok(())
    }

    /// Get a blob value from the key_value table.
    pub fn get_kv_blob(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let result =
            self.conn
                .query_row("SELECT value FROM key_value WHERE key = ?1", [key], |row| {
                    row.get::<_, Vec<u8>>(0)
                });
        match result {
            Ok(val) => Ok(Some(val)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Set a blob value in the key_value table.
    pub fn set_kv_blob(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO key_value (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![key, value],
        )?;
        Ok(())
    }

    /// Delete a key from the key_value table.
    pub fn delete_kv(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM key_value WHERE key = ?1", [key])?;
        Ok(())
    }

    // -- private helpers ----------------------------------------------------

    /// Set recommended SQLite pragmas for performance and safety.
    fn configure_pragmas(&self) -> Result<()> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;",
        )?;
        Ok(())
    }

    /// Create the internal version tracking table if it does not exist.
    fn ensure_version_table(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _schema_version (
                version INTEGER NOT NULL
            );",
        )?;
        Ok(())
    }

    /// Read the current schema version (0 if no version row exists).
    ///
    /// Any other failure is an error: reading it as 0 would re-run every
    /// migration on a database that already has them.
    pub(crate) fn get_schema_version(&self) -> Result<u32> {
        let version: Option<u32> = self
            .conn
            .query_row("SELECT version FROM _schema_version LIMIT 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|e| StoreError::Migration(format!("cannot read the schema version: {e}")))?;
        Ok(version.unwrap_or(0))
    }

    /// Issue `PRAGMA key` and verify that the database is readable.
    ///
    /// Must be called immediately after opening the connection, before any
    /// other statements.
    fn apply_key(conn: &Connection, passphrase: &str) -> Result<()> {
        conn.pragma_update(None, "key", passphrase)?;
        // Verify the key is correct by reading from the database.
        match conn.query_row("SELECT count(*) FROM sqlite_master", [], |_row| Ok(())) {
            Ok(()) => Ok(()),
            // SQLCipher reports a wrong key as "file is not a database". A file
            // that is not a database at all looks the same, and SQLCipher
            // cannot tell the two apart.
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::NotADatabase =>
            {
                Err(StoreError::WrongPassphrase)
            }
            // Anything else (a locked or unreadable file, an I/O error) is
            // reported as it is, not as a wrong passphrase.
            Err(e) => Err(e.into()),
        }
    }

    /// Store the schema version.
    fn set_schema_version(&self, version: u32) -> Result<()> {
        let count: u32 =
            self.conn
                .query_row("SELECT COUNT(*) FROM _schema_version", [], |row| row.get(0))?;
        if count == 0 {
            self.conn.execute(
                "INSERT INTO _schema_version (version) VALUES (?1)",
                [version],
            )?;
        } else {
            self.conn
                .execute("UPDATE _schema_version SET version = ?1", [version])?;
        }
        Ok(())
    }
}

/// An open transaction or savepoint, rolled back on drop unless committed.
struct UnitOfWork<'a> {
    conn: &'a Connection,
    /// Whether this is a savepoint inside an outer transaction.
    nested: bool,
    committed: bool,
}

impl<'a> UnitOfWork<'a> {
    /// The savepoint name. SQLite resolves a repeated name to the most recent
    /// savepoint, so nested units can share it.
    const SAVEPOINT: &'static str = "unit_of_work";

    fn begin(conn: &'a Connection) -> Result<Self> {
        let nested = !conn.is_autocommit();
        if nested {
            conn.execute_batch(&format!("SAVEPOINT {}", Self::SAVEPOINT))?;
        } else {
            conn.execute_batch("BEGIN IMMEDIATE")?;
        }
        Ok(Self {
            conn,
            nested,
            committed: false,
        })
    }

    /// Commit (or release the savepoint). If that fails, the unit is
    /// rolled back when it is dropped.
    fn commit(mut self) -> Result<()> {
        if self.nested {
            self.conn
                .execute_batch(&format!("RELEASE {}", Self::SAVEPOINT))?;
        } else {
            self.conn.execute_batch("COMMIT")?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for UnitOfWork<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let sql = if self.nested {
            format!("ROLLBACK TO {name}; RELEASE {name}", name = Self::SAVEPOINT)
        } else {
            "ROLLBACK".to_string()
        };
        if let Err(e) = self.conn.execute_batch(&sql) {
            warn!(error = %e, "failed to roll back a unit of work");
        }
    }
}

/// Account data key constants for the key_value table.
pub mod account_keys {
    pub const PHONE_NUMBER: &str = "phone_number";
    pub const ACI_UUID: &str = "aci_uuid";
    pub const PNI_UUID: &str = "pni_uuid";
    pub const DEVICE_ID: &str = "device_id";
    pub const PASSWORD: &str = "password";
    pub const IDENTITY_KEY_PAIR: &str = "identity_key_pair";
    pub const PNI_IDENTITY_KEY_PAIR: &str = "pni_identity_key_pair";
    pub const REGISTRATION_ID: &str = "registration_id";
    pub const PNI_REGISTRATION_ID: &str = "pni_registration_id";
    pub const PROFILE_KEY: &str = "profile_key";
    pub const MASTER_KEY: &str = "master_key";
    pub const IS_PRIMARY_DEVICE: &str = "is_primary_device";
    pub const REGISTERED: &str = "registered";
    pub const VERIFICATION_SESSION_ID: &str = "verification_session_id";
    /// The Signal service the account is on: `live` or `staging`.
    pub const SERVICE_ENVIRONMENT: &str = "service_environment";
}

/// Remove a file if it exists.
fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::CURRENT_VERSION;

    /// A database file in the temporary directory, removed on drop.
    struct TempDb(std::path::PathBuf);

    impl TempDb {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("signal-rs-store-{name}-{}.db", std::process::id()));
            let db = Self(path);
            db.remove();
            db
        }

        fn remove(&self) {
            for suffix in ["", "-wal", "-shm"] {
                let mut path = self.0.clone().into_os_string();
                path.push(suffix);
                let _ = fs::remove_file(path);
            }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            self.remove();
        }
    }

    fn table_exists(db: &Database, name: &str) -> bool {
        db.conn()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            > 0
    }

    /// The real migrations plus one more, whose middle statement is `middle`.
    fn with_next_migration(middle: &str) -> Vec<(u32, String)> {
        let mut migrations: Vec<(u32, String)> = MIGRATIONS
            .iter()
            .map(|&(v, sql)| (v, sql.to_string()))
            .collect();
        migrations.push((
            CURRENT_VERSION + 1,
            format!("CREATE TABLE added_first (x); {middle}; CREATE TABLE added_last (y);"),
        ));
        migrations
    }

    fn apply(db: &Database, migrations: &[(u32, String)]) -> Result<()> {
        let borrowed: Vec<(u32, &str)> = migrations
            .iter()
            .map(|(v, sql)| (*v, sql.as_str()))
            .collect();
        db.apply_migrations(&borrowed)
    }

    #[test]
    fn current_version_is_the_last_migration() {
        assert_eq!(MIGRATIONS.last().unwrap().0, CURRENT_VERSION);
        assert!(MIGRATIONS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn a_migration_that_fails_midway_changes_nothing() {
        let file = TempDb::new("failed-migration");
        {
            let db = Database::open(&file.0, "passphrase").unwrap();
            let error = apply(
                &db,
                &with_next_migration("INSERT INTO no_such_table VALUES (1)"),
            )
            .unwrap_err();
            assert!(matches!(error, StoreError::Migration(_)), "{error}");
            // The statement before the failing one was rolled back too.
            assert!(!table_exists(&db, "added_first"));
            assert_eq!(db.get_schema_version().unwrap(), CURRENT_VERSION);
        }

        // The database still opens, and the fixed migration applies cleanly:
        // nothing is left behind to make it fail with "already exists".
        let db = Database::open(&file.0, "passphrase").unwrap();
        assert_eq!(db.get_schema_version().unwrap(), CURRENT_VERSION);
        apply(&db, &with_next_migration("SELECT 1")).unwrap();
        assert!(table_exists(&db, "added_first") && table_exists(&db, "added_last"));
        assert_eq!(db.get_schema_version().unwrap(), CURRENT_VERSION + 1);
    }

    #[test]
    fn registration_ids_written_as_text_are_migrated_to_integers() {
        use signal_rs_protocol::ServiceIdKind;
        use signal_rs_protocol::stores::IdentityKeyStore;

        // A database as version 3 left it: the manager wrote both ids as text,
        // which the protocol store could not read.
        let db = Database::in_memory_at_version(3).unwrap();
        db.set_kv_string(account_keys::REGISTRATION_ID, "12345")
            .unwrap();
        db.set_kv_string(account_keys::PNI_REGISTRATION_ID, "6789")
            .unwrap();
        assert!(db.get_local_registration_id().is_err());

        db.migrate().unwrap();
        assert_eq!(db.get_local_registration_id().unwrap(), 12345);
        assert_eq!(
            db.get_registration_id(ServiceIdKind::Pni).unwrap(),
            Some(6789)
        );
    }

    #[test]
    fn a_registration_id_that_is_not_a_number_is_reported() {
        use signal_rs_protocol::ServiceIdKind;

        let db = Database::in_memory_at_version(3).unwrap();
        db.set_kv_string(account_keys::REGISTRATION_ID, "garbage")
            .unwrap();
        db.migrate().unwrap();
        // Left as it is, and an error when read, rather than 0.
        assert!(db.get_registration_id(ServiceIdKind::Aci).is_err());
    }

    #[test]
    fn a_database_from_a_newer_build_is_refused() {
        let file = TempDb::new("newer-schema");
        {
            let db = Database::open(&file.0, "passphrase").unwrap();
            db.set_schema_version(CURRENT_VERSION + 1).unwrap();
        }
        match Database::open(&file.0, "passphrase") {
            Err(StoreError::SchemaTooNew { found, supported }) => {
                assert_eq!((found, supported), (CURRENT_VERSION + 1, CURRENT_VERSION));
            }
            Err(other) => panic!("wrong error: {other}"),
            Ok(_) => panic!("a newer schema was accepted"),
        }
    }

    #[test]
    fn an_unreadable_schema_version_is_an_error() {
        let db = Database::open_in_memory().unwrap();
        db.conn()
            .execute("UPDATE _schema_version SET version = 'not a number'", [])
            .unwrap();
        // Read as 0, this would re-run every migration on a full database.
        let error = db.migrate().unwrap_err();
        assert!(error.to_string().contains("schema version"), "{error}");
        assert!(db.get_schema_version().is_err());
    }

    #[test]
    fn open_in_memory_and_migrate() {
        let db = Database::open_in_memory().expect("should open in-memory db");
        let version = db.get_schema_version().expect("should read version");
        assert_eq!(version, CURRENT_VERSION);
    }

    #[test]
    fn idempotent_migration() {
        let db = Database::open_in_memory().expect("should open");
        // Running migrate again should be a no-op.
        db.migrate().expect("second migrate should succeed");
    }

    #[test]
    fn kv_string_roundtrip() {
        let db = Database::open_in_memory().expect("should open");
        assert_eq!(db.get_kv_string("test_key").unwrap(), None);
        db.set_kv_string("test_key", "test_value").unwrap();
        assert_eq!(
            db.get_kv_string("test_key").unwrap(),
            Some("test_value".to_string())
        );

        // Overwrite
        db.set_kv_string("test_key", "new_value").unwrap();
        assert_eq!(
            db.get_kv_string("test_key").unwrap(),
            Some("new_value".to_string())
        );

        // Delete
        db.delete_kv("test_key").unwrap();
        assert_eq!(db.get_kv_string("test_key").unwrap(), None);
    }

    #[test]
    fn kv_blob_roundtrip() {
        let db = Database::open_in_memory().expect("should open");
        let data = vec![0x01, 0x02, 0x03, 0x04];
        db.set_kv_blob("blob_key", &data).unwrap();
        assert_eq!(db.get_kv_blob("blob_key").unwrap(), Some(data));
    }

    #[test]
    fn transaction_commit() {
        let db = Database::open_in_memory().expect("should open");
        db.write_transaction(|| {
            db.set_kv_string("tx_key", "tx_value")?;
            Ok::<_, StoreError>(())
        })
        .unwrap();
        assert_eq!(
            db.get_kv_string("tx_key").unwrap(),
            Some("tx_value".to_string())
        );
    }

    #[test]
    fn transaction_rollback() {
        let db = Database::open_in_memory().expect("should open");
        let result: Result<()> = db.write_transaction(|| {
            db.set_kv_string("rollback_key", "should_not_persist")?;
            Err(StoreError::InvalidData("intentional failure".into()))
        });
        assert!(result.is_err());
        assert_eq!(db.get_kv_string("rollback_key").unwrap(), None);
    }
}
