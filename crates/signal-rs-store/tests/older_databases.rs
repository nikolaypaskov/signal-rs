//! Databases written by earlier versions still open.

use signal_rs_store::Database;
use signal_rs_store::database::account_keys;

/// `tests/fixtures/sqlcipher-rusqlite-0.32.db` was written by this crate on
/// rusqlite 0.32 (an older bundled SQLCipher), with the passphrase below, a
/// phone number and one recipient. Opening it is opening an existing
/// user's database after the upgrade.
#[test]
fn a_database_from_rusqlite_0_32_opens() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sqlcipher-rusqlite-0.32.db");
    // A copy: opening writes (WAL, and any newer migrations).
    let dir = std::env::temp_dir().join(format!("signal-rs-older-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("15550100.db");
    std::fs::copy(&fixture, &path).unwrap();

    let db = Database::open(&path, "fixture passphrase").unwrap();
    assert_eq!(
        db.get_kv_string(account_keys::PHONE_NUMBER)
            .unwrap()
            .as_deref(),
        Some("+15550100")
    );
    let recipient = db
        .get_or_create_recipient("00000000-0000-4000-8000-000000000001")
        .unwrap();
    assert_eq!(recipient.id, 1, "the existing recipient, not a new one");
    drop(db);

    // The wrong passphrase still fails.
    assert!(Database::open(&path, "wrong passphrase").is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
