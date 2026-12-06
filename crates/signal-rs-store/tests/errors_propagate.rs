//! A lookup that fails is an error, not "not found".
//!
//! Reporting a failure as "not found" makes callers act on a false premise:
//! a missing session makes the sender fetch a new pre-key bundle and
//! overwrite a good one, and a missing thread or recipient gets created a
//! second time.

use signal_rs_protocol::stores::{
    IdentityKeyStore, KyberPreKeyStore, SenderKeyStore, SessionStore,
};
use signal_rs_protocol::{DeviceId, IdentityKeyPair, KyberPreKeyId, ProtocolAddress, ServiceId};
use signal_rs_store::{Database, StoreError};
use uuid::Uuid;

fn address() -> ProtocolAddress {
    ProtocolAddress::new(ServiceId::aci(Uuid::from_u128(9)), DeviceId(1))
}

/// A database whose `table` is gone, so every query on it fails.
fn without(table: &str) -> Database {
    let db = Database::open_in_memory().unwrap();
    db.conn()
        .execute_batch(&format!("PRAGMA foreign_keys = OFF; DROP TABLE {table};"))
        .unwrap();
    db
}

#[test]
fn protocol_lookups_report_failures() {
    let address = address();
    assert!(without("session").load_session(&address).is_err());
    assert!(
        without("sender_key")
            .load_sender_key(&address, Uuid::from_u128(1))
            .is_err()
    );
    assert!(without("identity").get_identity(&address).is_err());
    // A failed lookup used to read as "first use", and so as trusted.
    let key = IdentityKeyPair::generate().public_key().clone();
    assert!(
        without("identity")
            .is_trusted_identity(
                &address,
                &key,
                signal_rs_protocol::TrustLevel::TrustedUnverified
            )
            .is_err()
    );
    assert!(
        without("identity")
            .get_identity_trust_level(&address.service_id.to_string())
            .is_err()
    );
}

#[test]
fn record_lookups_report_failures() {
    let aci = Uuid::from_u128(9).to_string();
    let db = without("recipient");
    assert!(db.get_recipient_by_id(1).is_err());
    assert!(db.get_recipient_by_aci(&aci).is_err());
    assert!(db.get_recipient_by_number("+15550100").is_err());
    assert!(db.get_recipient_by_username("someone.01").is_err());
    assert!(db.get_recipient_by_pni(&aci).is_err());

    let db = without("group_v2");
    assert!(db.get_group_by_id(1).is_err());
    assert!(db.get_group_by_group_id(&[1; 32]).is_err());
    assert!(db.get_group_by_distribution_id(&aci).is_err());

    let db = without("message");
    assert!(db.get_message_by_id(1).is_err());
    assert!(db.get_message_by_timestamp_and_sender(1, 1).is_err());
    assert!(db.get_message_by_timestamp(1).is_err());

    assert!(without("thread").get_thread_by_id(1).is_err());
}

#[test]
fn an_unreadable_thread_is_not_created_again() {
    let db = Database::open_in_memory().unwrap();
    let recipient = db
        .get_or_create_recipient(&Uuid::from_u128(9).to_string())
        .unwrap();
    let thread = db.get_or_create_thread_for_recipient(recipient.id).unwrap();
    // The thread can no longer be read, but a new one can still be inserted.
    // (The tables are STRICT, so a corrupt value cannot be stored; a renamed
    // column breaks the read the same way.)
    db.conn()
        .execute_batch("ALTER TABLE thread RENAME COLUMN unread_count TO unread")
        .unwrap();
    let _ = thread;

    assert!(db.get_or_create_thread_for_recipient(recipient.id).is_err());
    let threads: i64 = db
        .conn()
        .query_row("SELECT count(*) FROM thread", [], |row| row.get(0))
        .unwrap();
    assert_eq!(threads, 1, "a second thread was created");
}

#[test]
fn a_kyber_key_that_cannot_be_classified_is_not_deleted() {
    let db = Database::open_in_memory().unwrap();
    // A last-resort key whose flag can no longer be read. (The tables are
    // STRICT, so a corrupt value cannot be stored; a renamed column breaks
    // the read the same way.)
    db.conn()
        .execute_batch(
            "INSERT INTO kyber_pre_key (account_id_type, key_id, serialized, is_last_resort, timestamp)
             VALUES (0, 5, x'00', 1, 0);
             ALTER TABLE kyber_pre_key RENAME COLUMN is_last_resort TO last_resort;",
        )
        .unwrap();

    assert!(db.mark_kyber_pre_key_used(KyberPreKeyId(5)).is_err());
    let keys: i64 = db
        .conn()
        .query_row("SELECT count(*) FROM kyber_pre_key", [], |row| row.get(0))
        .unwrap();
    assert_eq!(keys, 1, "the key was deleted");
}

#[test]
fn only_a_failed_decryption_reads_as_a_wrong_passphrase() {
    let path = std::env::temp_dir().join(format!("signal-rs-store-key-{}.db", std::process::id()));
    let cleanup = || {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    };
    cleanup();

    let holder = Database::open(&path, "right").unwrap();
    assert!(matches!(
        Database::open(&path, "wrong"),
        Err(StoreError::WrongPassphrase)
    ));

    // Another connection holds the file exclusively: the right passphrase
    // fails, and it must not be reported as a wrong one.
    holder
        .conn()
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;")
        .unwrap();
    let locked = Database::open(&path, "right");
    match &locked {
        Err(StoreError::WrongPassphrase) => {
            panic!("a locked database was reported as a wrong passphrase")
        }
        Err(StoreError::Database(_)) => {}
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("the exclusive lock did not hold"),
    }
    drop(holder);
    cleanup();
}
