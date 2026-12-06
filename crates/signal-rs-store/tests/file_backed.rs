//! The store as the front ends use it: a file, reopened, and shared by more
//! than one connection (the TUI opens three).

use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use signal_rs_protocol::stores::{
    IdentityKeyStore, KyberPreKeyStore, PreKeyStore, SessionStore, SignedPreKeyStore,
};
use signal_rs_protocol::{
    DeviceId, IdentityKeyPair, KyberPreKeyId, PreKeyId, ProtocolAddress, ServiceId, ServiceIdKind,
    SessionRecord, SignedPreKeyId, generate_kyber_pre_key, generate_pre_keys,
    generate_signed_pre_key,
};
use signal_rs_store::database::account_keys;
use signal_rs_store::models::message::MessageType;
use signal_rs_store::{Database, StoreError};
use uuid::Uuid;

const OWN: &str = "00000000-0000-4000-8000-00000000000a";
const ALICE: &str = "00000000-0000-4000-8000-00000000000b";

/// A database file of its own under the system temp dir, removed on drop.
struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("signal-rs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.join("account.db"))
    }

    fn open(&self) -> Database {
        Database::open(&self.0, "passphrase").unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        if let Some(dir) = self.0.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn everything_written_is_there_after_reopening() {
    let file = TempDb::new("reopen");
    let identity = IdentityKeyPair::generate();
    let pni_identity = IdentityKeyPair::generate();
    let them = ProtocolAddress::new(ServiceId::aci(Uuid::from_u128(0xb)), DeviceId(1));
    let (message, signed_public, pni_signed_public, kyber_pair);
    {
        let db = file.open();
        db.set_kv_string(account_keys::ACI_UUID, OWN).unwrap();
        db.set_identity_key_pair(&identity).unwrap();
        db.set_kv_blob(
            account_keys::PNI_IDENTITY_KEY_PAIR,
            &pni_identity.serialize(),
        )
        .unwrap();
        db.set_registration_id(ServiceIdKind::Aci, 1234).unwrap();
        db.set_registration_id(ServiceIdKind::Pni, 5678).unwrap();

        let pre_key = generate_pre_keys(1, 1).remove(0);
        db.save_pre_key(PreKeyId(1), &pre_key).unwrap();
        let signed = generate_signed_pre_key(1, &identity);
        signed_public = signed.public_key.clone();
        db.save_signed_pre_key(SignedPreKeyId(1), &signed).unwrap();
        let pni_signed = generate_signed_pre_key(1, &pni_identity);
        pni_signed_public = pni_signed.public_key.clone();
        db.for_identity(ServiceIdKind::Pni)
            .save_signed_pre_key(SignedPreKeyId(1), &pni_signed)
            .unwrap();
        let kyber = generate_kyber_pre_key(1, &identity, true);
        kyber_pair = kyber.key_pair_serialized.clone();
        db.save_kyber_pre_key(KyberPreKeyId(1), &kyber).unwrap();
        db.store_session(&them, &SessionRecord::from_bytes(vec![7; 32]))
            .unwrap();
        db.save_identity(&them, identity.public_key()).unwrap();

        let alice = db.get_or_create_recipient(ALICE).unwrap();
        let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
        message = db
            .insert_message(
                thread.id,
                None,
                1000,
                None,
                Some("survives a restart"),
                MessageType::Normal,
                None,
                None,
                None,
            )
            .unwrap();
    }

    let db = file.open();
    assert_eq!(
        db.get_kv_string(account_keys::ACI_UUID).unwrap().as_deref(),
        Some(OWN)
    );
    assert_eq!(
        db.get_identity_key_pair().unwrap().public_key(),
        identity.public_key()
    );
    assert_eq!(db.get_local_registration_id().unwrap(), 1234);
    let pni = db.for_identity(ServiceIdKind::Pni);
    assert_eq!(
        pni.get_identity_key_pair().unwrap().public_key(),
        pni_identity.public_key()
    );
    assert_eq!(pni.get_local_registration_id().unwrap(), 5678);
    assert!(db.get_pre_key(PreKeyId(1)).is_ok());
    assert_eq!(
        db.get_signed_pre_key(SignedPreKeyId(1)).unwrap().public_key,
        signed_public
    );
    assert_eq!(
        pni.get_signed_pre_key(SignedPreKeyId(1))
            .unwrap()
            .public_key,
        pni_signed_public
    );
    assert_eq!(
        db.get_kyber_pre_key(KyberPreKeyId(1))
            .unwrap()
            .key_pair_serialized,
        kyber_pair
    );
    assert!(db.load_session(&them).unwrap().is_some());
    assert_eq!(
        db.get_identity(&them).unwrap().as_ref(),
        Some(identity.public_key())
    );
    let stored = db.get_message_by_id(message).unwrap().unwrap();
    assert_eq!(stored.body.as_deref(), Some("survives a restart"));
    assert!(stored.outgoing);
    assert_eq!(db.search_messages("restart", None, 10, 0).unwrap().len(), 1);

    // Reopening again changes nothing: migrations do not run twice.
    drop(db);
    let db = file.open();
    assert_eq!(db.get_message_by_id(message).unwrap().unwrap().id, message);
}

#[test]
fn a_second_connection_sees_committed_writes_only() {
    let file = TempDb::new("two-connections");
    let writer = file.open();
    let reader = file.open();

    writer.set_kv_string("state", "first").unwrap();
    assert_eq!(
        reader.get_kv_string("state").unwrap().as_deref(),
        Some("first")
    );

    // While a unit of work is open, the other connection reads the last
    // committed state (WAL), and sees the new one once it commits.
    writer
        .write_transaction(|| {
            writer.set_kv_string("state", "second")?;
            assert_eq!(
                reader.get_kv_string("state").unwrap().as_deref(),
                Some("first")
            );
            Ok::<_, StoreError>(())
        })
        .unwrap();
    assert_eq!(
        reader.get_kv_string("state").unwrap().as_deref(),
        Some("second")
    );

    // A unit of work that fails leaves nothing for the other connection.
    let failed: Result<(), StoreError> = writer.write_transaction(|| {
        writer.set_kv_string("state", "third")?;
        Err(StoreError::InvalidData("give up".into()))
    });
    assert!(failed.is_err());
    assert_eq!(
        reader.get_kv_string("state").unwrap().as_deref(),
        Some("second")
    );
}

#[test]
fn a_writer_waits_for_another_connection_instead_of_failing() {
    let file = TempDb::new("busy");
    drop(file.open());
    let path = file.0.clone();
    let held = Arc::new(Barrier::new(2));

    let holder = {
        let (path, held) = (path.clone(), held.clone());
        std::thread::spawn(move || {
            let db = Database::open(&path, "passphrase").unwrap();
            db.write_transaction(|| {
                db.set_kv_string("owner", "holder")?;
                held.wait();
                // Keep the write lock for a while.
                std::thread::sleep(Duration::from_millis(300));
                Ok::<_, StoreError>(())
            })
            .unwrap();
        })
    };

    // Opened before the other connection takes the lock, so that only the
    // write below can wait.
    let db = Database::open(&path, "passphrase").unwrap();
    held.wait();
    let started = Instant::now();
    // Waits for the holder's commit (busy_timeout) rather than failing
    // with "database is locked".
    db.write_transaction(|| db.set_kv_string("owner", "waiter"))
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
    holder.join().unwrap();
    assert_eq!(
        db.get_kv_string("owner").unwrap().as_deref(),
        Some("waiter")
    );
}

#[test]
fn deleting_a_contact_without_history_leaves_their_groups() {
    let file = TempDb::new("delete-contact");
    let db = file.open();
    let group_id = [0x01; 32];
    db.insert_group(&group_id, &[0x02; 32], &[0x03; 16])
        .unwrap();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    db.add_group_member(&group_id, alice.id).unwrap();
    let members = |db: &Database| -> i64 {
        db.conn()
            .query_row("SELECT count(*) FROM group_v2_member", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(members(&db), 1);

    db.delete_recipient(alice.id).unwrap();
    // The membership goes with the contact (ON DELETE CASCADE); the group stays.
    assert_eq!(members(&db), 0);
    assert!(db.get_group_by_group_id(&group_id).unwrap().is_some());
}
