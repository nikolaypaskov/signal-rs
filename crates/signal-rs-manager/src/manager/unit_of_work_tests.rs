//! Decrypting one message is one unit of work: if it fails, nothing it did
//! to the store stays.

use signal_rs_protocol::stores::{PreKeyStore, SessionStore, SignedPreKeyStore};
use signal_rs_protocol::{
    IdentityKeyPair, PreKeyId, SessionRecord, WirePreKeySignalMessage, WireSignalMessage,
    generate_pre_keys, generate_signed_pre_key,
};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::connection::ConnectionManager;
use signal_rs_store::Database;

use super::*;

const ONE_TIME_PRE_KEY: u32 = 7;
const SIGNED_PRE_KEY: u32 = 1;

/// A public key without its 0x05 type byte, as session setup takes it.
fn raw(key: &[u8]) -> &[u8] {
    if key.len() == 33 && key[0] == 0x05 {
        &key[1..]
    } else {
        key
    }
}

fn manager(store: Database, aci: u128) -> ManagerImpl {
    let config = ServiceConfig::production();
    let credentials = ServiceCredentials {
        uuid: Some(Uuid::from_u128(aci)),
        e164: None,
        password: Some("password".into()),
        device_id: DeviceId(1),
    };
    let service = ConnectionManager::new(config.clone(), credentials);
    ManagerImpl::new(Context::new(config, store, service))
}

fn address(aci: u128) -> ProtocolAddress {
    ProtocolAddress::new(ServiceId::aci(Uuid::from_u128(aci)), DeviceId(1))
}

/// Our account, with a signed pre-key and one one-time pre-key.
struct Receiver {
    manager: ManagerImpl,
    identity: IdentityKeyPair,
    signed_public: Vec<u8>,
    one_time_public: Vec<u8>,
}

fn receiver() -> Receiver {
    let store = Database::open_in_memory().unwrap();
    let identity = IdentityKeyPair::generate();
    store.set_identity_key_pair(&identity).unwrap();
    let signed = generate_signed_pre_key(SIGNED_PRE_KEY, &identity);
    store.save_signed_pre_key(signed.id, &signed).unwrap();
    let one_time = generate_pre_keys(ONE_TIME_PRE_KEY, 1).remove(0);
    store.save_pre_key(one_time.id, &one_time).unwrap();
    Receiver {
        manager: manager(store, 1),
        identity,
        signed_public: signed.public_key,
        one_time_public: one_time.public_key,
    }
}

fn pre_key_is_present(receiver: &Receiver) -> bool {
    receiver
        .manager
        .context
        .store
        .get_pre_key(PreKeyId(ONE_TIME_PRE_KEY))
        .is_ok()
}

fn session_with(receiver: &Receiver, sender: u128) -> Option<SessionRecord> {
    receiver
        .manager
        .context
        .store
        .load_session(&address(sender))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_key_message_that_fails_consumes_nothing() {
    let receiver = receiver();

    // A well-formed pre-key message that names our pre-keys, from someone
    // who holds no secret: its inner message cannot decrypt or authenticate.
    let forger = IdentityKeyPair::generate();
    let base_key = IdentityKeyPair::generate();
    let inner = WireSignalMessage::serialize(
        base_key.public_key().serialize(),
        0,
        0,
        &[0u8; 32],
        &[0u8; 32],
        forger.public_key().serialize(),
        receiver.identity.public_key().serialize(),
    );
    let message = WirePreKeySignalMessage::serialize(
        Some(ONE_TIME_PRE_KEY),
        base_key.public_key().serialize(),
        forger.public_key().serialize(),
        &inner,
        1234,
        SIGNED_PRE_KEY,
        None,
        None,
    );

    assert!(
        receiver
            .manager
            .decrypt_pre_key_message(&address(2), &message)
            .is_err()
    );
    // The pre-key was removed before the message failed; that is rolled
    // back, and no session was stored.
    assert!(
        pre_key_is_present(&receiver),
        "the one-time pre-key was consumed"
    );
    assert!(session_with(&receiver, 2).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_key_message_that_decrypts_commits_its_work() {
    let receiver = receiver();

    // A real sender, with a session built from our bundle.
    let sender_identity = IdentityKeyPair::generate();
    let sender_store = Database::open_in_memory().unwrap();
    sender_store
        .set_identity_key_pair(&sender_identity)
        .unwrap();
    sender_store
        .set_registration_id(ServiceIdKind::Aci, 1234)
        .unwrap();
    let (session, _) = SessionRecord::new_from_pre_key(
        &sender_identity,
        receiver.identity.public_key().public_key_bytes(),
        raw(&receiver.signed_public),
        Some(raw(&receiver.one_time_public)),
        None,
    )
    .unwrap();
    sender_store.store_session(&address(1), &session).unwrap();
    let sender = manager(sender_store, 2);
    let (message, wire_type, _) = sender
        .encrypt_for_address(
            &address(1),
            b"hello",
            true,
            Some(ONE_TIME_PRE_KEY),
            Some(SIGNED_PRE_KEY),
            1234,
            None,
            None,
        )
        .unwrap();
    assert_eq!(wire_type, 3);

    let plaintext = receiver
        .manager
        .decrypt_pre_key_message(&address(2), &message)
        .unwrap();
    assert_eq!(plaintext, b"hello");
    assert!(
        !pre_key_is_present(&receiver),
        "the one-time pre-key was not consumed"
    );
    let session = session_with(&receiver, 2).expect("no session stored");
    // The message carried the sender's registration id, not 0.
    assert_eq!(session.remote_registration_id(), 1234);
}
