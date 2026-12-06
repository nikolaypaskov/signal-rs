//! libsignal's protocol functions run on the account database through
//! `Database::libsignal`, and the records the hand-written protocol code
//! wrote convert to the formats they read.
//!
//! The peer in these tests is libsignal with its in-memory stores: what an
//! official client runs.

use std::future::Future;
use std::time::SystemTime;

use futures::FutureExt as _;
use libsignal_protocol::{
    CiphertextMessage, DeviceId, Direction, GenericSignedPreKey as _, IdentityChange, IdentityKey,
    IdentityKeyStore as _, InMemSignalProtocolStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    KyberPreKeyStore as _, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeyStore as _, ProtocolAddress,
    PublicKey, SenderKeyStore as _, SessionStore as _, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore as _, Timestamp, create_sender_key_distribution_message,
    group_decrypt, group_encrypt, kem, message_decrypt, message_encrypt, process_prekey_bundle,
    process_sender_key_distribution_message,
};
use signal_rs_protocol as old;
use signal_rs_protocol::ServiceIdKind;
use signal_rs_protocol::stores::{
    KyberPreKeyStore as _, PreKeyStore as _, SenderKeyStore as _, SessionStore as _,
    SignedPreKeyStore as _,
};
use signal_rs_store::Database;
use signal_rs_store::database::account_keys;
use signal_rs_store::stores::libsignal::{LibsignalConversion, LibsignalStores};
use uuid::Uuid;

const OUR_ACI: &str = "9d0652a3-dcc3-4d11-975f-74d61598733f";
const OUR_PNI: &str = "PNI:5f35a2b1-0c8e-4b52-a5a6-1b1a5c7a1e2d";
const PEER_ACI: &str = "4fcfe887-a600-40cd-9ab7-fbb5a2a8a1d1";
const REGISTRATION_ID: u32 = 4321;

/// Run a protocol call to completion. The stores never wait, so a call that
/// is not finished on its first poll is a bug.
fn ready<F: Future>(future: F) -> F::Output {
    future
        .now_or_never()
        .expect("the stores never wait, so the call finishes on its first poll")
}

fn device(id: u32) -> DeviceId {
    DeviceId::try_from(id).unwrap()
}

/// An identity key pair and registration id for `kind`, stored as the
/// account stores them today.
fn store_identity(db: &Database, kind: ServiceIdKind) -> old::IdentityKeyPair {
    let pair = old::IdentityKeyPair::generate();
    match kind {
        ServiceIdKind::Aci => db.set_identity_key_pair(&pair).unwrap(),
        ServiceIdKind::Pni => db
            .set_kv_blob(account_keys::PNI_IDENTITY_KEY_PAIR, &pair.serialize())
            .unwrap(),
    }
    db.set_registration_id(kind, REGISTRATION_ID).unwrap();
    pair
}

/// New pre-keys made by libsignal and saved through our stores, and the
/// bundle the server hands out for them: one-time EC pre-key 7 (if
/// `one_time_ec`), signed pre-key 8 and Kyber pre-key 9.
fn new_keys(
    stores: LibsignalStores<'_>,
    one_time_ec: bool,
    kyber_last_resort: bool,
) -> PreKeyBundle {
    let mut rng = rand_09::rng();
    let mut stores = stores;
    let identity = ready(stores.get_identity_key_pair()).unwrap();

    let pre_key = KeyPair::generate(&mut rng);
    if one_time_ec {
        let record = PreKeyRecord::new(PreKeyId::from(7), &pre_key);
        ready(stores.save_pre_key(PreKeyId::from(7), &record)).unwrap();
    }

    let signed = KeyPair::generate(&mut rng);
    let signature = identity
        .private_key()
        .calculate_signature(&signed.public_key.serialize(), &mut rng)
        .unwrap();
    let record = SignedPreKeyRecord::new(
        SignedPreKeyId::from(8),
        Timestamp::from_epoch_millis(1_700_000_000_000),
        &signed,
        &signature,
    );
    ready(stores.save_signed_pre_key(SignedPreKeyId::from(8), &record)).unwrap();

    let kyber = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(9),
        identity.private_key(),
    )
    .unwrap();
    stores
        .save_kyber_pre_key_of_kind(KyberPreKeyId::from(9), &kyber, kyber_last_resort)
        .unwrap();

    PreKeyBundle::new(
        ready(stores.get_local_registration_id()).unwrap(),
        device(1),
        one_time_ec.then(|| (PreKeyId::from(7), pre_key.public_key)),
        SignedPreKeyId::from(8),
        signed.public_key,
        signature.to_vec(),
        KyberPreKeyId::from(9),
        kyber.public_key().unwrap(),
        kyber.signature().unwrap(),
        *identity.identity_key(),
    )
    .unwrap()
}

/// A peer running libsignal with in-memory stores.
struct Peer {
    store: InMemSignalProtocolStore,
    address: ProtocolAddress,
}

impl Peer {
    fn new() -> Self {
        let mut rng = rand_09::rng();
        let identity = libsignal_protocol::IdentityKeyPair::generate(&mut rng);
        Self {
            store: InMemSignalProtocolStore::new(identity, 1234).unwrap(),
            address: ProtocolAddress::new(PEER_ACI.to_owned(), device(1)),
        }
    }

    fn identity(&self) -> IdentityKey {
        *ready(self.store.identity_store.get_identity_key_pair())
            .unwrap()
            .identity_key()
    }

    fn start_session(&mut self, with: &ProtocolAddress, bundle: &PreKeyBundle) {
        ready(process_prekey_bundle(
            with,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            bundle,
            SystemTime::now(),
            &mut rand_09::rng(),
        ))
        .unwrap();
    }

    fn send(&mut self, to: &ProtocolAddress, text: &[u8]) -> CiphertextMessage {
        ready(message_encrypt(
            text,
            to,
            &self.address,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut rand_09::rng(),
        ))
        .unwrap()
    }

    fn receive(&mut self, from: &ProtocolAddress, message: &CiphertextMessage) -> Vec<u8> {
        let store = &mut self.store;
        ready(message_decrypt(
            message,
            from,
            &self.address,
            &mut store.session_store,
            &mut store.identity_store,
            &mut store.pre_key_store,
            &store.signed_pre_key_store,
            &mut store.kyber_pre_key_store,
            &mut rand_09::rng(),
        ))
        .unwrap()
    }
}

/// Decrypt `message` from `from` with our stores.
fn we_receive(
    stores: LibsignalStores<'_>,
    us: &ProtocolAddress,
    from: &ProtocolAddress,
    message: &CiphertextMessage,
) -> Result<Vec<u8>, SignalProtocolError> {
    let (mut sessions, mut identities, mut pre_keys, signed, mut kyber) =
        (stores, stores, stores, stores, stores);
    ready(message_decrypt(
        message,
        from,
        us,
        &mut sessions,
        &mut identities,
        &mut pre_keys,
        &signed,
        &mut kyber,
        &mut rand_09::rng(),
    ))
}

/// Encrypt `text` to `to` with our stores.
fn we_send(
    stores: LibsignalStores<'_>,
    us: &ProtocolAddress,
    to: &ProtocolAddress,
    text: &[u8],
) -> CiphertextMessage {
    let (mut sessions, mut identities) = (stores, stores);
    ready(message_encrypt(
        text,
        to,
        us,
        &mut sessions,
        &mut identities,
        SystemTime::now(),
        &mut rand_09::rng(),
    ))
    .unwrap()
}

#[test]
fn a_libsignal_peer_and_our_stores_exchange_messages() {
    let db = Database::open_in_memory().unwrap();
    store_identity(&db, ServiceIdKind::Aci);
    let ours = db.libsignal(ServiceIdKind::Aci);
    let bundle = new_keys(ours, true, false);
    let us = ProtocolAddress::new(OUR_ACI.to_owned(), device(1));

    let mut peer = Peer::new();
    peer.start_session(&us, &bundle);
    let first = peer.send(&us, b"hello");
    assert!(matches!(first, CiphertextMessage::PreKeySignalMessage(_)));
    assert_eq!(
        we_receive(ours, &us, &peer.address, &first).unwrap(),
        b"hello"
    );

    // The one-time keys are used up; the peer's identity was saved.
    assert!(matches!(
        ready(ours.get_pre_key(PreKeyId::from(7))),
        Err(SignalProtocolError::InvalidPreKeyId)
    ));
    assert!(matches!(
        ready(ours.get_kyber_pre_key(KyberPreKeyId::from(9))),
        Err(SignalProtocolError::InvalidKyberPreKeyId)
    ));
    assert_eq!(
        ready(ours.get_identity(&peer.address)).unwrap(),
        Some(peer.identity())
    );

    // The session was stored: we reply on it, and the peer's next message
    // is an ordinary one.
    let reply = we_send(ours, &us, &peer.address, b"hi back");
    assert!(matches!(reply, CiphertextMessage::SignalMessage(_)));
    assert_eq!(peer.receive(&us, &reply), b"hi back");
    let second = peer.send(&us, b"again");
    assert!(matches!(second, CiphertextMessage::SignalMessage(_)));
    assert_eq!(
        we_receive(ours, &us, &peer.address, &second).unwrap(),
        b"again"
    );
}

#[test]
fn the_pni_has_its_own_keys_and_sessions() {
    let db = Database::open_in_memory().unwrap();
    store_identity(&db, ServiceIdKind::Aci);
    store_identity(&db, ServiceIdKind::Pni);
    let [aci, pni] = [ServiceIdKind::Aci, ServiceIdKind::Pni].map(|kind| db.libsignal(kind));
    // Both use the same key ids, as registration does.
    new_keys(aci, true, false);
    let pni_bundle = new_keys(pni, true, false);
    let us = ProtocolAddress::new(OUR_PNI.to_owned(), device(1));

    let mut peer = Peer::new();
    peer.start_session(&us, &pni_bundle);
    let message = peer.send(&us, b"to the number");
    assert_eq!(
        we_receive(pni, &us, &peer.address, &message).unwrap(),
        b"to the number"
    );

    assert!(ready(pni.load_session(&peer.address)).unwrap().is_some());
    assert!(ready(aci.load_session(&peer.address)).unwrap().is_none());
    assert!(ready(aci.get_pre_key(PreKeyId::from(7))).is_ok());
    assert!(ready(aci.get_kyber_pre_key(KyberPreKeyId::from(9))).is_ok());
    assert_ne!(
        ready(aci.get_identity_key_pair()).unwrap().identity_key(),
        ready(pni.get_identity_key_pair()).unwrap().identity_key()
    );
}

#[test]
fn a_replayed_message_on_the_last_resort_key_is_refused() {
    let db = Database::open_in_memory().unwrap();
    store_identity(&db, ServiceIdKind::Aci);
    let ours = db.libsignal(ServiceIdKind::Aci);
    // No one-time keys left: the bundle has the last-resort Kyber key only.
    let bundle = new_keys(ours, false, true);
    let us = ProtocolAddress::new(OUR_ACI.to_owned(), device(1));

    let mut peer = Peer::new();
    peer.start_session(&us, &bundle);
    let message = peer.send(&us, b"once");
    assert_eq!(
        we_receive(ours, &us, &peer.address, &message).unwrap(),
        b"once"
    );
    // The last-resort key stays for the next peer.
    assert!(ready(ours.get_kyber_pre_key(KyberPreKeyId::from(9))).is_ok());

    // Without the session, the same message would set it up again.
    db.conn().execute("DELETE FROM session", []).unwrap();
    match we_receive(ours, &us, &peer.address, &message) {
        Err(SignalProtocolError::InvalidMessage(_, reason)) => {
            assert!(reason.contains("reused base key"), "{reason}")
        }
        other => panic!("replay accepted or failed differently: {other:?}"),
    }
}

#[test]
fn kyber_keys_keep_their_kind() {
    let db = Database::open_in_memory().unwrap();
    store_identity(&db, ServiceIdKind::Aci);
    let mut ours = db.libsignal(ServiceIdKind::Aci);
    let identity = ready(ours.get_identity_key_pair()).unwrap();
    let generate = |id: u32| {
        KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            KyberPreKeyId::from(id),
            identity.private_key(),
        )
        .unwrap()
    };
    let (one_time, last_resort) = (generate(1), generate(2));
    // Through the trait a new key is one-time; saving an existing key
    // again keeps its kind.
    ready(ours.save_kyber_pre_key(KyberPreKeyId::from(1), &one_time)).unwrap();
    ours.save_kyber_pre_key_of_kind(KyberPreKeyId::from(2), &last_resort, true)
        .unwrap();
    ready(ours.save_kyber_pre_key(KyberPreKeyId::from(2), &last_resort)).unwrap();

    let mut rng = rand_09::rng();
    let [base, other] = [(); 2].map(|()| KeyPair::generate(&mut rng).public_key);
    ready(ours.mark_kyber_pre_key_used(KyberPreKeyId::from(1), SignedPreKeyId::from(5), &base))
        .unwrap();
    assert!(ready(ours.get_kyber_pre_key(KyberPreKeyId::from(1))).is_err());

    let use_last_resort = |mut stores: LibsignalStores<'_>, signed: u32, base: &PublicKey| {
        ready(stores.mark_kyber_pre_key_used(
            KyberPreKeyId::from(2),
            SignedPreKeyId::from(signed),
            base,
        ))
    };
    use_last_resort(ours, 5, &base).unwrap();
    assert!(use_last_resort(ours, 5, &base).is_err());
    use_last_resort(ours, 5, &other).unwrap();
    use_last_resort(ours, 6, &base).unwrap();
    assert!(ready(ours.get_kyber_pre_key(KyberPreKeyId::from(2))).is_ok());
}

#[test]
fn identity_trust_follows_signals_rules() {
    let db = Database::open_in_memory().unwrap();
    let mut ours = db.libsignal(ServiceIdKind::Aci);
    let them = ProtocolAddress::new(PEER_ACI.to_owned(), device(1));
    let [first, second] = [(); 2].map(|()| Peer::new().identity());
    let trusted = |stores: LibsignalStores<'_>, key: &IdentityKey, direction: Direction| {
        ready(stores.is_trusted_identity(&them, key, direction)).unwrap()
    };

    // Trusted on first use.
    assert!(trusted(ours, &first, Direction::Sending));
    let change = ready(ours.save_identity(&them, &first)).unwrap();
    assert_eq!(change, IdentityChange::NewOrUnchanged);
    let change = ready(ours.save_identity(&them, &first)).unwrap();
    assert_eq!(change, IdentityChange::NewOrUnchanged);
    assert!(trusted(ours, &first, Direction::Sending));

    // A changed key is received from, but not sent to.
    assert!(trusted(ours, &second, Direction::Receiving));
    assert!(!trusted(ours, &second, Direction::Sending));
    let change = ready(ours.save_identity(&them, &second)).unwrap();
    assert_eq!(change, IdentityChange::ReplacedExisting);
    assert_eq!(ready(ours.get_identity(&them)).unwrap(), Some(second));
    assert!(!trusted(ours, &second, Direction::Sending));

    // Until the user accepts it.
    db.set_identity_trust_level(them.name(), old::TrustLevel::TrustedUnverified)
        .unwrap();
    assert!(trusted(ours, &second, Direction::Sending));

    // Remote identities are shared by the ACI and the PNI.
    let pni = db.libsignal(ServiceIdKind::Pni);
    assert_eq!(ready(pni.get_identity(&them)).unwrap(), Some(second));
}

#[test]
fn sender_keys_round_trip_through_our_stores() {
    let db = Database::open_in_memory().unwrap();
    let mut ours = db.libsignal(ServiceIdKind::Aci);
    let us = ProtocolAddress::new(OUR_ACI.to_owned(), device(1));
    let mut peer = Peer::new();
    let distribution = Uuid::from_u128(0x5e4d);
    let mut rng = rand_09::rng();

    // Our sender key, to the peer.
    let ours_skdm = ready(create_sender_key_distribution_message(
        &us,
        distribution,
        &mut ours,
        &mut rng,
    ))
    .unwrap();
    ready(process_sender_key_distribution_message(
        &us,
        &ours_skdm,
        &mut peer.store.sender_key_store,
    ))
    .unwrap();
    let message = ready(group_encrypt(
        &mut ours,
        &us,
        distribution,
        b"from us",
        &mut rng,
    ))
    .unwrap();
    let plaintext = ready(group_decrypt(
        message.serialized(),
        &mut peer.store.sender_key_store,
        &us,
    ))
    .unwrap();
    assert_eq!(plaintext, b"from us");

    // The peer's sender key, to us.
    let peer_skdm = ready(create_sender_key_distribution_message(
        &peer.address,
        distribution,
        &mut peer.store.sender_key_store,
        &mut rng,
    ))
    .unwrap();
    ready(process_sender_key_distribution_message(
        &peer.address,
        &peer_skdm,
        &mut ours,
    ))
    .unwrap();
    let message = ready(group_encrypt(
        &mut peer.store.sender_key_store,
        &peer.address,
        distribution,
        b"from the peer",
        &mut rng,
    ))
    .unwrap();
    let plaintext = ready(group_decrypt(
        message.serialized(),
        &mut ours,
        &peer.address,
    ))
    .unwrap();
    assert_eq!(plaintext, b"from the peer");
}

#[test]
fn records_from_the_hand_written_code_convert() {
    let db = Database::open_in_memory().unwrap();

    // An account as the hand-written code set it up (the formats have not
    // changed since d3be211): its keys, a session and a sender key.
    let identity = store_identity(&db, ServiceIdKind::Aci);
    let old_stores = db.for_identity(ServiceIdKind::Aci);
    let pre_key = old::generate_pre_keys(7, 1).remove(0);
    old_stores.save_pre_key(old::PreKeyId(7), &pre_key).unwrap();
    let signed = old::generate_signed_pre_key(8, &identity);
    old_stores
        .save_signed_pre_key(old::SignedPreKeyId(8), &signed)
        .unwrap();
    let kyber = old::generate_kyber_pre_key(9, &identity, true);
    old_stores
        .save_kyber_pre_key(old::KyberPreKeyId(9), &kyber)
        .unwrap();
    let peer_address = old::ProtocolAddress::new(
        old::ServiceId::aci(Uuid::parse_str(PEER_ACI).unwrap()),
        old::DeviceId(1),
    );
    old_stores
        .store_session(&peer_address, &old::SessionRecord::from_bytes(vec![1]))
        .unwrap();
    db.store_sender_key(
        &peer_address,
        Uuid::from_u128(1),
        // A bare 32-byte key, as the hand-written code stored them; this one
        // happens to parse as a protobuf message.
        &old::SenderKeyRecord::from_bytes([&[0x0a, 30][..], &[0x08, 0x01].repeat(15)].concat()),
    )
    .unwrap();
    // And a Kyber pre-key in neither format.
    db.conn()
        .execute(
            "INSERT INTO kyber_pre_key (account_id_type, key_id, serialized, is_last_resort)
             VALUES (0, 10, X'0102', 0)",
            [],
        )
        .unwrap();

    let report = db.convert_records_for_libsignal().unwrap();
    assert_eq!(
        report,
        LibsignalConversion {
            kyber_pre_keys_converted: 1,
            kyber_pre_keys_dropped: 1,
            sessions_dropped: 1,
            sender_keys_dropped: 1,
        }
    );

    // The identity key is the same.
    let ours = db.libsignal(ServiceIdKind::Aci);
    assert_eq!(
        &*ready(ours.get_identity_key_pair())
            .unwrap()
            .identity_key()
            .serialize(),
        identity.public_key().serialize()
    );

    // A peer starts a session from the bundle the server holds for these
    // keys, and we decrypt it. The server keeps only keys whose signatures
    // verified, so the bundle's signatures are libsignal's (the hand-written
    // signer's are rejected for about half of identity keys).
    let mut rng = rand_09::rng();
    let our_identity = ready(ours.get_identity_key_pair()).unwrap();
    let sign = |public: &[u8]| {
        our_identity
            .private_key()
            .calculate_signature(public, &mut rand_09::rng())
            .unwrap()
            .to_vec()
    };
    let kyber_public = &kyber.key_pair_serialized[..1569];
    let bundle = PreKeyBundle::new(
        REGISTRATION_ID,
        device(1),
        Some((
            PreKeyId::from(7),
            PublicKey::deserialize(&pre_key.public_key).unwrap(),
        )),
        SignedPreKeyId::from(8),
        PublicKey::deserialize(&signed.public_key).unwrap(),
        sign(&signed.public_key),
        KyberPreKeyId::from(9),
        kem::PublicKey::deserialize(kyber_public).unwrap(),
        sign(kyber_public),
        *our_identity.identity_key(),
    )
    .unwrap();
    let us = ProtocolAddress::new(OUR_ACI.to_owned(), device(1));
    let mut peer = Peer::new();
    peer.start_session(&us, &bundle);
    let message = peer.send(&us, b"after the upgrade");
    assert_eq!(
        we_receive(ours, &us, &peer.address, &message).unwrap(),
        b"after the upgrade"
    );
    // The converted Kyber key is the last-resort key and stays.
    assert!(ready(ours.get_kyber_pre_key(KyberPreKeyId::from(9))).is_ok());

    // libsignal's own records are left alone by a second run.
    let mut sender_keys = ours;
    ready(create_sender_key_distribution_message(
        &us,
        Uuid::from_u128(2),
        &mut sender_keys,
        &mut rng,
    ))
    .unwrap();
    assert_eq!(
        db.convert_records_for_libsignal().unwrap(),
        LibsignalConversion::default()
    );
    assert!(ready(ours.load_session(&peer.address)).unwrap().is_some());
    let mut sender_keys = ours;
    assert!(
        ready(sender_keys.load_sender_key(&us, Uuid::from_u128(2)))
            .unwrap()
            .is_some()
    );
}
