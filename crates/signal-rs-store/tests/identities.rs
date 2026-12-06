//! The ACI and the PNI keep separate protocol state in one database.

use signal_rs_protocol::stores::{
    IdentityKeyStore, KyberPreKeyStore, PreKeyStore, SessionStore, SignedPreKeyStore,
};
use signal_rs_protocol::{
    DeviceId, IdentityKeyPair, KyberPreKeyId, PreKeyId, ProtocolAddress, ServiceId, ServiceIdKind,
    SessionRecord, SignedPreKeyId, generate_kyber_pre_key, generate_pre_keys,
    generate_signed_pre_key,
};
use signal_rs_store::Database;
use signal_rs_store::database::account_keys;
use uuid::Uuid;

const BOTH: [ServiceIdKind; 2] = [ServiceIdKind::Aci, ServiceIdKind::Pni];

#[test]
fn keys_with_the_same_ids_do_not_collide() {
    let db = Database::open_in_memory().unwrap();
    let identities = [IdentityKeyPair::generate(), IdentityKeyPair::generate()];

    // Both identities use id 1 for everything, as registration does.
    for (kind, identity) in BOTH.iter().zip(&identities) {
        let stores = db.for_identity(*kind);
        let pre_key = generate_pre_keys(1, 1).remove(0);
        stores.save_pre_key(PreKeyId(1), &pre_key).unwrap();
        let signed = generate_signed_pre_key(1, identity);
        stores
            .save_signed_pre_key(SignedPreKeyId(1), &signed)
            .unwrap();
        let kyber = generate_kyber_pre_key(1, identity, true);
        stores.save_kyber_pre_key(KyberPreKeyId(1), &kyber).unwrap();
    }

    let [aci, pni] = BOTH.map(|kind| db.for_identity(kind));
    assert_ne!(
        aci.get_pre_key(PreKeyId(1)).unwrap().public_key,
        pni.get_pre_key(PreKeyId(1)).unwrap().public_key
    );
    assert_ne!(
        aci.get_signed_pre_key(SignedPreKeyId(1))
            .unwrap()
            .public_key,
        pni.get_signed_pre_key(SignedPreKeyId(1))
            .unwrap()
            .public_key
    );
    assert_ne!(
        aci.get_kyber_pre_key(KyberPreKeyId(1))
            .unwrap()
            .key_pair_serialized,
        pni.get_kyber_pre_key(KyberPreKeyId(1))
            .unwrap()
            .key_pair_serialized
    );

    // Using up one identity's one-time pre-key leaves the other's.
    pni.remove_pre_key(PreKeyId(1)).unwrap();
    assert!(pni.get_pre_key(PreKeyId(1)).is_err());
    assert!(aci.get_pre_key(PreKeyId(1)).is_ok());

    // The database's own implementation is the ACI's.
    assert_eq!(
        db.get_signed_pre_key(SignedPreKeyId(1)).unwrap().public_key,
        aci.get_signed_pre_key(SignedPreKeyId(1))
            .unwrap()
            .public_key
    );
}

#[test]
fn sessions_are_kept_per_identity() {
    let db = Database::open_in_memory().unwrap();
    let them = ProtocolAddress::new(ServiceId::aci(Uuid::from_u128(9)), DeviceId(1));
    let [aci, pni] = BOTH.map(|kind| db.for_identity(kind));

    aci.store_session(&them, &SessionRecord::from_bytes(vec![1]))
        .unwrap();
    assert!(pni.load_session(&them).unwrap().is_none());
    pni.store_session(&them, &SessionRecord::from_bytes(vec![2]))
        .unwrap();
    assert!(aci.load_session(&them).unwrap().is_some());

    pni.delete_session(&them).unwrap();
    assert!(pni.load_session(&them).unwrap().is_none());
    assert!(aci.load_session(&them).unwrap().is_some());
}

#[test]
fn each_identity_has_its_own_key_pair_and_registration_id() {
    let db = Database::open_in_memory().unwrap();
    let (aci_pair, pni_pair) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    db.set_identity_key_pair(&aci_pair).unwrap();
    db.set_kv_blob(account_keys::PNI_IDENTITY_KEY_PAIR, &pni_pair.serialize())
        .unwrap();
    db.set_registration_id(ServiceIdKind::Aci, 100).unwrap();
    db.set_registration_id(ServiceIdKind::Pni, 200).unwrap();

    let [aci, pni] = BOTH.map(|kind| db.for_identity(kind));
    assert_eq!(
        aci.get_identity_key_pair().unwrap().public_key(),
        aci_pair.public_key()
    );
    assert_eq!(
        pni.get_identity_key_pair().unwrap().public_key(),
        pni_pair.public_key()
    );
    assert_eq!(aci.get_local_registration_id().unwrap(), 100);
    assert_eq!(pni.get_local_registration_id().unwrap(), 200);
}
