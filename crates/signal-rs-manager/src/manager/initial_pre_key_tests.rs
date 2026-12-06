//! Registration and linking keep both identities' initial pre-keys.

use signal_rs_protocol::stores::{KyberPreKeyStore, SignedPreKeyStore};
use signal_rs_protocol::{
    IdentityKeyPair, KyberPreKeyId, SignedPreKeyId, generate_kyber_pre_key, generate_signed_pre_key,
};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::connection::ConnectionManager;
use signal_rs_store::Database;

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn both_identities_initial_pre_keys_are_saved() {
    let config = ServiceConfig::production();
    let credentials = ServiceCredentials {
        uuid: Some(Uuid::from_u128(1)),
        e164: None,
        password: Some("password".into()),
        device_id: DeviceId(1),
    };
    let service = ConnectionManager::new(config.clone(), credentials);
    let manager = ManagerImpl::new(Context::new(
        config,
        Database::open_in_memory().unwrap(),
        service,
    ));
    let (aci, pni) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
    // Registration and linking generate id 1 for both identities.
    let aci_keys = (
        generate_signed_pre_key(1, &aci),
        generate_kyber_pre_key(1, &aci, true),
    );
    let pni_keys = (
        generate_signed_pre_key(1, &pni),
        generate_kyber_pre_key(1, &pni, true),
    );

    manager
        .save_initial_pre_keys((&aci_keys.0, &aci_keys.1), (&pni_keys.0, &pni_keys.1))
        .unwrap();

    for (kind, (signed, kyber)) in [
        (ServiceIdKind::Aci, &aci_keys),
        (ServiceIdKind::Pni, &pni_keys),
    ] {
        let stores = manager.context.store.for_identity(kind);
        assert_eq!(
            stores
                .get_signed_pre_key(SignedPreKeyId(1))
                .unwrap()
                .public_key,
            signed.public_key,
            "{kind:?} signed pre-key"
        );
        assert_eq!(
            stores
                .get_kyber_pre_key(KyberPreKeyId(1))
                .unwrap()
                .key_pair_serialized,
            kyber.key_pair_serialized,
            "{kind:?} kyber pre-key"
        );
    }
}
