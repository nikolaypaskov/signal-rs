//! The registration id the manager stores is the one the protocol store
//! reads, so pre-key messages carry it instead of 0.

use signal_rs_protocol::stores::IdentityKeyStore;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::connection::ConnectionManager;
use signal_rs_store::Database;

use super::*;

fn manager() -> ManagerImpl {
    let config = ServiceConfig::production();
    let credentials = ServiceCredentials {
        uuid: Some(Uuid::from_u128(1)),
        e164: None,
        password: Some("password".into()),
        device_id: DeviceId(1),
    };
    let service = ConnectionManager::new(config.clone(), credentials);
    let store = Database::open_in_memory().unwrap();
    ManagerImpl::new(Context::new(config, store, service))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_protocol_store_reads_what_the_manager_writes() {
    let manager = manager();
    manager.save_registration_ids(12345, 6789).unwrap();

    assert_eq!(
        manager.context.store.get_local_registration_id().unwrap(),
        12345
    );
    assert_eq!(manager.load_registration_ids().unwrap(), (12345, 6789));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_registration_id_is_an_error_not_zero() {
    let manager = manager();
    assert!(manager.context.store.get_local_registration_id().is_err());
    assert!(manager.load_registration_ids().is_err());
}
