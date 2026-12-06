//! Groups v2 server operations are not implemented: they must return an
//! error, send nothing, and leave the local store as it was.

use std::sync::{Arc, Mutex};

use signal_rs_manager::context::Context;
use signal_rs_manager::error::ManagerError;
use signal_rs_manager::manager::{ManagerImpl, SignalManager};
use signal_rs_manager::types::RecipientIdentifier;
use signal_rs_protocol::DeviceId;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_service::net::connection::ConnectionManager;
use signal_rs_store::Database;
use signal_rs_store::database::account_keys;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// Start an HTTP server on localhost that answers every request with 204
/// and records "METHOD PATH" for each one.
async fn fake_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                let line: Vec<&str> = head.lines().next().unwrap_or("").split(' ').collect();
                log.lock().unwrap().push(format!("{} {}", line[0], line[1]));
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    (url, requests)
}

const GROUP_ID: [u8; 32] = [1; 32];

/// A linked device whose every service URL points at `url`, with one group
/// that has this account as its only member.
fn manager(url: &str) -> ManagerImpl {
    let mut config = ServiceConfig::production();
    config.service_url = url.to_string();
    config.storage_url = url.to_string();

    let self_uuid = Uuid::from_u128(7);
    let store = Database::open_in_memory().unwrap();
    store
        .set_kv_string(account_keys::ACI_UUID, &self_uuid.to_string())
        .unwrap();
    store
        .set_kv_string(account_keys::PASSWORD, "password")
        .unwrap();
    store.set_kv_string(account_keys::DEVICE_ID, "2").unwrap();
    store.insert_group(&GROUP_ID, &[2; 32], &[3; 16]).unwrap();
    let me = store
        .get_or_create_recipient(&self_uuid.to_string())
        .unwrap();
    store.add_group_member(&GROUP_ID, me.id).unwrap();

    let credentials = ServiceCredentials {
        uuid: Some(self_uuid),
        e164: None,
        password: Some("password".into()),
        device_id: DeviceId(2),
    };
    let service = ConnectionManager::new(config.clone(), credentials);
    ManagerImpl::new(Context::new(config, store, service))
}

fn assert_not_implemented<T: std::fmt::Debug>(result: Result<T, ManagerError>) {
    match result {
        Err(ManagerError::NotImplemented(_)) => {}
        other => panic!("expected NotImplemented, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn group_server_operations_send_nothing_and_change_nothing() {
    let (url, requests) = fake_server().await;
    let manager = manager(&url);
    let group_id = base64_group_id();
    let other = RecipientIdentifier::Uuid(Uuid::from_u128(8));

    assert_not_implemented(
        manager
            .create_group("New", std::slice::from_ref(&other), None)
            .await,
    );
    assert_not_implemented(
        manager
            .update_group(
                &group_id,
                Some("Renamed"),
                None,
                None,
                std::slice::from_ref(&other),
                &[],
                &[],
                &[],
            )
            .await,
    );
    assert_not_implemented(
        manager
            .join_group("https://signal.group/#CjQKIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .await,
    );
    assert_not_implemented(manager.quit_group(&group_id).await);

    assert!(
        requests.lock().unwrap().is_empty(),
        "requests sent: {:?}",
        requests.lock().unwrap()
    );

    let store = &manager.context().store;
    let groups = store.list_all_groups().unwrap();
    assert_eq!(groups.len(), 1, "a group was added or removed locally");
    assert_eq!(groups[0].group_id, GROUP_ID);
    assert_eq!(
        store.list_group_members(&GROUP_ID).unwrap().len(),
        1,
        "local group membership changed"
    );
}

fn base64_group_id() -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(GROUP_ID)
}
