//! Linking survives the server recycling the provisioning socket.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message as _;
use signal_rs_fake_server::{FakeServer, FakeSocket};
use signal_rs_protos::{ProvisionMessage, ProvisioningUuid};
use signal_rs_service::api::provisioning::ProvisioningApi;
use signal_rs_service::api::provisioning_cipher::ProvisioningCipher;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::error::ServiceError;

fn config(server: &FakeServer) -> ServiceConfig {
    ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    }
}

/// Assign `uuid` as the link address, as the server does on connect, and
/// wait for the client to acknowledge it.
async fn assign_address(socket: &mut FakeSocket, uuid: &str) {
    let body = ProvisioningUuid {
        uuid: Some(uuid.to_owned()),
    }
    .encode_to_vec();
    let id = socket.send_request("PUT", "/v1/address", body).await;
    let ack = socket.response_to(id, Duration::from_secs(5)).await;
    assert_eq!(ack.and_then(|a| a.status), Some(200));
}

#[tokio::test]
async fn linking_survives_a_dropped_socket() {
    let server = FakeServer::start().await;
    let cipher = ProvisioningCipher::new();
    let uris = Arc::new(Mutex::new(Vec::<String>::new()));
    let shown = Arc::clone(&uris);
    let config = config(&server);
    let linking =
        ProvisioningApi::provision(&config, &cipher, Duration::from_secs(30), move |uri| {
            shown.lock().unwrap().push(uri.to_owned())
        });

    let primary = async {
        let mut first = server.accept_websocket().await;
        assert_eq!(first.upgrade_request().path, "/v1/websocket/provisioning/");
        assign_address(&mut first, "first-address").await;
        // The server recycles the socket (it does after a timeout).
        first.close(1000, "Timeout").await;

        let mut second = server.accept_websocket().await;
        assign_address(&mut second, "second-address").await;

        // The primary device scans the new code and sends the message.
        let message = ProvisionMessage {
            number: Some("+15550001111".into()),
            provisioning_code: Some("one-time-code".into()),
            ..Default::default()
        };
        let envelope = ProvisioningCipher::encrypt(&cipher.public_key_bytes(), &message).unwrap();
        let id = second
            .send_request("PUT", "/v1/message", envelope.encode_to_vec())
            .await;
        let ack = second.response_to(id, Duration::from_secs(5)).await;
        assert_eq!(ack.and_then(|a| a.status), Some(200));
    };

    let (linked, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(linking, primary)
    })
    .await
    .expect("linking finished");
    let linked = linked.unwrap();
    assert_eq!(linked.number.as_deref(), Some("+15550001111"));
    assert_eq!(linked.provisioning_code.as_deref(), Some("one-time-code"));

    // A code for each address, the second replacing the first.
    let uris = uris.lock().unwrap().clone();
    assert_eq!(uris.len(), 2, "{uris:?}");
    assert!(uris[0].contains("uuid=first-address"), "{}", uris[0]);
    assert!(uris[1].contains("uuid=second-address"), "{}", uris[1]);
}

#[tokio::test]
async fn linking_gives_up_after_its_timeout() {
    let server = FakeServer::start().await;
    let cipher = ProvisioningCipher::new();
    let config = config(&server);
    let linking = ProvisioningApi::provision(&config, &cipher, Duration::from_secs(1), |_| {});
    let primary = async {
        let mut socket = server.accept_websocket().await;
        assign_address(&mut socket, "unscanned").await;
        // Nobody scans it.
        tokio::time::sleep(Duration::from_secs(3)).await;
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(linking, primary)
    })
    .await
    .expect("gave up in time");
    assert!(matches!(result, Err(ServiceError::Timeout)), "{result:?}");
}
