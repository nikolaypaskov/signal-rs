//! The WebSocket stops when it should, and only then.

use std::time::Duration;

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_service::error::ServiceError;
use signal_rs_service::net::websocket::{SignalWebSocket, WebSocketState};

const PATH: &str = "/v1/websocket/";

fn config(server: &FakeServer) -> ServiceConfig {
    ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    }
}

fn credentials() -> ServiceCredentials {
    ServiceCredentials {
        uuid: Some(uuid::Uuid::from_u128(7)),
        e164: None,
        password: Some("device-password".into()),
        device_id: signal_rs_protocol::DeviceId(2),
    }
}

/// How many times the client has asked to open a WebSocket.
fn upgrades(server: &FakeServer) -> usize {
    server.requests().iter().filter(|r| r.path == PATH).count()
}

/// The next request, or the error; a test fails rather than hangs if
/// neither comes within ten seconds.
async fn receive(
    client: &SignalWebSocket,
) -> Result<signal_rs_service::net::websocket::WebSocketIncomingRequest, ServiceError> {
    tokio::time::timeout(Duration::from_secs(10), client.receive_request())
        .await
        .expect("neither a request nor an error within ten seconds")
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting until {what}");
}

#[tokio::test]
async fn close_sends_a_close_frame_and_stops() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    // The server reads the close frame and answers it.
    let started = std::time::Instant::now();
    let (closed, ()) = tokio::join!(socket.closed_within(Duration::from_secs(2)), async {
        client.close().await.unwrap()
    });
    assert!(closed);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "close waited {:?} for the server's answer",
        started.elapsed()
    );
    assert_eq!(client.state(), WebSocketState::Disconnected);
    assert!(receive(&client).await.is_err());
    assert!(client.send_request("GET", "/v1/x", None).await.is_err());
    assert!(
        server
            .websocket_within(Duration::from_secs(3))
            .await
            .is_none()
    );
    assert_eq!(upgrades(&server), 1);
}

/// The close handshake: after its close frame the client waits for the
/// server's before dropping the connection. Dropping it at once resets the
/// connection if the server sends anything meanwhile, and the reset can
/// discard what the server has not read yet.
#[tokio::test]
async fn closing_waits_for_the_servers_close_frame() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    let (_, (unanswered, closed)) = tokio::join!(async { client.close().await.unwrap() }, async {
        // The server is busy and has not read the close frame yet.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let unanswered = client.state();
        (
            unanswered,
            socket.closed_within(Duration::from_secs(2)).await,
        )
    });
    assert_eq!(unanswered, WebSocketState::Disconnecting);
    assert!(closed);
    assert_eq!(client.state(), WebSocketState::Disconnected);
}

#[tokio::test]
async fn dropping_the_socket_closes_it() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;
    drop(client);
    assert!(socket.closed_within(Duration::from_secs(2)).await);
}

/// A socket dropped while it waits to reconnect does not come back and
/// take the device's connection from its replacement.
#[tokio::test]
async fn a_dropped_socket_does_not_reconnect() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    // The connection drops and the first attempt to reconnect fails, so
    // the client waits (two seconds) before the next one.
    server.refuse_websockets(Some(Response::status(503)));
    socket.close(1001, "going away").await;
    eventually("the client tried to reconnect", || upgrades(&server) == 2).await;
    assert_eq!(client.state(), WebSocketState::Connecting);

    drop(client);
    server.refuse_websockets(None);
    assert!(
        server
            .websocket_within(Duration::from_secs(5))
            .await
            .is_none(),
        "reconnected after its owner was dropped"
    );
    assert_eq!(upgrades(&server), 2);
}

#[tokio::test]
async fn closing_while_waiting_to_reconnect_is_prompt() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;
    server.refuse_websockets(Some(Response::status(503)));
    socket.close(1001, "going away").await;
    eventually("the client tried to reconnect", || upgrades(&server) == 2).await;

    let started = std::time::Instant::now();
    client.close().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "waited {:?} for the backoff",
        started.elapsed()
    );
    assert_eq!(client.state(), WebSocketState::Disconnected);
}

#[tokio::test]
async fn connected_elsewhere_stops_and_says_so() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    // A delivery that arrived first is still handed over.
    socket.send_request("PUT", "/api/v1/message", vec![1]).await;
    socket.close(4409, "Connected elsewhere").await;

    let first = receive(&client).await.unwrap();
    assert_eq!(first.path, "/api/v1/message");
    let error = receive(&client).await.unwrap_err();
    assert!(
        matches!(error, ServiceError::ConnectedElsewhere),
        "{error:?}"
    );
    assert!(error.ends_session());
    assert_eq!(client.state(), WebSocketState::Disconnected);
    assert!(
        server
            .websocket_within(Duration::from_secs(5))
            .await
            .is_none(),
        "it would take the connection back from the other client"
    );
}

#[tokio::test]
async fn a_refused_upgrade_is_an_authentication_error() {
    let server = FakeServer::start().await;
    for (status, expected) in [(401, "Unauthorized"), (403, "Forbidden")] {
        server.refuse_websockets(Some(Response::status(status)));
        let error = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
            .await
            .err()
            .expect("refused");
        assert_eq!(format!("{error:?}"), expected);
        assert!(error.ends_session());
    }
}

#[tokio::test]
async fn credentials_refused_on_reconnect_are_not_retried() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    // The password changed (the device was unlinked, say).
    server.refuse_websockets(Some(Response::status(401)));
    socket.close(1001, "going away").await;

    let error = receive(&client).await.unwrap_err();
    assert!(matches!(error, ServiceError::Unauthorized), "{error:?}");
    assert_eq!(client.state(), WebSocketState::Disconnected);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(upgrades(&server), 2, "tried once, then stopped");
}

#[tokio::test]
async fn incomplete_credentials_are_an_error() {
    let server = FakeServer::start().await;
    let no_password = ServiceCredentials {
        password: None,
        ..credentials()
    };
    let error = SignalWebSocket::connect(&config(&server), PATH, Some(&no_password))
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(error, ServiceError::IncompleteCredentials(_)),
        "{error:?}"
    );
    // Not connected without credentials instead.
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_request_fails_at_once_when_the_connection_drops() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    let request = tokio::spawn(async move {
        let started = std::time::Instant::now();
        let result = client.send_request("GET", "/v1/slow", None).await;
        (result, started.elapsed(), client)
    });
    let sent = socket.next_message(Duration::from_secs(5)).await.unwrap();
    assert!(sent.request.is_some());
    socket.close(1001, "going away").await;

    let (result, elapsed, _client) = request.await.unwrap();
    assert!(result.is_err());
    assert!(elapsed < Duration::from_secs(5), "waited {elapsed:?}");
}

/// A consumer that stops taking messages for 15 seconds does not stall
/// the connection: keepalives go on, nothing reconnects, nothing arrives
/// twice.
#[tokio::test]
async fn a_stalled_consumer_keeps_the_connection() {
    let server = FakeServer::start().await;
    let client = SignalWebSocket::connect(&config(&server), PATH, Some(&credentials()))
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;

    let mut ids = Vec::new();
    for n in 0..100u8 {
        ids.push(socket.send_request("PUT", "/api/v1/message", vec![n]).await);
    }
    // The server keeps reading (and answering pings) while the consumer
    // does nothing.
    let unexpected = socket.next_message(Duration::from_secs(15)).await;
    assert!(unexpected.is_none(), "{unexpected:?}");

    for n in 0..100u8 {
        let request = tokio::time::timeout(Duration::from_secs(5), client.receive_request())
            .await
            .expect("queued")
            .unwrap();
        assert_eq!(request.body.as_deref(), Some(&[n][..]));
        request.ack.send(200).await.unwrap();
    }
    for id in ids {
        let ack = socket.response_to(id, Duration::from_secs(5)).await;
        assert_eq!(ack.and_then(|a| a.status), Some(200), "ack for {id}");
    }
    assert_eq!(client.state(), WebSocketState::Connected);
    assert_eq!(upgrades(&server), 1, "no reconnection");
}
