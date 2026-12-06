//! A request from the server is acknowledged only when its handle is
//! resolved, and only on the connection it came on.

use std::time::Duration;

use signal_rs_fake_server::FakeServer;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::websocket::SignalWebSocket;

const PATH: &str = "/v1/websocket/";

async fn connect(server: &FakeServer) -> SignalWebSocket {
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    SignalWebSocket::connect(&config, PATH, None).await.unwrap()
}

#[tokio::test]
async fn a_dropped_acknowledgement_sends_nothing() {
    let server = FakeServer::start().await;
    let client = connect(&server).await;
    let mut socket = server.accept_websocket().await;

    // Handling failed: the consumer drops the request, handle and all.
    socket.send_request("PUT", "/api/v1/message", vec![1]).await;
    let request = client.receive_request().await.unwrap();
    drop(request);
    let sent = socket.next_message(Duration::from_secs(2)).await;
    assert!(sent.is_none(), "acknowledged anyway: {sent:?}");

    // Resolving one sends it, with its status.
    let id = socket.send_request("PUT", "/api/v1/message", vec![2]).await;
    let request = client.receive_request().await.unwrap();
    assert_eq!(request.id, id);
    request.ack.send(200).await.unwrap();
    let ack = socket.response_to(id, Duration::from_secs(2)).await;
    assert_eq!(ack.and_then(|a| a.status), Some(200));
}

#[tokio::test]
async fn an_acknowledgement_stays_on_its_connection() {
    let server = FakeServer::start().await;
    let client = connect(&server).await;
    let mut first = server.accept_websocket().await;

    let old_id = first.send_request("PUT", "/api/v1/message", vec![1]).await;
    let request = client.receive_request().await.unwrap();

    // The connection is replaced before the message is handled.
    first.close(1001, "going away").await;
    let mut second = server.accept_websocket().await;
    request.ack.send(200).await.unwrap();

    // Not sent on the new connection, where its id could name another
    // request; the server delivers the message again instead.
    let sent = second.next_message(Duration::from_secs(2)).await;
    assert!(sent.is_none(), "sent on the new connection: {sent:?}");

    // Acknowledgements for the new connection go through.
    let id = second.send_request("PUT", "/api/v1/message", vec![2]).await;
    // The same id now names a different request: the old acknowledgement
    // would have answered it.
    assert_eq!(id, old_id);
    let request = client.receive_request().await.unwrap();
    request.ack.send(200).await.unwrap();
    let ack = second.response_to(id, Duration::from_secs(2)).await;
    assert_eq!(ack.and_then(|a| a.status), Some(200));
}

/// The close handshake: a client that closes waits for the server's close
/// frame. If it dropped the connection at once, whatever the server sent
/// meanwhile would hit a closed socket, the reply would reset the
/// connection, and the server would lose what it had not read yet.
#[tokio::test]
async fn acknowledgements_sent_before_closing_reach_the_server() {
    let server = FakeServer::start().await;
    let client = connect(&server).await;
    let mut socket = server.accept_websocket().await;

    let mut ids = Vec::new();
    for n in 0..50u8 {
        ids.push(socket.send_request("PUT", "/api/v1/message", vec![n]).await);
    }
    for _ in 0..50 {
        let request = client.receive_request().await.unwrap();
        request.ack.send(200).await.unwrap();
    }
    // Dropped as soon as the last one is handed over.
    drop(client);

    // The server is busy for a moment, delivers one more message, and only
    // then reads what the client sent.
    tokio::time::sleep(Duration::from_millis(300)).await;
    socket
        .send_request("PUT", "/api/v1/message", vec![50])
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut acknowledged = Vec::new();
    while let Some(message) = socket.next_message(Duration::from_secs(2)).await {
        if let Some(response) = message.response {
            acknowledged.push(response.id.unwrap());
        }
    }
    assert_eq!(acknowledged, ids);
}
