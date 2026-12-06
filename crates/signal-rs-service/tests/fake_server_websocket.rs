//! The fake server's WebSocket side speaks the framing the client expects.
//!
//! A smoke test for the harness; the WebSocket lifecycle itself is task 4.5.

use std::time::Duration;

use signal_rs_fake_server::FakeServer;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::websocket::SignalWebSocket;

#[tokio::test]
async fn requests_flow_both_ways() {
    let server = FakeServer::start().await;
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    let client = SignalWebSocket::connect(&config.ws_url("/v1/websocket/"), None)
        .await
        .unwrap();
    let mut socket = server.accept_websocket().await;
    assert_eq!(socket.upgrade_request().path, "/v1/websocket/");

    // Server to client: a delivery, acknowledged by the client.
    let id = socket
        .send_request("PUT", "/api/v1/message", vec![1, 2, 3])
        .await;
    let incoming = client.receive_request().await.unwrap();
    assert_eq!(
        (incoming.verb.as_str(), incoming.path.as_str()),
        ("PUT", "/api/v1/message")
    );
    assert_eq!(incoming.body.as_deref(), Some(&[1, 2, 3][..]));
    client.send_response(incoming.id, 200).await.unwrap();
    let ack = socket
        .response_to(id, Duration::from_secs(5))
        .await
        .expect("the client acknowledged");
    assert_eq!(ack.status, Some(200));

    // Client to server: a request answered by the test.
    let request = tokio::spawn(async move {
        let response = client.send_request("GET", "/v1/test", None).await;
        (client, response)
    });
    let message = socket
        .next_message(Duration::from_secs(5))
        .await
        .expect("a request from the client");
    let sent = message.request.expect("a request");
    assert_eq!(sent.path.as_deref(), Some("/v1/test"));
    socket.respond(sent.id.unwrap(), 200, b"ok".to_vec()).await;
    let (_client, response) = request.await.unwrap();
    let response = response.unwrap();
    assert_eq!(response.status, 200);
}
