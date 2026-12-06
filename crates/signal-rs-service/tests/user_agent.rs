//! The client names itself, over REST and on the WebSocket, and does not
//! pose as an official Signal client.

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::http::HttpClient;
use signal_rs_service::net::websocket::SignalWebSocket;

const EXPECTED: &str = concat!("signal-rs/", env!("CARGO_PKG_VERSION"));

fn config(server: &FakeServer) -> ServiceConfig {
    ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    }
}

#[tokio::test]
async fn rest_requests_carry_the_clients_own_name() {
    let server = FakeServer::start().await;
    server.respond("GET", "/v1/ping", Response::status(204));
    let http = HttpClient::new(config(&server), None).unwrap();
    http.get("/v1/ping").await.unwrap();

    let requests = server.requests();
    assert_eq!(requests[0].header("user-agent"), Some(EXPECTED));
}

#[tokio::test]
async fn the_websocket_upgrade_carries_it_too() {
    let server = FakeServer::start().await;
    let _client = SignalWebSocket::connect(&config(&server), "/v1/websocket/", None)
        .await
        .unwrap();
    let socket = server.accept_websocket().await;
    assert_eq!(
        socket.upgrade_request().header("user-agent"),
        Some(EXPECTED)
    );
}
