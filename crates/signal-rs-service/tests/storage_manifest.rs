//! The storage manifest is fetched only when it changed (on the fake server).

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::api::storage::{StorageApi, StorageServiceCredentials};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::http::HttpClient;

fn client(server: &FakeServer) -> HttpClient {
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        storage_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    HttpClient::new(config, None).unwrap()
}

fn credentials() -> StorageServiceCredentials {
    StorageServiceCredentials {
        username: "storage-user".into(),
        password: "storage-password".into(),
    }
}

#[tokio::test]
async fn a_changed_manifest_is_returned() {
    let server = FakeServer::start().await;
    server.respond(
        "GET",
        "/v1/storage/manifest/version/7",
        Response::bytes(vec![8, 9, 10]),
    );
    let http = client(&server);
    let api = StorageApi::new(&http, credentials());

    assert_eq!(
        api.get_manifest_if_different(7).await.unwrap(),
        Some(vec![8, 9, 10])
    );
    let request = &server.requests()[0];
    assert_eq!(request.method, "GET");
    assert!(
        request
            .header("authorization")
            .is_some_and(|a| a.starts_with("Basic ")),
        "storage credentials are sent"
    );
}

#[tokio::test]
async fn no_content_means_ours_is_current() {
    let server = FakeServer::start().await;
    server.respond(
        "GET",
        "/v1/storage/manifest/version/7",
        Response::status(204),
    );
    let http = client(&server);
    let api = StorageApi::new(&http, credentials());

    // Not Some(empty), which the manager decoded as version 0 and then
    // downloaded everything again.
    assert_eq!(api.get_manifest_if_different(7).await.unwrap(), None);
}

#[tokio::test]
async fn no_manifest_at_all_is_none() {
    let server = FakeServer::start().await;
    let http = client(&server);
    let api = StorageApi::new(&http, credentials());
    assert_eq!(api.get_manifest_if_different(0).await.unwrap(), None);
}
