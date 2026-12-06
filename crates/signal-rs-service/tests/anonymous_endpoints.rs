//! Anonymous calls carry no account credentials, and username hashes use
//! the server's encoding (on the fake server).

use base64::Engine as _;
use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::api::account::AccountApi;
use signal_rs_service::api::message::{MessageApi, MultiRecipientAccess, SendMessageRequest};
use signal_rs_service::api::profile::ProfileApi;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_service::net::http::HttpClient;
use uuid::Uuid;

/// A client that holds the account's credentials, so each test shows they
/// are left out, not merely absent.
fn client(server: &FakeServer) -> HttpClient {
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    let credentials = ServiceCredentials {
        uuid: Some(Uuid::from_u128(1)),
        e164: None,
        password: Some("account-password".into()),
        device_id: signal_rs_protocol::DeviceId(1),
    };
    HttpClient::new(config, Some(credentials)).unwrap()
}

/// A hash whose standard base64 contains `+`, `/` and `=`.
const HASH: [u8; 32] = [0xfb; 32];

fn url_safe(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn only_request(server: &FakeServer) -> signal_rs_fake_server::Request {
    let requests = server.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    requests.into_iter().next().unwrap()
}

#[tokio::test]
async fn the_username_lookup_is_anonymous_and_url_safe() {
    let server = FakeServer::start().await;
    let encoded = url_safe(&HASH);
    assert!(!encoded.contains(['+', '/', '=']));
    let found = Uuid::from_u128(0xabc);
    server.respond(
        "GET",
        &format!("/v1/accounts/username_hash/{encoded}"),
        Response::json(&format!(r#"{{"uuid":"{found}"}}"#)),
    );
    let http = client(&server);

    let response = AccountApi::new(&http)
        .lookup_username_hash(&HASH)
        .await
        .unwrap();
    assert_eq!(response.uuid, found);
    assert_eq!(only_request(&server).header("authorization"), None);
}

#[tokio::test]
async fn reserving_and_confirming_a_username_use_the_servers_encoding() {
    let server = FakeServer::start().await;
    server.respond(
        "PUT",
        "/v1/accounts/username_hash/reserve",
        Response::json(&format!(r#"{{"usernameHash":"{}"}}"#, url_safe(&HASH))),
    );
    server.respond(
        "PUT",
        "/v1/accounts/username_hash/confirm",
        Response::json("{}"),
    );
    let http = client(&server);
    let api = AccountApi::new(&http);

    let reserved = api.reserve_username_hash(&[HASH]).await.unwrap();
    assert_eq!(reserved, HASH);
    let proof = [0xfe_u8; 20];
    let ciphertext = [0xff_u8; 10];
    api.confirm_username(&reserved, &proof, Some(&ciphertext))
        .await
        .unwrap();

    let requests = server.requests();
    let body = |i: usize| serde_json::from_slice::<serde_json::Value>(&requests[i].body).unwrap();
    assert_eq!(
        body(0),
        serde_json::json!({ "usernameHashes": [url_safe(&HASH)] })
    );
    assert_eq!(
        body(1),
        serde_json::json!({
            "usernameHash": url_safe(&HASH),
            "zkProof": url_safe(&proof),
            "encryptedUsername": url_safe(&ciphertext),
        })
    );
    // These two are the account's own business: authenticated.
    assert!(requests.iter().all(|r| r.header("authorization").is_some()));
}

#[tokio::test]
async fn profiles_fetched_with_an_access_key_are_anonymous() {
    let server = FakeServer::start().await;
    let who = Uuid::from_u128(0xdef);
    server.respond(
        "GET",
        &format!("/v1/profile/{who}"),
        Response::json(r#"{"badges":[]}"#),
    );
    server.respond(
        "GET",
        &format!("/v1/profile/{who}/v1"),
        Response::json(r#"{"badges":[]}"#),
    );
    let http = client(&server);
    let api = ProfileApi::new(&http);

    api.get_profile_unidentified(&who, "access-key")
        .await
        .unwrap();
    api.get_versioned_profile_unidentified(&who, "v1", "access-key")
        .await
        .unwrap();

    for request in server.requests() {
        assert_eq!(
            request.header("unidentified-access-key"),
            Some("access-key")
        );
        assert_eq!(request.header("authorization"), None, "{}", request.path);
    }
}

#[tokio::test]
async fn sealed_sender_sends_are_anonymous() {
    let server = FakeServer::start().await;
    let to = Uuid::from_u128(0x123);
    server.respond(
        "PUT",
        &format!("/v1/messages/{to}"),
        Response::json(r#"{"needsSync":false}"#),
    );
    server.respond(
        "PUT",
        "/v1/messages/multi_recipient",
        Response::json(r#"{"uuids404":[]}"#),
    );
    let http = client(&server);
    let api = MessageApi::new(&http);

    let request = SendMessageRequest {
        messages: Vec::new(),
        online: false,
        urgent: true,
        timestamp: 1,
    };
    api.send_message_unidentified(&to, &request, "access-key")
        .await
        .unwrap();
    api.send_multi_recipient(
        &MultiRecipientAccess::CombinedAccessKey("combined-key".into()),
        b"payload",
        1,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    api.send_multi_recipient(
        &MultiRecipientAccess::GroupSendToken("token".into()),
        b"payload",
        1,
        false,
        true,
        false,
    )
    .await
    .unwrap();

    let requests = server.requests();
    for request in &requests {
        assert_eq!(request.header("authorization"), None, "{}", request.path);
    }
    assert_eq!(
        requests[0].header("unidentified-access-key"),
        Some("access-key")
    );
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
    assert_eq!(
        requests[1].header("unidentified-access-key"),
        Some("combined-key")
    );
    assert_eq!(requests[2].header("group-send-token"), Some("token"));
    for multi in &requests[1..] {
        assert_eq!(
            multi.header("content-type"),
            Some("application/vnd.signal-messenger.mrm")
        );
        assert_eq!(multi.body, b"payload");
    }
}
