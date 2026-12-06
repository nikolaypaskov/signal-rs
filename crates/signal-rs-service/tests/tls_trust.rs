//! Signal's endpoints trust Signal's roots, not the operating system's.

use std::process::Command;

use signal_rs_fake_server::{FakeServer, Response, TEST_CA_PEM};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_service::error::ServiceError;
use signal_rs_service::net::connection::ConnectionManager;
use signal_rs_service::net::http::HttpClient;
use signal_rs_service::net::websocket::SignalWebSocket;

/// Set in the child process that runs with the test CA as a system root.
const CHILD: &str = "SIGNAL_RS_TLS_TRUST_CHILD";

fn config_for(server: &FakeServer) -> ServiceConfig {
    ServiceConfig {
        service_url: server.url().to_owned(),
        storage_url: server.url().to_owned(),
        ..ServiceConfig::production()
    }
}

/// A certificate from an authority the operating system trusts (here, the
/// test CA through `SSL_CERT_FILE`) is refused on the chat endpoint, over
/// HTTP and WebSocket. The check runs in a child process: the variable is
/// set for that process from the start, not changed under running threads.
#[test]
fn a_system_trusted_authority_is_refused() {
    if std::env::var_os(CHILD).is_some() {
        return child_check();
    }
    let dir = std::env::temp_dir().join(format!("signal-rs-tls-trust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_file = dir.join("system-roots.pem");
    std::fs::write(&ca_file, TEST_CA_PEM).unwrap();

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_system_trusted_authority_is_refused",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("SSL_CERT_FILE", &ca_file)
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the check ran"
    );
}

fn child_check() {
    // The premise: the system roots now include the test CA.
    let system = rustls_native_certs::load_native_certs();
    let ca = rustls::pki_types::pem::PemObject::from_pem_slice(TEST_CA_PEM.as_bytes()).unwrap();
    let ca: rustls::pki_types::CertificateDer = ca;
    assert!(system.certs.contains(&ca), "SSL_CERT_FILE took effect");

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let server = FakeServer::start_tls().await;
        server.respond("GET", "/v1/probe", Response::json("{}"));
        let config = config_for(&server);
        let credentials = ServiceCredentials {
            uuid: Some(uuid::Uuid::from_u128(1)),
            e164: None,
            password: Some("account-password".into()),
            device_id: signal_rs_protocol::DeviceId(1),
        };

        let http = HttpClient::new(config.clone(), Some(credentials.clone())).unwrap();
        let error = http.get("/v1/probe").await.unwrap_err();
        assert!(matches!(error, ServiceError::Network(_)), "{error:?}");
        assert!(
            format!("{error:?}").contains("UnknownIssuer"),
            "refused for its certificate: {error:?}"
        );

        let error = SignalWebSocket::connect(&config, "/v1/websocket/", Some(&credentials))
            .await
            .err()
            .expect("the WebSocket is refused");
        assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");

        // Nothing reached the server: the password was never sent.
        assert!(server.requests().is_empty());
    });
}

/// The same server is reached when its authority is configured explicitly,
/// so the refusal above is about trust and nothing else.
#[tokio::test]
async fn an_explicitly_configured_authority_is_trusted() {
    let server = FakeServer::start_tls().await;
    server.respond("GET", "/v1/probe", Response::json("{}"));
    let config = ServiceConfig {
        extra_root_certificates: Some(TEST_CA_PEM.to_owned()),
        ..config_for(&server)
    };

    let http = HttpClient::new(config.clone(), None).unwrap();
    http.get("/v1/probe").await.unwrap();

    let _socket = SignalWebSocket::connect(&config, "/v1/websocket/", None)
        .await
        .unwrap();
    let upgrade = server.accept_websocket().await;
    assert_eq!(upgrade.upgrade_request().path, "/v1/websocket/");
}

/// Clients from one connection manager share connections, whatever their
/// credentials.
#[tokio::test]
async fn clients_share_one_connection() {
    let server = FakeServer::start().await;
    server.respond("GET", "/v1/probe", Response::json("{}"));
    let credentials = |n: u128| ServiceCredentials {
        uuid: Some(uuid::Uuid::from_u128(n)),
        e164: None,
        password: Some(format!("password-{n}")),
        device_id: signal_rs_protocol::DeviceId(1),
    };
    let manager = ConnectionManager::new(config_for(&server), credentials(1));

    manager.get_http().unwrap().get("/v1/probe").await.unwrap();
    manager
        .get_unauthenticated_http()
        .unwrap()
        .get("/v1/probe")
        .await
        .unwrap();
    manager
        .http_with(credentials(2))
        .unwrap()
        .get("/v1/probe")
        .await
        .unwrap();

    assert_eq!(server.requests().len(), 3);
    assert_eq!(server.connections(), 1);
    // Each request carried its own client's credentials.
    let auth: Vec<_> = server
        .requests()
        .iter()
        .map(|r| r.header("authorization").map(str::to_owned))
        .collect();
    assert!(auth[0].is_some() && auth[1].is_none() && auth[2].is_some());
    assert_ne!(auth[0], auth[2]);
}
