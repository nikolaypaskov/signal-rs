//! Secrets stay out of the logs: a 423 body holds credentials, a 428 body
//! a challenge token, and an upload URL is signed.
//!
//! A test binary of its own, with a global subscriber: tracing caches
//! whether a log statement is enabled process-wide, so a thread-local
//! subscriber can miss events while other tests run in parallel.

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::api::attachment::{AttachmentApi, AttachmentUploadForm};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::net::http::HttpClient;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything logged so far by any test in this binary.
fn logged() -> String {
    static CAPTURED: OnceLock<Captured> = OnceLock::new();
    let captured = CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let writer = captured.clone();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || writer.clone())
                .finish(),
        )
        .unwrap();
        captured
    });
    String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
}

fn client(server: &FakeServer) -> HttpClient {
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    HttpClient::new(config, None).unwrap()
}

#[tokio::test]
async fn error_bodies_are_not_logged() {
    logged();
    let server = FakeServer::start().await;
    let locked = r#"{"timeRemaining":1000,"svr2Credentials":{"username":"svr-user","password":"svr-secret"}}"#;
    server.respond("GET", "/v1/locked", Response::json(locked).with_status(423));
    let challenge = r#"{"token":"challenge-token","options":["recaptcha"]}"#;
    server.respond(
        "GET",
        "/v1/challenge",
        Response::json(challenge).with_status(428),
    );
    let http = client(&server);
    assert!(http.get("/v1/locked").await.is_err());
    assert!(http.get("/v1/challenge").await.is_err());

    let logged = logged();
    assert!(
        logged.contains("423") && logged.contains("428"),
        "statuses are logged: {logged}"
    );
    assert!(!logged.contains("svr-secret"), "{logged}");
    assert!(!logged.contains("challenge-token"), "{logged}");
}

#[tokio::test]
async fn upload_urls_are_not_logged() {
    logged();
    let server = FakeServer::start().await;
    server.respond("PUT", "/upload", Response::status(200));
    let http = client(&server);
    let form = AttachmentUploadForm {
        cdn: 3,
        key: "cdn-key".into(),
        headers: Default::default(),
        signed_upload_location: format!(
            "{}/upload?X-Goog-Signature=signature-secret",
            server.url()
        ),
    };
    AttachmentApi::new(&http)
        .upload(&form, b"data")
        .await
        .unwrap();

    let logged = logged();
    assert!(logged.contains("uploading attachment"), "{logged}");
    assert!(!logged.contains("signature-secret"), "{logged}");
}
