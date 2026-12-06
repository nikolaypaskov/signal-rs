//! Transfers are limited by silence and size, never by total time.

use std::time::Duration;

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::api::attachment::AttachmentApi;
use signal_rs_service::config::{ServiceConfig, Timeouts};
use signal_rs_service::error::ServiceError;
use signal_rs_service::net::http::HttpClient;

const MS: Duration = Duration::from_millis(1);

fn client(server: &FakeServer, timeouts: Timeouts) -> HttpClient {
    let mut config = ServiceConfig {
        service_url: server.url().to_owned(),
        timeouts,
        ..ServiceConfig::production()
    };
    config.cdn_urls.insert(0, server.url().to_owned());
    HttpClient::new(config, None).unwrap()
}

/// Short timeouts, so the tests run in seconds.
fn short(idle_ms: u64) -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(5),
        idle: Duration::from_millis(idle_ms),
        min_upload_bytes_per_second: 1_000,
    }
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// With the real timeouts, a body that takes 30 seconds arrives whole: the
/// old 15-second limit on the whole request cut it off.
#[tokio::test]
async fn a_thirty_second_download_completes() {
    let server = FakeServer::start().await;
    let data = body(30 * 1024);
    server.respond(
        "GET",
        "/attachments/slow",
        Response::bytes(data.clone()).sent_slowly(30, Duration::from_secs(1)),
    );
    let http = client(&server, Timeouts::default());
    let started = std::time::Instant::now();
    let got = http
        .download(&format!("{}/attachments/slow", server.url()), 1 << 20)
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(29));
    assert_eq!(got, data);
}

#[tokio::test]
async fn a_steady_download_may_outlast_the_idle_timeout() {
    let server = FakeServer::start().await;
    let data = body(10_000);
    // Ten parts 200 ms apart: two seconds in all, against a 500 ms idle limit.
    server.respond(
        "GET",
        "/steady",
        Response::bytes(data.clone()).sent_slowly(10, 200 * MS),
    );
    let http = client(&server, short(500));
    let got = http
        .download(&format!("{}/steady", server.url()), 1 << 20)
        .await
        .unwrap();
    assert_eq!(got, data);
}

#[tokio::test]
async fn silence_times_out() {
    let server = FakeServer::start().await;
    server.respond(
        "GET",
        "/stalls",
        Response::bytes(body(1_000)).sent_slowly(2, 1_500 * MS),
    );
    server.respond(
        "GET",
        "/late",
        Response::bytes(body(10)).delayed(1_500 * MS),
    );
    let http = client(&server, short(300));
    for path in ["/stalls", "/late"] {
        let error = http
            .download(&format!("{}{path}", server.url()), 1 << 20)
            .await
            .unwrap_err();
        assert!(matches!(error, ServiceError::Timeout), "{path}: {error:?}");
    }
    // An API request too.
    server.respond("GET", "/v1/late", Response::json("{}").delayed(1_500 * MS));
    assert!(matches!(
        http.get("/v1/late").await.unwrap_err(),
        ServiceError::Timeout
    ));
}

#[tokio::test]
async fn an_oversized_download_is_refused() {
    let server = FakeServer::start().await;
    // Announced in Content-Length: refused before the body is read (its
    // first part would only come after 1.5 seconds).
    server.respond(
        "GET",
        "/announced",
        Response::bytes(body(200))
            .with_header("Content-Length", "200")
            .sent_slowly(2, 1_500 * MS),
    );
    // Chunked, with no length: refused once it passes the limit.
    server.respond(
        "GET",
        "/unannounced",
        Response::bytes(body(200)).sent_slowly(4, MS),
    );
    let http = client(&server, short(2_000));
    for path in ["/announced", "/unannounced"] {
        let mut written = Vec::new();
        let started = std::time::Instant::now();
        let error = http
            .download_to(&format!("{}{path}", server.url()), 100, &mut written)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ServiceError::TooLarge { limit: 100 }),
            "{path}: {error:?}"
        );
        assert!(written.len() <= 100, "{path}: wrote {}", written.len());
        if path == "/announced" {
            assert!(written.is_empty());
            assert!(started.elapsed() < Duration::from_secs(1));
        }
    }
    // Exactly at the limit is fine.
    let got = http
        .download(&format!("{}/unannounced", server.url()), 200)
        .await
        .unwrap();
    assert_eq!(got.len(), 200);
}

#[tokio::test]
async fn a_download_streams_into_a_file() {
    let server = FakeServer::start().await;
    let data = body(50_000);
    server.respond(
        "GET",
        "/attachments/key",
        Response::bytes(data.clone()).sent_slowly(5, 10 * MS),
    );
    let dir = std::env::temp_dir().join(format!("signal-rs-transfers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("download");
    let mut file = tokio::fs::File::create(&path).await.unwrap();
    let http = client(&server, short(2_000));
    let written = http
        .download_to(
            &format!("{}/attachments/key", server.url()),
            1 << 20,
            &mut file,
        )
        .await
        .unwrap();
    drop(file);
    assert_eq!(written, data.len() as u64);
    assert_eq!(std::fs::read(&path).unwrap(), data);
    std::fs::remove_dir_all(&dir).ok();

    // The attachment API downloads through the same path.
    let api = AttachmentApi::new(&http);
    assert_eq!(api.download(0, "key").await.unwrap(), data);
}

#[tokio::test]
async fn an_upload_has_a_deadline_from_its_size() {
    let server = FakeServer::start().await;
    // 1,000 bytes at 1,000 bytes a second, after 300 ms of grace: 1.3 s.
    server.respond(
        "PUT",
        "/upload/quick",
        Response::status(200).delayed(800 * MS),
    );
    server.respond(
        "PUT",
        "/upload/stuck",
        Response::status(200).delayed(3_000 * MS),
    );
    let http = client(&server, short(300));
    let data = body(1_000);

    // Longer than the idle timeout, within the deadline: fine.
    http.put_bytes(
        &format!("{}/upload/quick", server.url()),
        &data,
        "application/octet-stream",
    )
    .await
    .unwrap();
    assert_eq!(server.requests()[0].body, data);

    // Past the deadline: a timeout.
    let error = http
        .put_bytes(
            &format!("{}/upload/stuck", server.url()),
            &data,
            "application/octet-stream",
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ServiceError::Timeout), "{error:?}");
}
