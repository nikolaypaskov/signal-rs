//! What the server said comes back in the error (on the fake server).

use std::time::Duration;

use signal_rs_fake_server::{FakeServer, Response};
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_service::error::{AuthCredentials, ServiceError};
use signal_rs_service::net::http::HttpClient;

/// The error a GET answered with `response` produces.
async fn error_for(response: Response) -> ServiceError {
    let server = FakeServer::start().await;
    server.respond("GET", "/v1/probe", response);
    let config = ServiceConfig {
        service_url: server.url().to_owned(),
        ..ServiceConfig::production()
    };
    let credentials = ServiceCredentials {
        uuid: Some(uuid::Uuid::from_u128(1)),
        e164: None,
        password: Some("account-password".into()),
        device_id: signal_rs_protocol::DeviceId(1),
    };
    let http = HttpClient::new(config, Some(credentials)).unwrap();
    http.get("/v1/probe").await.unwrap_err()
}

#[tokio::test]
async fn authentication_failures_are_told_apart() {
    assert!(matches!(
        error_for(Response::status(401)).await,
        ServiceError::Unauthorized
    ));
    assert!(matches!(
        error_for(Response::status(403)).await,
        ServiceError::Forbidden
    ));
    assert!(matches!(
        error_for(Response::status(404)).await,
        ServiceError::NotFound
    ));
}

#[tokio::test]
async fn a_409_says_which_devices_were_missing_or_extra() {
    let error = error_for(
        Response::json(r#"{"missingDevices":[2,3],"extraDevices":[4]}"#).with_status(409),
    )
    .await;
    assert!(
        matches!(&error, ServiceError::Conflict { missing_devices, extra_devices }
            if *missing_devices == [2, 3] && *extra_devices == [4]),
        "{error:?}"
    );
    // A 409 that is not about devices (a username that is taken).
    let error = error_for(Response::status(409)).await;
    assert!(
        matches!(&error, ServiceError::Conflict { missing_devices, extra_devices }
            if missing_devices.is_empty() && extra_devices.is_empty()),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_410_says_which_sessions_are_stale() {
    let error = error_for(Response::json(r#"{"staleDevices":[5,7]}"#).with_status(410)).await;
    assert!(
        matches!(&error, ServiceError::Gone { stale_devices } if *stale_devices == [5, 7]),
        "{error:?}"
    );
}

#[tokio::test]
async fn rate_limits_carry_retry_after() {
    let error = error_for(Response::status(429).with_header("Retry-After", "30")).await;
    assert!(
        matches!(error, ServiceError::RateLimited { retry_after: Some(d) } if d == Duration::from_secs(30)),
        "{error:?}"
    );
    let error = error_for(Response::status(413).with_header("Retry-After", "5")).await;
    assert!(
        matches!(error, ServiceError::RateLimited { retry_after: Some(d) } if d == Duration::from_secs(5))
    );
    // Not invented when the server sends none.
    let error = error_for(Response::status(429)).await;
    assert!(
        matches!(error, ServiceError::RateLimited { retry_after: None }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_registration_lock_keeps_its_time_and_credentials() {
    let body = r#"{"timeRemaining":86400000,"svr2Credentials":{"username":"svr-user","password":"svr-secret"}}"#;
    let error = error_for(Response::json(body).with_status(423)).await;
    let ServiceError::RegistrationLocked {
        time_remaining,
        svr2_credentials,
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(*time_remaining, Some(Duration::from_secs(86_400)));
    assert_eq!(
        svr2_credentials.as_ref(),
        Some(&AuthCredentials {
            username: "svr-user".into(),
            password: "svr-secret".into()
        })
    );
    // Neither the error's text nor its Debug shows the password.
    assert!(!format!("{error} {error:?}").contains("svr-secret"));
}

#[tokio::test]
async fn a_challenge_keeps_its_token_and_options() {
    let body = r#"{"token":"challenge-token","options":["recaptcha","pushChallenge"]}"#;
    let error = error_for(Response::json(body).with_status(428)).await;
    assert!(
        matches!(&error, ServiceError::ChallengeRequired { token, options }
            if token.as_deref() == Some("challenge-token")
                && *options == ["recaptcha", "pushChallenge"]),
        "{error:?}"
    );
}

#[tokio::test]
async fn other_statuses_keep_status_and_text() {
    assert!(matches!(
        error_for(Response::status(503).with_body(b"down".to_vec())).await,
        ServiceError::ServerError(ref text) if text == "down"
    ));
    assert!(matches!(
        error_for(Response::status(418).with_body(b"teapot".to_vec())).await,
        ServiceError::Http(418, ref text) if text == "teapot"
    ));
}
