//! Service error types.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;

/// Credentials the server hands out for a follow-up request (for example,
/// for Secure Value Recovery after a registration lock). `Debug` leaves the
/// password out.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct AuthCredentials {
    /// The user name.
    pub username: String,
    /// The password.
    pub password: String,
}

impl fmt::Debug for AuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Errors that can occur during communication with the Signal service.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// A network-level error (DNS failure, connection refused, etc.).
    /// Timeouts are [`ServiceError::Timeout`] instead.
    #[error("network error: {0}")]
    Network(reqwest::Error),

    /// A response was larger than the caller allows.
    #[error("response larger than {limit} bytes")]
    TooLarge {
        /// The most the caller accepts, in bytes.
        limit: u64,
    },

    /// A WebSocket-level error.
    #[error("websocket error: {0}")]
    WebSocket(String),

    /// The server closed the WebSocket with 4409: another connection with
    /// the same credentials replaced it. Reconnecting would only replace
    /// that one in turn.
    #[error("connected elsewhere: another client is using this device's credentials")]
    ConnectedElsewhere,

    /// Credentials lack what the request needs.
    #[error("incomplete credentials: {0}")]
    IncompleteCredentials(&'static str),

    /// The TLS configuration could not be built.
    #[error("TLS configuration: {0}")]
    Tls(String),

    /// The server returned an HTTP error response.
    #[error("HTTP {0}: {1}")]
    Http(u16, String),

    /// A protobuf encoding/decoding error.
    #[error("protocol error: {0}")]
    Protocol(#[from] prost::DecodeError),

    /// HTTP 401: the credentials were not accepted.
    #[error("unauthorized: the server did not accept our credentials")]
    Unauthorized,

    /// HTTP 403: the credentials are valid, but not for this request.
    #[error("forbidden")]
    Forbidden,

    /// HTTP 413 or 429: rate limited. `retry_after` is the server's
    /// `Retry-After`, if it sent one.
    #[error("rate limited{}", retry_after.map(|d| format!(", retry after {d:?}")).unwrap_or_default())]
    RateLimited {
        /// How long the server asked us to wait.
        retry_after: Option<Duration>,
    },

    /// The requested resource was not found (HTTP 404).
    #[error("not found")]
    NotFound,

    /// HTTP 409. When sending, the recipient's device list differs from
    /// the one we sent to: the lists say how (both empty for other 409s,
    /// such as a username that is taken).
    #[error("conflict (missing devices {missing_devices:?}, extra devices {extra_devices:?})")]
    Conflict {
        /// Devices we did not send to.
        missing_devices: Vec<u32>,
        /// Devices we sent to that no longer exist.
        extra_devices: Vec<u32>,
    },

    /// HTTP 410. When sending, our sessions with these devices are stale.
    #[error("gone (stale devices {stale_devices:?})")]
    Gone {
        /// Devices whose sessions must be re-established.
        stale_devices: Vec<u32>,
    },

    /// A server-side error with a descriptive message.
    #[error("server error: {0}")]
    ServerError(String),

    /// The request timed out.
    #[error("request timed out")]
    Timeout,

    /// The server returned an unexpected or malformed response.
    #[error("invalid response: {0}")]
    InvalidResponse(String),

    /// An error occurred in the provisioning cipher (ECDH/HKDF/AES).
    #[error("provisioning cipher error: {0}")]
    ProvisioningCipher(String),

    /// HTTP 428: a challenge must be answered before the request is allowed
    /// (a rate-limit challenge).
    #[error("challenge required (options: {})", options.join(", "))]
    ChallengeRequired {
        /// The challenge token to answer with.
        token: Option<String>,
        /// The kinds of challenge on offer, such as `recaptcha`.
        options: Vec<String>,
    },

    /// HTTP 423: the account is registration-locked; the PIN is needed.
    #[error("registration locked{}", time_remaining.map(|d| format!(" for {d:?}")).unwrap_or_default())]
    RegistrationLocked {
        /// How long the lock lasts if the PIN is not given.
        time_remaining: Option<Duration>,
        /// Credentials for restoring the PIN-protected data.
        svr2_credentials: Option<AuthCredentials>,
    },

    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<reqwest::Error> for ServiceError {
    /// Without the request's URL: a signed upload URL grants access, and
    /// API paths name accounts.
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            ServiceError::Timeout
        } else {
            ServiceError::Network(error.without_url())
        }
    }
}

impl ServiceError {
    /// Whether reconnecting with the same credentials cannot help: another
    /// client replaced this one, or the credentials were refused. A message
    /// pipe should stop and report it rather than retry.
    pub fn ends_session(&self) -> bool {
        matches!(
            self,
            ServiceError::ConnectedElsewhere | ServiceError::Unauthorized | ServiceError::Forbidden
        )
    }

    /// Returns true for transient errors that may succeed on retry
    /// (network errors and 5xx server errors).
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            ServiceError::Network(_) | ServiceError::ServerError(_) | ServiceError::Timeout
        )
    }
}

/// Convenience alias for service results.
pub type Result<T> = std::result::Result<T, ServiceError>;
