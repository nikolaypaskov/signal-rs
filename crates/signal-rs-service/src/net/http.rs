//! HTTP client for the Signal REST API.
//!
//! Wraps `reqwest::Client` with Signal-specific authentication headers,
//! user-agent strings, and error handling.

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;

use crate::api::message::{StaleDevicesResponse, StaleSessionsResponse};
use crate::config::ServiceConfig;
use crate::credentials::ServiceCredentials;
use crate::error::{Result, ServiceError};

/// User-Agent string mimicking an official Signal client to avoid server rejection.
const USER_AGENT: &str = "Signal-Android/7.26.3 signal-rs/0.1.0";

/// The most of an error response's body that is read.
const MAX_ERROR_BODY: u64 = 64 * 1024;

/// An HTTP client configured for the Signal service.
///
/// Cloning it, or [`HttpClient::with_credentials`], shares its connections.
#[derive(Clone)]
pub struct HttpClient {
    /// The client for API requests and downloads: connect and idle timeouts.
    inner: reqwest::Client,
    /// The client for uploads. reqwest's idle timer runs from the start of
    /// a request until the response arrives, so on `inner` an upload longer
    /// than the idle timeout would fail; each upload gets a deadline from
    /// its size instead ([`crate::config::Timeouts::upload_deadline`]).
    upload: reqwest::Client,
    /// The service configuration (base URLs, etc.).
    config: ServiceConfig,
    /// The credentials used for authenticated requests.
    credentials: Option<ServiceCredentials>,
}

impl HttpClient {
    /// Create a new HTTP client for the given config and credentials.
    ///
    /// This opens a new connection pool; to share one, clone an existing
    /// client or call [`HttpClient::with_credentials`] on it.
    pub fn new(config: ServiceConfig, credentials: Option<ServiceCredentials>) -> Result<Self> {
        let tls_config = super::tls::client_config(&config)?;
        let timeouts = config.timeouts;
        let builder = || {
            reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .connect_timeout(timeouts.connect)
                .use_preconfigured_tls((*tls_config).clone())
        };
        let inner = builder()
            .read_timeout(timeouts.idle)
            .build()
            .map_err(ServiceError::Network)?;
        let upload = builder().build().map_err(ServiceError::Network)?;

        Ok(Self {
            inner,
            upload,
            config,
            credentials,
        })
    }

    /// The same client (and connections) with other credentials.
    pub fn with_credentials(&self, credentials: Option<ServiceCredentials>) -> Self {
        Self {
            inner: self.inner.clone(),
            upload: self.upload.clone(),
            config: self.config.clone(),
            credentials,
        }
    }

    /// Return a reference to the service configuration.
    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    // -----------------------------------------------------------------------
    // Raw request methods
    // -----------------------------------------------------------------------

    /// Perform an authenticated GET request to the given path.
    pub async fn get(&self, path: &str) -> Result<Bytes> {
        let url = self.url(path);
        let mut req = self.inner.get(&url);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        Ok(body)
    }

    /// Perform an authenticated GET request against the storage/groups host.
    ///
    /// Identical to [`Self::get`] but uses `storage_url` as the base URL.
    /// Groups v2 API endpoints live on `storage.signal.org`.
    pub async fn get_from_storage(&self, path: &str) -> Result<Bytes> {
        let url = self.storage_path_url(path);
        let mut req = self.inner.get(&url);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        Ok(body)
    }

    /// Perform an authenticated PUT request against the storage/groups host.
    pub async fn put_to_storage(&self, path: &str, body: Bytes) -> Result<Bytes> {
        let url = self.storage_path_url(path);
        let mut req = self
            .inner
            .put(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// Perform an authenticated PATCH request against the storage/groups host.
    pub async fn patch_storage(&self, path: &str, body: Bytes) -> Result<Bytes> {
        let url = self.storage_path_url(path);
        let mut req = self
            .inner
            .patch(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// GET a JSON response from the storage/groups host, deserializing into `T`.
    pub async fn get_json_from_storage<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = self.storage_path_url(path);
        let mut req = self.inner.get(&url).header("Accept", "application/json");
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// Perform an authenticated POST request with a raw body.
    pub async fn post(&self, path: &str, body: Bytes) -> Result<Bytes> {
        let url = self.url(path);
        let mut req = self
            .inner
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// Perform an authenticated PUT request with a raw body.
    pub async fn put(&self, path: &str, body: Bytes) -> Result<Bytes> {
        let url = self.url(path);
        let mut req = self
            .inner
            .put(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// Perform an authenticated DELETE request.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let url = self.url(path);
        let mut req = self.inner.delete(&url);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &body)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // JSON convenience methods
    // -----------------------------------------------------------------------

    /// GET a JSON response, deserializing it into `T`.
    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = self.url(path);
        tracing::debug!(url = %url, "GET JSON request");
        let mut req = self.inner.get(&url).header("Accept", "application/json");
        if let Some(auth) = self.authorization_header() {
            // Log username portion only (not the full header which contains the password)
            if let Some(creds) = &self.credentials {
                tracing::debug!(username = %creds.username().unwrap_or_default(), "using auth credentials");
            }
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// PUT a JSON body and deserialize the JSON response into `T`.
    pub async fn put_json<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.url(path);
        tracing::debug!(url = %url, "PUT JSON request");
        let mut req = self
            .inner
            .put(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body);
        if let Some(auth) = self.authorization_header() {
            if let Some(creds) = &self.credentials {
                tracing::debug!(username = %creds.username().unwrap_or_default(), "using auth credentials");
            }
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// POST a JSON body and deserialize the JSON response into `T`.
    pub async fn post_json<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.url(path);
        let mut req = self
            .inner
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// POST a JSON body without authentication and deserialize the response.
    pub async fn post_json_unauthenticated<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.url(path);
        let resp = self
            .inner
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// PATCH a JSON body and deserialize the JSON response into `T`.
    pub async fn patch_json<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.url(path);
        let mut req = self
            .inner
            .patch(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// PUT a JSON body without expecting a response body.
    pub async fn put_json_no_response<B: Serialize>(&self, path: &str, body: &B) -> Result<()> {
        let url = self.url(path);
        let mut req = self
            .inner
            .put(&url)
            .header("Content-Type", "application/json")
            .json(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Unauthenticated and specialized methods
    // -----------------------------------------------------------------------

    /// PUT a JSON body without authentication and deserialize the response.
    pub async fn put_json_unauthenticated<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let url = self.url(path);
        let resp = self
            .inner
            .put(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// Download `url` (no authentication) into memory; see
    /// [`HttpClient::download_to`].
    pub async fn download(&self, url: &str, max_len: u64) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        self.download_to(url, max_len, &mut body).await?;
        Ok(body)
    }

    /// Download `url` (no authentication) into `out` as it arrives, failing
    /// with [`ServiceError::TooLarge`] once the body passes `max_len` bytes
    /// (before reading any of it if the server says so up front). There is
    /// no limit on the total time, only the idle timeout. Returns the number
    /// of bytes written.
    pub async fn download_to<W>(&self, url: &str, max_len: u64, out: &mut W) -> Result<u64>
    where
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        use tokio::io::AsyncWriteExt;

        let mut resp = self.inner.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let retry_after = retry_after(resp.headers());
            let body = read_capped(&mut resp, MAX_ERROR_BODY)
                .await
                .unwrap_or_default();
            Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        }
        if resp.content_length().is_some_and(|len| len > max_len) {
            return Err(ServiceError::TooLarge { limit: max_len });
        }
        let mut written: u64 = 0;
        while let Some(chunk) = resp.chunk().await? {
            written += chunk.len() as u64;
            if written > max_len {
                return Err(ServiceError::TooLarge { limit: max_len });
            }
            out.write_all(&chunk)
                .await
                .map_err(|e| ServiceError::InvalidResponse(format!("writing download: {e}")))?;
        }
        out.flush()
            .await
            .map_err(|e| ServiceError::InvalidResponse(format!("writing download: {e}")))?;
        Ok(written)
    }

    /// PUT raw bytes to a URL with the given content type. The upload may
    /// take as long as [`crate::config::Timeouts::upload_deadline`] allows
    /// for its size.
    pub async fn put_bytes(&self, url: &str, data: &[u8], content_type: &str) -> Result<()> {
        let deadline = self.config.timeouts.upload_deadline(data.len() as u64);
        let resp = self
            .upload
            .put(url)
            .timeout(deadline)
            .header("Content-Type", content_type)
            .body(data.to_vec())
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        Ok(())
    }

    /// Perform an authenticated PATCH request with a raw body.
    pub async fn patch(&self, path: &str, body: Bytes) -> Result<Bytes> {
        let url = self.url(path);
        let mut req = self
            .inner
            .patch(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// PUT a JSON body with an unidentified access key instead of the
    /// standard Authorization header.  Used for sealed-sender delivery.
    ///
    /// The `Unidentified-Access-Key` header replaces `Authorization` so that
    /// the server cannot identify the sender.
    pub async fn put_json_with_unidentified_access<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
        unidentified_access_key: &str,
    ) -> Result<T> {
        let url = self.url(path);
        let resp = self
            .inner
            .put(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Unidentified-Access-Key", unidentified_access_key)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// Perform an authenticated DELETE request with a JSON body.
    pub async fn delete_with_json_body<B: Serialize>(&self, path: &str, body: &B) -> Result<()> {
        let url = self.url(path);
        let mut req = self
            .inner
            .delete(&url)
            .header("Content-Type", "application/json")
            .json(body);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        Ok(())
    }

    /// Perform a GET request with a custom header.
    pub async fn get_with_header(
        &self,
        path: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<Bytes> {
        let url = self.url(path);
        let mut req = self.inner.get(&url).header(header_name, header_value);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        Ok(body)
    }

    /// GET a JSON response with a custom header.
    pub async fn get_json_with_header<T: DeserializeOwned>(
        &self,
        path: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<T> {
        let url = self.url(path);
        let mut req = self
            .inner
            .get(&url)
            .header("Accept", "application/json")
            .header(header_name, header_value);
        if let Some(auth) = self.authorization_header() {
            req = req.header("Authorization", auth);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    /// GET a JSON response without authentication.
    pub async fn get_json_unauthenticated<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = self.url(path);
        let resp = self
            .inner
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        serde_json::from_str(&text).map_err(ServiceError::Json)
    }

    // -----------------------------------------------------------------------
    // URL helpers
    // -----------------------------------------------------------------------

    /// Return the CDN base URL for the given CDN number.
    pub fn cdn_url(&self, cdn_number: u32) -> String {
        self.config
            .cdn_urls
            .get(&cdn_number)
            .cloned()
            .unwrap_or_else(|| {
                // Fallback: construct from pattern
                format!("https://cdn{cdn_number}.signal.org")
            })
    }

    /// Return the storage service base URL.
    pub fn storage_url(&self) -> String {
        self.config.storage_url.clone()
    }

    // -----------------------------------------------------------------------
    // Absolute-URL request methods (for external services like storage)
    // -----------------------------------------------------------------------

    /// Perform a GET request to an absolute URL with a custom auth header.
    pub async fn get_abs_with_auth(&self, url: &str, auth: &str) -> Result<Bytes> {
        let resp = self
            .inner
            .get(url)
            .header("Authorization", auth)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        Ok(body)
    }

    /// Like [`Self::get_abs_with_auth`], but `None` when the server answers
    /// 204 No Content.
    pub async fn get_abs_with_auth_optional(&self, url: &str, auth: &str) -> Result<Option<Bytes>> {
        let resp = self
            .inner
            .get(url)
            .header("Authorization", auth)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        if status == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&body))?;
        Ok(Some(body))
    }

    /// Perform a PUT request with a raw body to an absolute URL with a custom auth header.
    pub async fn put_abs_with_auth(&self, url: &str, body: Bytes, auth: &str) -> Result<Bytes> {
        let resp = self
            .inner
            .put(url)
            .header("Content-Type", "application/octet-stream")
            .header("Authorization", auth)
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// Perform a PUT request with a protobuf body to an absolute URL with a custom auth header.
    pub async fn put_abs_protobuf_with_auth(
        &self,
        url: &str,
        body: Bytes,
        auth: &str,
    ) -> Result<Bytes> {
        let resp = self
            .inner
            .put(url)
            .header("Content-Type", "application/x-protobuf")
            .header("Authorization", auth)
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let resp_body = resp.bytes().await?;
        Self::check_status(status, retry_after, &String::from_utf8_lossy(&resp_body))?;
        Ok(resp_body)
    }

    /// Perform a DELETE request to an absolute URL with a custom auth header.
    pub async fn delete_abs_with_auth(&self, url: &str, auth: &str) -> Result<()> {
        let resp = self
            .inner
            .delete(url)
            .header("Authorization", auth)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let body = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &body)?;
        Ok(())
    }

    /// Perform a DELETE request with a JSON body to an absolute URL with a custom auth header.
    pub async fn delete_abs_with_json_body_and_auth<B: Serialize>(
        &self,
        url: &str,
        body: &B,
        auth: &str,
    ) -> Result<()> {
        let resp = self
            .inner
            .delete(url)
            .header("Content-Type", "application/json")
            .header("Authorization", auth)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let retry_after = retry_after(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        Self::check_status(status, retry_after, &text)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Build the full URL from a path (uses service_url as base).
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config.service_url, path)
    }

    /// Build the full URL using the storage/groups base URL instead of service_url.
    fn storage_path_url(&self, path: &str) -> String {
        format!("{}{}", self.config.storage_url, path)
    }

    /// Build the authorization header value, if credentials are available.
    fn authorization_header(&self) -> Option<String> {
        self.credentials
            .as_ref()
            .and_then(|c| c.authorization())
            .map(|a| a.as_header_value())
    }

    /// Map a reqwest response status to a `ServiceError` if it indicates failure.
    /// The error for a response that is not a success, with what the server
    /// said parsed out of its body. Only the status and the body's size are
    /// logged: a 423 body holds credentials, a 428 body a token.
    pub(crate) fn check_status(
        status: reqwest::StatusCode,
        retry_after: Option<Duration>,
        body: &str,
    ) -> Result<()> {
        if status.is_success() {
            return Ok(());
        }
        let code = status.as_u16();
        tracing::debug!(status = code, body_len = body.len(), "HTTP error response");
        Err(match code {
            401 => ServiceError::Unauthorized,
            403 => ServiceError::Forbidden,
            404 => ServiceError::NotFound,
            409 => {
                let parsed: StaleDevicesResponse = parse_or_default(body);
                ServiceError::Conflict {
                    missing_devices: parsed.missing_devices,
                    extra_devices: parsed.extra_devices,
                }
            }
            410 => ServiceError::Gone {
                stale_devices: parse_or_default::<StaleSessionsResponse>(body).stale_devices,
            },
            413 | 429 => ServiceError::RateLimited { retry_after },
            423 => {
                let parsed: RegistrationLockFailure = parse_or_default(body);
                ServiceError::RegistrationLocked {
                    time_remaining: parsed.time_remaining.map(Duration::from_millis),
                    svr2_credentials: parsed.svr2_credentials,
                }
            }
            428 => {
                let parsed: Challenge = parse_or_default(body);
                ServiceError::ChallengeRequired {
                    token: parsed.token,
                    options: parsed.options,
                }
            }
            500..=599 => ServiceError::ServerError(log_excerpt(body).to_string()),
            code => ServiceError::Http(code, log_excerpt(body).to_string()),
        })
    }
}

/// At most `max` bytes of `resp`'s body.
async fn read_capped(resp: &mut reqwest::Response, max: u64) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = max.saturating_sub(body.len() as u64) as usize;
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() as u64 >= max {
            break;
        }
    }
    Ok(body)
}

/// The `Retry-After` header in seconds, if present and numeric.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// The JSON `body` as `T`, or `T`'s default if it is not that.
fn parse_or_default<T: DeserializeOwned + Default>(body: &str) -> T {
    serde_json::from_str(body).unwrap_or_default()
}

/// The body of a 423: how long the lock lasts, and credentials to restore
/// the PIN-protected data with.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RegistrationLockFailure {
    /// Milliseconds.
    time_remaining: Option<u64>,
    svr2_credentials: Option<crate::error::AuthCredentials>,
}

/// The body of a 428: a challenge to answer.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Challenge {
    token: Option<String>,
    options: Vec<String>,
}

/// At most the first 512 bytes of `body`, cut at a character boundary.
///
/// The body comes from the server; slicing it at a fixed byte offset would
/// panic inside a multi-byte character.
fn log_excerpt(body: &str) -> &str {
    const MAX: usize = 512;
    if body.len() <= MAX {
        return body;
    }
    // A character boundary is at most three bytes back.
    let end = (0..=MAX)
        .rev()
        .find(|&i| body.is_char_boundary(i))
        .unwrap_or(0);
    &body[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_bodies_are_cut_at_a_character_boundary() {
        // After 511 ASCII bytes, byte 512 is inside the next character.
        let ascii = "a".repeat(511);
        for text in ["Ж", "🙂"] {
            let body = format!("{ascii}{}", text.repeat(300));
            assert_eq!(log_excerpt(&body), ascii);
            // An error status with that body is an error, not a panic.
            let error =
                HttpClient::check_status(reqwest::StatusCode::INTERNAL_SERVER_ERROR, None, &body)
                    .unwrap_err();
            assert!(matches!(error, ServiceError::ServerError(ref b) if *b == ascii));
        }
        // Cyrillic throughout: two bytes each, so 512 is a boundary and 513 is not.
        let cyrillic = "Привет".repeat(100);
        assert_eq!(log_excerpt(&cyrillic).len(), 512);
        assert_eq!(log_excerpt(&format!("a{cyrillic}")).len(), 511);
        assert_eq!(log_excerpt("short"), "short");
    }

    #[test]
    fn new_builds_a_tls_client() {
        assert!(HttpClient::new(ServiceConfig::production(), None).is_ok());
    }
}
