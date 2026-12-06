//! Account management API.
//!
//! Endpoints for account settings, device management, etc.:
//! - GET    /v1/accounts/whoami            -- get current account info
//! - PUT    /v1/accounts/attributes        -- update account attributes
//! - DELETE /v1/accounts/me                -- delete the account
//! - GET    /v1/devices/                   -- list linked devices
//! - DELETE /v1/devices/{device_id}        -- remove a linked device
//! - PUT    /v1/accounts/username_hash/reserve -- reserve a username hash
//! - DELETE /v1/accounts/username_hash     -- delete username
//! - PUT    /v1/accounts/username_hash/confirm -- confirm username
//! - GET    /v1/accounts/username_hash/{hash} -- look up username by hash
//! - PUT    /v1/accounts/phone_number_discoverability -- set phone number visibility

use serde::{Deserialize, Serialize};
use tracing::debug;
use uuid::Uuid;

use signal_rs_protocol::DeviceId;

use crate::error::{Result, ServiceError};
use crate::net::http::HttpClient;

/// Account info returned by the "whoami" endpoint.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoAmIResponse {
    /// The account's ACI UUID.
    pub uuid: Uuid,
    /// The account's PNI UUID.
    pub pni: Uuid,
    /// The account's E.164 phone number.
    pub number: String,
}

/// Information about a linked device.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    /// The device ID.
    pub id: u32,
    /// The encrypted device name (base64).
    pub name: Option<String>,
    /// When the device was created (Unix millis).
    pub created: u64,
    /// When the device was last seen (Unix millis).
    pub last_seen: u64,
}

/// Wrapper for the devices list response.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicesResponse {
    /// The list of linked devices.
    pub devices: Vec<DeviceInfo>,
}

/// The server's encoding for username hashes, proofs and ciphertexts:
/// URL-safe base64 without padding.
fn base64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Request body for reserving a username hash.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReserveUsernameRequest {
    username_hashes: Vec<String>,
}

/// Response body from username hash reservation.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReserveUsernameResponse {
    username_hash: String,
}

/// Request body for confirming a reserved username.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmUsernameRequest {
    username_hash: String,
    zk_proof: String,
    encrypted_username: Option<String>,
}

/// Response from looking up a username hash.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsernameLookupResponse {
    /// The UUID associated with the username hash, if found.
    pub uuid: Uuid,
}

/// Request body for setting phone number discoverability.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneNumberDiscoverabilityRequest {
    /// Whether the phone number should be discoverable.
    pub discoverable_by_phone_number: bool,
}

/// Request body for starting a phone number change.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeNumberRequest {
    /// The new phone number.
    pub number: String,
    /// The verification code delivery transport ("sms" or "voice").
    pub transport: String,
    /// Optional CAPTCHA token for rate-limit bypass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captcha: Option<String>,
}

/// Response from starting a phone number change.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeNumberResponse {
    /// The verification session ID for the number change.
    pub session_id: String,
}

/// Request body for completing a phone number change.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishChangeNumberRequest {
    /// The new phone number.
    pub number: String,
    /// The verification code.
    pub code: String,
    /// The PNI identity key (base64-encoded).
    pub pni_identity_key: String,
    /// Optional registration lock PIN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_lock: Option<String>,
}

/// Secrets show as `<redacted>`.
impl std::fmt::Debug for FinishChangeNumberRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const REDACTED: &str = "<redacted>";
        f.debug_struct("FinishChangeNumberRequest")
            .field("number", &self.number)
            .field("code", &REDACTED)
            .field("pni_identity_key", &self.pni_identity_key)
            .field(
                "registration_lock",
                &self.registration_lock.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

/// Request body for updating a linked device's name.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDeviceNameRequest {
    /// The new encrypted device name (base64-encoded).
    pub device_name: String,
}

/// Request body for submitting a rate limit challenge.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitRateLimitChallengeRequest {
    /// The challenge type (always "captcha" for CAPTCHA challenges).
    pub r#type: String,
    /// The challenge token from the server's 428 response.
    pub token: String,
    /// The CAPTCHA solution token.
    pub captcha: String,
}

/// Secrets show as `<redacted>`.
impl std::fmt::Debug for SubmitRateLimitChallengeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const REDACTED: &str = "<redacted>";
        f.debug_struct("SubmitRateLimitChallengeRequest")
            .field("type", &self.r#type)
            .field("token", &REDACTED)
            .field("captcha", &REDACTED)
            .finish()
    }
}

/// API client for account management endpoints.
pub struct AccountApi<'a> {
    /// The HTTP client.
    http: &'a HttpClient,
}

impl<'a> AccountApi<'a> {
    /// Create a new account API client.
    pub fn new(http: &'a HttpClient) -> Self {
        Self { http }
    }

    /// Get current account info.
    ///
    /// GET /v1/accounts/whoami
    pub async fn whoami(&self) -> Result<WhoAmIResponse> {
        self.http.get_json("/v1/accounts/whoami").await
    }

    /// Update account attributes.
    ///
    /// PUT /v1/accounts/attributes
    pub async fn update_attributes(
        &self,
        attributes: &super::registration::AccountAttributes,
    ) -> Result<()> {
        self.http
            .put_json_no_response("/v1/accounts/attributes", attributes)
            .await
    }

    /// Delete the whole account from the server, for every device. This
    /// cannot be undone.
    ///
    /// DELETE /v1/accounts/me
    pub async fn delete_account(&self) -> Result<()> {
        self.http.delete("/v1/accounts/me").await
    }

    /// Remove this device's push token. The server also stops treating the
    /// device as one that fetches messages.
    ///
    /// DELETE /v1/accounts/gcm/
    pub async fn clear_push_token(&self) -> Result<()> {
        self.http.delete("/v1/accounts/gcm/").await
    }

    /// List all linked devices.
    ///
    /// GET /v1/devices/
    ///
    /// Returns device information including ID, name, creation time, and last seen.
    pub async fn get_devices(&self) -> Result<Vec<DeviceInfo>> {
        debug!("listing linked devices");
        let response: DevicesResponse = self.http.get_json("/v1/devices/").await?;
        Ok(response.devices)
    }

    /// Remove a linked device.
    ///
    /// DELETE /v1/devices/{device_id}
    pub async fn remove_device(&self, device_id: DeviceId) -> Result<()> {
        let path = format!("/v1/devices/{device_id}");
        debug!(device_id = %device_id, "removing device");
        self.http.delete(&path).await
    }

    /// Reserve a username hash.
    ///
    /// PUT /v1/accounts/username_hash/reserve
    ///
    /// The server reserves one of `hashes`; returns the one it reserved.
    pub async fn reserve_username_hash(&self, hashes: &[[u8; 32]]) -> Result<Vec<u8>> {
        use base64::Engine as _;
        debug!("reserving username hash");
        let request = ReserveUsernameRequest {
            username_hashes: hashes.iter().map(|h| base64url(h)).collect(),
        };
        let response: ReserveUsernameResponse = self
            .http
            .put_json("/v1/accounts/username_hash/reserve", &request)
            .await?;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(response.username_hash.trim_end_matches('='))
            .map_err(|e| ServiceError::InvalidResponse(format!("reserved username hash: {e}")))
    }

    /// Confirm a previously reserved username.
    ///
    /// PUT /v1/accounts/username_hash/confirm
    pub async fn confirm_username(
        &self,
        hash: &[u8],
        zk_proof: &[u8],
        encrypted_username: Option<&[u8]>,
    ) -> Result<()> {
        debug!("confirming username");
        let request = ConfirmUsernameRequest {
            username_hash: base64url(hash),
            zk_proof: base64url(zk_proof),
            encrypted_username: encrypted_username.map(base64url),
        };
        self.http
            .put_json_no_response("/v1/accounts/username_hash/confirm", &request)
            .await
    }

    /// Delete the current username.
    ///
    /// DELETE /v1/accounts/username_hash
    pub async fn delete_username(&self) -> Result<()> {
        debug!("deleting username");
        self.http.delete("/v1/accounts/username_hash").await
    }

    /// Look up a user by their username hash.
    ///
    /// GET /v1/accounts/username_hash/{usernameHash}
    ///
    /// The server requires this call to be anonymous: it is sent without the
    /// account's credentials.
    pub async fn lookup_username_hash(&self, hash: &[u8]) -> Result<UsernameLookupResponse> {
        let path = format!("/v1/accounts/username_hash/{}", base64url(hash));
        debug!("looking up username hash");
        self.http
            .anonymous_json::<_, ()>(reqwest::Method::GET, &path, &[], None)
            .await
    }

    /// Set the phone number discoverability preference.
    ///
    /// PUT /v1/accounts/phone_number_discoverability
    pub async fn set_phone_number_discoverability(&self, discoverable: bool) -> Result<()> {
        let request = PhoneNumberDiscoverabilityRequest {
            discoverable_by_phone_number: discoverable,
        };
        debug!(
            discoverable = discoverable,
            "setting phone number discoverability"
        );
        self.http
            .put_json_no_response("/v1/accounts/phone_number_discoverability", &request)
            .await
    }

    /// Start a phone number change by requesting a verification code for the new number.
    ///
    /// PUT /v2/accounts/number
    pub async fn start_change_number(
        &self,
        request: &ChangeNumberRequest,
    ) -> Result<ChangeNumberResponse> {
        debug!(number = %request.number, "starting phone number change");
        self.http.put_json("/v2/accounts/number", request).await
    }

    /// Complete a phone number change with the verification code.
    ///
    /// PUT /v2/accounts/number
    pub async fn finish_change_number(&self, request: &FinishChangeNumberRequest) -> Result<()> {
        debug!(number = %request.number, "finishing phone number change");
        self.http
            .put_json_no_response("/v2/accounts/number", request)
            .await
    }

    /// Update a linked device's name.
    ///
    /// PUT /v1/accounts/name
    pub async fn update_device_name(&self, request: &UpdateDeviceNameRequest) -> Result<()> {
        debug!("updating device name");
        self.http
            .put_json_no_response("/v1/accounts/name", request)
            .await
    }

    /// Submit a rate limit challenge (CAPTCHA solution).
    ///
    /// PUT /v1/challenge
    pub async fn submit_rate_limit_challenge(
        &self,
        request: &SubmitRateLimitChallengeRequest,
    ) -> Result<()> {
        debug!("submitting rate limit challenge");
        self.http
            .put_json_no_response("/v1/challenge", request)
            .await
    }
}
