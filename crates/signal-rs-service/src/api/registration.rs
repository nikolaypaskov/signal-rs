//! Account registration API.
//!
//! Signal registration flow (v2):
//! 1. POST /v1/verification/session           — create a verification session
//! 2. POST /v1/verification/session/{id}/code  — request SMS/voice code
//! 3. PUT  /v1/verification/session/{id}/code  — submit verification code
//! 4. POST /v1/registration                    — register the account

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Result;
use crate::net::http::HttpClient;

/// The transport type for verification code delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationTransport {
    /// Send the code via SMS.
    Sms,
    /// Deliver the code via a phone call.
    Voice,
}

/// Account attributes sent during registration.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountAttributes {
    /// Whether this device will poll for messages via WebSocket (no push tokens).
    #[serde(default)]
    pub fetches_messages: bool,
    /// The client's ACI registration ID (for Signal Protocol sessions).
    pub registration_id: u32,
    /// The client's PNI registration ID.
    pub pni_registration_id: u32,
    /// The base64-encoded encrypted device name.
    pub name: Option<String>,
    /// Capabilities advertised by this device.
    pub capabilities: AccountCapabilities,
    /// Whether the account is discoverable by phone number.
    #[serde(default = "default_true")]
    pub discoverable_by_phone_number: bool,
    /// The unidentified access key (sealed sender).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unidentified_access_key: Option<String>,
    /// Whether unrestricted unidentified access is enabled.
    #[serde(default)]
    pub unrestricted_unidentified_access: bool,
    /// The registration lock token (from PIN/SVR).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_lock: Option<String>,
    /// Recovery password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_password: Option<String>,
}

/// Secrets show as `<redacted>`.
impl std::fmt::Debug for AccountAttributes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const REDACTED: &str = "<redacted>";
        f.debug_struct("AccountAttributes")
            .field("fetches_messages", &self.fetches_messages)
            .field("registration_id", &self.registration_id)
            .field("pni_registration_id", &self.pni_registration_id)
            .field("name", &self.name)
            .field("capabilities", &self.capabilities)
            .field(
                "discoverable_by_phone_number",
                &self.discoverable_by_phone_number,
            )
            .field(
                "unidentified_access_key",
                &self.unidentified_access_key.as_ref().map(|_| REDACTED),
            )
            .field(
                "unrestricted_unidentified_access",
                &self.unrestricted_unidentified_access,
            )
            .field(
                "registration_lock",
                &self.registration_lock.as_ref().map(|_| REDACTED),
            )
            .field(
                "recovery_password",
                &self.recovery_password.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

fn default_true() -> bool {
    true
}

impl AccountAttributes {
    /// Create default account attributes with the given registration IDs.
    pub fn with_registration_ids(aci_reg_id: u32, pni_reg_id: u32) -> Self {
        Self {
            fetches_messages: true,
            registration_id: aci_reg_id,
            pni_registration_id: pni_reg_id,
            name: None,
            capabilities: AccountCapabilities {
                storage: true,
                transfer: false,
                attachment_backfill: false,
                // Not implemented yet, but required: the server refuses to
                // register or link a device without it. See the field.
                spqr: true,
            },
            discoverable_by_phone_number: true,
            unidentified_access_key: None,
            unrestricted_unidentified_access: false,
            registration_lock: None,
            recovery_password: None,
        }
    }
}

/// Device capability flags advertised during registration and linking.
///
/// Signal-Server expects a map of capability names to booleans. It knows
/// more than these (its `DeviceCapability`); one not sent counts as absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountCapabilities {
    /// Whether the client supports encrypted storage service.
    #[serde(default)]
    pub storage: bool,
    /// Whether the client supports device transfer.
    #[serde(default)]
    pub transfer: bool,
    /// Whether the client supports attachment backfill.
    #[serde(default)]
    pub attachment_backfill: bool,
    /// Whether the client supports the sparse post-quantum ratchet (SPQR).
    ///
    /// Signal-Server requires it of every new device (`requireForNewDevices`)
    /// and refuses a linked device without it once the account has it, so
    /// a client must claim it to register or link at all. This client
    /// claims it without implementing it yet: sessions need SPQR support
    /// before peers that use it can rely on this device.
    #[serde(default)]
    pub spqr: bool,
}

/// A verification session as returned by the server.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationSession {
    /// The session ID.
    pub id: String,
    /// Whether a verification code has been verified.
    #[serde(default)]
    pub verified: bool,
    /// Whether the client is allowed to request a verification code.
    #[serde(default)]
    pub allowed_to_request_code: bool,
    /// Requested information (e.g., "pushChallenge", "captcha").
    #[serde(default)]
    pub requested_information: Option<Vec<String>>,
}

/// Request body for creating a new verification session.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSessionRequest {
    number: String,
}

/// Request body for requesting a verification code.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestCodeRequest {
    transport: String,
    client: String,
}

/// Request body for submitting a verification code.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmitCodeRequest {
    code: String,
}

/// Full registration request body.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationRequest {
    /// The verification session ID.
    pub session_id: String,
    /// Account attributes.
    pub account_attributes: AccountAttributes,
    /// Base64-encoded ACI identity key (33 bytes, with 0x05 prefix).
    pub aci_identity_key: String,
    /// Base64-encoded PNI identity key (33 bytes, with 0x05 prefix).
    pub pni_identity_key: String,
    /// ACI signed pre-key.
    pub aci_signed_pre_key: RegistrationSignedPreKey,
    /// PNI signed pre-key.
    pub pni_signed_pre_key: RegistrationSignedPreKey,
    /// ACI last-resort Kyber pre-key.
    pub aci_pq_last_resort_pre_key: RegistrationKyberPreKey,
    /// PNI last-resort Kyber pre-key.
    pub pni_pq_last_resort_pre_key: RegistrationKyberPreKey,
    /// Whether to skip device transfer.
    #[serde(default)]
    pub skip_device_transfer: bool,
}

/// A signed pre-key for the registration request.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationSignedPreKey {
    /// The key ID.
    pub key_id: u32,
    /// Base64-encoded public key.
    pub public_key: String,
    /// Base64-encoded signature.
    pub signature: String,
}

/// A Kyber pre-key for the registration request.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationKyberPreKey {
    /// The key ID.
    pub key_id: u32,
    /// Base64-encoded public key.
    pub public_key: String,
    /// Base64-encoded signature.
    pub signature: String,
}

/// The result of a successful registration.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredAccount {
    /// The assigned ACI UUID.
    pub uuid: Uuid,
    /// The assigned PNI UUID.
    pub pni: Uuid,
    /// Whether storage service data needs to be restored.
    #[serde(default)]
    pub storage_capable: bool,
}

/// API client for the registration endpoints.
pub struct RegistrationApi<'a> {
    /// The HTTP client to use for requests.
    http: &'a HttpClient,
}

impl<'a> RegistrationApi<'a> {
    /// Create a new registration API client.
    pub fn new(http: &'a HttpClient) -> Self {
        Self { http }
    }

    /// Create a new verification session for the given phone number.
    ///
    /// POST /v1/verification/session
    pub async fn create_session(&self, number: &str) -> Result<VerificationSession> {
        let body = CreateSessionRequest {
            number: number.to_string(),
        };
        self.http
            .post_json_unauthenticated("/v1/verification/session", &body)
            .await
    }

    /// Request a verification code via SMS or voice call.
    ///
    /// POST /v1/verification/session/{session_id}/code
    pub async fn request_verification_code(
        &self,
        session_id: &str,
        transport: VerificationTransport,
    ) -> Result<VerificationSession> {
        let transport_str = match transport {
            VerificationTransport::Sms => "sms",
            VerificationTransport::Voice => "voice",
        };

        let body = RequestCodeRequest {
            transport: transport_str.to_string(),
            client: "android".to_string(),
        };

        let path = format!("/v1/verification/session/{session_id}/code");
        self.http.post_json_unauthenticated(&path, &body).await
    }

    /// Submit the received verification code.
    ///
    /// PUT /v1/verification/session/{session_id}/code
    pub async fn submit_verification_code(
        &self,
        session_id: &str,
        code: &str,
    ) -> Result<VerificationSession> {
        let body = SubmitCodeRequest {
            code: code.to_string(),
        };

        let path = format!("/v1/verification/session/{session_id}/code");
        self.http.put_json_unauthenticated(&path, &body).await
    }

    /// Register the account after verification is complete.
    ///
    /// POST /v1/registration
    pub async fn register_account(
        &self,
        request: &RegistrationRequest,
    ) -> Result<RegisteredAccount> {
        self.http
            .post_json_unauthenticated("/v1/registration", request)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names the server reads. `spqr` is claimed because the server
    /// refuses a new device without it.
    #[test]
    fn capabilities_use_the_servers_names() {
        let attributes = AccountAttributes::with_registration_ids(1, 2);
        let json = serde_json::to_value(&attributes.capabilities).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "storage": true,
                "transfer": false,
                "attachmentBackfill": false,
                "spqr": true,
            })
        );
    }
}
