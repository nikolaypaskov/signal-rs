//! Secrets stay out of `Debug` output and error messages.

use signal_rs_protos::ProvisionMessage;
use signal_rs_service::api::account::{FinishChangeNumberRequest, SubmitRateLimitChallengeRequest};
use signal_rs_service::api::provisioning::{DecryptedProvisionMessage, FinishDeviceLinkRequest};
use signal_rs_service::api::registration::{
    AccountAttributes, RegistrationKyberPreKey, RegistrationSignedPreKey,
};
use signal_rs_service::api::storage::StorageServiceCredentials;
use signal_rs_service::attachment::AttachmentKey;
use signal_rs_service::config::ServiceConfig;
use signal_rs_service::content::DataContent;
use signal_rs_service::net::http::HttpClient;

/// `value`'s `Debug` output names its type, says something was redacted,
/// and contains none of `secrets`.
fn assert_redacted(value: &impl std::fmt::Debug, secrets: &[&str]) {
    let shown = format!("{value:?} {value:#?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    for secret in secrets {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

fn attributes() -> AccountAttributes {
    AccountAttributes {
        unidentified_access_key: Some("UAK-SECRET".into()),
        registration_lock: Some("REGLOCK-SECRET".into()),
        recovery_password: Some("RECOVERY-SECRET".into()),
        ..AccountAttributes::with_registration_ids(1, 2)
    }
}

#[test]
fn account_and_linking_requests() {
    assert_redacted(
        &attributes(),
        &["UAK-SECRET", "REGLOCK-SECRET", "RECOVERY-SECRET"],
    );
    let signed = RegistrationSignedPreKey {
        key_id: 1,
        public_key: "pub".into(),
        signature: "sig".into(),
    };
    let kyber = RegistrationKyberPreKey {
        key_id: 1,
        public_key: "pub".into(),
        signature: "sig".into(),
    };
    let link = FinishDeviceLinkRequest {
        verification_code: "LINK-CODE-SECRET".into(),
        account_attributes: attributes(),
        aci_signed_pre_key: signed.clone(),
        pni_signed_pre_key: signed,
        aci_pq_last_resort_pre_key: kyber.clone(),
        pni_pq_last_resort_pre_key: kyber,
    };
    assert_redacted(
        &link,
        &["LINK-CODE-SECRET", "REGLOCK-SECRET", "RECOVERY-SECRET"],
    );
    let change = FinishChangeNumberRequest {
        number: "+15550001111".into(),
        code: "SMS-CODE-SECRET".into(),
        pni_identity_key: "key".into(),
        registration_lock: Some("REGLOCK-SECRET".into()),
    };
    assert_redacted(&change, &["SMS-CODE-SECRET", "REGLOCK-SECRET"]);
    let challenge = SubmitRateLimitChallengeRequest {
        r#type: "captcha".into(),
        token: "TOKEN-SECRET".into(),
        captcha: "CAPTCHA-SECRET".into(),
    };
    assert_redacted(&challenge, &["TOKEN-SECRET", "CAPTCHA-SECRET"]);
}

#[test]
fn a_provision_message() {
    let message = DecryptedProvisionMessage::from(ProvisionMessage {
        aci_identity_key_private: Some(b"ACI-PRIVATE-SECRET".to_vec()),
        pni_identity_key_private: Some(b"PNI-PRIVATE-SECRET".to_vec()),
        provisioning_code: Some("PROVISIONING-SECRET".into()),
        profile_key: Some(b"PROFILE-KEY-SECRET".to_vec()),
        master_key: Some(b"MASTER-KEY-SECRET".to_vec()),
        account_entropy_pool: Some("AEP-SECRET".into()),
        ..Default::default()
    });
    // Byte fields print as numbers: look for those too.
    let as_numbers = |s: &str| format!("{:?}", s.as_bytes());
    let secrets = [
        "PROVISIONING-SECRET".to_owned(),
        "AEP-SECRET".to_owned(),
        as_numbers("ACI-PRIVATE-SECRET"),
        as_numbers("PNI-PRIVATE-SECRET"),
        as_numbers("PROFILE-KEY-SECRET"),
        as_numbers("MASTER-KEY-SECRET"),
    ];
    let secrets: Vec<&str> = secrets.iter().map(|s| s.trim_matches(['[', ']'])).collect();
    assert_redacted(&message, &secrets);
}

#[test]
fn keys_and_credentials() {
    let credentials = StorageServiceCredentials {
        username: "user".into(),
        password: "STORAGE-PASSWORD-SECRET".into(),
    };
    assert_redacted(&credentials, &["STORAGE-PASSWORD-SECRET"]);

    let key = AttachmentKey::from_bytes(&[0xab; 64]).unwrap();
    let shown = format!("{key:?}");
    assert!(
        shown.contains("<redacted>") && !shown.contains("171"),
        "{shown}"
    );

    let content = DataContent {
        body: None,
        attachments: Vec::new(),
        group_id: None,
        quote: None,
        reaction: None,
        sticker: None,
        contacts: Vec::new(),
        previews: Vec::new(),
        mentions: Vec::new(),
        expire_timer: None,
        is_expiration_update: false,
        is_view_once: false,
        timestamp: 1,
        profile_key: Some(vec![0xcd; 32]),
    };
    let shown = format!("{content:?}");
    assert!(
        shown.contains("<redacted>") && !shown.contains("205"),
        "{shown}"
    );
}

/// A failed upload's error does not carry the signed URL it went to.
#[tokio::test]
async fn network_errors_leave_the_url_out() {
    let http = HttpClient::new(ServiceConfig::production(), None).unwrap();
    // Nothing listens on port 1.
    let signed = "http://127.0.0.1:1/upload?X-Goog-Signature=SIGNATURE-SECRET";
    let error = http
        .put_bytes(signed, b"data", "application/octet-stream")
        .await
        .unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("SIGNATURE-SECRET"), "{shown}");
}
