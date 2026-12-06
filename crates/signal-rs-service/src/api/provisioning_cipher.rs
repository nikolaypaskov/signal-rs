//! Provisioning cipher for device linking.
//!
//! ECDH + HKDF + AES-256-CBC cipher used to decrypt the `ProvisionMessage`
//! sent by the primary device during linking, and to encrypt one as the
//! primary device does.

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use signal_rs_protos::{ProvisionEnvelope, ProvisionMessage};

use crate::error::{Result, ServiceError};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

/// The info string used for HKDF key derivation.
const HKDF_INFO: &[u8] = b"TextSecure Provisioning Message";

/// Version byte expected at the start of the encrypted body.
const PROVISION_VERSION: u8 = 1;

/// ECDH + HKDF + AES-256-CBC cipher for decrypting ProvisionMessage.
pub struct ProvisioningCipher {
    our_private_key: StaticSecret,
    our_public_key: PublicKey,
}

impl Default for ProvisioningCipher {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisioningCipher {
    /// Generate a new ephemeral Curve25519 keypair for provisioning.
    pub fn new() -> Self {
        use rand::rngs::OsRng;
        let private_key = StaticSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&private_key);
        Self {
            our_private_key: private_key,
            our_public_key: public_key,
        }
    }

    /// Return the public key in Signal's DJB format: `0x05 || 32-byte-pub-key`.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0x05u8];
        bytes.extend_from_slice(self.our_public_key.as_bytes());
        bytes
    }

    /// Encrypt `message` for the device whose provisioning public key is
    /// `recipient` (`0x05 ||` 32 bytes, as in its link URI), as the primary
    /// device does: a fresh key pair of our own for the key agreement.
    pub fn encrypt(recipient: &[u8], message: &ProvisionMessage) -> Result<ProvisionEnvelope> {
        use prost::Message;
        use rand::RngCore;

        let their_public = parse_public_key(recipient)?;
        let ephemeral = Self::new();
        let (aes_key, mac_key) = derive_keys(&ephemeral.our_private_key, &their_public)?;

        let mut iv = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let ciphertext = Aes256CbcEnc::new(&aes_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<aes::cipher::block_padding::Pkcs7>(
            &message.encode_to_vec(),
        );

        let mut body = Vec::with_capacity(1 + 16 + ciphertext.len() + 32);
        body.push(PROVISION_VERSION);
        body.extend_from_slice(&iv);
        body.extend_from_slice(&ciphertext);
        let mut hmac = HmacSha256::new_from_slice(&mac_key)
            .map_err(|e| ServiceError::ProvisioningCipher(format!("HMAC init failed: {e}")))?;
        hmac.update(&body);
        body.extend_from_slice(&hmac.finalize().into_bytes());

        Ok(ProvisionEnvelope {
            public_key: Some(ephemeral.public_key_bytes()),
            body: Some(body),
        })
    }

    /// Decrypt a `ProvisionEnvelope` into a `ProvisionMessage`.
    pub fn decrypt(&self, envelope: &ProvisionEnvelope) -> Result<ProvisionMessage> {
        let their_public_key_bytes = envelope
            .public_key
            .as_ref()
            .ok_or_else(|| ServiceError::ProvisioningCipher("missing public key".into()))?;

        let body = envelope
            .body
            .as_ref()
            .ok_or_else(|| ServiceError::ProvisioningCipher("missing body".into()))?;

        let their_public = parse_public_key(their_public_key_bytes)?;
        let (aes_key, mac_key) = derive_keys(&self.our_private_key, &their_public)?;

        // Parse body: version(1) || iv(16) || ciphertext(n) || mac(32)
        if body.len() < 1 + 16 + 32 {
            return Err(ServiceError::ProvisioningCipher("body too short".into()));
        }

        let version = body[0];
        if version != PROVISION_VERSION {
            return Err(ServiceError::ProvisioningCipher(format!(
                "unsupported version: {version}"
            )));
        }

        let iv = &body[1..17];
        let ciphertext = &body[17..body.len() - 32];
        let mac = &body[body.len() - 32..];

        // Verify HMAC-SHA256 of version || iv || ciphertext
        let mut hmac = HmacSha256::new_from_slice(&mac_key)
            .map_err(|e| ServiceError::ProvisioningCipher(format!("HMAC init failed: {e}")))?;
        hmac.update(&body[..body.len() - 32]);
        hmac.verify_slice(mac)
            .map_err(|_| ServiceError::ProvisioningCipher("HMAC verification failed".into()))?;

        // AES-256-CBC decrypt with PKCS7 padding
        let iv_arr: [u8; 16] = iv
            .try_into()
            .map_err(|_| ServiceError::ProvisioningCipher("invalid IV length".into()))?;
        let decryptor = Aes256CbcDec::new(&aes_key.into(), &iv_arr.into());
        let mut buf = ciphertext.to_vec();
        let plaintext = decryptor
            .decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf)
            .map_err(|e| ServiceError::ProvisioningCipher(format!("AES decrypt failed: {e}")))?;

        // Decode as ProvisionMessage protobuf
        use prost::Message;
        let provision_message = ProvisionMessage::decode(plaintext).map_err(|e| {
            ServiceError::ProvisioningCipher(format!("protobuf decode failed: {e}"))
        })?;

        Ok(provision_message)
    }
}

/// A Curve25519 public key, with or without the `0x05` type byte.
fn parse_public_key(bytes: &[u8]) -> Result<PublicKey> {
    let raw = match bytes {
        [0x05, rest @ ..] if rest.len() == 32 => rest,
        _ if bytes.len() == 32 => bytes,
        _ => {
            return Err(ServiceError::ProvisioningCipher(format!(
                "invalid public key length: {}",
                bytes.len()
            )));
        }
    };
    let raw: [u8; 32] = raw
        .try_into()
        .map_err(|_| ServiceError::ProvisioningCipher("invalid public key".into()))?;
    Ok(PublicKey::from(raw))
}

/// ECDH, then HKDF-SHA256 into a 32-byte AES key and a 32-byte MAC key.
fn derive_keys(ours: &StaticSecret, theirs: &PublicKey) -> Result<([u8; 32], [u8; 32])> {
    let shared_secret = ours.diffie_hellman(theirs);
    let hk = hkdf::Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut okm = [0u8; 64];
    hk.expand(HKDF_INFO, &mut okm)
        .map_err(|e| ServiceError::ProvisioningCipher(format!("HKDF expand failed: {e}")))?;
    let mut aes_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    aes_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..]);
    Ok((aes_key, mac_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_primary_encrypts_the_new_device_decrypts() {
        let new_device = ProvisioningCipher::new();
        let message = ProvisionMessage {
            number: Some("+15550001111".into()),
            provisioning_code: Some("code".into()),
            ..Default::default()
        };
        let envelope =
            ProvisioningCipher::encrypt(&new_device.public_key_bytes(), &message).unwrap();
        assert_eq!(new_device.decrypt(&envelope).unwrap(), message);
        // Anyone else cannot.
        assert!(ProvisioningCipher::new().decrypt(&envelope).is_err());
    }

    #[test]
    fn cipher_generates_valid_public_key() {
        let cipher = ProvisioningCipher::new();
        let pk = cipher.public_key_bytes();
        assert_eq!(pk.len(), 33);
        assert_eq!(pk[0], 0x05);
    }

    #[test]
    fn decrypt_rejects_bad_version() {
        let cipher = ProvisioningCipher::new();
        // Build a minimal envelope with wrong version
        let mut body = vec![0x02]; // wrong version
        body.extend_from_slice(&[0u8; 16]); // IV
        body.extend_from_slice(&[0u8; 32]); // MAC (will fail verification anyway)

        let envelope = ProvisionEnvelope {
            public_key: Some(cipher.public_key_bytes()),
            body: Some(body),
        };

        let result = cipher.decrypt(&envelope);
        assert!(result.is_err());
    }

    #[test]
    fn decrypt_rejects_short_body() {
        let cipher = ProvisioningCipher::new();
        let envelope = ProvisionEnvelope {
            public_key: Some(cipher.public_key_bytes()),
            body: Some(vec![0x01, 0x02, 0x03]),
        };

        let result = cipher.decrypt(&envelope);
        assert!(result.is_err());
    }
}
