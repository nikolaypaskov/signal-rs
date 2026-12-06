//! Identity key types and trust levels.

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// The length of a serialized compressed curve point (1 type byte + 32 bytes).
pub const IDENTITY_KEY_LEN: usize = 33;

/// The length of a private key (32 bytes).
const PRIVATE_KEY_LEN: usize = 32;

// ---------------------------------------------------------------------------
// IdentityKey
// ---------------------------------------------------------------------------

/// A public identity key wrapping 33 bytes (a compressed Curve25519 point).
///
/// Format: `0x05 || 32-byte Curve25519 public key` (Signal's "DJB" format).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IdentityKey {
    /// The serialized public key bytes (33 bytes: 0x05 prefix + 32-byte key).
    bytes: Vec<u8>,
}

impl std::fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKey")
            .field("hex", &hex::encode(&self.bytes))
            .finish()
    }
}

impl IdentityKey {
    /// Create an identity key from raw bytes.
    ///
    /// Expects exactly 33 bytes (0x05 prefix + 32-byte Curve25519 point).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != IDENTITY_KEY_LEN {
            return Err(ProtocolError::InvalidKey(format!(
                "identity key must be {} bytes, got {}",
                IDENTITY_KEY_LEN,
                bytes.len()
            )));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Return the serialized bytes of this identity key (0x05 prefix + 32-byte key).
    pub fn serialize(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the key as a byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the raw 32-byte public key without the 0x05 prefix.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.bytes[1..]
    }

    /// Verify an XEdDSA signature over a message, as Signal's clients make
    /// them, using this identity key.
    ///
    /// The signature's top bit carries the sign of the Edwards form of the
    /// key, which the Curve25519 key alone does not determine.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, ProtocolError> {
        let public = libsignal_protocol::PublicKey::deserialize(&self.bytes)
            .map_err(|e| ProtocolError::InvalidKey(format!("invalid identity key: {e}")))?;
        Ok(public.verify_signature(message, signature))
    }
}

// ---------------------------------------------------------------------------
// IdentityKeyPair
// ---------------------------------------------------------------------------

/// An identity key pair consisting of a public key and a private key.
#[derive(Clone, Serialize, Deserialize)]
pub struct IdentityKeyPair {
    /// The public identity key.
    public_key: IdentityKey,
    /// The private key bytes (32 bytes).
    private_key: Vec<u8>,
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public_key", &self.public_key)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl IdentityKeyPair {
    /// Generate a new random identity key pair using real Curve25519.
    pub fn generate() -> Self {
        use rand::rngs::OsRng;
        use x25519_dalek::{PublicKey, StaticSecret};

        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);

        // Signal's DJB format: 0x05 prefix + 32-byte public key
        let mut public_bytes = vec![0x05u8];
        public_bytes.extend_from_slice(public.as_bytes());

        let public_key = IdentityKey {
            bytes: public_bytes,
        };

        Self {
            public_key,
            private_key: secret.to_bytes().to_vec(),
        }
    }

    /// Construct an identity key pair from existing key material.
    pub fn new(public_key: IdentityKey, private_key: Vec<u8>) -> Result<Self, ProtocolError> {
        if private_key.len() != PRIVATE_KEY_LEN {
            return Err(ProtocolError::InvalidKey(format!(
                "private key must be {} bytes, got {}",
                PRIVATE_KEY_LEN,
                private_key.len()
            )));
        }
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// Return the public key half.
    pub fn public_key(&self) -> &IdentityKey {
        &self.public_key
    }

    /// Return the raw 32-byte public key without the 0x05 prefix.
    pub fn public_key_bytes(&self) -> &[u8] {
        self.public_key.public_key_bytes()
    }

    /// Return the raw 32-byte private key.
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.private_key
    }

    /// Sign a message with XEdDSA, as Signal's clients and server verify it.
    ///
    /// The signature records the sign of the Edwards form of the key in its
    /// top bit; without it, about half of all keys make signatures that
    /// libsignal and the server reject. Signatures are randomized.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let private = libsignal_protocol::PrivateKey::deserialize(&self.private_key)
            .map_err(|e| ProtocolError::InvalidKey(format!("invalid private key: {e}")))?;
        let signature = private
            .calculate_signature(message, &mut rand_09::rng())
            .map_err(|e| ProtocolError::InvalidKey(format!("signing failed: {e}")))?;
        Ok(signature.into_vec())
    }

    /// Serialize the key pair (public key ++ private key).
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = self.public_key.bytes.clone();
        out.extend_from_slice(&self.private_key);
        out
    }

    /// Deserialize a key pair from bytes (33-byte public key + 32-byte private key).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != IDENTITY_KEY_LEN + PRIVATE_KEY_LEN {
            return Err(ProtocolError::InvalidKey(format!(
                "identity key pair must be {} bytes, got {}",
                IDENTITY_KEY_LEN + PRIVATE_KEY_LEN,
                bytes.len()
            )));
        }
        let public_key = IdentityKey::from_bytes(&bytes[..IDENTITY_KEY_LEN])?;
        let private_key = bytes[IDENTITY_KEY_LEN..].to_vec();
        Ok(Self {
            public_key,
            private_key,
        })
    }
}

// ---------------------------------------------------------------------------
// TrustLevel
// ---------------------------------------------------------------------------

/// The trust level for a remote identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustLevel {
    /// The key replaced an earlier one and has not been accepted yet.
    Untrusted,
    /// The identity has been accepted but not explicitly verified.
    TrustedUnverified,
    /// The identity has been explicitly verified (e.g. via safety number comparison).
    TrustedVerified,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_key_from_bytes_valid() {
        let bytes = [0x05u8; 33];
        let key = IdentityKey::from_bytes(&bytes).unwrap();
        assert_eq!(key.serialize(), &bytes);
    }

    #[test]
    fn identity_key_from_bytes_invalid_length() {
        let bytes = [0u8; 10];
        assert!(IdentityKey::from_bytes(&bytes).is_err());
    }

    #[test]
    fn key_pair_generate_and_roundtrip() {
        let pair = IdentityKeyPair::generate();
        let serialized = pair.serialize();
        let restored = IdentityKeyPair::from_bytes(&serialized).unwrap();
        assert_eq!(pair.public_key(), restored.public_key());
    }

    #[test]
    fn generated_key_has_correct_prefix() {
        let pair = IdentityKeyPair::generate();
        assert_eq!(pair.public_key().serialize()[0], 0x05);
        assert_eq!(pair.public_key().serialize().len(), 33);
        assert_eq!(pair.private_key_bytes().len(), 32);
        assert_eq!(pair.public_key_bytes().len(), 32);
    }

    #[test]
    fn libsignal_accepts_our_signatures() {
        // The sign of the key's Edwards form is a coin toss per key: 64 keys
        // cover both with near certainty.
        let message = b"signed pre-key public key";
        for _ in 0..64 {
            let pair = IdentityKeyPair::generate();
            let signature = pair.sign(message).unwrap();
            assert_eq!(signature.len(), 64);
            let public =
                libsignal_protocol::PublicKey::deserialize(pair.public_key().serialize()).unwrap();
            assert!(public.verify_signature(message, &signature));
            assert!(pair.public_key().verify(message, &signature).unwrap());
        }
    }

    #[test]
    fn we_accept_libsignal_signatures_and_nothing_else() {
        let message = b"signed pre-key public key";
        let mut rng = rand_09::rng();
        for _ in 0..64 {
            let pair = libsignal_protocol::IdentityKeyPair::generate(&mut rng);
            let signature = pair
                .private_key()
                .calculate_signature(message, &mut rng)
                .unwrap();
            let ours = IdentityKey::from_bytes(&pair.identity_key().serialize()).unwrap();
            assert!(ours.verify(message, &signature).unwrap());
            assert!(!ours.verify(b"another message", &signature).unwrap());
            assert!(!ours.verify(message, &signature[..63]).unwrap());
            let mut flipped = signature.to_vec();
            flipped[63] ^= 0x80;
            assert!(!ours.verify(message, &flipped).unwrap());
        }
    }

    #[test]
    fn public_key_bytes_strips_prefix() {
        let pair = IdentityKeyPair::generate();
        let full = pair.public_key().serialize();
        let raw = pair.public_key_bytes();
        assert_eq!(raw.len(), 32);
        assert_eq!(&full[1..], raw);
    }
}
