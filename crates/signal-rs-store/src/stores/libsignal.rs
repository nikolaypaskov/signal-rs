//! libsignal's protocol store traits over the database.
//!
//! [`Database::libsignal`] gives the stores of the ACI or the PNI as
//! [`LibsignalStores`], which implements libsignal's `IdentityKeyStore`,
//! `PreKeyStore`, `SignedPreKeyStore`, `KyberPreKeyStore`, `SessionStore` and
//! `SenderKeyStore`, so that libsignal's own functions (sessions, sealed
//! sender, sender keys) run on the account's state.
//!
//! Records are kept in libsignal's formats: sessions, sender keys and Kyber
//! pre-keys as libsignal serializes them; EC pre-keys and signed pre-keys as
//! the key pairs (and signature and timestamp) in their tables' columns,
//! from which libsignal's records are rebuilt.
//!
//! The traits are async, but these implementations never wait: every
//! future they return is ready the first time it is polled. Code that is
//! not async can therefore drive libsignal's functions with
//! `futures::FutureExt::now_or_never`, and a call never yields part-way.
//!
//! The handle is `Copy`: libsignal's functions take several stores at once
//! (`&mut` each), and copies of one handle serve as all of them.

use std::fmt;

use async_trait::async_trait;
use libsignal_protocol::{
    Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord,
    PreKeyStore, PrivateKey, ProtocolAddress, PublicKey, SenderKeyRecord, SenderKeyStore,
    SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    SignedPreKeyStore, Timestamp,
};
use rusqlite::OptionalExtension;
use signal_rs_protocol::ServiceIdKind;
use uuid::Uuid;

use crate::database::{Database, account_keys};
use crate::stores::identity_stores::account_id_type;

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// The `trust_level` of an identity: a changed key not yet accepted.
const UNTRUSTED: i64 = 0;
/// The `trust_level` of an identity: trusted on first use, not verified.
const TRUSTED_UNVERIFIED: i64 = 1;

/// libsignal's protocol stores for the ACI or the PNI of the account.
#[derive(Clone, Copy)]
pub struct LibsignalStores<'a> {
    db: &'a Database,
    kind: ServiceIdKind,
}

impl Database {
    /// libsignal's protocol stores for the ACI or the PNI.
    pub fn libsignal(&self, kind: ServiceIdKind) -> LibsignalStores<'_> {
        LibsignalStores { db: self, kind }
    }
}

impl LibsignalStores<'_> {
    /// Which identity these stores belong to.
    pub fn kind(&self) -> ServiceIdKind {
        self.kind
    }

    fn account(&self) -> i64 {
        account_id_type(self.kind)
    }

    /// Save a Kyber pre-key, saying whether it is the last-resort key. The
    /// trait's [`KyberPreKeyStore::save_kyber_pre_key`] cannot say; through
    /// it a new key is one-time and an existing key keeps its kind.
    pub fn save_kyber_pre_key_of_kind(
        &self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
        last_resort: bool,
    ) -> Result<()> {
        let timestamp = record.timestamp()?.epoch_millis() as i64;
        self.db
            .conn()
            .execute(
                "INSERT INTO kyber_pre_key
                     (account_id_type, key_id, serialized, is_last_resort, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id_type, key_id) DO UPDATE SET
                     serialized = excluded.serialized,
                     is_last_resort = excluded.is_last_resort,
                     timestamp = excluded.timestamp",
                rusqlite::params![
                    self.account(),
                    u32::from(id),
                    record.serialize()?,
                    last_resort,
                    timestamp
                ],
            )
            .map_err(|e| failure("save_kyber_pre_key", e))?;
        Ok(())
    }
}

/// What [`Database::convert_records_for_libsignal`] changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LibsignalConversion {
    /// Kyber pre-keys rewritten as libsignal records.
    pub kyber_pre_keys_converted: usize,
    /// Kyber pre-keys in neither format, deleted.
    pub kyber_pre_keys_dropped: usize,
    /// Sessions libsignal cannot read, deleted.
    pub sessions_dropped: usize,
    /// Sender keys libsignal cannot read, deleted.
    pub sender_keys_dropped: usize,
}

/// The length of a Kyber pre-key as the hand-written code stored it: the
/// serialized Kyber1024 public key followed by the serialized secret key.
const OLD_KYBER_PUBLIC_LEN: usize = 1569;
const OLD_KYBER_SECRET_LEN: usize = 3169;
/// The length of a sender key as the hand-written code stored it.
const OLD_SENDER_KEY_LEN: usize = 32;

impl Database {
    /// Bring the protocol records written by the hand-written protocol code
    /// into the formats [`LibsignalStores`] reads, in one transaction.
    ///
    /// - The identity key pairs, EC pre-keys and signed pre-keys are already
    ///   in libsignal's key encodings and stay as they are.
    /// - Kyber pre-keys, stored as a raw key pair, become libsignal records.
    ///   The keys stay the same, so the bundles the server hands out keep
    ///   working. The record has no signature (the old format did not keep
    ///   it); libsignal only reads a stored key's signature to upload it,
    ///   and these keys are uploaded already.
    /// - Sessions (JSON) and sender keys (a bare key) were in private formats
    ///   that cannot be converted (decision D4): they are deleted, and new
    ///   sessions and sender keys are set up on the next message.
    ///
    /// Records already in libsignal's formats are left alone, so a second
    /// run changes nothing.
    pub fn convert_records_for_libsignal(&self) -> crate::error::Result<LibsignalConversion> {
        self.write_transaction(|| {
            let mut report = LibsignalConversion::default();
            let conn = self.conn();

            let kyber: Vec<(i64, u32, Vec<u8>, i64)> = conn
                .prepare("SELECT _id, key_id, serialized, timestamp FROM kyber_pre_key")?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (row_id, key_id, serialized, timestamp) in kyber {
                if KyberPreKeyRecord::deserialize(&serialized).is_ok() {
                    continue;
                }
                match convert_old_kyber(key_id, &serialized, timestamp) {
                    Some(record) => {
                        let record = record.serialize().map_err(protocol_error)?;
                        conn.execute(
                            "UPDATE kyber_pre_key SET serialized = ?1 WHERE _id = ?2",
                            rusqlite::params![record, row_id],
                        )?;
                        report.kyber_pre_keys_converted += 1;
                    }
                    None => {
                        conn.execute("DELETE FROM kyber_pre_key WHERE _id = ?1", [row_id])?;
                        report.kyber_pre_keys_dropped += 1;
                    }
                }
            }

            let sessions: Vec<(i64, Vec<u8>)> = conn
                .prepare("SELECT _id, record FROM session")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (row_id, record) in sessions {
                // The hand-written code wrote JSON objects.
                if record.first() == Some(&b'{') || SessionRecord::deserialize(&record).is_err() {
                    conn.execute("DELETE FROM session WHERE _id = ?1", [row_id])?;
                    report.sessions_dropped += 1;
                }
            }

            let sender_keys: Vec<(i64, Vec<u8>)> = conn
                .prepare("SELECT _id, record FROM sender_key")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (row_id, record) in sender_keys {
                // The hand-written code stored a bare 32-byte key, which
                // could happen to parse; libsignal's records are longer.
                if record.len() == OLD_SENDER_KEY_LEN
                    || SenderKeyRecord::deserialize(&record).is_err()
                {
                    conn.execute("DELETE FROM sender_key WHERE _id = ?1", [row_id])?;
                    report.sender_keys_dropped += 1;
                }
            }

            Ok(report)
        })
    }
}

/// A Kyber pre-key in the hand-written code's layout as a libsignal record.
fn convert_old_kyber(id: u32, serialized: &[u8], timestamp: i64) -> Option<KyberPreKeyRecord> {
    if serialized.len() != OLD_KYBER_PUBLIC_LEN + OLD_KYBER_SECRET_LEN {
        return None;
    }
    let (public, secret) = serialized.split_at(OLD_KYBER_PUBLIC_LEN);
    let pair = libsignal_protocol::kem::KeyPair::from_public_and_private(public, secret).ok()?;
    Some(KyberPreKeyRecord::new(
        KyberPreKeyId::from(id),
        Timestamp::from_epoch_millis(timestamp.max(0) as u64),
        &pair,
        &[],
    ))
}

fn protocol_error(error: SignalProtocolError) -> crate::error::StoreError {
    crate::error::StoreError::Migration(error.to_string())
}

/// A database failure, in the form libsignal reports a store's failures.
#[derive(Debug)]
struct StoreFailure(String);

impl fmt::Display for StoreFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreFailure {}

fn failure(method: &'static str, error: impl fmt::Display) -> SignalProtocolError {
    SignalProtocolError::ApplicationCallbackError(method, Box::new(StoreFailure(error.to_string())))
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[async_trait(?Send)]
impl IdentityKeyStore for LibsignalStores<'_> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        let key = match self.kind {
            ServiceIdKind::Aci => account_keys::IDENTITY_KEY_PAIR,
            ServiceIdKind::Pni => account_keys::PNI_IDENTITY_KEY_PAIR,
        };
        let bytes = self
            .db
            .get_kv_blob(key)
            .map_err(|e| failure("get_identity_key_pair", e))?
            .ok_or_else(|| {
                failure(
                    "get_identity_key_pair",
                    format!("no {} identity key pair stored", self.kind),
                )
            })?;
        // Stored as the 33-byte public key followed by the 32-byte private
        // key: libsignal's own key encodings, concatenated.
        if bytes.len() != 33 + 32 {
            return Err(failure(
                "get_identity_key_pair",
                format!("identity key pair of {} bytes", bytes.len()),
            ));
        }
        let (public, private) = bytes.split_at(33);
        Ok(IdentityKeyPair::new(
            IdentityKey::decode(public)?,
            PrivateKey::deserialize(private)?,
        ))
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        self.db
            .get_registration_id(self.kind)
            .map_err(|e| failure("get_local_registration_id", e))?
            .ok_or_else(|| {
                failure(
                    "get_local_registration_id",
                    format!("no {} registration id stored", self.kind),
                )
            })
    }

    /// A first key is trusted (not verified); a changed key replaces the
    /// old one and must be accepted before anything is sent to it.
    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let name = address.name();
        let key = identity.serialize();
        self.db
            .write_transaction(|| -> crate::error::Result<IdentityChange> {
                let stored: Option<Vec<u8>> = self
                    .db
                    .conn()
                    .query_row(
                        "SELECT identity_key FROM identity WHERE address = ?1",
                        [name],
                        |row| row.get(0),
                    )
                    .optional()?;
                match stored {
                    None => {
                        self.db.conn().execute(
                            "INSERT INTO identity (address, identity_key, added_timestamp, trust_level)
                             VALUES (?1, ?2, ?3, ?4)",
                            rusqlite::params![name, &*key, now_millis(), TRUSTED_UNVERIFIED],
                        )?;
                        Ok(IdentityChange::NewOrUnchanged)
                    }
                    Some(stored) if *stored == *key => Ok(IdentityChange::NewOrUnchanged),
                    Some(_) => {
                        self.db.conn().execute(
                            "UPDATE identity
                             SET identity_key = ?1, added_timestamp = ?2, trust_level = ?3
                             WHERE address = ?4",
                            rusqlite::params![&*key, now_millis(), UNTRUSTED, name],
                        )?;
                        Ok(IdentityChange::ReplacedExisting)
                    }
                }
            })
            .map_err(|e| failure("save_identity", e))
    }

    /// As Signal's apps decide: any key may be received from (a changed one
    /// is then saved and flagged); a key is sent to only if it is the one we
    /// know and, if it changed, it has been accepted.
    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        if direction == Direction::Receiving {
            return Ok(true);
        }
        let stored: Option<(Vec<u8>, i64)> = self
            .db
            .conn()
            .query_row(
                "SELECT identity_key, trust_level FROM identity WHERE address = ?1",
                [address.name()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| failure("is_trusted_identity", e))?;
        Ok(match stored {
            None => true,
            Some((key, _)) if *key != *identity.serialize() => false,
            Some((_, level)) => level != UNTRUSTED,
        })
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let stored: Option<Vec<u8>> = self
            .db
            .conn()
            .query_row(
                "SELECT identity_key FROM identity WHERE address = ?1",
                [address.name()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("get_identity", e))?;
        stored.map(|key| IdentityKey::decode(&key)).transpose()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for LibsignalStores<'_> {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        let keys: Option<(Vec<u8>, Vec<u8>)> = self
            .db
            .conn()
            .query_row(
                "SELECT public_key, private_key FROM pre_key
                 WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| failure("get_pre_key", e))?;
        let (public, private) = keys.ok_or(SignalProtocolError::InvalidPreKeyId)?;
        let pair = KeyPair::new(
            PublicKey::deserialize(&public)?,
            PrivateKey::deserialize(&private)?,
        );
        Ok(PreKeyRecord::new(id, &pair))
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO pre_key (account_id_type, key_id, public_key, private_key)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id_type, key_id) DO UPDATE SET
                     public_key = excluded.public_key,
                     private_key = excluded.private_key",
                rusqlite::params![
                    self.account(),
                    u32::from(id),
                    &*record.public_key()?.serialize(),
                    record.private_key()?.serialize(),
                ],
            )
            .map_err(|e| failure("save_pre_key", e))?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        self.db
            .conn()
            .execute(
                "DELETE FROM pre_key WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
            )
            .map_err(|e| failure("remove_pre_key", e))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for LibsignalStores<'_> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, i64)> = self
            .db
            .conn()
            .query_row(
                "SELECT public_key, private_key, signature, timestamp FROM signed_pre_key
                 WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| failure("get_signed_pre_key", e))?;
        let (public, private, signature, timestamp) =
            row.ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        let pair = KeyPair::new(
            PublicKey::deserialize(&public)?,
            PrivateKey::deserialize(&private)?,
        );
        Ok(SignedPreKeyRecord::new(
            id,
            Timestamp::from_epoch_millis(timestamp.max(0) as u64),
            &pair,
            &signature,
        ))
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        let pair = record.key_pair()?;
        self.db
            .conn()
            .execute(
                "INSERT INTO signed_pre_key
                     (account_id_type, key_id, public_key, private_key, signature, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(account_id_type, key_id) DO UPDATE SET
                     public_key = excluded.public_key,
                     private_key = excluded.private_key,
                     signature = excluded.signature,
                     timestamp = excluded.timestamp",
                rusqlite::params![
                    self.account(),
                    u32::from(id),
                    &*pair.public_key.serialize(),
                    pair.private_key.serialize(),
                    record.signature()?,
                    record.timestamp()?.epoch_millis() as i64,
                ],
            )
            .map_err(|e| failure("save_signed_pre_key", e))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for LibsignalStores<'_> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        let serialized: Option<Vec<u8>> = self
            .db
            .conn()
            .query_row(
                "SELECT serialized FROM kyber_pre_key WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("get_kyber_pre_key", e))?;
        KyberPreKeyRecord::deserialize(
            &serialized.ok_or(SignalProtocolError::InvalidKyberPreKeyId)?,
        )
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        let existing: Option<bool> = self
            .db
            .conn()
            .query_row(
                "SELECT is_last_resort FROM kyber_pre_key WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("save_kyber_pre_key", e))?;
        self.save_kyber_pre_key_of_kind(id, record, existing.unwrap_or(false))
    }

    /// A one-time key is deleted. The last-resort key stays, but the same
    /// signed pre-key and base key may not be used with it twice: that is a
    /// replayed pre-key message.
    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed_pre_key_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        let last_resort: Option<bool> = self
            .db
            .conn()
            .query_row(
                "SELECT is_last_resort FROM kyber_pre_key WHERE account_id_type = ?1 AND key_id = ?2",
                rusqlite::params![self.account(), u32::from(id)],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("mark_kyber_pre_key_used", e))?;
        match last_resort {
            None => Err(SignalProtocolError::InvalidKyberPreKeyId),
            Some(false) => {
                self.db
                    .conn()
                    .execute(
                        "DELETE FROM kyber_pre_key WHERE account_id_type = ?1 AND key_id = ?2",
                        rusqlite::params![self.account(), u32::from(id)],
                    )
                    .map_err(|e| failure("mark_kyber_pre_key_used", e))?;
                Ok(())
            }
            Some(true) => {
                let inserted = self
                    .db
                    .conn()
                    .execute(
                        "INSERT OR IGNORE INTO kyber_pre_key_base_key
                             (account_id_type, kyber_key_id, signed_pre_key_id, base_key)
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![
                            self.account(),
                            u32::from(id),
                            u32::from(signed_pre_key_id),
                            &*base_key.serialize(),
                        ],
                    )
                    .map_err(|e| failure("mark_kyber_pre_key_used", e))?;
                if inserted == 0 {
                    return Err(SignalProtocolError::InvalidMessage(
                        libsignal_protocol::CiphertextMessageType::PreKey,
                        "reused base key".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[async_trait(?Send)]
impl SessionStore for LibsignalStores<'_> {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        let record: Option<Vec<u8>> = self
            .db
            .conn()
            .query_row(
                "SELECT record FROM session
                 WHERE account_id_type = ?1 AND address = ?2 AND device_id = ?3",
                rusqlite::params![
                    self.account(),
                    address.name(),
                    u32::from(address.device_id())
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("load_session", e))?;
        record.map(|r| SessionRecord::deserialize(&r)).transpose()
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO session (account_id_type, address, device_id, record)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id_type, address, device_id) DO UPDATE SET
                     record = excluded.record",
                rusqlite::params![
                    self.account(),
                    address.name(),
                    u32::from(address.device_id()),
                    record.serialize()?,
                ],
            )
            .map_err(|e| failure("store_session", e))?;
        Ok(())
    }
}

/// Sender keys belong to the sender's address, whichever of our identities
/// receives them: both handles share them.
#[async_trait(?Send)]
impl SenderKeyStore for LibsignalStores<'_> {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO sender_key (address, device_id, distribution_id, record, created_timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(address, device_id, distribution_id) DO UPDATE SET
                     record = excluded.record",
                rusqlite::params![
                    sender.name(),
                    u32::from(sender.device_id()),
                    distribution_id.as_bytes().as_slice(),
                    record.serialize()?,
                    now_millis(),
                ],
            )
            .map_err(|e| failure("store_sender_key", e))?;
        Ok(())
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>> {
        let record: Option<Vec<u8>> = self
            .db
            .conn()
            .query_row(
                "SELECT record FROM sender_key
                 WHERE address = ?1 AND device_id = ?2 AND distribution_id = ?3",
                rusqlite::params![
                    sender.name(),
                    u32::from(sender.device_id()),
                    distribution_id.as_bytes().as_slice(),
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| failure("load_sender_key", e))?;
        record.map(|r| SenderKeyRecord::deserialize(&r)).transpose()
    }
}
