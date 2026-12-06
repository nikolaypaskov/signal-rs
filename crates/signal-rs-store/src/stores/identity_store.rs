//! Identity key store implementation.
//!
//! Implements [`signal_rs_protocol::IdentityKeyStore`] for [`Database`].
//! Uses the `identity` table and the `key_value` table for the local identity
//! key pair and registration ID.

use rusqlite::OptionalExtension;
use signal_rs_protocol::{
    Direction, IdentityKey, IdentityKeyPair, ProtocolAddress, ProtocolError, ServiceIdKind,
    TrustLevel,
};
use tracing::debug;

use crate::database::Database;

/// Account ID type constants matching signal-cli convention.
const _ACCOUNT_ID_TYPE_ACI: i64 = 0;
const _ACCOUNT_ID_TYPE_PNI: i64 = 1;

/// Key-value store keys for local identity data.
const KEY_IDENTITY_KEY_PAIR: &str = "identity_key_pair";

/// Map a `TrustLevel` to its integer representation in the database.
fn trust_level_to_i64(level: TrustLevel) -> i64 {
    match level {
        TrustLevel::Untrusted => 0,
        TrustLevel::TrustedUnverified => 1,
        TrustLevel::TrustedVerified => 2,
    }
}

/// Map an integer from the database to a `TrustLevel`.
/// The key_value key holding the registration id of `kind`.
fn registration_id_key(kind: ServiceIdKind) -> &'static str {
    match kind {
        ServiceIdKind::Aci => crate::database::account_keys::REGISTRATION_ID,
        ServiceIdKind::Pni => crate::database::account_keys::PNI_REGISTRATION_ID,
    }
}

fn trust_level_from_i64(value: i64) -> TrustLevel {
    match value {
        0 => TrustLevel::Untrusted,
        1 => TrustLevel::TrustedUnverified,
        2 => TrustLevel::TrustedVerified,
        _ => TrustLevel::Untrusted,
    }
}

impl signal_rs_protocol::stores::IdentityKeyStore for Database {
    fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, ProtocolError> {
        debug!("loading local identity key pair");
        let bytes: Vec<u8> = self
            .conn()
            .query_row(
                "SELECT value FROM key_value WHERE key = ?1",
                [KEY_IDENTITY_KEY_PAIR],
                |row| row.get(0),
            )
            .map_err(|e| {
                ProtocolError::StorageError(format!("failed to load identity key pair: {e}"))
            })?;

        IdentityKeyPair::from_bytes(&bytes)
    }

    fn get_local_registration_id(&self) -> Result<u32, ProtocolError> {
        debug!("loading local registration id");
        self.get_registration_id(ServiceIdKind::Aci)
            .map_err(|e| {
                ProtocolError::StorageError(format!("failed to load registration id: {e}"))
            })?
            .ok_or_else(|| ProtocolError::StorageError("no local registration id stored".into()))
    }

    fn save_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<bool, ProtocolError> {
        let address_str = address.service_id.to_string();
        debug!(address = %address_str, "saving identity key");

        // Reading the stored key and writing the new one is one unit of work.
        self.write_transaction(|| -> crate::error::Result<bool> {
            let existing: Option<Vec<u8>> = self
                .conn()
                .query_row(
                    "SELECT identity_key FROM identity WHERE address = ?1",
                    [&address_str],
                    |row| row.get(0),
                )
                .optional()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;

            match existing {
                // First use: trusted, not verified.
                None => {
                    self.conn().execute(
                        "INSERT INTO identity (address, identity_key, added_timestamp, trust_level)
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![
                            address_str,
                            identity.serialize(),
                            now,
                            trust_level_to_i64(TrustLevel::TrustedUnverified),
                        ],
                    )?;
                    Ok(false)
                }
                // The key we already have: nothing changes, not even its date.
                Some(stored) if stored.as_slice() == identity.serialize() => Ok(false),
                // A new key: it must be accepted again, even if the old one
                // was verified. added_timestamp records when it changed.
                Some(_) => {
                    debug!(address = %address_str, "identity key changed; trust reset");
                    self.conn().execute(
                        "UPDATE identity
                         SET identity_key = ?1, added_timestamp = ?2, trust_level = ?3
                         WHERE address = ?4",
                        rusqlite::params![
                            identity.serialize(),
                            now,
                            trust_level_to_i64(TrustLevel::Untrusted),
                            address_str,
                        ],
                    )?;
                    Ok(true)
                }
            }
        })
        .map_err(|e| ProtocolError::StorageError(format!("failed to save identity: {e}")))
    }

    fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool, ProtocolError> {
        let address_str = address.service_id.to_string();
        debug!(address = %address_str, ?direction, "checking identity trust");

        let stored: Option<(Vec<u8>, i64)> = self
            .conn()
            .query_row(
                "SELECT identity_key, trust_level FROM identity WHERE address = ?1",
                [&address_str],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| ProtocolError::StorageError(format!("failed to load identity: {e}")))?;

        Ok(match stored {
            // No stored identity: trust on first use.
            None => true,
            // A different key from the one we know is never trusted.
            Some((key, _)) if key.as_slice() != identity.serialize() => false,
            // The key we know: always good to receive from; to send to, it
            // must not be a changed key that has not been accepted yet.
            Some((_, level)) => match direction {
                Direction::Receiving => true,
                Direction::Sending => trust_level_from_i64(level) != TrustLevel::Untrusted,
            },
        })
    }

    fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, ProtocolError> {
        let address_str = address.service_id.to_string();
        debug!(address = %address_str, "loading identity key");

        let result: Option<Vec<u8>> = self
            .conn()
            .query_row(
                "SELECT identity_key FROM identity WHERE address = ?1",
                [&address_str],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ProtocolError::StorageError(format!("failed to load identity: {e}")))?;

        match result {
            None => Ok(None),
            Some(bytes) => {
                let key = IdentityKey::from_bytes(&bytes)?;
                Ok(Some(key))
            }
        }
    }
}

/// A record of a stored identity key.
#[derive(Debug, Clone)]
pub struct IdentityRecord {
    pub address: String,
    pub identity_key: Vec<u8>,
    pub trust_level: i32,
    pub added_timestamp: i64,
}

impl Database {
    /// List all stored identity records.
    pub fn list_all_identities(&self) -> crate::error::Result<Vec<IdentityRecord>> {
        debug!("listing all identities");
        let mut stmt = self.conn().prepare(
            "SELECT address, identity_key, trust_level, added_timestamp FROM identity ORDER BY _id",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(IdentityRecord {
                    address: row.get("address")?,
                    identity_key: row.get("identity_key")?,
                    trust_level: row.get("trust_level")?,
                    added_timestamp: row.get("added_timestamp")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Store the local identity key pair in the key-value table.
    pub fn set_identity_key_pair(&self, pair: &IdentityKeyPair) -> crate::error::Result<()> {
        debug!("saving local identity key pair");
        self.conn().execute(
            "INSERT INTO key_value (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![KEY_IDENTITY_KEY_PAIR, pair.serialize()],
        )?;
        Ok(())
    }

    /// The local registration id of the ACI or the PNI, if one is stored.
    ///
    /// This and [`Database::set_registration_id`] are the only way to read
    /// and write it: the value is an integer.
    pub fn get_registration_id(&self, kind: ServiceIdKind) -> crate::error::Result<Option<u32>> {
        let value: Option<i64> = self
            .conn()
            .query_row(
                "SELECT value FROM key_value WHERE key = ?1",
                [registration_id_key(kind)],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|v| {
                u32::try_from(v).map_err(|_| {
                    crate::error::StoreError::InvalidData(format!(
                        "registration id out of range: {v}"
                    ))
                })
            })
            .transpose()
    }

    /// Store the local registration id of the ACI or the PNI.
    pub fn set_registration_id(&self, kind: ServiceIdKind, id: u32) -> crate::error::Result<()> {
        debug!(registration_id = id, ?kind, "saving local registration id");
        self.conn().execute(
            "INSERT INTO key_value (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![registration_id_key(kind), i64::from(id)],
        )?;
        Ok(())
    }

    /// Get the trust level for a stored identity.
    pub fn get_identity_trust_level(
        &self,
        address: &str,
    ) -> crate::error::Result<Option<TrustLevel>> {
        let result: Option<i64> = self
            .conn()
            .query_row(
                "SELECT trust_level FROM identity WHERE address = ?1",
                [address],
                |row| row.get(0),
            )
            .optional()?;
        Ok(result.map(trust_level_from_i64))
    }

    /// Set the trust level for a stored identity.
    pub fn set_identity_trust_level(
        &self,
        address: &str,
        level: TrustLevel,
    ) -> crate::error::Result<()> {
        debug!(address, ?level, "setting identity trust level");
        self.conn().execute(
            "UPDATE identity SET trust_level = ?1 WHERE address = ?2",
            rusqlite::params![trust_level_to_i64(level), address],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signal_rs_protocol::stores::IdentityKeyStore;
    use signal_rs_protocol::{DeviceId, ServiceId};
    use uuid::Uuid;

    #[test]
    fn list_all_identities() {
        let db = Database::open_in_memory().unwrap();

        // Initially no identities.
        let identities = db.list_all_identities().unwrap();
        assert!(identities.is_empty());

        // Save a couple of remote identities.
        let uuid1 = Uuid::new_v4();
        let addr1 = ProtocolAddress::new(ServiceId::aci(uuid1), DeviceId(1));
        let pair1 = IdentityKeyPair::generate();
        db.save_identity(&addr1, pair1.public_key()).unwrap();

        let uuid2 = Uuid::new_v4();
        let addr2 = ProtocolAddress::new(ServiceId::aci(uuid2), DeviceId(1));
        let pair2 = IdentityKeyPair::generate();
        db.save_identity(&addr2, pair2.public_key()).unwrap();

        let identities = db.list_all_identities().unwrap();
        assert_eq!(identities.len(), 2);
        assert_eq!(identities[0].trust_level, 1); // TrustedUnverified
    }

    #[test]
    fn save_and_load_identity() {
        let db = Database::open_in_memory().unwrap();
        let pair = IdentityKeyPair::generate();
        db.set_identity_key_pair(&pair).unwrap();
        db.set_registration_id(ServiceIdKind::Aci, 42).unwrap();

        let loaded_pair = db.get_identity_key_pair().unwrap();
        assert_eq!(pair.public_key(), loaded_pair.public_key());
        assert_eq!(db.get_local_registration_id().unwrap(), 42);

        // Save a remote identity.
        let uuid = Uuid::new_v4();
        let addr = ProtocolAddress::new(ServiceId::aci(uuid), DeviceId(1));
        let remote_pair = IdentityKeyPair::generate();
        let remote_key = remote_pair.public_key().clone();

        let replaced = db.save_identity(&addr, &remote_key).unwrap();
        assert!(!replaced);

        let loaded = db.get_identity(&addr).unwrap();
        assert_eq!(loaded.as_ref(), Some(&remote_key));

        assert!(
            db.is_trusted_identity(&addr, &remote_key, Direction::Sending)
                .unwrap()
        );
    }

    fn address() -> ProtocolAddress {
        ProtocolAddress::new(ServiceId::aci(Uuid::from_u128(9)), DeviceId(1))
    }

    fn trusted(db: &Database, key: &IdentityKey) -> (bool, bool) {
        (
            db.is_trusted_identity(&address(), key, Direction::Receiving)
                .unwrap(),
            db.is_trusted_identity(&address(), key, Direction::Sending)
                .unwrap(),
        )
    }

    fn stored(db: &Database) -> IdentityRecord {
        db.list_all_identities().unwrap().remove(0)
    }

    #[test]
    fn first_use_is_trusted_both_ways() {
        let db = Database::open_in_memory().unwrap();
        let key = IdentityKeyPair::generate().public_key().clone();

        // Before anything is stored, and after the first save.
        assert_eq!(trusted(&db, &key), (true, true));
        assert!(!db.save_identity(&address(), &key).unwrap());
        assert_eq!(trusted(&db, &key), (true, true));
        assert_eq!(
            trust_level_from_i64(stored(&db).trust_level.into()),
            TrustLevel::TrustedUnverified
        );
    }

    #[test]
    fn saving_the_same_key_changes_nothing() {
        let db = Database::open_in_memory().unwrap();
        let key = IdentityKeyPair::generate().public_key().clone();
        db.save_identity(&address(), &key).unwrap();
        db.set_identity_trust_level(
            &address().service_id.to_string(),
            TrustLevel::TrustedVerified,
        )
        .unwrap();
        let before = stored(&db);

        assert!(!db.save_identity(&address(), &key).unwrap());
        let after = stored(&db);
        assert_eq!(after.trust_level, before.trust_level, "verification lost");
        assert_eq!(after.added_timestamp, before.added_timestamp);
        assert_eq!(trusted(&db, &key), (true, true));
    }

    #[test]
    fn a_changed_key_loses_its_trust() {
        let db = Database::open_in_memory().unwrap();
        let old = IdentityKeyPair::generate().public_key().clone();
        let new = IdentityKeyPair::generate().public_key().clone();
        db.save_identity(&address(), &old).unwrap();
        db.set_identity_trust_level(
            &address().service_id.to_string(),
            TrustLevel::TrustedVerified,
        )
        .unwrap();
        db.conn()
            .execute("UPDATE identity SET added_timestamp = 1", [])
            .unwrap();

        // Before it is saved, the new key is not trusted either way.
        assert_eq!(trusted(&db, &new), (false, false));

        assert!(
            db.save_identity(&address(), &new).unwrap(),
            "not reported as replaced"
        );
        let record = stored(&db);
        assert_eq!(
            trust_level_from_i64(record.trust_level.into()),
            TrustLevel::Untrusted,
            "a verified contact stayed verified after a key change"
        );
        assert!(record.added_timestamp > 1, "the change was not dated");
        // We accept messages signed with the key we now know, but do not send
        // to it until it is accepted; the old key is no longer trusted.
        assert_eq!(trusted(&db, &new), (true, false));
        assert_eq!(trusted(&db, &old), (false, false));

        db.set_identity_trust_level(
            &address().service_id.to_string(),
            TrustLevel::TrustedUnverified,
        )
        .unwrap();
        assert_eq!(trusted(&db, &new), (true, true));
    }

    #[test]
    fn a_failed_lookup_is_an_error_not_trust() {
        let db = Database::open_in_memory().unwrap();
        db.conn().execute_batch("DROP TABLE identity").unwrap();
        let key = IdentityKeyPair::generate().public_key().clone();
        for direction in [Direction::Receiving, Direction::Sending] {
            assert!(db.is_trusted_identity(&address(), &key, direction).is_err());
        }
        assert!(db.save_identity(&address(), &key).is_err());
    }
}
