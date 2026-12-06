//! The protocol stores of one of the account's two identities.

use rusqlite::Connection;
use signal_rs_protocol::stores::IdentityKeyStore;
use signal_rs_protocol::{
    Direction, IdentityKey, IdentityKeyPair, ProtocolAddress, ProtocolError, ServiceIdKind,
};

use crate::database::{Database, account_keys};

/// The protocol state of one of the account's identities, the ACI or the PNI.
///
/// Each identity has its own identity key pair, registration id, pre-keys,
/// signed pre-keys, Kyber pre-keys and sessions: a message sent to the phone
/// number is encrypted to the PNI. Remote identity keys and sender keys are
/// shared by both. [`Database`] implements the protocol store traits for the
/// ACI; [`Database::for_identity`] gives the stores of either identity.
#[derive(Clone, Copy)]
pub struct IdentityStores<'a> {
    db: &'a Database,
    kind: ServiceIdKind,
}

impl Database {
    /// The protocol stores of the ACI or the PNI.
    pub fn for_identity(&self, kind: ServiceIdKind) -> IdentityStores<'_> {
        IdentityStores { db: self, kind }
    }
}

impl<'a> IdentityStores<'a> {
    /// Which identity these stores belong to.
    pub fn kind(&self) -> ServiceIdKind {
        self.kind
    }

    /// The `account_id_type` column value for this identity.
    pub(crate) fn account_id_type(&self) -> i64 {
        account_id_type(self.kind)
    }

    pub(crate) fn conn(&self) -> &'a Connection {
        self.db.conn()
    }
}

/// The `account_id_type` column value of `kind` (signal-cli's convention).
pub(crate) fn account_id_type(kind: ServiceIdKind) -> i64 {
    match kind {
        ServiceIdKind::Aci => 0,
        ServiceIdKind::Pni => 1,
    }
}

impl IdentityKeyStore for IdentityStores<'_> {
    fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, ProtocolError> {
        match self.kind {
            ServiceIdKind::Aci => self.db.get_identity_key_pair(),
            ServiceIdKind::Pni => {
                let bytes = self
                    .db
                    .get_kv_blob(account_keys::PNI_IDENTITY_KEY_PAIR)
                    .map_err(|e| {
                        ProtocolError::StorageError(format!(
                            "failed to load PNI identity key pair: {e}"
                        ))
                    })?
                    .ok_or_else(|| {
                        ProtocolError::StorageError("no PNI identity key pair stored".into())
                    })?;
                IdentityKeyPair::from_bytes(&bytes)
            }
        }
    }

    fn get_local_registration_id(&self) -> Result<u32, ProtocolError> {
        self.db
            .get_registration_id(self.kind)
            .map_err(|e| {
                ProtocolError::StorageError(format!("failed to load registration id: {e}"))
            })?
            .ok_or_else(|| {
                ProtocolError::StorageError(format!("no {:?} registration id stored", self.kind))
            })
    }

    // Remote identities are shared by both of our identities.

    fn save_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<bool, ProtocolError> {
        self.db.save_identity(address, identity)
    }

    fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool, ProtocolError> {
        self.db.is_trusted_identity(address, identity, direction)
    }

    fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, ProtocolError> {
        self.db.get_identity(address)
    }
}
