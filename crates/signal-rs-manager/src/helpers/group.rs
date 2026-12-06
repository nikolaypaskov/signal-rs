//! Group helper -- Groups v2 operations.
//!
//! Responsible for:
//! - Creating groups (generating master key, deriving group ID via zkgroup, encrypting members)
//! - Updating group state (name, members, access control) via GroupChange.Actions protobuf
//! - Decrypting group state from the server
//! - Generating and distributing sender keys for group messaging
//! - Managing group invites and links

use prost::Message;
use tracing::debug;
use uuid::Uuid;

use signal_rs_protocol::stores::SenderKeyStore;
use signal_rs_protocol::{DeviceId, ProtocolAddress, SenderKeyRecord, ServiceId};
use signal_rs_service::groups::GroupMasterKey;
use signal_rs_store::Database;

use crate::error::{ManagerError, Result};
use crate::types::GroupMemberRole;

/// Helper for group operations.
#[derive(Default)]
pub struct GroupHelper;

impl GroupHelper {
    /// Create a new group helper.
    pub fn new() -> Self {
        Self
    }

    /// Check whether the caller has permission to perform a group modification.
    ///
    /// Rules:
    /// - Admin-only operations: add/remove members, change group settings (title, avatar, access)
    /// - Any member: update own profile key, leave group
    ///
    /// The access control stored in the group protobuf determines who can edit
    /// attributes vs. who can add members. If the group has `Administrator`
    /// access control for members or attributes, only admins may perform those
    /// operations.
    pub fn check_permission(
        &self,
        db: &Database,
        group_id: &[u8],
        caller_uuid: &Uuid,
        is_member_change: bool,
        is_attribute_change: bool,
    ) -> Result<()> {
        // Look up stored group data for access control settings
        let stored_group = db.get_group_by_group_id(group_id)?.ok_or_else(|| {
            ManagerError::InvalidGroup("group not found in local store".to_string())
        })?;

        // Determine caller's role from the group protobuf data
        let caller_role = self.get_member_role_from_proto(db, &stored_group, caller_uuid)?;

        // Decode access control from stored group data (if available)
        let (attr_access, member_access) = if let Some(ref data) = stored_group.group_data {
            if let Ok(group_proto) = signal_rs_protos::Group::decode(data.as_slice()) {
                let ac = group_proto.access_control.unwrap_or_default();
                (ac.attributes.unwrap_or(0), ac.members.unwrap_or(0))
            } else {
                default_access_control()
            }
        } else {
            default_access_control()
        };

        let admin_level = signal_rs_protos::access_control::AccessRequired::Administrator as i32;

        // Check attribute modification permission
        if is_attribute_change
            && attr_access == admin_level
            && caller_role != GroupMemberRole::Administrator
        {
            return Err(ManagerError::PermissionDenied(
                "only administrators can change group attributes".to_string(),
            ));
        }

        // Check member modification permission
        if is_member_change
            && member_access == admin_level
            && caller_role != GroupMemberRole::Administrator
        {
            return Err(ManagerError::PermissionDenied(
                "only administrators can add or remove members".to_string(),
            ));
        }

        debug!(
            ?caller_role,
            is_member_change, is_attribute_change, "permission check passed"
        );
        Ok(())
    }

    /// Get the role of a member in a group by inspecting the cached group protobuf.
    ///
    /// Falls back to checking local membership (defaulting to Member role) if
    /// the group data is not available or the member is not found in the proto.
    fn get_member_role_from_proto(
        &self,
        db: &Database,
        stored_group: &signal_rs_store::models::group::GroupV2,
        member_uuid: &Uuid,
    ) -> Result<GroupMemberRole> {
        let master_key = GroupMasterKey::from_bytes(&stored_group.master_key)
            .map_err(|e| ManagerError::InvalidGroup(format!("bad master key: {e}")))?;
        let secret_params = master_key.derive_secret_params();

        // Try to determine role from cached group protobuf
        if let Some(ref data) = stored_group.group_data
            && let Ok(group_proto) = signal_rs_protos::Group::decode(data.as_slice())
        {
            for member_proto in &group_proto.members {
                if let Some(ref encrypted_user_id) = member_proto.user_id
                    && let Ok(decrypted_uuid) =
                        decrypt_uuid_with_params(&secret_params, encrypted_user_id)
                    && &decrypted_uuid == member_uuid
                {
                    let role = member_proto.role.unwrap_or(0);
                    let admin_role = signal_rs_protos::member::Role::Administrator as i32;
                    return Ok(if role == admin_role {
                        GroupMemberRole::Administrator
                    } else {
                        GroupMemberRole::Member
                    });
                }
            }
        }

        // Fall back to local membership list
        let store_members = db.list_group_members(&stored_group.group_id)?;
        for store_member in store_members {
            if let Ok(Some(r)) = db.get_recipient_by_id(store_member.recipient_id) {
                let uuid = r.aci.as_ref().and_then(|s| Uuid::parse_str(s).ok());
                if uuid.as_ref() == Some(member_uuid) {
                    // Without protobuf data, default to Member role
                    return Ok(GroupMemberRole::Member);
                }
            }
        }

        Err(ManagerError::PermissionDenied(
            "you are not a member of this group".to_string(),
        ))
    }

    /// Distribute our sender key to all group members who haven't received it yet.
    ///
    /// For each member who hasn't been sent our sender key distribution message,
    /// this creates a `SenderKeyDistributionMessage` and sends it as a 1:1
    /// message to that member. The distribution message is embedded in the
    /// Content protobuf's `sender_key_distribution_message` field.
    ///
    /// Returns the list of member UUIDs that need to receive the group message.
    pub fn get_members_needing_sender_key(
        &self,
        db: &Database,
        group_id: &[u8],
        distribution_id: &Uuid,
        self_uuid: &Uuid,
    ) -> Result<Vec<(Uuid, bool)>> {
        let store_members = db.list_group_members(group_id)?;
        let mut result = Vec::new();

        for store_member in store_members {
            let recipient = match db.get_recipient_by_id(store_member.recipient_id) {
                Ok(Some(r)) => r,
                _ => continue,
            };
            let uuid = match recipient.aci.as_ref().and_then(|s| Uuid::parse_str(s).ok()) {
                Some(u) => u,
                None => continue,
            };

            // Skip self
            if uuid == *self_uuid {
                continue;
            }

            let address_str = ServiceId::aci(uuid).to_string();
            let needs_key = !db
                .is_sender_key_shared(&address_str, DeviceId::PRIMARY.value(), distribution_id)
                .unwrap_or(false);

            result.push((uuid, needs_key));
        }

        Ok(result)
    }

    /// Create or retrieve our sender key for a group's distribution ID.
    ///
    /// If a sender key already exists in the store, returns it. Otherwise,
    /// generates a new 32-byte sender key, stores it, and returns it.
    pub fn ensure_sender_key(
        &self,
        db: &Database,
        self_uuid: &Uuid,
        distribution_id: &Uuid,
    ) -> Result<SenderKeyRecord> {
        let self_address = ProtocolAddress::new(ServiceId::aci(*self_uuid), DeviceId::PRIMARY);

        // Check if we already have a sender key
        if let Ok(Some(existing)) = db.load_sender_key(&self_address, *distribution_id) {
            return Ok(existing);
        }

        // Generate a new 32-byte sender key
        let key_data: [u8; 32] = rand::random();
        let record = SenderKeyRecord::from_bytes(key_data.to_vec());

        db.store_sender_key(&self_address, *distribution_id, &record)
            .map_err(|e| ManagerError::Other(format!("failed to store sender key: {e}")))?;

        debug!(%distribution_id, "generated new sender key for group");
        Ok(record)
    }

    /// Build a sender key distribution message for the given distribution ID.
    ///
    /// The distribution message contains the distribution ID and the sender key
    /// material, allowing the recipient to decrypt future group messages.
    pub fn build_sender_key_distribution_message(
        &self,
        db: &Database,
        self_uuid: &Uuid,
        distribution_id: &Uuid,
    ) -> Result<Vec<u8>> {
        let sender_key = self.ensure_sender_key(db, self_uuid, distribution_id)?;

        // Build the distribution message:
        // [16 bytes: distribution ID (UUID)]
        // [remaining: sender key data]
        let mut message = Vec::with_capacity(16 + sender_key.serialize().len());
        message.extend_from_slice(distribution_id.as_bytes());
        message.extend_from_slice(sender_key.serialize());

        Ok(message)
    }

    /// Mark that a sender key has been shared with a recipient.
    pub fn mark_sender_key_shared(
        &self,
        db: &Database,
        member_uuid: &Uuid,
        distribution_id: &Uuid,
    ) -> Result<()> {
        let address_str = ServiceId::aci(*member_uuid).to_string();
        db.mark_sender_key_shared(&address_str, DeviceId::PRIMARY.value(), distribution_id)?;
        Ok(())
    }

    /// Reset sender key shared state for a group.
    ///
    /// Call this when the group membership changes (member added or removed)
    /// so that sender keys are redistributed to all members.
    pub fn reset_sender_key_shared(&self, db: &Database, distribution_id: &Uuid) -> Result<()> {
        db.clear_sender_key_shared(distribution_id)?;
        debug!(%distribution_id, "reset sender key shared state for group");
        Ok(())
    }

    /// Encrypt a plaintext message using the group's sender key.
    ///
    /// Returns a sender key ciphertext in the format:
    /// - [16 bytes: distribution ID (UUID)]
    /// - [12 bytes: AES-GCM nonce]
    /// - [remaining: AES-256-GCM ciphertext + 16-byte auth tag]
    pub fn encrypt_for_group(
        &self,
        db: &Database,
        self_uuid: &Uuid,
        distribution_id: &Uuid,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let sender_key = self.ensure_sender_key(db, self_uuid, distribution_id)?;
        let key_data = sender_key.serialize();
        if key_data.len() < 32 {
            return Err(ManagerError::CryptoError(
                "sender key too short for AES-256".into(),
            ));
        }

        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use rand::RngCore;

        let key = aes_gcm::Key::<Aes256Gcm>::from_slice(&key_data[..32]);
        let cipher = Aes256Gcm::new(key);

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher.encrypt(nonce, plaintext).map_err(|e| {
            ManagerError::CryptoError(format!("sender key AES-GCM encrypt failed: {e}"))
        })?;

        // Build the sender key message
        let mut message = Vec::with_capacity(16 + 12 + ciphertext.len());
        message.extend_from_slice(distribution_id.as_bytes());
        message.extend_from_slice(&nonce_bytes);
        message.extend_from_slice(&ciphertext);

        debug!(
            plaintext_len = plaintext.len(),
            ciphertext_len = message.len(),
            "encrypted message with sender key"
        );

        Ok(message)
    }
}

/// Decrypt a UUID from zkgroup-encrypted bytes using `GroupSecretParams`.
///
/// The encrypted bytes are a zkgroup-serialized `UuidCiphertext`.
/// Returns the decrypted UUID on success.
fn decrypt_uuid_with_params(
    params: &zkgroup::groups::GroupSecretParams,
    encrypted: &[u8],
) -> std::result::Result<Uuid, String> {
    let ciphertext: zkgroup::groups::UuidCiphertext =
        zkgroup::deserialize(encrypted).map_err(|e| format!("bad ciphertext: {e}"))?;
    let service_id = params
        .decrypt_service_id(ciphertext)
        .map_err(|e| format!("decrypt failed: {e}"))?;
    Ok(service_id.raw_uuid())
}

/// Default access control levels when no group data is available.
fn default_access_control() -> (i32, i32) {
    (
        signal_rs_protos::access_control::AccessRequired::Member as i32,
        signal_rs_protos::access_control::AccessRequired::Administrator as i32,
    )
}
