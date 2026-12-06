//! Sync helper -- multi-device synchronization.
//!
//! Responsible for:
//! - Requesting sync data from the primary device
//! - Handling incoming sync messages (contacts, groups, blocked list, etc.)
//! - Sending sync receipts to other devices

use prost::Message as ProstMessage;
use tracing::{debug, info, warn};

use signal_rs_store::Database;

use crate::error::Result;

/// Helper for multi-device sync operations.
#[derive(Default)]
pub struct SyncHelper;

impl SyncHelper {
    /// Create a new sync helper.
    pub fn new() -> Self {
        Self
    }

    /// Process incoming contacts sync data.
    ///
    /// Parses a stream of length-delimited `ContactDetails` protobuf records
    /// from the given raw bytes and upserts each contact into the recipient
    /// store. The blob is typically downloaded from the CDN after receiving a
    /// `SyncMessage.Contacts` attachment pointer.
    pub fn process_contacts_sync(&self, db: &Database, data: &[u8]) -> Result<()> {
        debug!(data_len = data.len(), "processing contacts sync blob");

        let mut cursor = std::io::Cursor::new(data);
        let mut count: usize = 0;

        while (cursor.position() as usize) < data.len() {
            // Each record is length-delimited (varint length prefix + protobuf bytes).
            let contact = match prost::decode_length_delimiter(&mut cursor) {
                Ok(len) => {
                    let pos = cursor.position() as usize;
                    if pos + len > data.len() {
                        warn!("contacts sync: truncated record at offset {pos}");
                        break;
                    }
                    let record_bytes = &data[pos..pos + len];
                    cursor.set_position((pos + len) as u64);
                    match signal_rs_protos::ContactDetails::decode(record_bytes) {
                        Ok(c) => c,
                        Err(e) => {
                            warn!(error = %e, "contacts sync: failed to decode ContactDetails");
                            continue;
                        }
                    }
                }
                Err(_) => break, // no more records
            };

            // Extract ACI -- skip contacts without one
            let aci = match contact.aci.as_deref() {
                Some(a) if !a.is_empty() => a,
                _ => {
                    debug!(number = ?contact.number, "skipping contact without ACI");
                    continue;
                }
            };

            let number = contact.number.as_deref();
            let given_name = contact.name.as_deref();
            let profile_key = contact.profile_key.as_deref();
            let archived = contact.archived.unwrap_or(false);

            if let Err(e) = db.upsert_recipient_from_sync(
                aci,
                None, // storage_id
                None, // storage_record
                number,
                None, // pni
                None, // username
                profile_key,
                given_name,
                None,  // family_name (ContactDetails only has a single `name`)
                false, // blocked (reserved in ContactDetails proto)
                archived,
                false, // profile_sharing
                false, // hide_story
                false, // hidden
                0,     // mute_until
                None,  // unregistered_timestamp
                None,  // nick_name_given_name
                None,  // nick_name_family_name
                None,  // note
            ) {
                warn!(aci, error = %e, "failed to upsert contact from sync");
            } else {
                count += 1;
            }
        }

        info!(count, "contacts sync processed");
        Ok(())
    }
}
