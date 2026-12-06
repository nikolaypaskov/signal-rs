//! Database migration system.
//!
//! Migrations are applied incrementally. Each migration is a (version, sql) tuple.
//! Since this is a new project, the initial migration (version 1) creates all
//! tables at once, matching signal-cli's AccountDatabase schema version 28.

/// The current schema version.
pub const CURRENT_VERSION: u32 = 7;

/// All migrations, ordered by version number.
///
/// Each entry is `(version, sql_statements)`. The SQL in version 1 creates the
/// full schema corresponding to signal-cli's AccountDatabase at version 28.
pub const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        r#"
-- =========================================================================
-- signal-rs-store schema v1
-- Based on signal-cli AccountDatabase schema version 28
-- =========================================================================

-- Recipient table: stores contacts, their profile data, and settings
CREATE TABLE recipient (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    storage_id BLOB UNIQUE,
    storage_record BLOB,
    number TEXT UNIQUE,
    username TEXT UNIQUE,
    aci TEXT UNIQUE,
    pni TEXT UNIQUE,
    unregistered_timestamp INTEGER,
    profile_key BLOB,
    profile_key_credential BLOB,

    given_name TEXT,
    family_name TEXT,
    nick_name TEXT,
    color TEXT,

    expiration_time INTEGER NOT NULL DEFAULT 0,
    mute_until INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    profile_sharing INTEGER NOT NULL DEFAULT 0,
    hide_story INTEGER NOT NULL DEFAULT 0,
    hidden INTEGER NOT NULL DEFAULT 0,
    needs_pni_signature INTEGER NOT NULL DEFAULT 0,
    discoverable INTEGER,

    nick_name_given_name TEXT,
    nick_name_family_name TEXT,
    note TEXT,
    profile_phone_number_sharing TEXT,
    expiration_time_version INTEGER NOT NULL DEFAULT 1,

    profile_last_update_timestamp INTEGER NOT NULL DEFAULT 0,
    profile_given_name TEXT,
    profile_family_name TEXT,
    profile_about TEXT,
    profile_about_emoji TEXT,
    profile_avatar_url_path TEXT,
    profile_mobile_coin_address BLOB,
    profile_unidentified_access_mode TEXT,
    profile_capabilities TEXT
) STRICT;

-- Session table: stores Signal protocol sessions
CREATE TABLE session (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id_type INTEGER NOT NULL,
    address TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    record BLOB NOT NULL,
    UNIQUE(account_id_type, address, device_id)
) STRICT;

-- Pre-key table: stores one-time pre-keys
CREATE TABLE pre_key (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id_type INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL,
    stale_timestamp INTEGER,
    UNIQUE(account_id_type, key_id)
) STRICT;

-- Signed pre-key table
CREATE TABLE signed_pre_key (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id_type INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL,
    signature BLOB NOT NULL,
    timestamp INTEGER DEFAULT 0,
    stale_timestamp INTEGER,
    UNIQUE(account_id_type, key_id)
) STRICT;

-- Kyber (post-quantum) pre-key table
CREATE TABLE kyber_pre_key (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id_type INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    serialized BLOB NOT NULL,
    is_last_resort INTEGER NOT NULL,
    stale_timestamp INTEGER,
    timestamp INTEGER DEFAULT 0,
    UNIQUE(account_id_type, key_id)
) STRICT;

-- Identity key table: stores remote identity keys and trust decisions
CREATE TABLE identity (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT UNIQUE NOT NULL,
    identity_key BLOB NOT NULL,
    added_timestamp INTEGER NOT NULL,
    trust_level INTEGER NOT NULL
) STRICT;

-- Sender key table: stores sender keys for group messaging
CREATE TABLE sender_key (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    distribution_id BLOB NOT NULL,
    record BLOB NOT NULL,
    created_timestamp INTEGER NOT NULL,
    UNIQUE(address, device_id, distribution_id)
) STRICT;

-- Sender key shared table: tracks which sender keys have been distributed
CREATE TABLE sender_key_shared (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    distribution_id BLOB NOT NULL,
    timestamp INTEGER NOT NULL,
    UNIQUE(address, device_id, distribution_id)
) STRICT;

-- Group V2 table
CREATE TABLE group_v2 (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB UNIQUE NOT NULL,
    master_key BLOB NOT NULL,
    group_data BLOB,
    distribution_id BLOB UNIQUE NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    permission_denied INTEGER NOT NULL DEFAULT 0,
    storage_id BLOB,
    storage_record BLOB,
    profile_sharing INTEGER NOT NULL DEFAULT 1,
    endorsement_expiration_time INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Group V2 member table
CREATE TABLE group_v2_member (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES group_v2 (_id) ON DELETE CASCADE,
    recipient_id INTEGER NOT NULL REFERENCES recipient (_id) ON DELETE CASCADE,
    endorsement BLOB NOT NULL,
    UNIQUE(group_id, recipient_id)
) STRICT;

-- Sticker table
CREATE TABLE sticker (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    pack_id BLOB UNIQUE NOT NULL,
    pack_key BLOB NOT NULL,
    installed INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Key-value store for miscellaneous settings
CREATE TABLE key_value (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE NOT NULL,
    value ANY
) STRICT;

-- CDSI (Contact Discovery Service Integration) cache
CREATE TABLE cdsi (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    number TEXT NOT NULL UNIQUE,
    last_seen_at INTEGER NOT NULL
) STRICT;

-- Storage ID table for storage service sync
CREATE TABLE storage_id (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    type INTEGER NOT NULL,
    storage_id BLOB UNIQUE NOT NULL
) STRICT;

-- Message table (for TUI display)
CREATE TABLE message (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL,
    sender_id INTEGER REFERENCES recipient (_id) ON DELETE SET NULL,
    timestamp INTEGER NOT NULL,
    server_timestamp INTEGER,
    body TEXT,
    message_type INTEGER NOT NULL DEFAULT 0,
    quote_id INTEGER,
    expires_in INTEGER,
    expire_start INTEGER,
    read INTEGER NOT NULL DEFAULT 0,
    attachments_json TEXT
) STRICT;

CREATE INDEX idx_message_thread_timestamp ON message (thread_id, timestamp);

-- Thread / conversation table (for TUI display)
CREATE TABLE thread (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_id INTEGER REFERENCES recipient (_id) ON DELETE SET NULL,
    group_id INTEGER REFERENCES group_v2 (_id) ON DELETE SET NULL,
    last_message_timestamp INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    draft TEXT
) STRICT;

CREATE INDEX idx_thread_last_message ON thread (last_message_timestamp DESC);
"#,
    ),
    (
        2,
        r#"
-- =========================================================================
-- signal-rs-store schema v2
-- Add expires_at column for disappearing messages
-- =========================================================================

ALTER TABLE message ADD COLUMN expires_at INTEGER;

CREATE INDEX idx_message_expires_at ON message (expires_at) WHERE expires_at IS NOT NULL;
"#,
    ),
    (
        3,
        r#"
-- =========================================================================
-- signal-rs-store schema v3
-- Reactions, mentions, call log, edit history, FTS5
-- =========================================================================

-- Reaction table: stores emoji reactions to messages
CREATE TABLE reaction (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES message (_id) ON DELETE CASCADE,
    sender_aci TEXT NOT NULL,
    emoji TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    UNIQUE(message_id, sender_aci)
) STRICT;

CREATE INDEX idx_reaction_message_id ON reaction (message_id);

-- Mentions column: JSON array of {start, length, uuid}
ALTER TABLE message ADD COLUMN mentions TEXT;

-- Edit history: preserve original body before edits
ALTER TABLE message ADD COLUMN original_body TEXT;

-- Call log table
CREATE TABLE call_log (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL,
    peer_aci TEXT NOT NULL,
    type TEXT NOT NULL,
    direction TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    duration_seconds INTEGER,
    status TEXT NOT NULL
) STRICT;

CREATE INDEX idx_call_log_peer_aci ON call_log (peer_aci);
CREATE INDEX idx_call_log_timestamp ON call_log (timestamp_ms DESC);

-- FTS5 full-text search index on message body
CREATE VIRTUAL TABLE message_fts USING fts5(body, content=message, content_rowid=_id);

-- Populate FTS index with existing messages
INSERT INTO message_fts(rowid, body) SELECT _id, body FROM message WHERE body IS NOT NULL;

-- Triggers to keep FTS index in sync
CREATE TRIGGER message_fts_insert AFTER INSERT ON message BEGIN
    INSERT INTO message_fts(rowid, body) VALUES (new._id, new.body);
END;

CREATE TRIGGER message_fts_delete AFTER DELETE ON message BEGIN
    INSERT INTO message_fts(message_fts, rowid, body) VALUES('delete', old._id, old.body);
END;

CREATE TRIGGER message_fts_update AFTER UPDATE OF body ON message BEGIN
    INSERT INTO message_fts(message_fts, rowid, body) VALUES('delete', old._id, old.body);
    INSERT INTO message_fts(rowid, body) VALUES (new._id, new.body);
END;
"#,
    ),
    (
        4,
        // Registration ids were written as text, which the protocol store
        // cannot read as a number. Convert the numeric ones; anything else is
        // left as it is, to be reported rather than read as 0.
        r#"
UPDATE key_value
SET value = CAST(value AS INTEGER)
WHERE key IN ('registration_id', 'pni_registration_id')
  AND typeof(value) = 'text'
  AND value != ''
  AND value NOT GLOB '*[^0-9]*';
"#,
    ),
    (
        5,
        r#"
-- =========================================================================
-- signal-rs-store schema v5
-- Outgoing messages name us as their sender; contacts with history cannot
-- be deleted; one thread per contact or group; deduplicated messages;
-- an attachment table.
-- Runs with foreign keys off (see Database::apply_migrations), so every
-- deletion below also cleans up what referred to the deleted rows.
-- =========================================================================

-- Our own recipient, so that our messages can name us as their sender.
INSERT INTO recipient (aci)
SELECT value FROM key_value
WHERE key = 'aci_uuid' AND typeof(value) = 'text'
  AND NOT EXISTS (SELECT 1 FROM recipient WHERE aci = key_value.value);

-- One thread per contact and per group: merge duplicates into the oldest.
CREATE TEMP TABLE thread_merge AS
SELECT t._id AS id,
       CASE
           WHEN t.recipient_id IS NOT NULL
               THEN (SELECT min(c._id) FROM thread c WHERE c.recipient_id = t.recipient_id)
           WHEN t.group_id IS NOT NULL
               THEN (SELECT min(c._id) FROM thread c WHERE c.group_id = t.group_id)
           ELSE t._id
       END AS keep
FROM thread t;

UPDATE thread SET
    unread_count = (SELECT sum(o.unread_count) FROM thread o
                    JOIN thread_merge m ON m.id = o._id WHERE m.keep = thread._id),
    last_message_timestamp = (SELECT max(o.last_message_timestamp) FROM thread o
                              JOIN thread_merge m ON m.id = o._id WHERE m.keep = thread._id)
WHERE _id IN (SELECT keep FROM thread_merge WHERE keep != id);

UPDATE message SET thread_id = (SELECT keep FROM thread_merge WHERE id = message.thread_id)
WHERE thread_id IN (SELECT id FROM thread_merge WHERE keep != id);

DELETE FROM thread WHERE _id IN (SELECT id FROM thread_merge WHERE keep != id);
DROP TABLE thread_merge;

-- Messages whose thread is gone cannot be reached, and the new foreign key
-- would reject them.
DELETE FROM message WHERE thread_id NOT IN (SELECT _id FROM thread);

-- Thread: one per contact and per group (UNIQUE also indexes both), and a
-- contact with a thread cannot be deleted.
CREATE TABLE thread_new (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_id INTEGER UNIQUE REFERENCES recipient (_id) ON DELETE RESTRICT,
    group_id INTEGER UNIQUE REFERENCES group_v2 (_id) ON DELETE SET NULL,
    last_message_timestamp INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    draft TEXT
) STRICT;

-- A reference to a row that no longer exists becomes NULL (this and the
-- message copy below), rather than failing the foreign key check.
INSERT INTO thread_new (_id, recipient_id, group_id, last_message_timestamp, unread_count,
                        pinned, archived, draft)
SELECT _id,
       CASE WHEN recipient_id IN (SELECT _id FROM recipient) THEN recipient_id END,
       CASE WHEN group_id IN (SELECT _id FROM group_v2) THEN group_id END,
       last_message_timestamp, unread_count, pinned, archived, draft
FROM thread;

DROP TABLE thread;
ALTER TABLE thread_new RENAME TO thread;
CREATE INDEX idx_thread_last_message ON thread (last_message_timestamp DESC);

-- Message: an explicit outgoing flag, our own recipient as the sender of our
-- messages, a foreign key on the thread, and a contact with messages cannot
-- be deleted.
CREATE TABLE message_new (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL REFERENCES thread (_id) ON DELETE CASCADE,
    sender_id INTEGER REFERENCES recipient (_id) ON DELETE RESTRICT,
    outgoing INTEGER NOT NULL DEFAULT 0,
    timestamp INTEGER NOT NULL,
    server_timestamp INTEGER,
    body TEXT,
    message_type INTEGER NOT NULL DEFAULT 0,
    quote_id INTEGER,
    expires_in INTEGER,
    expire_start INTEGER,
    read INTEGER NOT NULL DEFAULT 0,
    attachments_json TEXT,
    expires_at INTEGER,
    mentions TEXT,
    original_body TEXT
) STRICT;

INSERT INTO message_new (_id, thread_id, sender_id, outgoing, timestamp, server_timestamp, body,
                         message_type, quote_id, expires_in, expire_start, read,
                         attachments_json, expires_at, mentions, original_body)
SELECT _id, thread_id,
       CASE
           WHEN sender_id IS NULL THEN (SELECT r._id FROM recipient r
                                        JOIN key_value k ON k.key = 'aci_uuid' AND r.aci = k.value)
           WHEN sender_id IN (SELECT _id FROM recipient) THEN sender_id
       END,
       sender_id IS NULL OR sender_id = (SELECT r._id FROM recipient r
                                          JOIN key_value k ON k.key = 'aci_uuid' AND r.aci = k.value),
       timestamp, server_timestamp, body, message_type, quote_id, expires_in, expire_start,
       read, attachments_json, expires_at, mentions, original_body
FROM message;

-- The same message (thread, sender, timestamp) stored more than once: keep the
-- first copy, with the reactions of all copies (a sender's reaction already on
-- the first copy wins). This runs after our own messages got our recipient as
-- their sender, so a copy stored without a sender and one stored with ours
-- count as the same message.
CREATE TEMP TABLE message_merge AS
SELECT m._id AS id,
       (SELECT min(d._id) FROM message_new d
        WHERE d.thread_id = m.thread_id AND d.timestamp = m.timestamp
          AND d.sender_id IS m.sender_id) AS keep
FROM message_new m;

UPDATE OR IGNORE reaction
SET message_id = (SELECT keep FROM message_merge WHERE id = reaction.message_id)
WHERE message_id IN (SELECT id FROM message_merge WHERE keep != id);

DELETE FROM message_new WHERE _id IN (SELECT id FROM message_merge WHERE keep != id);
DROP TABLE message_merge;

DELETE FROM reaction WHERE message_id NOT IN (SELECT _id FROM message_new);

DROP TABLE message;
ALTER TABLE message_new RENAME TO message;

CREATE INDEX idx_message_thread_timestamp ON message (thread_id, timestamp);
CREATE INDEX idx_message_expires_at ON message (expires_at) WHERE expires_at IS NOT NULL;
-- Each incoming message is looked up by (timestamp, sender) to find duplicates
-- and the targets of reactions, edits and deletes.
CREATE INDEX idx_message_timestamp_sender ON message (timestamp, sender_id);
CREATE UNIQUE INDEX idx_message_unique ON message (thread_id, sender_id, timestamp);

-- Dropping the old table dropped its full-text triggers. Rebuild the index,
-- which still lists the messages deleted above, and recreate the triggers.
INSERT INTO message_fts(message_fts) VALUES ('rebuild');

CREATE TRIGGER message_fts_insert AFTER INSERT ON message BEGIN
    INSERT INTO message_fts(rowid, body) VALUES (new._id, new.body);
END;

CREATE TRIGGER message_fts_delete AFTER DELETE ON message BEGIN
    INSERT INTO message_fts(message_fts, rowid, body) VALUES('delete', old._id, old.body);
END;

CREATE TRIGGER message_fts_update AFTER UPDATE OF body ON message BEGIN
    INSERT INTO message_fts(message_fts, rowid, body) VALUES('delete', old._id, old.body);
    INSERT INTO message_fts(rowid, body) VALUES (new._id, new.body);
END;

-- Attachments: what downloading and re-sending one needs (task 6.2 fills it;
-- attachments_json keeps the file names until then).
CREATE TABLE attachment (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES message (_id) ON DELETE CASCADE,
    cdn_number INTEGER,
    cdn_key TEXT,
    key BLOB,
    digest BLOB,
    size INTEGER,
    content_type TEXT,
    file_name TEXT,
    local_path TEXT
) STRICT;

CREATE INDEX idx_attachment_message ON attachment (message_id);
"#,
    ),
    (
        6,
        r#"
-- =========================================================================
-- signal-rs-store schema v6
-- Deleted text leaves the full-text index at once.
-- =========================================================================

-- Without this, FTS5 records a deletion as a marker and keeps the deleted
-- words in the index until its segments are merged.
INSERT INTO message_fts(message_fts, rank) VALUES ('secure-delete', 1);

-- Drop the words of messages deleted before now.
INSERT INTO message_fts(message_fts) VALUES ('rebuild');
"#,
    ),
    (
        7,
        r#"
-- =========================================================================
-- signal-rs-store schema v7
-- The base keys a last-resort Kyber pre-key was used with.
-- =========================================================================

-- A last-resort Kyber pre-key is used for many sessions, but never twice
-- with the same signed pre-key and base key: that would be a replayed
-- pre-key message. libsignal's KyberPreKeyStore asks the store to refuse it.
CREATE TABLE kyber_pre_key_base_key (
    _id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id_type INTEGER NOT NULL,
    kyber_key_id INTEGER NOT NULL,
    signed_pre_key_id INTEGER NOT NULL,
    base_key BLOB NOT NULL,
    UNIQUE(account_id_type, kyber_key_id, signed_pre_key_id, base_key)
) STRICT;
"#,
    ),
];

#[cfg(test)]
mod upgrade_tests;
