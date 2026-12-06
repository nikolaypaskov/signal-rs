//! Upgrading populated databases from each earlier schema version.

use super::CURRENT_VERSION;
use crate::database::Database;
use crate::error::StoreError;
use crate::models::message::{Message, MessageType};

const OWN: &str = "00000000-0000-4000-8000-00000000000a";
const ALICE: &str = "00000000-0000-4000-8000-00000000000b";
const BOB: &str = "00000000-0000-4000-8000-00000000000c";

/// A database at `version` holding what earlier builds left behind: our own
/// messages without a sender, two threads for one contact and for one group,
/// a message stored twice and a message whose thread is gone.
fn populated(version: u32) -> Database {
    let db = Database::in_memory_at_version(version).unwrap();
    db.conn()
        .execute_batch(&format!(
            "INSERT INTO key_value (key, value) VALUES ('aci_uuid', '{OWN}');
             INSERT INTO recipient (_id, aci) VALUES (1, '{ALICE}'), (2, '{BOB}');
             INSERT INTO group_v2 (_id, group_id, master_key, distribution_id)
                 VALUES (1, x'01', x'02', x'03');
             INSERT INTO thread (_id, recipient_id, group_id, unread_count,
                                 last_message_timestamp) VALUES
                 (1, 1, NULL, 2, 2000), (2, 1, NULL, 1, 3000), (3, 2, NULL, 0, 5000),
                 (4, NULL, 1, 0, 100), (5, NULL, 1, 0, 200);
             INSERT INTO message (_id, thread_id, sender_id, timestamp, body) VALUES
                 (1, 1, 1, 1000, 'hello from alice'),
                 (2, 1, NULL, 2000, 'our reply'),
                 (3, 2, 1, 3000, 'in the second thread'),
                 (4, 1, 1, 1000, 'hello from alice'),
                 (5, 3, 2, 1000, 'bob at the same time'),
                 (6, 99, 2, 6000, 'thread gone'),
                 (7, 3, 2, 5000, 'bob at five'),
                 (8, 3, NULL, 5000, 'us at five'),
                 (9, 5, 2, 200, 'in the second group thread');"
        ))
        .unwrap();
    if version >= 3 {
        // Our own recipient can already exist (a reaction to one of our
        // messages created it), and a message of ours stored with it as
        // the sender is the same message as one stored without a sender.
        db.conn()
            .execute_batch(&format!(
                "INSERT INTO recipient (_id, aci) VALUES (3, '{OWN}');
                 INSERT INTO message (_id, thread_id, sender_id, timestamp, body) VALUES
                     (10, 3, 3, 7000, 'ours, twice'), (11, 3, NULL, 7000, 'ours, twice');
                 INSERT INTO reaction (message_id, sender_aci, emoji, timestamp_ms) VALUES
                     (1, '{BOB}', 'a', 1), (4, '{OWN}', 'b', 2), (4, '{BOB}', 'c', 3),
                     (11, '{ALICE}', 'd', 4);"
            ))
            .unwrap();
    }
    db
}

fn ids(messages: &[Message]) -> Vec<i64> {
    messages.iter().map(|m| m.id).collect()
}

fn count(db: &Database, sql: &str) -> i64 {
    db.conn().query_row(sql, [], |row| row.get(0)).unwrap()
}

fn search_ids(db: &Database, query: &str) -> Vec<i64> {
    ids(&db.search_messages(query, None, 100, 0).unwrap())
}

fn upgrade_and_check(version: u32) {
    let db = populated(version);
    db.migrate().unwrap();

    assert_eq!(db.get_schema_version().unwrap(), CURRENT_VERSION);
    assert_eq!(count(&db, "PRAGMA foreign_keys"), 1);
    assert_eq!(
        count(&db, "SELECT count(*) FROM pragma_foreign_key_check"),
        0
    );

    // Our own messages name us as the sender and are marked outgoing.
    let own = db.self_recipient().unwrap().expect("own recipient");
    let reply = db
        .get_message_by_timestamp_and_sender(2000, own.id)
        .unwrap();
    let reply = reply.expect("our message is found by its author");
    assert_eq!(reply.id, 2);
    assert!(reply.outgoing);
    assert!(!db.get_message_by_id(1).unwrap().unwrap().outgoing);

    // One thread per contact, with the messages, unread count and last
    // message time of both.
    assert_eq!(
        count(&db, "SELECT count(*) FROM thread WHERE recipient_id = 1"),
        1
    );
    let thread = db.get_or_create_thread_for_recipient(1).unwrap();
    assert_eq!(thread.id, 1);
    assert_eq!(thread.unread_count, 3);
    assert_eq!(thread.last_message_timestamp, Some(3000));
    // The message stored twice is kept once.
    assert_eq!(
        ids(&db.get_messages_by_thread(1, 10, None).unwrap()),
        [1, 2, 3]
    );

    // One thread per group.
    assert_eq!(
        count(&db, "SELECT count(*) FROM thread WHERE group_id = 1"),
        1
    );
    assert_eq!(ids(&db.get_messages_by_thread(4, 10, None).unwrap()), [9]);

    // The message whose thread was gone is dropped.
    assert!(db.get_message_by_id(6).unwrap().is_none());

    let bob = db.get_messages_by_thread(3, 10, None).unwrap();
    let expected: &[i64] = if version >= 3 {
        &[5, 7, 8, 10]
    } else {
        &[5, 7, 8]
    };
    assert_eq!(ids(&bob), expected);
    assert!(!bob[1].outgoing && bob[2].outgoing);
    assert_eq!(bob[2].sender_id, Some(own.id));

    // The full-text index matches the messages that are left, and new
    // messages are indexed.
    assert_eq!(search_ids(&db, "hello"), [1]);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM message_fts WHERE message_fts MATCH 'hello'"
        ),
        1,
        "the index still lists a deleted copy"
    );
    assert!(search_ids(&db, "gone").is_empty());
    let new_id = db
        .insert_message(
            1,
            Some(1),
            9000,
            None,
            Some("brand new"),
            MessageType::Normal,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(search_ids(&db, "brand"), [new_id]);

    // The new rules hold.
    assert!(matches!(
        db.insert_message(
            1,
            Some(1),
            1000,
            None,
            Some("again"),
            MessageType::Normal,
            None,
            None,
            None
        ),
        Err(StoreError::DuplicateMessage {
            thread_id: 1,
            timestamp: 1000
        })
    ));
    assert!(
        db.conn()
            .execute("INSERT INTO thread (recipient_id) VALUES (1)", [])
            .is_err()
    );
    let r = db.delete_recipient(1);
    assert!(
        matches!(r, Err(StoreError::RecipientHasHistory(1))),
        "{r:?}"
    );
    assert_eq!(count(&db, "SELECT count(*) FROM attachment"), 0);
    db.delete_thread(3).unwrap();
    assert_eq!(
        count(&db, "SELECT count(*) FROM message WHERE thread_id = 3"),
        0
    );

    if version >= 3 {
        // Reactions to the copy that was dropped moved to the one kept; the
        // sender's reaction already there won.
        let reactions = db.get_reactions_for_message(1).unwrap();
        let mut found: Vec<_> = reactions
            .iter()
            .map(|r| (r.sender_aci.as_str(), r.emoji.as_str()))
            .collect();
        found.sort();
        assert_eq!(found, [(OWN, "b"), (BOB, "a")]);
        // Deleting thread 3 took message 10 and its reactions with it.
        assert_eq!(count(&db, "SELECT count(*) FROM reaction"), 2);
    }
}

#[test]
fn upgrade_from_populated_v1() {
    upgrade_and_check(1);
}

#[test]
fn upgrade_from_populated_v2() {
    upgrade_and_check(2);
}

#[test]
fn upgrade_from_populated_v3() {
    upgrade_and_check(3);
}

#[test]
fn upgrade_from_populated_v4() {
    upgrade_and_check(4);
}

#[test]
fn our_messages_stored_with_and_without_a_sender_are_merged() {
    let db = populated(3);
    db.migrate().unwrap();
    let bob = db.get_messages_by_thread(3, 10, None).unwrap();
    let ours = bob.iter().find(|m| m.timestamp == 7000).unwrap();
    assert_eq!(ours.id, 10);
    assert!(ours.outgoing);
    assert!(db.get_message_by_id(11).unwrap().is_none());
    let reactions = db.get_reactions_for_message(10).unwrap();
    assert_eq!(reactions.len(), 1);
    assert_eq!(reactions[0].sender_aci, ALICE);
}

#[test]
fn a_reference_to_a_deleted_row_is_cleared() {
    let db = populated(4);
    // Written with foreign keys off: a sender and a thread contact that no
    // longer exist.
    db.conn()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO message (_id, thread_id, sender_id, timestamp) VALUES (50, 1, 77, 1);
             INSERT INTO thread (_id, recipient_id) VALUES (60, 78);
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    db.migrate().unwrap();
    // The sender is unknown, not us.
    let message = db.get_message_by_id(50).unwrap().unwrap();
    assert_eq!((message.sender_id, message.outgoing), (None, false));
    assert_eq!(db.sender_display_name(&message), "Unknown");
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM thread WHERE _id = 60 AND recipient_id IS NULL"
        ),
        1
    );
}

#[test]
fn a_failed_upgrade_leaves_foreign_keys_on() {
    let db = populated(4);
    // A broken reference the migration does not repair: the check refuses
    // the migration, and nothing changes.
    db.conn()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO group_v2_member (group_id, recipient_id, endorsement) VALUES (1, 77, x'00');
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let err = db.migrate().unwrap_err();
    assert!(matches!(err, StoreError::Migration(_)), "{err}");
    assert_eq!(db.get_schema_version().unwrap(), 4);
    assert_eq!(count(&db, "PRAGMA foreign_keys"), 1);
    // Our three messages without a sender are as they were.
    assert_eq!(
        count(&db, "SELECT count(*) FROM message WHERE sender_id IS NULL"),
        3
    );
}

#[test]
fn upgrading_to_v6_drops_the_words_of_earlier_deletions() {
    let db = Database::in_memory_at_version(5).unwrap();
    let insert = |id: i64, body: &str| {
        db.conn()
            .execute(
                "INSERT INTO thread (_id) VALUES (?1) ON CONFLICT DO NOTHING",
                [1],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO message (_id, thread_id, timestamp, body) VALUES (?1, 1, ?1, ?2)",
                rusqlite::params![id, body],
            )
            .unwrap();
    };
    insert(1, "the zebrafish swims");
    insert(2, "other words");
    // Deleted under v5: the index keeps the word until its segments merge.
    db.conn()
        .execute("UPDATE message SET body = NULL WHERE _id = 1", [])
        .unwrap();
    let in_index = |db: &Database| {
        db.conn()
            .query_row(
                "SELECT count(*) FROM message_fts_data WHERE instr(block, 'zebrafish') > 0",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert!(in_index(&db) > 0, "the v5 index keeps deleted words");

    db.migrate().unwrap();
    assert_eq!(in_index(&db), 0);
    assert_eq!(search_ids(&db, "other"), [2]);
}
