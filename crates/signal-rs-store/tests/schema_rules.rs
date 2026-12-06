//! Messages name their sender, paging does not skip messages, and history
//! keeps its contacts.

use signal_rs_store::database::account_keys;
use signal_rs_store::models::message::MessageType;
use signal_rs_store::{Database, MessageCursor, StoreError};

const OWN: &str = "00000000-0000-4000-8000-00000000000a";
const ALICE: &str = "00000000-0000-4000-8000-00000000000b";

fn account() -> Database {
    let db = Database::open_in_memory().unwrap();
    db.set_kv_string(account_keys::ACI_UUID, OWN).unwrap();
    db
}

fn insert(db: &Database, thread: i64, sender: Option<i64>, timestamp: i64, body: &str) -> i64 {
    db.insert_message(
        thread,
        sender,
        timestamp,
        None,
        Some(body),
        MessageType::Normal,
        None,
        None,
        None,
    )
    .unwrap()
}

#[test]
fn our_messages_are_found_by_their_author() {
    let db = account();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    let id = insert(&db, thread.id, None, 1000, "ours");
    insert(&db, thread.id, Some(alice.id), 1000, "theirs");

    // A reaction, edit or delete names us by our ACI.
    let us = db.get_or_create_recipient(OWN).unwrap();
    let ours = db.get_message_by_timestamp_and_sender(1000, us.id).unwrap();
    let ours = ours.expect("our message");
    assert_eq!(ours.id, id);
    assert!(ours.outgoing);
    assert_eq!(db.sender_display_name(&ours), "You");

    let theirs = db
        .get_message_by_timestamp_and_sender(1000, alice.id)
        .unwrap();
    assert!(!theirs.unwrap().outgoing);
}

#[test]
fn paging_does_not_skip_messages_that_share_a_timestamp() {
    let db = account();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    // A group-like burst: five senders at the same millisecond, then two more.
    let mut expected = Vec::new();
    for n in 0..5 {
        let sender = db
            .get_or_create_recipient(&format!("00000000-0000-4000-8000-0000000001{n:02}"))
            .unwrap();
        expected.push(insert(&db, thread.id, Some(sender.id), 1000, "burst"));
    }
    expected.push(insert(&db, thread.id, None, 2000, "ours"));
    expected.push(insert(&db, thread.id, Some(alice.id), 3000, "later"));

    // Page back two at a time from the newest.
    let mut seen = Vec::new();
    let mut page = db.get_messages_by_thread(thread.id, 2, None).unwrap();
    while !page.is_empty() {
        let cursor = MessageCursor::before(&page[0]);
        seen.splice(0..0, page.iter().map(|m| m.id));
        page = db
            .get_messages_by_thread(thread.id, 2, Some(cursor))
            .unwrap();
    }
    assert_eq!(seen, expected);

    // A plain timestamp bound still means "everything before it".
    let before = db
        .get_messages_by_thread(thread.id, 10, Some(MessageCursor::before_timestamp(2000)))
        .unwrap();
    assert_eq!(before.len(), 5);
}

#[test]
fn a_contact_with_history_is_kept() {
    let db = account();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    insert(&db, thread.id, Some(alice.id), 1000, "hello");
    assert!(matches!(
        db.delete_recipient(alice.id),
        Err(StoreError::RecipientHasHistory(id)) if id == alice.id
    ));
    let msg = db
        .get_message_by_timestamp_and_sender(1000, alice.id)
        .unwrap();
    assert_eq!(db.sender_display_name(&msg.unwrap()), alice.display_name());

    // A contact without history can be deleted.
    let stranger = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000d")
        .unwrap();
    db.delete_recipient(stranger.id).unwrap();
    assert!(db.get_recipient_by_id(stranger.id).unwrap().is_none());
}

#[test]
fn storing_a_message_twice_is_reported() {
    let db = account();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    insert(&db, thread.id, Some(alice.id), 1000, "hello");
    let again = db.insert_message(
        thread.id,
        Some(alice.id),
        1000,
        None,
        Some("hello"),
        MessageType::Normal,
        None,
        None,
        None,
    );
    assert!(matches!(
        again,
        Err(StoreError::DuplicateMessage {
            timestamp: 1000,
            ..
        })
    ));
}

#[test]
fn merging_recipients_merges_their_conversations() {
    let db = account();
    let by_number = db.get_or_create_recipient_by_number("+15550100").unwrap();
    let alice = db.get_or_create_recipient(ALICE).unwrap();
    let old = db.get_or_create_thread_for_recipient(by_number.id).unwrap();
    let new = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    let kept = insert(&db, new.id, Some(alice.id), 1000, "hello");
    let duplicate = insert(&db, old.id, Some(by_number.id), 1000, "hello");
    db.add_reaction(duplicate, OWN, "x", 1).unwrap();
    let moved = insert(&db, old.id, None, 2000, "ours");

    db.merge_recipients(alice.id, by_number.id).unwrap();

    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    assert_eq!(thread.id, new.id);
    let ids: Vec<_> = db
        .get_messages_by_thread(thread.id, 10, None)
        .unwrap()
        .iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(ids, [kept, moved]);
    assert_eq!(db.get_reactions_for_message(kept).unwrap().len(), 1);
    assert!(db.get_recipient_by_id(by_number.id).unwrap().is_none());
}
