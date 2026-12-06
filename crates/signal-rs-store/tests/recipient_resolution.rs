//! Identifiers learnt in any order end up on one recipient.

use signal_rs_store::models::message::MessageType;
use signal_rs_store::{Database, RecipientIds};

const ALICE: &str = "00000000-0000-4000-8000-00000000000b";
const ALICE_PNI: &str = "00000000-0000-4000-8000-0000000000bb";
const BOB: &str = "00000000-0000-4000-8000-00000000000c";
const NUMBER: &str = "+15550100";

/// A conversation with `recipient`, holding one message from them at `timestamp`.
fn message_from(db: &Database, recipient: i64, timestamp: i64) -> i64 {
    let thread = db.get_or_create_thread_for_recipient(recipient).unwrap();
    db.insert_message(
        thread.id,
        Some(recipient),
        timestamp,
        None,
        Some("hi"),
        MessageType::Normal,
        None,
        None,
        None,
    )
    .unwrap()
}

fn recipient_count(db: &Database) -> i64 {
    db.conn()
        .query_row("SELECT count(*) FROM recipient", [], |row| row.get(0))
        .unwrap()
}

/// The ids of the messages in the recipient's one conversation.
fn conversation(db: &Database, recipient: i64) -> Vec<i64> {
    let thread = db.get_or_create_thread_for_recipient(recipient).unwrap();
    let mut ids: Vec<_> = db
        .get_messages_by_thread(thread.id, 100, None)
        .unwrap()
        .iter()
        .map(|m| m.id)
        .collect();
    ids.sort();
    ids
}

fn sync_contact(db: &Database, aci: &str, number: Option<&str>, pni: Option<&str>, name: &str) {
    db.upsert_recipient_from_sync(
        aci,
        None,
        None,
        number,
        pni,
        None,
        None,
        Some(name),
        None,
        false,
        false,
        false,
        false,
        false,
        0,
        None,
        None,
        None,
        None,
    )
    .unwrap();
}

#[test]
fn number_then_aci() {
    let db = Database::open_in_memory().unwrap();
    // We wrote to a phone number before knowing the account behind it.
    let by_number = db.get_or_create_recipient_by_number(NUMBER).unwrap();
    let message = message_from(&db, by_number.id, 1000);

    // A contacts sync then names the account. This used to fail on the
    // number's UNIQUE constraint and the contact was skipped.
    sync_contact(&db, ALICE, Some(NUMBER), None, "Alice");

    assert_eq!(recipient_count(&db), 1);
    let alice = db.get_recipient_by_aci(ALICE).unwrap().unwrap();
    assert_eq!(alice.id, by_number.id);
    assert_eq!(alice.number.as_deref(), Some(NUMBER));
    assert_eq!(alice.given_name.as_deref(), Some("Alice"));
    assert_eq!(conversation(&db, alice.id), [message]);
}

#[test]
fn aci_then_number() {
    let db = Database::open_in_memory().unwrap();
    // A message from the account, then one we sent to its number.
    let by_aci = db.get_or_create_recipient(ALICE).unwrap();
    let received = message_from(&db, by_aci.id, 1000);
    let by_number = db.get_or_create_recipient_by_number(NUMBER).unwrap();
    let mut named = by_number.clone();
    named.given_name = Some("Alice from the address book".into());
    named.blocked = true;
    db.update_recipient(&named).unwrap();
    let sent = message_from(&db, by_number.id, 2000);

    let alice = db
        .resolve_recipient(RecipientIds {
            aci: Some(ALICE),
            number: Some(NUMBER),
            ..Default::default()
        })
        .unwrap();

    // One recipient (the ACI's), one conversation, nothing lost.
    assert_eq!(recipient_count(&db), 1);
    assert_eq!(alice.id, by_aci.id);
    assert_eq!(alice.number.as_deref(), Some(NUMBER));
    assert_eq!(
        alice.given_name.as_deref(),
        Some("Alice from the address book")
    );
    assert!(alice.blocked);
    assert_eq!(conversation(&db, alice.id), [received, sent]);
}

#[test]
fn pni_then_aci() {
    let db = Database::open_in_memory().unwrap();
    // A message to our PNI from someone known only by their PNI.
    let by_pni = db
        .resolve_recipient(RecipientIds {
            pni: Some(ALICE_PNI),
            ..Default::default()
        })
        .unwrap();
    let message = message_from(&db, by_pni.id, 1000);
    // Meanwhile their ACI wrote to us.
    let by_aci = db.get_or_create_recipient(ALICE).unwrap();
    let other = message_from(&db, by_aci.id, 2000);

    sync_contact(&db, ALICE, None, Some(ALICE_PNI), "Alice");

    assert_eq!(recipient_count(&db), 1);
    let alice = db.get_recipient_by_pni(ALICE_PNI).unwrap().unwrap();
    assert_eq!(alice.id, by_aci.id);
    assert_eq!(alice.aci.as_deref(), Some(ALICE));
    assert_eq!(conversation(&db, alice.id), [message, other]);
}

#[test]
fn a_number_that_moved_to_another_account_is_taken() {
    let db = Database::open_in_memory().unwrap();
    sync_contact(&db, ALICE, Some(NUMBER), None, "Alice");
    let alice = db.get_recipient_by_aci(ALICE).unwrap().unwrap();
    message_from(&db, alice.id, 1000);

    // Alice gave up the number and Bob has it now: not the same person.
    sync_contact(&db, BOB, Some(NUMBER), None, "Bob");

    assert_eq!(recipient_count(&db), 2);
    let alice = db.get_recipient_by_aci(ALICE).unwrap().unwrap();
    let bob = db.get_recipient_by_aci(BOB).unwrap().unwrap();
    assert_eq!(alice.number, None);
    assert_eq!(bob.number.as_deref(), Some(NUMBER));
    assert_eq!(conversation(&db, alice.id).len(), 1);
    assert!(conversation(&db, bob.id).is_empty());
}

#[test]
fn identifiers_only_a_merged_row_knew_are_kept() {
    let db = Database::open_in_memory().unwrap();
    let by_number = db.get_or_create_recipient_by_number(NUMBER).unwrap();
    let mut with_username = by_number.clone();
    with_username.username = Some("alice.01".into());
    db.update_recipient(&with_username).unwrap();
    db.get_or_create_recipient(ALICE).unwrap();

    let alice = db
        .resolve_recipient(RecipientIds {
            aci: Some(ALICE),
            number: Some(NUMBER),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(alice.username.as_deref(), Some("alice.01"));
}

#[test]
fn no_identifier_is_refused() {
    let db = Database::open_in_memory().unwrap();
    assert!(db.resolve_recipient(RecipientIds::default()).is_err());
    assert_eq!(recipient_count(&db), 0);
}
