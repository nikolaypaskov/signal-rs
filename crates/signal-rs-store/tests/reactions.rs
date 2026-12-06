//! add_reaction returns the id of the reaction it stored.

use signal_rs_store::Database;
use signal_rs_store::models::message::MessageType;

#[test]
fn changing_a_reaction_returns_its_own_id() {
    let db = Database::open_in_memory().unwrap();
    let alice = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000b")
        .unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    let message = db
        .insert_message(
            thread.id,
            Some(alice.id),
            1000,
            None,
            Some("hi"),
            MessageType::Normal,
            None,
            None,
            None,
        )
        .unwrap();

    let first = db.add_reaction(message, "aci-1", "a", 1).unwrap();
    // Another row is written in between, which moves last_insert_rowid().
    let other = db.add_reaction(message, "aci-2", "b", 2).unwrap();
    assert_ne!(first, other);

    // aci-1 changes their reaction: the same row is updated.
    let changed = db.add_reaction(message, "aci-1", "c", 3).unwrap();
    assert_eq!(changed, first);
    let reactions = db.get_reactions_for_message(message).unwrap();
    let mine = reactions.iter().find(|r| r.sender_aci == "aci-1").unwrap();
    assert_eq!((mine.id, mine.emoji.as_str()), (first, "c"));
}
