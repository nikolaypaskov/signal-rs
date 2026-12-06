//! Keys stored for groups and contacts stay out of `Debug` output.

use signal_rs_store::Database;

#[test]
fn group_and_recipient_keys_are_redacted() {
    let db = Database::open_in_memory().unwrap();
    db.insert_group(b"group-id", &[0xab; 32], &[1; 16]).unwrap();
    let group = db.get_group_by_group_id(b"group-id").unwrap().unwrap();
    let shown = format!("{group:?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains("171"), "the master key's bytes: {shown}");

    let mut recipient = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000b")
        .unwrap();
    recipient.profile_key = Some(vec![0xcd; 32]);
    recipient.profile_key_credential = Some(vec![0xce; 32]);
    recipient.storage_record = Some(vec![0xcf; 32]);
    let shown = format!("{recipient:?}");
    for byte in ["205", "206", "207"] {
        assert!(!shown.contains(byte), "{byte} in {shown}");
    }
    assert!(shown.contains("00000000-0000-4000-8000-00000000000b"));
}
