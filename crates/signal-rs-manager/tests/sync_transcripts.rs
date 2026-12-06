//! A sync transcript (a message we sent from another device) is stored once.

use signal_rs_manager::helpers::receive::ReceiveHelper;
use signal_rs_store::Database;
use signal_rs_store::database::account_keys;
use uuid::Uuid;

#[tokio::test]
async fn a_repeated_transcript_is_stored_once() {
    let db = Database::open_in_memory().unwrap();
    db.set_kv_string(
        account_keys::ACI_UUID,
        "00000000-0000-4000-8000-00000000000a",
    )
    .unwrap();
    let alice = Uuid::from_u128(0xb);
    let helper = ReceiveHelper::new();

    let first = helper
        .handle_sync_transcript(&db, &alice, 1000, Some("sent elsewhere"), None)
        .await
        .unwrap();
    assert!(first.is_some());
    let again = helper
        .handle_sync_transcript(&db, &alice, 1000, Some("sent elsewhere"), None)
        .await
        .unwrap();
    assert!(again.is_none(), "the second copy is not reported as new");

    let recipient = db
        .get_recipient_by_aci(&alice.to_string())
        .unwrap()
        .unwrap();
    let thread = db.get_or_create_thread_for_recipient(recipient.id).unwrap();
    let messages = db.get_messages_by_thread(thread.id, 10, None).unwrap();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].outgoing);
}
