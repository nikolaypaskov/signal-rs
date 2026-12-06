//! A contacts sync names the account behind a number we already have.

use prost::Message;
use signal_rs_manager::helpers::sync::SyncHelper;
use signal_rs_store::Database;

#[test]
fn a_contact_known_by_number_is_merged_not_skipped() {
    let db = Database::open_in_memory().unwrap();
    let by_number = db.get_or_create_recipient_by_number("+15550100").unwrap();

    let contact = signal_rs_protos::ContactDetails {
        aci: Some("00000000-0000-4000-8000-00000000000b".into()),
        number: Some("+15550100".into()),
        name: Some("Alice".into()),
        ..Default::default()
    };
    let mut blob = Vec::new();
    contact.encode_length_delimited(&mut blob).unwrap();

    SyncHelper::new().process_contacts_sync(&db, &blob).unwrap();

    let alice = db
        .get_recipient_by_aci("00000000-0000-4000-8000-00000000000b")
        .unwrap()
        .expect("the contact was stored");
    assert_eq!(alice.id, by_number.id);
    assert_eq!(alice.given_name.as_deref(), Some("Alice"));
}
