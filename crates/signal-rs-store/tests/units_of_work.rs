//! Operations of several statements happen entirely or not at all.

use signal_rs_store::models::message::MessageType;
use signal_rs_store::{Database, StoreError};
use uuid::Uuid;

fn count(db: &Database, sql: &str) -> i64 {
    db.conn().query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Make the next `event` on `table` fail, after the statements before it
/// have run.
fn fail_on(db: &Database, event: &str, table: &str) {
    db.conn()
        .execute_batch(&format!(
            "CREATE TRIGGER injected_failure BEFORE {event} ON {table}
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;"
        ))
        .unwrap();
}

fn recipient(db: &Database, n: u128) -> i64 {
    db.get_or_create_recipient(&Uuid::from_u128(n).to_string())
        .unwrap()
        .id
}

#[test]
fn rolls_back_on_error_and_on_panic() {
    let db = Database::open_in_memory().unwrap();

    let result: Result<(), StoreError> = db.write_transaction(|| {
        db.set_kv_string("written", "yes")?;
        Err(StoreError::InvalidData("stop".into()))
    });
    assert!(result.is_err());
    assert_eq!(db.get_kv_string("written").unwrap(), None);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), StoreError> = db.write_transaction(|| {
            db.set_kv_string("written", "yes")?;
            panic!("stop");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(db.get_kv_string("written").unwrap(), None);
    // The connection is usable again: no transaction was left open.
    assert!(db.conn().is_autocommit());
}

#[test]
fn nested_units_are_savepoints() {
    let db = Database::open_in_memory().unwrap();
    db.write_transaction(|| {
        db.set_kv_string("outer", "1")?;
        // A failing inner unit undoes only its own writes.
        let inner: Result<(), StoreError> = db.write_transaction(|| {
            db.set_kv_string("inner", "1")?;
            Err(StoreError::InvalidData("stop".into()))
        });
        assert!(inner.is_err());
        db.write_transaction(|| db.set_kv_string("second inner", "1"))?;
        Ok::<_, StoreError>(())
    })
    .unwrap();
    assert_eq!(db.get_kv_string("outer").unwrap().as_deref(), Some("1"));
    assert_eq!(db.get_kv_string("inner").unwrap(), None);
    assert_eq!(
        db.get_kv_string("second inner").unwrap().as_deref(),
        Some("1")
    );

    // A failing outer unit undoes the inner units it contains.
    let outer: Result<(), StoreError> = db.write_transaction(|| {
        db.write_transaction(|| db.set_kv_string("committed inner", "1"))?;
        Err(StoreError::InvalidData("stop".into()))
    });
    assert!(outer.is_err());
    assert_eq!(db.get_kv_string("committed inner").unwrap(), None);
}

#[test]
fn delete_thread_is_atomic() {
    let db = Database::open_in_memory().unwrap();
    let sender = recipient(&db, 9);
    let thread = db.get_or_create_thread_for_recipient(sender).unwrap();
    db.insert_message(
        thread.id,
        Some(sender),
        1,
        None,
        Some("hello"),
        MessageType::Normal,
        None,
        None,
        None,
    )
    .unwrap();
    fail_on(&db, "DELETE", "thread");

    assert!(db.delete_thread(thread.id).is_err());
    // The messages, deleted first, are back.
    assert_eq!(count(&db, "SELECT count(*) FROM message"), 1);
}

#[test]
fn merge_recipients_is_atomic() {
    let db = Database::open_in_memory().unwrap();
    let primary = recipient(&db, 1);
    let secondary = recipient(&db, 2);
    let thread = db.get_or_create_thread_for_recipient(secondary).unwrap();
    db.insert_message(
        thread.id,
        Some(secondary),
        1,
        None,
        Some("hello"),
        MessageType::Normal,
        None,
        None,
        None,
    )
    .unwrap();
    fail_on(&db, "DELETE", "recipient");

    assert!(db.merge_recipients(primary, secondary).is_err());
    // The references, moved first, still point at the secondary recipient.
    let moved = format!("SELECT count(*) FROM message WHERE sender_id = {primary}");
    assert_eq!(count(&db, &moved), 0);
    let moved = format!("SELECT count(*) FROM thread WHERE recipient_id = {primary}");
    assert_eq!(count(&db, &moved), 0);
}

#[test]
fn replace_group_members_is_atomic() {
    let db = Database::open_in_memory().unwrap();
    let group_id = [7u8; 32];
    db.insert_group(&group_id, &[1u8; 32], &[2u8; 16]).unwrap();
    let members = [recipient(&db, 1), recipient(&db, 2)];
    db.replace_group_members(&group_id, &members).unwrap();
    fail_on(&db, "INSERT", "group_v2_member");

    assert!(
        db.replace_group_members(&group_id, &[recipient(&db, 3)])
            .is_err()
    );
    // The old members, deleted first, are back.
    assert_eq!(count(&db, "SELECT count(*) FROM group_v2_member"), 2);
}
