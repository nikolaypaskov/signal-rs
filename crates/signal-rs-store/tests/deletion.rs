//! A message deleted for everyone leaves nothing of what it said.

use rusqlite::types::ValueRef;
use signal_rs_store::Database;
use signal_rs_store::models::message::MessageType;

/// The tables holding `needle` anywhere in a text or blob value, including
/// the full-text index's own tables.
fn tables_containing(db: &Database, needle: &str) -> Vec<String> {
    let needle = needle.as_bytes();
    let tables: Vec<String> = db
        .conn()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut found = Vec::new();
    for table in tables {
        let mut stmt = db
            .conn()
            .prepare(&format!("SELECT * FROM \"{table}\""))
            .unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..columns {
                if let ValueRef::Text(bytes) | ValueRef::Blob(bytes) = row.get_ref(i).unwrap()
                    && bytes.windows(needle.len()).any(|w| w == needle)
                    && !found.contains(&table)
                {
                    found.push(table.clone());
                }
            }
        }
    }
    found
}

#[test]
fn a_deleted_edited_message_leaves_no_trace() {
    let db = Database::open_in_memory().unwrap();
    let alice = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000b")
        .unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    let kept = db
        .insert_message(
            thread.id,
            Some(alice.id),
            500,
            None,
            Some("a keepsake that stays"),
            MessageType::Normal,
            None,
            None,
            None,
        )
        .unwrap();
    let id = db
        .insert_message_full(
            thread.id,
            Some(alice.id),
            1000,
            None,
            Some("the zebrafish swims"),
            MessageType::Normal,
            Some(kept),
            None,
            Some(r#"[{"fileName":"zebrafish.jpg"}]"#),
            None,
            Some(r#"[{"start":0,"length":1,"uuid":"zebrafish-mention"}]"#),
        )
        .unwrap();
    db.add_reaction(id, "00000000-0000-4000-8000-00000000000c", "🐟", 1100)
        .unwrap();
    db.conn()
        .execute(
            "INSERT INTO attachment (message_id, cdn_key, file_name) VALUES (?1, 'zebrafish-cdn', 'zebrafish.jpg')",
            [id],
        )
        .unwrap();
    // Edited: the first text is kept as history.
    db.update_message_body(id, "the okapi grazes").unwrap();
    assert_eq!(
        db.get_edit_history(id).unwrap().as_deref(),
        Some("the zebrafish swims")
    );

    db.mark_message_deleted(id).unwrap();

    let message = db
        .get_message_by_id(id)
        .unwrap()
        .expect("the placeholder stays");
    assert_eq!(message.message_type, MessageType::Delete);
    assert_eq!(message.body, None);
    assert_eq!(message.original_body, None);
    assert_eq!(message.attachments_json, None);
    assert_eq!(message.mentions, None);
    assert_eq!(message.quote_id, None);
    assert_eq!(db.get_edit_history(id).unwrap(), None);
    assert!(db.get_reactions_for_message(id).unwrap().is_empty());
    for text in ["zebrafish", "okapi"] {
        assert!(db.search_messages(text, None, 10, 0).unwrap().is_empty());
        assert_eq!(tables_containing(&db, text), Vec::<String>::new(), "{text}");
    }
    // The scan does find text that is still there.
    let mut holding = tables_containing(&db, "keepsake");
    holding.sort();
    assert_eq!(holding, ["message", "message_fts", "message_fts_data"]);
}

#[test]
fn deleted_rows_are_overwritten() {
    let db = Database::open_in_memory().unwrap();
    let on: i64 = db
        .conn()
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(on, 1);
}

#[test]
fn the_countdown_start_is_recorded() {
    let db = Database::open_in_memory().unwrap();
    let alice = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000b")
        .unwrap();
    let thread = db.get_or_create_thread_for_recipient(alice.id).unwrap();
    let insert = |timestamp: i64, expires_at: Option<i64>| {
        db.insert_message_with_expiry(
            thread.id,
            Some(alice.id),
            timestamp,
            None,
            Some("hi"),
            MessageType::Normal,
            None,
            expires_at.map(|_| 60),
            None,
            expires_at,
        )
        .unwrap()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let disappearing = insert(1000, Some(now + 60_000));
    let lasting = insert(2000, None);

    let start = db
        .get_message_by_id(disappearing)
        .unwrap()
        .unwrap()
        .expire_start;
    let start = start.expect("the countdown start is stored");
    assert!(
        (now - 5_000..=now + 5_000).contains(&start),
        "{start} vs {now}"
    );
    assert_eq!(
        db.get_message_by_id(lasting).unwrap().unwrap().expire_start,
        None
    );
}
