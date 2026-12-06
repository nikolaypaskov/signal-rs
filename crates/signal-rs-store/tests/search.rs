//! Search takes what a person types, not query syntax.

use signal_rs_store::Database;
use signal_rs_store::models::message::MessageType;

const BODIES: &[&str] = &[
    "it's raining again",
    "send me an e-mail please",
    "call me on +359 88 123 4567",
    "this AND that",
    "NEAR the end",
    "hello world",
    "she said \"hi\" twice",
];

/// A conversation holding `BODIES`; returns the thread id.
fn conversation(db: &Database, aci: &str, first_timestamp: i64) -> i64 {
    let recipient = db.get_or_create_recipient(aci).unwrap();
    let thread = db.get_or_create_thread_for_recipient(recipient.id).unwrap();
    for (i, body) in BODIES.iter().enumerate() {
        db.insert_message(
            thread.id,
            Some(recipient.id),
            first_timestamp + i as i64,
            None,
            Some(body),
            MessageType::Normal,
            None,
            None,
            None,
        )
        .unwrap();
    }
    thread.id
}

fn bodies(db: &Database, query: &str) -> Vec<String> {
    let mut found: Vec<_> = db
        .search_messages(query, None, 100, 0)
        .unwrap_or_else(|e| panic!("searching for {query:?}: {e}"))
        .into_iter()
        .filter_map(|m| m.body)
        .collect();
    found.sort();
    found.dedup();
    found
}

#[test]
fn punctuation_and_keywords_are_searched_as_text() {
    let db = Database::open_in_memory().unwrap();
    conversation(&db, "00000000-0000-4000-8000-00000000000b", 1000);

    assert_eq!(bodies(&db, "it's"), ["it's raining again"]);
    assert_eq!(bodies(&db, "e-mail"), ["send me an e-mail please"]);
    assert_eq!(bodies(&db, "+359"), ["call me on +359 88 123 4567"]);
    assert_eq!(bodies(&db, "AND"), ["this AND that"]);
    assert_eq!(bodies(&db, "NEAR"), ["NEAR the end"]);
    assert_eq!(bodies(&db, "\"hi\""), ["she said \"hi\" twice"]);
    assert_eq!(bodies(&db, "said \"hi"), ["she said \"hi\" twice"]);
    for query in ["OR", "NOT", "(", "*", "^", "-", "col:umn", "a\"", ""] {
        // No syntax errors; some match nothing.
        bodies(&db, query);
    }
    assert!(bodies(&db, "   ").is_empty());
    assert!(bodies(&db, "- * ^").is_empty());
}

#[test]
fn every_word_must_appear_and_the_last_may_be_unfinished() {
    let db = Database::open_in_memory().unwrap();
    conversation(&db, "00000000-0000-4000-8000-00000000000b", 1000);

    assert_eq!(bodies(&db, "world hello"), ["hello world"]);
    assert_eq!(bodies(&db, "hel"), ["hello world"]);
    assert_eq!(bodies(&db, "rain"), ["it's raining again"]);
    assert!(bodies(&db, "hello rain").is_empty());
}

#[test]
fn results_are_paged_and_filtered_in_the_database() {
    let db = Database::open_in_memory().unwrap();
    let first = conversation(&db, "00000000-0000-4000-8000-00000000000b", 1000);
    let second = conversation(&db, "00000000-0000-4000-8000-00000000000c", 2000);

    // "e" prefixes a word in several of each conversation's messages.
    let all: Vec<_> = db
        .search_messages("e", None, 100, 0)
        .unwrap()
        .iter()
        .map(|m| m.id)
        .collect();
    assert!(all.len() >= 4, "{all:?}");
    let mut paged = Vec::new();
    for page in 0.. {
        let ids: Vec<_> = db
            .search_messages("e", None, 3, page * 3)
            .unwrap()
            .iter()
            .map(|m| m.id)
            .collect();
        assert!(ids.len() <= 3);
        if ids.is_empty() {
            break;
        }
        paged.extend(ids);
    }
    assert_eq!(paged, all);

    let in_second = db.search_messages("hello", Some(second), 100, 0).unwrap();
    assert_eq!(in_second.len(), 1);
    assert_eq!(in_second[0].thread_id, second);
    assert_eq!(
        db.search_messages("hello", Some(first), 100, 0)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(db.search_messages("hello", None, 100, 0).unwrap().len(), 2);
}

#[test]
fn contact_search_treats_wildcards_as_text() {
    let db = Database::open_in_memory().unwrap();
    let mut percent = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000b")
        .unwrap();
    percent.given_name = Some("100% Real".into());
    db.update_recipient(&percent).unwrap();
    let mut underscore = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000c")
        .unwrap();
    underscore.username = Some("bob_42".into());
    db.update_recipient(&underscore).unwrap();
    let mut plain = db
        .get_or_create_recipient("00000000-0000-4000-8000-00000000000d")
        .unwrap();
    plain.given_name = Some("Carol".into());
    db.update_recipient(&plain).unwrap();

    let names = |query: &str| -> Vec<i64> {
        db.search_recipients(query)
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect()
    };
    assert_eq!(names("%"), [percent.id]);
    assert_eq!(names("_"), [underscore.id]);
    assert_eq!(names("0% R"), [percent.id]);
    assert!(names("\\").is_empty());
    assert_eq!(names("arol"), [plain.id]);
}
