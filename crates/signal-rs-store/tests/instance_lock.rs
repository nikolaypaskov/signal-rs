//! A second process that wants to change the same account is refused.

use std::path::{Path, PathBuf};
use std::process::Command;

use signal_rs_store::{Database, StoreError};

const CHILD: &str = "SIGNAL_RS_STORE_LOCK_CHILD";
const TEST: &str = "a_second_writer_process_gets_an_error";

/// In the child process: open the database as a writer and report how it
/// went through the exit code.
fn run_child(path: &str) -> ! {
    match Database::open_exclusive(Path::new(path), "passphrase") {
        Ok(_) => std::process::exit(0),
        Err(StoreError::InUse(_)) => std::process::exit(3),
        Err(e) => {
            eprintln!("unexpected error: {e}");
            std::process::exit(1)
        }
    }
}

/// Run this test binary again, as a second process, for `run_child`.
fn second_process(path: &Path) -> Option<i32> {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--test-threads=1"])
        .env(CHILD, path)
        .status()
        .unwrap()
        .code()
}

fn remove(path: &Path) {
    for suffix in ["", "-wal", "-shm", ".lock"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(file));
    }
}

#[test]
fn a_second_writer_process_gets_an_error() {
    if let Ok(path) = std::env::var(CHILD) {
        run_child(&path);
    }
    let path = std::env::temp_dir().join(format!("signal-rs-instance-{}.db", std::process::id()));
    remove(&path);

    let writer = Database::open_exclusive(&path, "passphrase").unwrap();
    assert_eq!(
        second_process(&path),
        Some(3),
        "the second writer was not refused"
    );

    // Read-only access still works beside the writer.
    let reader = Database::open(&path, "passphrase").unwrap();
    drop(reader);

    // Once the first writer is gone, the next one may start.
    drop(writer);
    assert_eq!(second_process(&path), Some(0));
    remove(&path);
}
