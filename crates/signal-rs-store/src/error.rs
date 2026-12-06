//! Store error types.

use signal_rs_protocol::ProtocolError;

/// Errors that can occur in the storage layer.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// An error from the underlying SQLite database.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// An error from the protocol layer.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// The requested item was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// The stored data is invalid or could not be deserialized.
    #[error("invalid data: {0}")]
    InvalidData(String),

    /// A migration error occurred.
    #[error("migration error: {0}")]
    Migration(String),

    /// The database was written by a newer version of signal-rs, whose
    /// schema this build does not know.
    #[error(
        "the database has schema version {found}, but this build supports up to {supported}; \
         use a newer signal-rs"
    )]
    SchemaTooNew {
        /// The version recorded in the database.
        found: u32,
        /// The newest version this build can migrate to.
        supported: u32,
    },

    /// Another process is using this account database (see [`crate::InstanceLock`]).
    #[error(
        "another signal-rs process is using this account (lock held on {}); \
         stop it first, for example the daemon, the TUI or the bridge",
        .0.display()
    )]
    InUse(std::path::PathBuf),

    /// Messages or a conversation refer to the recipient, so deleting it
    /// would lose their sender.
    #[error("recipient {0} has conversation history and cannot be deleted; hide it instead")]
    RecipientHasHistory(i64),

    /// A message with this thread, sender and timestamp is already stored.
    #[error("message already stored (thread {thread_id}, timestamp {timestamp})")]
    DuplicateMessage {
        /// The thread of the message.
        thread_id: i64,
        /// The message's sent timestamp.
        timestamp: i64,
    },

    /// An empty passphrase, which SQLCipher would take as "no encryption".
    #[error("the database passphrase must not be empty")]
    EmptyPassphrase,

    /// The database could not be decrypted: the passphrase is wrong, or the
    /// file is not a signal-rs database (SQLCipher cannot tell these apart).
    #[error("wrong passphrase: could not decrypt database")]
    WrongPassphrase,

    /// An I/O error occurred.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience alias for store results.
pub type Result<T> = std::result::Result<T, StoreError>;
