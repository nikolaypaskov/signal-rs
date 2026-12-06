//! Passphrase resolution helpers for SQLCipher encrypted databases.

use std::io;

use zeroize::Zeroizing;

const ENV_VAR: &str = "SIGNAL_RS_DB_PASSPHRASE";

/// A database passphrase, wiped from memory when dropped.
pub type Passphrase = Zeroizing<String>;

/// The passphrase of an existing database, from (in order):
/// 1. the CLI argument;
/// 2. the environment variable `SIGNAL_RS_DB_PASSPHRASE`;
/// 3. a terminal prompt.
///
/// An empty passphrase is refused: SQLCipher would treat it as "no
/// encryption".
pub fn resolve_passphrase(cli_value: Option<&str>) -> io::Result<Passphrase> {
    if let Some(value) = given(cli_value) {
        return non_empty(value);
    }
    non_empty(Zeroizing::new(rpassword::prompt_password(
        "Database passphrase: ",
    )?))
}

/// The passphrase for a database about to be created or encrypted: the CLI
/// argument or environment variable if given, otherwise asked for twice, so
/// that a typo does not lock the data away.
pub fn new_passphrase(cli_value: Option<&str>) -> io::Result<Passphrase> {
    if let Some(value) = given(cli_value) {
        return non_empty(value);
    }
    let first = Zeroizing::new(rpassword::prompt_password("New database passphrase: ")?);
    let second = Zeroizing::new(rpassword::prompt_password("Confirm database passphrase: ")?);
    if first != second {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrases do not match",
        ));
    }
    non_empty(first)
}

/// The passphrase given on the command line or in the environment (an empty
/// environment variable counts as unset; an empty argument does not).
fn given(cli_value: Option<&str>) -> Option<Passphrase> {
    if let Some(value) = cli_value {
        return Some(Zeroizing::new(value.to_owned()));
    }
    std::env::var(ENV_VAR)
        .ok()
        .filter(|value| !value.is_empty())
        .map(Zeroizing::new)
}

fn non_empty(passphrase: Passphrase) -> io::Result<Passphrase> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the database passphrase must not be empty",
        ));
    }
    Ok(passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_passphrase_is_refused() {
        for resolve in [resolve_passphrase, new_passphrase] {
            let err = resolve(Some("")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn a_given_passphrase_is_used_as_it_is() {
        assert_eq!(
            resolve_passphrase(Some(" pass ")).unwrap().as_str(),
            " pass "
        );
        assert_eq!(new_passphrase(Some("pass")).unwrap().as_str(), "pass");
    }
}
