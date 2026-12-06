use std::io::{BufRead, IsTerminal, Write};

use color_eyre::Result;
use color_eyre::eyre::eyre;

use signal_rs_manager::manager::{ManagerImpl, SignalManager};

use super::{GlobalOpts, load_manager};

#[derive(clap::Args)]
pub struct UnregisterArgs {
    /// Delete the whole account from the Signal server, for every device.
    /// This cannot be undone. Asks you to type the account's phone number.
    #[arg(long)]
    pub delete_account: bool,

    /// With --delete-account: delete without asking (for scripts).
    #[arg(long, requires = "delete_account")]
    pub yes: bool,
}

pub async fn execute(args: UnregisterArgs, global: &GlobalOpts) -> Result<()> {
    let manager = load_manager(
        global.account.as_deref(),
        global.config.as_deref(),
        global.db_passphrase.as_deref(),
    )?;
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    run(&manager, &args, &mut stdin.lock(), interactive).await
}

/// Unregister, or delete the account once the user has confirmed it.
///
/// Nothing is sent to the server before the confirmation succeeds.
async fn run(
    manager: &ManagerImpl,
    args: &UnregisterArgs,
    input: &mut dyn BufRead,
    interactive: bool,
) -> Result<()> {
    if args.delete_account {
        if !args.yes {
            let number = manager
                .get_self_number()
                .await
                .map_err(|e| eyre!("cannot read this account's phone number: {e}"))?;
            confirm_account_deletion(&number, input, interactive)?;
        }
        manager
            .delete_account()
            .await
            .map_err(|e| eyre!("failed to delete account: {e}"))?;
        eprintln!("Account deleted from server.");
    } else {
        manager
            .unregister()
            .await
            .map_err(|e| eyre!("failed to unregister: {e}"))?;
        eprintln!("Device unregistered. The account itself was not deleted.");
    }

    Ok(())
}

/// Ask the user to type the account's phone number before deleting it.
fn confirm_account_deletion(
    number: &str,
    input: &mut dyn BufRead,
    interactive: bool,
) -> Result<()> {
    if !interactive {
        return Err(eyre!(
            "refusing to delete the account without confirmation: run in a terminal, \
             or pass --yes"
        ));
    }

    eprint!(
        "This deletes the Signal account {number} from the server, for every device. \
         It cannot be undone.\nType the account's phone number to confirm: "
    );
    std::io::stderr().flush()?;

    let mut answer = String::new();
    input.read_line(&mut answer)?;
    if normalize_number(&answer) != normalize_number(number) {
        return Err(eyre!(
            "the number does not match; the account was not deleted"
        ));
    }
    Ok(())
}

/// Keep only the digits, so "+1 555 0100" matches "+15550100".
fn normalize_number(number: &str) -> String {
    number.chars().filter(char::is_ascii_digit).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use signal_rs_manager::context::Context;
    use signal_rs_protocol::DeviceId;
    use signal_rs_service::config::ServiceConfig;
    use signal_rs_service::credentials::ServiceCredentials;
    use signal_rs_service::net::connection::ConnectionManager;
    use signal_rs_store::Database;
    use signal_rs_store::database::account_keys;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const NUMBER: &str = "+15550100";

    /// Start an HTTP server on localhost that answers every request with 204
    /// and records "METHOD PATH" for each one.
    async fn fake_server() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head);
                    let line: Vec<&str> = head.lines().next().unwrap_or("").split(' ').collect();
                    log.lock().unwrap().push(format!("{} {}", line[0], line[1]));
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        (url, requests)
    }

    /// A manager for device `device_id` of an account, talking to `url`.
    fn manager(url: &str, device_id: u32) -> ManagerImpl {
        let mut config = ServiceConfig::production();
        config.service_url = url.to_string();
        let store = Database::open_in_memory().unwrap();
        let uuid = uuid::Uuid::from_u128(7);
        store
            .set_kv_string(account_keys::ACI_UUID, &uuid.to_string())
            .unwrap();
        store
            .set_kv_string(account_keys::PASSWORD, "password")
            .unwrap();
        store
            .set_kv_string(account_keys::DEVICE_ID, &device_id.to_string())
            .unwrap();
        store
            .set_kv_string(account_keys::PHONE_NUMBER, NUMBER)
            .unwrap();
        let credentials = ServiceCredentials {
            uuid: Some(uuid),
            e164: None,
            password: Some("password".into()),
            device_id: DeviceId(device_id),
        };
        let service = ConnectionManager::new(config.clone(), credentials);
        ManagerImpl::new(Context::new(config, store, service))
    }

    fn delete_args(yes: bool) -> UnregisterArgs {
        UnregisterArgs {
            delete_account: true,
            yes,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_account_without_confirmation_sends_nothing() {
        let (url, requests) = fake_server().await;
        let manager = manager(&url, 2);

        // Not a terminal, no --yes.
        let result = run(&manager, &delete_args(false), &mut &b""[..], false).await;
        assert!(result.is_err());

        // A terminal, but the wrong number.
        let result = run(
            &manager,
            &delete_args(false),
            &mut &b"+15550199\n"[..],
            true,
        )
        .await;
        assert!(result.is_err());

        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_account_after_confirmation() {
        let (url, requests) = fake_server().await;
        let manager = manager(&url, 2);

        run(
            &manager,
            &delete_args(false),
            &mut &b"+1 555 0100\n"[..],
            true,
        )
        .await
        .unwrap();
        run(&manager, &delete_args(true), &mut &b""[..], false)
            .await
            .unwrap();

        assert_eq!(
            *requests.lock().unwrap(),
            ["DELETE /v1/accounts/me", "DELETE /v1/accounts/me"]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unregister_on_a_linked_device_removes_only_that_device() {
        let (url, requests) = fake_server().await;
        let manager = manager(&url, 2);
        let args = UnregisterArgs {
            delete_account: false,
            yes: false,
        };

        run(&manager, &args, &mut &b""[..], false).await.unwrap();

        assert_eq!(*requests.lock().unwrap(), ["DELETE /v1/devices/2"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unregister_on_the_primary_device_clears_its_push_token() {
        let (url, requests) = fake_server().await;
        let manager = manager(&url, 1);
        let args = UnregisterArgs {
            delete_account: false,
            yes: false,
        };

        run(&manager, &args, &mut &b""[..], false).await.unwrap();

        assert_eq!(*requests.lock().unwrap(), ["DELETE /v1/accounts/gcm/"]);
    }
}
