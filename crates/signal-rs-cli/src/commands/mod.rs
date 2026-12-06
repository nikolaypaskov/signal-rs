pub mod add_device;
pub mod add_sticker_pack;
pub mod backup;
pub mod block;
pub mod completions;
pub mod daemon;
pub mod delete_local_account_data;
pub mod finish_change_number;
pub mod get_attachment;
pub mod get_avatar;
pub mod get_sticker;
pub mod get_user_status;
pub mod history;
pub mod join_group;
pub mod link;
pub mod list_accounts;
pub mod list_contacts;
pub mod list_devices;
pub mod list_groups;
pub mod list_identities;
pub mod list_sticker_packs;
pub mod lookup;
pub mod quit_group;
pub mod receive;
pub mod register;
pub mod remote_delete;
pub mod remove_contact;
pub mod remove_device;
pub mod remove_pin;
pub mod reset_session;
pub mod search;
pub mod send;
pub mod send_contacts;
pub mod send_message_request_response;
pub mod send_payment_notification;
pub mod send_poll_create;
pub mod send_poll_terminate;
pub mod send_poll_vote;
pub mod send_reaction;
pub mod send_receipt;
pub mod send_sync_request;
pub mod send_typing;
pub mod set_discoverability;
pub mod set_pin;
pub mod start_change_number;
pub mod status;
pub mod submit_rate_limit_challenge;
pub mod trust;
pub mod unblock;
pub mod unregister;
pub mod update_account;
pub mod update_configuration;
pub mod update_contact;
pub mod update_device;
pub mod update_group;
pub mod update_profile;
pub mod upload_sticker_pack;
pub mod verify;
pub mod version;

use std::path::{Path, PathBuf};

use color_eyre::eyre::eyre;
use signal_rs_manager::context::Context;
use signal_rs_manager::manager::ManagerImpl;
use signal_rs_manager::types::RecipientIdentifier;
use signal_rs_protocol::DeviceId;
use signal_rs_service::config::{ServiceConfig, ServiceEnvironment};
use signal_rs_service::credentials::ServiceCredentials;
use signal_rs_store::Database;
use signal_rs_store::database::account_keys;

use crate::cli::Command;

/// The default directory for account databases.
pub fn data_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "signal-rs", "signal-rs")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".signal-rs"))
}

/// The account databases in `dir`: files named `<digits>.db`, sorted. A
/// leftover from an interrupted link (`linked-device.db`) is not one.
pub fn account_databases(dir: &Path) -> color_eyre::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(eyre!("cannot read data directory {}: {e}", dir.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let is_account = path.extension().is_some_and(|e| e == "db")
            && path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        if is_account {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

/// The phone number an account database belongs to, from its file name.
pub fn account_number(db_path: &Path) -> String {
    let stem = db_path.file_stem().and_then(|s| s.to_str()).unwrap_or("?");
    format!("+{stem}")
}

/// Load a ManagerImpl for the account the global options select.
///
/// Opens the database, loads credentials, and creates an authenticated manager context.
/// Takes the account's instance lock: this fails if another signal-rs process
/// (the daemon, the TUI, the bridge, another command) is using the account.
pub fn load_manager(global: &GlobalOpts) -> color_eyre::Result<ManagerImpl> {
    load_manager_with(global, Database::open_exclusive)
}

/// Load a ManagerImpl for a command that only reads.
///
/// Does not take the account's instance lock, so it works beside a running
/// daemon, TUI or bridge. Use it only for commands that neither connect the
/// WebSocket nor change protocol state.
pub fn load_manager_read_only(global: &GlobalOpts) -> color_eyre::Result<ManagerImpl> {
    load_manager_with(global, Database::open)
}

fn load_manager_with(
    global: &GlobalOpts,
    open: fn(&Path, &str) -> signal_rs_store::error::Result<Database>,
) -> color_eyre::Result<ManagerImpl> {
    let db_path = global.account_database()?;
    let passphrase = resolve_or_migrate_passphrase(&db_path, global.db_passphrase.as_deref())?;
    let store = open(&db_path, &passphrase).map_err(|e| eyre!("failed to open database: {e}"))?;

    let environment = account_environment(&store, global.service_environment, false)?;
    let service_config = ServiceConfig::from_env(environment);

    // Load credentials from the database to create an authenticated context
    let uuid_str = store
        .get_kv_string(account_keys::ACI_UUID)
        .map_err(|e| eyre!("failed to read UUID: {e}"))?;
    let password = store
        .get_kv_string(account_keys::PASSWORD)
        .map_err(|e| eyre!("failed to read password: {e}"))?;
    let device_id_str = store
        .get_kv_string(account_keys::DEVICE_ID)
        .map_err(|e| eyre!("failed to read device ID: {e}"))?;

    let context = if let (Some(uuid_str), Some(password)) = (uuid_str, password) {
        let uuid =
            uuid::Uuid::parse_str(&uuid_str).map_err(|e| eyre!("invalid UUID in database: {e}"))?;
        let device_id: u32 = device_id_str
            .unwrap_or_else(|| "1".to_string())
            .parse()
            .unwrap_or(1);

        let creds = ServiceCredentials {
            uuid: Some(uuid),
            e164: None,
            password: Some(password),
            device_id: DeviceId(device_id),
        };
        let conn_mgr = signal_rs_service::net::connection::ConnectionManager::new(
            service_config.clone(),
            creds,
        );
        Context::new(service_config, store, conn_mgr)
    } else {
        Context::unauthenticated(service_config, store)
    };

    Ok(ManagerImpl::new(context))
}

/// Load just the database (without a full authenticated manager).
///
/// Useful for local-only operations like search and status. It does not take
/// the account's instance lock, so it works beside a running daemon, TUI or
/// bridge; do not use it to change protocol state.
pub fn load_database(global: &GlobalOpts) -> color_eyre::Result<Database> {
    let db_path = global.account_database()?;
    let passphrase = resolve_or_migrate_passphrase(&db_path, global.db_passphrase.as_deref())?;
    Database::open(&db_path, &passphrase).map_err(|e| eyre!("failed to open database: {e}"))
}

/// The service environment of the account whose database is open.
///
/// It is recorded in the database when register or link first opens it:
/// `--service-environment`, or production. A database from before it was
/// recorded is production's. An explicit `--service-environment` must agree
/// with the account's: an account exists on one environment only.
/// `record`: record it if missing (register and link).
pub fn account_environment(
    store: &Database,
    flag: Option<ServiceEnvironment>,
    record: bool,
) -> color_eyre::Result<ServiceEnvironment> {
    let stored = store
        .get_kv_string(account_keys::SERVICE_ENVIRONMENT)
        .map_err(|e| eyre!("failed to read the account's environment: {e}"))?;
    let environment = match stored.as_deref() {
        Some(name) => environment_from_name(name)
            .ok_or_else(|| eyre!("unknown service environment {name:?} in the database"))?,
        None if record => {
            let environment = flag.unwrap_or(ServiceEnvironment::Production);
            store
                .set_kv_string(
                    account_keys::SERVICE_ENVIRONMENT,
                    environment_name(environment),
                )
                .map_err(|e| eyre!("failed to record the account's environment: {e}"))?;
            environment
        }
        None => ServiceEnvironment::Production,
    };
    if let Some(flag) = flag
        && flag != environment
    {
        return Err(eyre!(
            "this account is on the {} service, not {}; leave out --service-environment",
            environment_name(environment),
            environment_name(flag),
        ));
    }
    Ok(environment)
}

/// The name `--service-environment` takes, which is also the one stored.
fn environment_name(environment: ServiceEnvironment) -> &'static str {
    match environment {
        ServiceEnvironment::Production => "live",
        ServiceEnvironment::Staging => "staging",
    }
}

fn environment_from_name(name: &str) -> Option<ServiceEnvironment> {
    match name {
        "live" => Some(ServiceEnvironment::Production),
        "staging" => Some(ServiceEnvironment::Staging),
        _ => None,
    }
}

/// Resolve a passphrase and auto-migrate an unencrypted database if detected.
fn resolve_or_migrate_passphrase(
    db_path: &std::path::Path,
    cli_passphrase: Option<&str>,
) -> color_eyre::Result<signal_rs_store::passphrase::Passphrase> {
    use signal_rs_store::passphrase;

    if db_path.exists() && !Database::is_encrypted(db_path)? {
        eprintln!(
            "Unencrypted database detected at {}. Encrypting...",
            db_path.display()
        );
        let pp = passphrase::new_passphrase(cli_passphrase)
            .map_err(|e| eyre!("passphrase prompt failed: {e}"))?;
        Database::encrypt_existing(db_path, &pp)
            .map_err(|e| eyre!("failed to encrypt database: {e}"))?;
        eprintln!("Database encrypted successfully.");
        return Ok(pp);
    }

    passphrase::resolve_passphrase(cli_passphrase)
        .map_err(|e| eyre!("passphrase resolution failed: {e}"))
}

/// Parse a string as a recipient identifier.
///
/// Detects whether the string is a UUID, phone number, or username:
/// - UUID: contains dashes and hex characters (e.g., "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
/// - Phone number: starts with "+"
/// - Username: everything else
pub fn parse_recipient(s: &str) -> RecipientIdentifier {
    if s.starts_with('+') {
        RecipientIdentifier::PhoneNumber(s.to_string())
    } else if uuid::Uuid::parse_str(s).is_ok() {
        RecipientIdentifier::Uuid(uuid::Uuid::parse_str(s).unwrap())
    } else {
        RecipientIdentifier::Username(s.to_string())
    }
}

/// Global options extracted from the CLI for use by commands.
pub struct GlobalOpts {
    pub account: Option<String>,
    pub config: Option<String>,
    pub output: crate::cli::OutputFormat,
    pub db_passphrase: Option<String>,
    /// `--service-environment`, when given.
    pub service_environment: Option<ServiceEnvironment>,
}

impl GlobalOpts {
    /// The directory holding the account databases: `--config`, or the default.
    pub fn data_dir(&self) -> PathBuf {
        self.config
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(data_dir)
    }

    /// The database file of the account with phone number `number` (with
    /// or without the `+`).
    pub fn database_for(&self, number: &str) -> color_eyre::Result<PathBuf> {
        let digits = number.strip_prefix('+').unwrap_or(number);
        // It becomes a file name: digits only.
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(eyre!(
                "{number:?} is not a phone number (expected +<country code><number>)"
            ));
        }
        Ok(self.data_dir().join(format!("{digits}.db")))
    }

    /// The database of the account a command acts on: `-a`'s, or the only
    /// account's. With several accounts, `-a` is required.
    pub fn account_database(&self) -> color_eyre::Result<PathBuf> {
        if let Some(account) = &self.account {
            let path = self.database_for(account)?;
            if !path.exists() {
                return Err(eyre!(
                    "no database for {account} at {}. Register or link first.",
                    path.display()
                ));
            }
            return Ok(path);
        }
        let dir = self.data_dir();
        match account_databases(&dir)?.as_slice() {
            [] => Err(eyre!(
                "no account database found in {}. Register or link first.",
                dir.display()
            )),
            [only] => Ok(only.clone()),
            several => Err(eyre!(
                "{} accounts in {}; choose one with -a: {}",
                several.len(),
                dir.display(),
                several
                    .iter()
                    .map(|p| account_number(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

pub async fn dispatch(cli: crate::cli::Cli) -> color_eyre::Result<()> {
    let global = GlobalOpts {
        account: cli.account,
        config: cli.config,
        output: cli.output,
        db_passphrase: cli.db_passphrase,
        service_environment: cli.service_environment.map(|e| match e {
            crate::cli::ServiceEnvironment::Live => ServiceEnvironment::Production,
            crate::cli::ServiceEnvironment::Staging => ServiceEnvironment::Staging,
        }),
    };

    match cli.command {
        Command::Register(args) => register::execute(args, &global).await,
        Command::Verify(args) => verify::execute(args, &global).await,
        Command::Link(args) => link::execute(args, &global).await,
        Command::Send(args) => send::execute(args, &global).await,
        Command::Receive(args) => receive::execute(args, &global).await,
        Command::ListContacts(args) => list_contacts::execute(args, &global).await,
        Command::ListGroups(args) => list_groups::execute(args, &global).await,
        Command::ListDevices(args) => list_devices::execute(args, &global).await,
        Command::ListIdentities(args) => list_identities::execute(args, &global).await,
        Command::UpdateProfile(args) => update_profile::execute(args, &global).await,
        Command::UpdateGroup(args) => update_group::execute(args, &global).await,
        Command::Block(args) => block::execute(args, &global).await,
        Command::Unblock(args) => unblock::execute(args, &global).await,
        Command::Trust(args) => trust::execute(args, &global).await,
        Command::SendReaction(args) => send_reaction::execute(args, &global).await,
        Command::RemoteDelete(args) => remote_delete::execute(args, &global).await,
        Command::SendTyping(args) => send_typing::execute(args, &global).await,
        Command::SendReceipt(args) => send_receipt::execute(args, &global).await,
        Command::Daemon(args) => daemon::execute(args, &global).await,
        Command::SendPollCreate(args) => send_poll_create::execute(args, &global).await,
        Command::SendPollVote(args) => send_poll_vote::execute(args, &global).await,
        Command::SendPollTerminate(args) => send_poll_terminate::execute(args, &global).await,
        Command::GetUserStatus(args) => get_user_status::execute(args, &global).await,
        Command::JoinGroup(args) => join_group::execute(args, &global).await,
        Command::QuitGroup(args) => quit_group::execute(args, &global).await,
        Command::UploadStickerPack(args) => upload_sticker_pack::execute(args, &global).await,
        Command::AddStickerPack(args) => add_sticker_pack::execute(args, &global).await,
        Command::ListStickerPacks(args) => list_sticker_packs::execute(args, &global).await,
        Command::AddDevice(args) => add_device::execute(args, &global).await,
        Command::RemoveDevice(args) => remove_device::execute(args, &global).await,
        Command::UpdateDevice(args) => update_device::execute(args, &global).await,
        Command::Lookup(args) => lookup::execute(args, &global).await,
        Command::SetDiscoverability(args) => set_discoverability::execute(args, &global).await,
        Command::SetPin(args) => set_pin::execute(args, &global).await,
        Command::RemovePin(args) => remove_pin::execute(args, &global).await,
        Command::UpdateContact(args) => update_contact::execute(args, &global).await,
        Command::RemoveContact(args) => remove_contact::execute(args, &global).await,
        Command::UpdateAccount(args) => update_account::execute(args, &global).await,
        Command::UpdateConfiguration(args) => update_configuration::execute(args, &global).await,
        Command::Search(args) => search::execute(args, &global).await,
        Command::History(args) => history::execute(args, &global).await,
        Command::Backup(args) => backup::execute(args, &global).await,
        Command::Status(args) => status::execute(args, &global).await,
        Command::GetAttachment(args) => get_attachment::execute(args, &global).await,
        Command::GetAvatar(args) => get_avatar::execute(args, &global).await,
        Command::GetSticker(args) => get_sticker::execute(args, &global).await,
        Command::SendSyncRequest(args) => send_sync_request::execute(args, &global).await,
        Command::SendContacts(args) => send_contacts::execute(args, &global).await,
        Command::SubmitRateLimitChallenge(args) => {
            submit_rate_limit_challenge::execute(args, &global).await
        }
        Command::SendMessageRequestResponse(args) => {
            send_message_request_response::execute(args, &global).await
        }
        Command::SendPaymentNotification(args) => {
            send_payment_notification::execute(args, &global).await
        }
        Command::StartChangeNumber(args) => start_change_number::execute(args, &global).await,
        Command::FinishChangeNumber(args) => finish_change_number::execute(args, &global).await,
        Command::Unregister(args) => unregister::execute(args, &global).await,
        Command::DeleteLocalAccountData(args) => {
            delete_local_account_data::execute(args, &global).await
        }
        Command::ResetSession(args) => reset_session::execute(args, &global).await,
        Command::ListAccounts(args) => list_accounts::execute(args, &global).await,
        Command::Completions(args) => completions::execute(args).await,
        Command::Tui => {
            eprintln!("TUI mode: use the `signal-rs-tui` binary instead.");
            Ok(())
        }
        Command::Version => version::execute().await,
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;

    /// A directory of the test's own, removed when dropped.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("signal-rs-cli-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// A real (encrypted) database for `number`.
        fn account(&self, number: &str) -> PathBuf {
            let path = self
                .0
                .join(format!("{}.db", number.trim_start_matches('+')));
            drop(Database::open(&path, "passphrase").unwrap());
            path
        }

        fn opts(&self, account: Option<&str>) -> GlobalOpts {
            GlobalOpts {
                account: account.map(str::to_owned),
                config: Some(self.0.to_str().unwrap().to_owned()),
                output: crate::cli::OutputFormat::Plain,
                db_passphrase: Some("passphrase".into()),
                service_environment: None,
            }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn one_account_is_used_without_a() {
        let dir = TestDir::new("one-account");
        let account = dir.account("+15550100");
        // Leftovers that are not accounts.
        std::fs::write(dir.0.join("linked-device.db"), b"").unwrap();
        std::fs::write(dir.0.join("15550100.db-wal"), b"").unwrap();

        assert_eq!(dir.opts(None).account_database().unwrap(), account);
        assert!(load_manager(&dir.opts(None)).is_ok());
    }

    #[test]
    fn two_accounts_need_a() {
        let dir = TestDir::new("two-accounts");
        dir.account("+15550100");
        let second = dir.account("+15550101");

        let error = dir.opts(None).account_database().unwrap_err().to_string();
        assert!(error.contains("choose one with -a"), "{error}");
        assert!(
            error.contains("+15550100") && error.contains("+15550101"),
            "{error}"
        );
        assert!(load_manager(&dir.opts(None)).is_err());
        assert!(load_database(&dir.opts(None)).is_err());

        // With -a, with or without the plus.
        for account in ["+15550101", "15550101"] {
            assert_eq!(dir.opts(Some(account)).account_database().unwrap(), second);
        }
        let manager = load_manager(&dir.opts(Some("+15550101")));
        assert!(manager.is_ok());
    }

    #[test]
    fn a_selects_only_phone_numbers_that_exist() {
        let dir = TestDir::new("bad-a");
        dir.account("+15550100");
        for bad in ["../15550100", "+1555 0100", "", "+", "abc"] {
            let error = dir.opts(Some(bad)).account_database().unwrap_err();
            assert!(
                error.to_string().contains("not a phone number"),
                "{bad:?}: {error}"
            );
        }
        let error = dir.opts(Some("+15550199")).account_database().unwrap_err();
        assert!(
            error.to_string().contains("no database for +15550199"),
            "{error}"
        );
        let empty = TestDir::new("no-accounts");
        let error = empty.opts(None).account_database().unwrap_err();
        assert!(error.to_string().contains("no account database"), "{error}");
    }

    #[test]
    fn an_account_stays_on_its_environment() {
        let dir = TestDir::new("environment");
        let open = |number: &str| Database::open(&dir.account(number), "passphrase").unwrap();
        let staging = Some(ServiceEnvironment::Staging);
        let live = Some(ServiceEnvironment::Production);

        // Registered on staging: later commands use staging, and refuse an
        // explicit live.
        let new = open("+15550100");
        assert_eq!(
            account_environment(&new, staging, true).unwrap(),
            ServiceEnvironment::Staging
        );
        assert_eq!(
            account_environment(&new, None, false).unwrap(),
            ServiceEnvironment::Staging
        );
        let error = account_environment(&new, live, false).unwrap_err();
        assert!(
            error.to_string().contains("on the staging service"),
            "{error}"
        );

        // Registered without the flag: production, recorded.
        let default = open("+15550101");
        assert_eq!(
            account_environment(&default, None, true).unwrap(),
            ServiceEnvironment::Production
        );
        assert_eq!(
            default
                .get_kv_string(account_keys::SERVICE_ENVIRONMENT)
                .unwrap()
                .as_deref(),
            Some("live")
        );

        // A database from before the environment was recorded is
        // production's, and loading it records nothing.
        let old = open("+15550102");
        assert_eq!(
            account_environment(&old, None, false).unwrap(),
            ServiceEnvironment::Production
        );
        assert!(account_environment(&old, staging, false).is_err());
        assert_eq!(
            old.get_kv_string(account_keys::SERVICE_ENVIRONMENT)
                .unwrap(),
            None
        );
    }

    #[test]
    fn a_writer_is_refused_while_the_lock_is_held_but_readers_are_not() {
        let dir = TestDir::new("lock");
        let db_path = dir.account("+15550100");
        let opts = dir.opts(Some("+15550100"));

        // Another process (here, another holder) is using the account.
        let held = signal_rs_store::InstanceLock::acquire(&db_path).unwrap();
        let error = load_manager(&opts)
            .err()
            .expect("a second writer was allowed");
        assert!(
            error
                .to_string()
                .contains("another signal-rs process is using this account"),
            "{error}"
        );
        assert!(load_manager_read_only(&opts).is_ok());
        assert!(load_database(&opts).is_ok());

        drop(held);
        assert!(load_manager(&opts).is_ok());
    }

    #[tokio::test]
    async fn deleting_local_data_needs_a_and_removes_every_file() {
        use delete_local_account_data::{DeleteLocalAccountDataArgs, delete_account_files};
        let dir = TestDir::new("delete");
        let db_path = dir.account("+15550100");

        // The only account, but not named: nothing is deleted.
        let error = delete_local_account_data::execute(
            DeleteLocalAccountDataArgs { yes: true },
            &dir.opts(None),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("-a"), "{error}");
        assert!(db_path.exists());

        // Not while another process uses it.
        let held = signal_rs_store::InstanceLock::acquire(&db_path).unwrap();
        assert!(delete_account_files(&db_path).is_err());
        assert!(db_path.exists());
        drop(held);

        let sidecars = ["15550100.db-wal", "15550100.db-shm"].map(|f| dir.0.join(f));
        for file in &sidecars {
            std::fs::write(file, b"left over").unwrap();
        }
        delete_local_account_data::execute(
            DeleteLocalAccountDataArgs { yes: true },
            &dir.opts(Some("+15550100")),
        )
        .await
        .unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(left.is_empty(), "left behind: {left:?}");
    }
}
