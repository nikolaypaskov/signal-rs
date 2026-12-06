use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "signal-rs",
    version,
    about = "A modern Signal messenger CLI client",
    long_about = "signal-rs is a fast, modern command-line client for Signal messenger.\nBuilt in Rust for performance and reliability.",
    after_help = "Use `signal-rs <COMMAND> --help` for more information about a command."
)]
pub struct Cli {
    #[arg(
        short,
        long,
        global = true,
        help = "Account phone number (e.g., +1234567890)"
    )]
    pub account: Option<String>,

    #[arg(
        short,
        long,
        global = true,
        help = "Config directory",
        env = "SIGNAL_RS_CONFIG"
    )]
    pub config: Option<String>,

    #[arg(
        short,
        long,
        global = true,
        default_value = "plain",
        help = "Output format"
    )]
    pub output: OutputFormat,

    #[arg(
        short,
        long,
        global = true,
        action = clap::ArgAction::Count,
        help = "Increase verbosity (-v, -vv, -vvv)"
    )]
    pub verbose: u8,

    #[arg(long, global = true, help = "Log to file")]
    pub log_file: Option<String>,

    #[arg(
        long,
        global = true,
        help = "Service environment for a new account [default: live]; an existing account stays on its own"
    )]
    pub service_environment: Option<ServiceEnvironment>,

    #[arg(
        long,
        global = true,
        env = "SIGNAL_RS_DB_PASSPHRASE",
        hide_env_values = true,
        help = "Database encryption passphrase"
    )]
    pub db_passphrase: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(ValueEnum, Clone, Debug)]
pub enum OutputFormat {
    Plain,
    Json,
    Table,
}

#[derive(ValueEnum, Clone, Debug)]
pub enum ServiceEnvironment {
    Live,
    Staging,
}

#[derive(Subcommand)]
pub enum Command {
    /// Register a new account
    Register(crate::commands::register::RegisterArgs),
    /// Verify registration code
    Verify(crate::commands::verify::VerifyArgs),
    /// Link as secondary device
    Link(crate::commands::link::LinkArgs),
    /// Send a message
    Send(crate::commands::send::SendArgs),
    /// Receive messages
    Receive(crate::commands::receive::ReceiveArgs),
    /// List contacts
    ListContacts(crate::commands::list_contacts::ListContactsArgs),
    /// List groups
    ListGroups(crate::commands::list_groups::ListGroupsArgs),
    /// List linked devices
    ListDevices(crate::commands::list_devices::ListDevicesArgs),
    /// List identity keys
    ListIdentities(crate::commands::list_identities::ListIdentitiesArgs),
    /// Update your profile
    UpdateProfile(crate::commands::update_profile::UpdateProfileArgs),
    /// Create or update a group
    UpdateGroup(crate::commands::update_group::UpdateGroupArgs),
    /// Block a contact or group
    Block(crate::commands::block::BlockArgs),
    /// Unblock a contact or group
    Unblock(crate::commands::unblock::UnblockArgs),
    /// Trust an identity
    Trust(crate::commands::trust::TrustArgs),
    /// Send a reaction
    SendReaction(crate::commands::send_reaction::SendReactionArgs),
    /// Delete a message remotely
    RemoteDelete(crate::commands::remote_delete::RemoteDeleteArgs),
    /// Send a typing indicator
    SendTyping(crate::commands::send_typing::SendTypingArgs),
    /// Send a read receipt
    SendReceipt(crate::commands::send_receipt::SendReceiptArgs),
    /// Run in daemon/persistent mode
    Daemon(crate::commands::daemon::DaemonArgs),
    /// Create a poll
    SendPollCreate(crate::commands::send_poll_create::SendPollCreateArgs),
    /// Vote on a poll
    SendPollVote(crate::commands::send_poll_vote::SendPollVoteArgs),
    /// Terminate a poll
    SendPollTerminate(crate::commands::send_poll_terminate::SendPollTerminateArgs),
    /// Get user registration status
    GetUserStatus(crate::commands::get_user_status::GetUserStatusArgs),
    /// Join a group via invite link
    JoinGroup(crate::commands::join_group::JoinGroupArgs),
    /// Leave a group
    QuitGroup(crate::commands::quit_group::QuitGroupArgs),
    /// Upload a sticker pack
    UploadStickerPack(crate::commands::upload_sticker_pack::UploadStickerPackArgs),
    /// Install a sticker pack
    AddStickerPack(crate::commands::add_sticker_pack::AddStickerPackArgs),
    /// List sticker packs
    ListStickerPacks(crate::commands::list_sticker_packs::ListStickerPacksArgs),
    /// Add a linked device
    AddDevice(crate::commands::add_device::AddDeviceArgs),
    /// Remove a linked device
    RemoveDevice(crate::commands::remove_device::RemoveDeviceArgs),
    /// Update a linked device
    UpdateDevice(crate::commands::update_device::UpdateDeviceArgs),
    /// Look up a user by username
    Lookup(crate::commands::lookup::LookupArgs),
    /// Set phone number discoverability
    SetDiscoverability(crate::commands::set_discoverability::SetDiscoverabilityArgs),
    /// Set registration lock PIN
    SetPin(crate::commands::set_pin::SetPinArgs),
    /// Remove registration lock PIN
    RemovePin(crate::commands::remove_pin::RemovePinArgs),
    /// Update contact
    UpdateContact(crate::commands::update_contact::UpdateContactArgs),
    /// Remove a contact
    RemoveContact(crate::commands::remove_contact::RemoveContactArgs),
    /// Update account settings
    UpdateAccount(crate::commands::update_account::UpdateAccountArgs),
    /// Update configuration
    UpdateConfiguration(crate::commands::update_configuration::UpdateConfigurationArgs),
    /// Search messages
    Search(crate::commands::search::SearchArgs),
    /// Show message history for a conversation
    History(crate::commands::history::HistoryArgs),
    /// Backup or restore messages, contacts, and groups
    Backup(crate::commands::backup::BackupArgs),
    /// Show account status
    Status(crate::commands::status::StatusArgs),
    /// Get attachment
    GetAttachment(crate::commands::get_attachment::GetAttachmentArgs),
    /// Get avatar
    GetAvatar(crate::commands::get_avatar::GetAvatarArgs),
    /// Get sticker
    GetSticker(crate::commands::get_sticker::GetStickerArgs),
    /// Request sync data from primary device
    SendSyncRequest(crate::commands::send_sync_request::SendSyncRequestArgs),
    /// Send contacts to linked devices
    SendContacts(crate::commands::send_contacts::SendContactsArgs),
    /// Submit rate limit challenge
    SubmitRateLimitChallenge(
        crate::commands::submit_rate_limit_challenge::SubmitRateLimitChallengeArgs,
    ),
    /// Respond to message request
    SendMessageRequestResponse(
        crate::commands::send_message_request_response::SendMessageRequestResponseArgs,
    ),
    /// Send payment notification
    SendPaymentNotification(
        crate::commands::send_payment_notification::SendPaymentNotificationArgs,
    ),
    /// Start phone number change
    StartChangeNumber(crate::commands::start_change_number::StartChangeNumberArgs),
    /// Finish phone number change
    FinishChangeNumber(crate::commands::finish_change_number::FinishChangeNumberArgs),
    /// Unregister this device (a linked device removes itself); --delete-account deletes the account
    Unregister(crate::commands::unregister::UnregisterArgs),
    /// Delete local account data
    DeleteLocalAccountData(crate::commands::delete_local_account_data::DeleteLocalAccountDataArgs),
    /// Purge all sessions and pre-keys, then re-upload fresh keys
    ResetSession(crate::commands::reset_session::ResetSessionArgs),
    /// List accounts
    ListAccounts(crate::commands::list_accounts::ListAccountsArgs),
    /// Generate shell completions
    Completions(crate::commands::completions::CompletionsArgs),
    /// Launch TUI mode
    #[command(name = "tui")]
    Tui,
    /// Show version information
    Version,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    /// The shortest command line clap accepts for `command`: each
    /// required argument with a value it allows.
    fn minimal_args(command: &clap::Command) -> Vec<String> {
        let mut args = Vec::new();
        for arg in command.get_arguments().filter(|a| a.is_required_set()) {
            let value = arg
                .get_possible_values()
                .first()
                .map(|v| v.get_name().to_owned())
                // Parses as text and as a number.
                .unwrap_or_else(|| "1".to_owned());
            if arg.is_positional() {
                args.push(value);
            } else if let Some(long) = arg.get_long() {
                args.push(format!("--{long}"));
                if arg.get_action().takes_values() {
                    args.push(value);
                }
            }
        }
        args
    }

    /// Every subcommand, as the words that select it, with the minimal
    /// arguments of each level.
    fn every_command_line() -> Vec<Vec<String>> {
        fn walk(command: &clap::Command, prefix: Vec<String>, out: &mut Vec<Vec<String>>) {
            for sub in command.get_subcommands() {
                let mut line = prefix.clone();
                line.push(sub.get_name().to_owned());
                line.extend(minimal_args(sub));
                if sub.has_subcommands() {
                    walk(sub, line, out);
                } else {
                    out.push(line);
                }
            }
        }
        let mut out = Vec::new();
        walk(&Cli::command(), vec!["signal-rs".to_owned()], &mut out);
        out
    }

    #[test]
    fn every_subcommand_parses_with_minimal_arguments() {
        let lines = every_command_line();
        assert!(lines.len() > 50, "found only {} commands", lines.len());
        let mut failures = Vec::new();
        for line in &lines {
            // A definition clash panics while the arguments are read into
            // the structs, so catch it per command and report them all.
            let parsed = std::panic::catch_unwind(|| Cli::try_parse_from(line));
            match parsed {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => failures.push(format!("{}: {}", line.join(" "), e.kind())),
                Err(panic) => failures.push(format!(
                    "{}: panicked: {}",
                    line.join(" "),
                    panic
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| panic.downcast_ref::<&str>().copied())
                        .unwrap_or("?")
                )),
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
