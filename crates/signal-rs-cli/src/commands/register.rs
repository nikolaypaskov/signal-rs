use color_eyre::Result;

use signal_rs_manager::context::Context;
use signal_rs_manager::manager::{ManagerImpl, SignalManager};
use signal_rs_service::config::ServiceConfig;
use signal_rs_store::Database;
use signal_rs_store::passphrase;

#[derive(clap::Args)]
pub struct RegisterArgs {
    #[arg(help = "Phone number to register (e.g., +1234567890)")]
    pub phone: Option<String>,

    #[arg(long, help = "Use voice call instead of SMS for verification")]
    pub voice: bool,

    #[arg(long, help = "CAPTCHA token for rate-limit bypass")]
    pub captcha: Option<String>,
}

pub async fn execute(args: RegisterArgs, global: &super::GlobalOpts) -> Result<()> {
    let number = match (&args.phone, &global.account) {
        (Some(phone), Some(account)) if phone != account => {
            return Err(color_eyre::eyre::eyre!(
                "two numbers given ({phone} and -a {account}); give one"
            ));
        }
        (Some(number), _) | (None, Some(number)) => number.clone(),
        (None, None) => inquire::Text::new("Phone number (e.g., +1234567890):")
            .prompt()
            .map_err(|e| color_eyre::eyre::eyre!("prompt failed: {e}"))?,
    };

    if !number.starts_with('+') {
        return Err(color_eyre::eyre::eyre!("phone number must start with '+'"));
    }

    signal_rs_store::files::create_private_dir(&global.data_dir())?;
    let db_path = global.database_for(&number)?;

    // Registering again opens the existing database; a new one is asked for
    // twice, so that a typo does not lock it.
    let pp = if db_path.exists() {
        passphrase::resolve_passphrase(global.db_passphrase.as_deref())
    } else {
        passphrase::new_passphrase(global.db_passphrase.as_deref())
    }
    .map_err(|e| color_eyre::eyre::eyre!("passphrase prompt failed: {e}"))?;

    let store = Database::open_exclusive(&db_path, &pp)
        .map_err(|e| color_eyre::eyre::eyre!("failed to open database: {e}"))?;

    let environment = super::account_environment(&store, global.service_environment, true)?;
    let config = ServiceConfig::from_env(environment);
    let context = Context::unauthenticated(config, store);
    let manager = ManagerImpl::new(context);

    let spinner = indicatif::ProgressBar::new_spinner();
    spinner.set_message("Requesting verification code...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(100));

    manager
        .register(&number, args.voice, args.captcha.as_deref())
        .await
        .map_err(|e| color_eyre::eyre::eyre!("registration failed: {e}"))?;

    spinner.finish_with_message("Verification code sent!");

    let transport = if args.voice { "voice call" } else { "SMS" };
    eprintln!("Verification code sent via {transport} to {number}");
    eprintln!("Run `signal-rs verify <CODE>` to complete registration.");

    Ok(())
}
