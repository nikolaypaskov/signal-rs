use color_eyre::Result;

use signal_rs_manager::context::Context;
use signal_rs_manager::manager::{ManagerImpl, SignalManager};
use signal_rs_service::config::ServiceConfig;
use signal_rs_store::Database;
use signal_rs_store::passphrase;

#[derive(clap::Args)]
pub struct VerifyArgs {
    #[arg(help = "Verification code received via SMS or voice")]
    pub code: String,

    #[arg(long, help = "Registration lock PIN")]
    pub pin: Option<String>,

    #[arg(short, long, help = "Account phone number (the same as the global -a)")]
    pub phone: Option<String>,
}

pub async fn execute(args: VerifyArgs, global: &super::GlobalOpts) -> Result<()> {
    let db_path = match (&args.phone, &global.account) {
        (Some(phone), Some(account)) if phone != account => {
            return Err(color_eyre::eyre::eyre!(
                "two numbers given (--phone {phone} and -a {account}); give one"
            ));
        }
        (Some(phone), _) => {
            let path = global.database_for(phone)?;
            if !path.exists() {
                return Err(color_eyre::eyre::eyre!(
                    "no account database at {} - run `signal-rs register` first",
                    path.display()
                ));
            }
            path
        }
        (None, _) => global.account_database()?,
    };

    let passphrase = passphrase::resolve_passphrase(global.db_passphrase.as_deref())
        .map_err(|e| color_eyre::eyre::eyre!("passphrase resolution failed: {e}"))?;

    let store = Database::open_exclusive(&db_path, &passphrase)
        .map_err(|e| color_eyre::eyre::eyre!("failed to open database: {e}"))?;

    let environment = super::account_environment(&store, global.service_environment, false)?;
    let config = ServiceConfig::from_env(environment);
    let context = Context::unauthenticated(config, store);
    let manager = ManagerImpl::new(context);

    let spinner = indicatif::ProgressBar::new_spinner();
    spinner.set_message("Verifying code and registering account...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(100));

    manager
        .verify(&args.code, args.pin.as_deref())
        .await
        .map_err(|e| color_eyre::eyre::eyre!("verification failed: {e}"))?;

    spinner.finish_with_message("Account registered!");

    let aci = manager
        .get_self_uuid()
        .await
        .map(|u| u.to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    eprintln!("Account registered successfully.");
    eprintln!("ACI: {aci}");

    Ok(())
}
