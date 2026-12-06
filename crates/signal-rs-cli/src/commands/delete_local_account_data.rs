use std::path::Path;

use color_eyre::Result;
use color_eyre::eyre::eyre;

use super::GlobalOpts;

#[derive(clap::Args)]
pub struct DeleteLocalAccountDataArgs {
    #[arg(long, help = "Confirm deletion without prompting")]
    pub yes: bool,
}

pub async fn execute(args: DeleteLocalAccountDataArgs, global: &GlobalOpts) -> Result<()> {
    // Never "the only account": deleting needs the account named.
    let account = global
        .account
        .as_deref()
        .ok_or_else(|| eyre!("name the account to delete with -a <number>"))?;
    let db_path = global.database_for(account)?;

    if !db_path.exists() {
        eprintln!("No database found at {}", db_path.display());
        return Ok(());
    }

    if !args.yes {
        let confirm = inquire::Confirm::new(&format!(
            "Delete local account data at {}?",
            db_path.display()
        ))
        .with_default(false)
        .prompt()
        .map_err(|e| eyre!("prompt failed: {e}"))?;

        if !confirm {
            eprintln!("Cancelled.");
            return Ok(());
        }
    }

    delete_account_files(&db_path)?;
    eprintln!("Local account data deleted: {}", db_path.display());
    Ok(())
}

/// Delete an account's database with its write-ahead log, shared-memory
/// and lock files, unless another process is using the account.
pub(crate) fn delete_account_files(db_path: &Path) -> Result<()> {
    let lock = signal_rs_store::InstanceLock::acquire(db_path).map_err(|e| eyre!("{e}"))?;
    for suffix in ["", "-wal", "-shm"] {
        let mut path = db_path.as_os_str().to_owned();
        path.push(suffix);
        remove_if_exists(Path::new(&path))?;
    }
    let lock_path = lock.path().to_owned();
    remove_if_exists(&lock_path)?;
    drop(lock);
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(eyre!("failed to delete {}: {e}", path.display())),
    }
}
