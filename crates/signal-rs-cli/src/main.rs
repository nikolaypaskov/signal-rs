use clap::Parser;
use color_eyre::Result;

mod cli;
mod commands;
mod output;

fn main() -> Result<()> {
    color_eyre::install()?;
    let cli = cli::Cli::parse();

    // Setup logging
    let filter = match cli.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let logs = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| filter.into()),
    );
    match &cli.log_file {
        Some(path) => logs
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(open_log_file(path)?))
            .init(),
        None => logs.init(),
    }

    // Build tokio runtime and dispatch
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(commands::dispatch(cli))
}

/// Open `--log-file` for appending; a file it creates only its owner can
/// read, as logs name accounts and contacts.
fn open_log_file(path: &str) -> Result<std::fs::File> {
    signal_rs_store::files::private_open_options()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| color_eyre::eyre::eyre!("cannot open log file {path}: {e}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_log_file_is_private_and_appended_to() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("signal-rs-log-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let path_str = path.to_str().unwrap();

        super::open_log_file(path_str)
            .unwrap()
            .write_all(b"one\n")
            .unwrap();
        super::open_log_file(path_str)
            .unwrap()
            .write_all(b"two\n")
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_file(&path).unwrap();
    }
}
