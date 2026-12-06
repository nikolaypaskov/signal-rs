use color_eyre::Result;

#[derive(clap::Args)]
pub struct ListAccountsArgs {}

pub async fn execute(_args: ListAccountsArgs, global: &super::GlobalOpts) -> Result<()> {
    let accounts = super::account_databases(&global.data_dir())?;
    if accounts.is_empty() {
        println!("(no accounts found)");
    }
    for path in accounts {
        println!("{}", super::account_number(&path));
    }
    Ok(())
}
