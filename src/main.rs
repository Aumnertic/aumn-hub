mod cli;
mod serve;

use std::{error::Error, io, process::ExitCode};

use aumn_hub::{config::Config, db::Db};
use clap::Parser;

use cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("aumn-hub: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    match &cli.command {
        Command::Init { listen, json } => {
            let config_path = cli.require_config_path("init")?;
            let created = aumn_hub::config::initialize_profile(&config_path, *listen)?;
            let mut stdout = io::stdout().lock();
            if *json {
                use std::io::Write as _;
                serde_json::to_writer(
                    &mut stdout,
                    &serde_json::json!({
                        "profile_dir": created.profile_dir,
                        "config": created.config_path,
                        "secrets": created.secrets_path,
                        "listen": created.listen.to_string(),
                    }),
                )?;
                writeln!(stdout)?;
            } else {
                use std::io::Write as _;
                writeln!(stdout, "{}", created.profile_dir.display())?;
            }
            return Ok(());
        }
        Command::Serve => {
            use tracing_subscriber::EnvFilter;
            let config_path = cli.require_config_path("serve")?;
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .with_writer(io::stderr)
                .init();
            let config = Config::load(&config_path)?;
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(serve::run(config));
        }
        Command::Backup { destination } => {
            let config_path = cli.require_config_path("backup")?;
            let config = Config::load(&config_path)?;
            Db::backup(&config.db_path, destination)?;
            return Ok(());
        }
        _ => {}
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(cli.run())
}
