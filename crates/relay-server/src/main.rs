use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use relay_server::config::Config;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "2b2t-relay",
    version,
    about = "End-to-end encrypted direct message relay for Minecraft players"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the relay.
    Serve {
        #[arg(long, default_value = "/etc/2b2t-relay/config.toml")]
        config: PathBuf,
    },
    /// Check a config file and exit.
    CheckConfig {
        #[arg(long, default_value = "/etc/2b2t-relay/config.toml")]
        config: PathBuf,
    },
    /// Local test mode with a FAKE Mojang: anyone can log in as any name with the token
    /// `dev:<name>`. Never expose this to the internet.
    Dev {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value = "./dev-data")]
        data_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.cmd {
        Cmd::CheckConfig { config } => {
            let c = Config::load(&config)?;
            println!(
                "{}: OK (public_host = {}, listen = {})",
                config.display(),
                c.public_host,
                c.listen
            );
            for w in c.warnings() {
                println!("note: {w}");
            }
            Ok(())
        }
        Cmd::Serve { config } => {
            let c = Config::load(&config)?;
            tracing::info!(
                "2b2t-relay {} listening on {} for {}",
                env!("CARGO_PKG_VERSION"),
                c.listen,
                c.public_host
            );
            for w in c.warnings() {
                tracing::warn!("{w}");
            }
            let state = relay_server::build_state(c)?;
            relay_server::serve(state, None).await?;
            Ok(())
        }
        Cmd::Dev { listen, data_dir } => {
            if !listen.ip().is_loopback() {
                return Err("dev mode only listens on loopback addresses".into());
            }
            tracing::warn!(
                "DEV MODE: fake Mojang, anyone can log in as anyone. For local testing only."
            );
            let base = format!("http://{listen}/fake-mojang");
            let config: Config = toml::from_str(&format!(
                "public_host = \"{}\"\nlisten = \"{listen}\"\ndata_dir = {:?}\n[mojang]\nsession_url = \"{base}\"\nservices_url = \"{base}\"\n",
                listen.ip(),
                data_dir.display().to_string(),
            ))?;
            let fake = relay_server::mojang::fake::FakeMojang::new();
            let extra = axum::Router::new().nest("/fake-mojang", fake.router());
            tracing::info!("relay at ws://{listen}/ws, fake Mojang at {base}");
            let state = relay_server::build_state(config)?;
            relay_server::serve(state, Some(extra)).await?;
            Ok(())
        }
    }
}
