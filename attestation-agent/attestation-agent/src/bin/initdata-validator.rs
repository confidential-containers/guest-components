// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0
//

//! Check the initdata of this guest once, before the services that rely on it start.
//!
//! Reads the initdata TOML from stdin. Exits with 0 if it is bound to the platform, and with a
//! non-zero code and a message on stderr otherwise.

use anyhow::{Context, Result};
use attestation_agent::{AttestationAgent, config::Config, initdata::Initdata};
use clap::Parser;
use tracing_subscriber::{EnvFilter, fmt::Subscriber};

#[derive(Debug, Parser)]
#[command(author)]
struct Cli {
    /// Path to the config file of Attestation Agent, for its eventlog settings. Must be the one
    /// AA is started with.
    ///
    /// Example: `--config-file /etc/attestation-agent.conf`
    #[arg(short, long)]
    config_file: Option<String>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let (config, _) = Config::from_file(cli.config_file)?;

    let env_filter = match std::env::var_os("RUST_LOG") {
        Some(_) => EnvFilter::try_from_default_env().context("RUST_LOG is present but invalid")?,
        None => EnvFilter::try_new(&config.log.level)
            .context(format!("Invalid log level: {}", config.log.level))?,
    };
    Subscriber::builder()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();

    let initdata_toml = std::io::read_to_string(std::io::stdin()).context("read initdata toml")?;
    let (initdata, digest) = Initdata::parse_and_get_digest(&initdata_toml)?;

    let mut aa = AttestationAgent::new(config).context("detect the platform")?;
    // Open the eventlog first, so that initdata measured into it starts from a recovered log.
    aa.init().await.context("open the eventlog")?;
    aa.ensure_init_data_bound(initdata.algorithm, &digest).await
}
