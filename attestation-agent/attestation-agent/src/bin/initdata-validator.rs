// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0
//

//! Check the initdata of this guest once, before the services that rely on it start.
//!
//! Reads the initdata TOML from stdin. Exits with 0 if it is bound to the platform, and with a
//! non-zero code and a message on stderr otherwise.

use anyhow::{Context, Result};
use attestation_agent::{
    AttestationAgent,
    config::{Config, DEFAULT_LOG_LEVEL, EventlogConfig},
    initdata::Initdata,
};
use clap::Parser;
use tracing_subscriber::{EnvFilter, fmt::Subscriber};

#[derive(Debug, Parser)]
#[command(author)]
struct Cli {
    /// The PCR to extend when the initdata is bound by an `InitData` event in the eventlog.
    /// Should be the `eventlog_config.init_pcr` AA is started with, so that this event and
    /// AA's later ones go to the same register.
    #[arg(long, default_value_t = EventlogConfig::default().init_pcr)]
    init_pcr: u64,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config {
        eventlog_config: EventlogConfig {
            init_pcr: cli.init_pcr,
        },
        ..Default::default()
    };

    let env_filter = match std::env::var_os("RUST_LOG") {
        Some(_) => EnvFilter::try_from_default_env().context("RUST_LOG is present but invalid")?,
        None => EnvFilter::new(DEFAULT_LOG_LEVEL),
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
