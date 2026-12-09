// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

//! KBC backends used by the CDH key resolver.

pub mod offline_fs;

use std::sync::Arc;

use async_trait::async_trait;
pub use resource_uri::ResourceUri;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::KbcConfig;

#[derive(Error, Debug)]
pub enum KbcError {
    #[error("Offline FS KBC Error: {source}")]
    OfflineFsKbcError {
        #[source]
        source: anyhow::Error,
    },

    #[error("Malformed resource URI: {0}")]
    MalformedResourceUri(String),

}

pub type Result<T> = std::result::Result<T, KbcError>;

#[async_trait]
pub trait Kbc: Send + Sync {
    async fn get_resource(&mut self, _rid: ResourceUri) -> anyhow::Result<Vec<u8>>;
}

pub enum KbcClient {
    OfflineFs(Arc<Mutex<offline_fs::OfflineFsKbc>>),
}

impl KbcClient {
    pub async fn new(kbc_config: &KbcConfig, _aa_socket: &str) -> Result<Self> {
        let kbc_client = match kbc_config {
            KbcConfig::OfflineFs {} => KbcClient::OfflineFs(Arc::new(Mutex::new(
                offline_fs::OfflineFsKbc::new()
                    .await
                    .map_err(|e| KbcError::OfflineFsKbcError { source: e })?,
            ))),
        };

        Ok(kbc_client)
    }

    pub async fn get_resource(&self, name: &str) -> Result<Vec<u8>> {
        let resource_uri = ResourceUri::try_from(name)
            .map_err(|_| KbcError::MalformedResourceUri(name.to_string()))?;

        match self {
            KbcClient::OfflineFs(c) => c
                .lock()
                .await
                .get_resource(resource_uri)
                .await
                .map_err(|e| KbcError::OfflineFsKbcError { source: e }),
        }
    }
}
