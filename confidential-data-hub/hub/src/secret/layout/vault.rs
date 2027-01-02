// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::key_resolver::{KeyResolver, KeyResolverError};
pub use kms::Annotations;
pub use kms::ProviderSettings;

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("resolve vault secret failed")]
    KeyResolver(#[from] KeyResolverError),
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
pub struct VaultSecret {
    /// The id of this secret
    pub name: String,

    /// decryptor driver of the secret
    pub provider: String,

    /// **To be Deprecated**.
    ///
    /// KMS client construction parameters come from the `[kms]` section of the CDH config.
    /// A non-empty value here is ignored with a warning.
    #[serde(default)]
    pub provider_settings: ProviderSettings,

    /// Other fields used to fetch the secret
    pub annotations: Annotations,
}

impl VaultSecret {
    pub(crate) async fn unseal(&self, key_resolver: &KeyResolver) -> Result<Vec<u8>> {
        if !self.provider_settings.is_empty() {
            warn!(
                "`provider_settings` in the sealed secret is ignored; \
                 KMS client settings come from the `[kms]` section of the CDH config"
            );
        }

        let secret = if self.provider.eq_ignore_ascii_case("kbs") {
            key_resolver
                .get_secret(&self.name, &Annotations::default())
                .await?
        } else {
            key_resolver.warn_if_kms_provider_mismatch(&self.provider);
            key_resolver
                .get_secret(&format!("kms://{}", self.name), &self.annotations)
                .await?
        };

        Ok(secret.to_vec())
    }
}
