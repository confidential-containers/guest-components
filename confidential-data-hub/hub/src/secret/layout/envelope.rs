// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

pub use kms::Annotations;

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto::WrapType;
use kms::ProviderSettings;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::key_resolver::{KeyResolver, KeyResolverError, UnwrapParams};

pub type Result<T> = std::result::Result<T, EnvelopeError>;

#[derive(Error, Debug)]
pub enum EnvelopeError {
    #[error("base64 decoding failed when {context}")]
    Base64DecodeFailed {
        #[source]
        source: base64::DecodeError,
        context: &'static str,
    },

    #[error("resolve envelope key failed")]
    KeyResolver(#[from] KeyResolverError),

    #[error("decrypt envelope")]
    Decrypt(#[from] anyhow::Error),
}

/// An Envelope Secret is a secret encrypted by digital envelope mechanism.
/// It can be described as
///
/// {Enc(KMS, DEK), Enc(DEK, secret), paras...}
///
/// where Enc(A,B) means use key A to encrypt B
///
/// The fields inside this Struct will be flattened in a Secret wrapper.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
pub struct EnvelopeSecret {
    /// key id to locate the key inside KMS
    pub key_id: String,

    /// Encrypted DEK by key inside KMS
    pub encrypted_key: String,

    /// Encrypted data (secret) by DEK
    pub encrypted_data: String,

    /// Encryption scheme of the Encrypted data by DEK
    pub wrap_type: WrapType,

    /// IV of encrypted_data, if used
    pub iv: String,

    /// decryptor driver of the secret
    pub provider: String,

    /// **To be Deprecated**.
    ///
    /// KMS client construction parameters come from the `[kms]` section of the CDH config.
    /// A non-empty value here is ignored with a warning.
    #[serde(default)]
    pub provider_settings: ProviderSettings,

    /// KMS specific fields to locate the Key inside KMS
    pub annotations: Annotations,
}

impl EnvelopeSecret {
    pub(crate) async fn unseal(&self, key_resolver: &KeyResolver) -> Result<Vec<u8>> {
        if !self.provider_settings.is_empty() {
            warn!(
                "`provider_settings` in the sealed secret is ignored. KMS client settings come from the `[kms]` section of the CDH config"
            );
        }
        key_resolver.warn_if_kms_provider_mismatch(&self.provider);

        let dek = key_resolver
            .unwrap_key(
                &format!("kms://{}", self.key_id),
                &self.encrypted_key,
                UnwrapParams {
                    annotations: self.annotations.clone(),
                    ..Default::default()
                },
            )
            .await?;

        // get plaintext of secret
        let iv = STANDARD
            .decode(&self.iv)
            .map_err(|e| EnvelopeError::Base64DecodeFailed {
                context: "decode iv",
                source: e,
            })?;
        let encrypted_data = STANDARD.decode(&self.encrypted_data).map_err(|e| {
            EnvelopeError::Base64DecodeFailed {
                context: "decode encrypted_data",
                source: e,
            }
        })?;
        let plaintext = crypto::decrypt(dek, encrypted_data, iv, self.wrap_type.clone())?;
        Ok(plaintext)
    }
}
