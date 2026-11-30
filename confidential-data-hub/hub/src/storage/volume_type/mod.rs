// Copyright (c) 2023 Intel
//
// SPDX-License-Identifier: Apache-2.0
//

#[cfg(feature = "aliyun")]
pub mod aliyun;
pub mod blockdevice;

use std::{collections::HashMap, str::FromStr};

use super::error::Result;

use crate::key_resolver::{KeyResolver, KeyResolverError};
use crate::secret::{self, SecretError};
use async_trait::async_trait;
use kms::Annotations;
use serde::Deserialize;
use strum::EnumString;
use thiserror::Error;
use tracing::debug;
use zeroize::Zeroizing;

/// Error resolving a storage key reference.
#[derive(Error, Debug)]
pub enum KeyError {
    #[error("failed to unseal sealed secret: {0}")]
    UnsealSecret(#[from] SecretError),

    #[error("failed to resolve key: {0}")]
    ResolveKey(#[from] KeyResolverError),

    #[error("required key `{0}` was not resolved")]
    MissingKey(&'static str),
}

/// Resolve a storage key reference to plaintext bytes.
///
/// - `sealed.*`: unseal a sealed secret through the top-level secret module.
/// - `kbs://`, `file://`, `kms://`: resolve through the key resolver.
///
/// Only called by `resolve_keys`; plugins never resolve keys themselves.
pub(crate) async fn get_plaintext_key(
    key_uri: &str,
    key_resolver: &KeyResolver,
    skip_verification: bool,
) -> std::result::Result<Zeroizing<Vec<u8>>, KeyError> {
    let key = if key_uri.starts_with("sealed.") {
        debug!("get key from sealed secret");
        secret::unseal_secret(key_uri.as_bytes(), skip_verification, key_resolver).await?
    } else {
        debug!("get key from {key_uri}");
        key_resolver
            .get_secret(key_uri, &Annotations::default())
            .await?
            .to_vec()
    };
    Ok(Zeroizing::new(key))
}

/// A key a storage plugin needs, declared before mounting.
pub struct KeyRequest {
    /// Plugin-defined slot name used to look up the resolved key, e.g. "key".
    pub slot: &'static str,
    /// Key reference: `sealed.*`, `kbs://`, `file://` or `kms://`.
    pub uri: String,
}

/// Plaintext keys resolved by the top layer, indexed by slot. Values are
/// zeroized on drop. This is just a `HashMap`; plugins look up by slot.
pub type ResolvedKeys = HashMap<&'static str, Zeroizing<Vec<u8>>>;

/// Phase B: Resolve every requested key through the single key-resolution path,
/// before any mount side effect happens.
pub(crate) async fn resolve_keys(
    requests: &[KeyRequest],
    key_resolver: &KeyResolver,
    skip_verification: bool,
) -> std::result::Result<ResolvedKeys, KeyError> {
    let mut keys = ResolvedKeys::new();
    for request in requests {
        let key = get_plaintext_key(&request.uri, key_resolver, skip_verification).await?;
        keys.insert(request.slot, key);
    }
    Ok(keys)
}

#[derive(EnumString, PartialEq, Debug)]
pub enum Volume {
    #[cfg(feature = "aliyun")]
    #[strum(serialize = "alibaba-cloud-oss")]
    AliOss,

    #[strum(serialize = "block-device")]
    BlockDevice,
}

/// Indicating a mount point and its parameters.
#[derive(PartialEq, Clone, Debug, Deserialize)]
pub struct Storage {
    /// Driver name of the mount plugin.
    pub volume_type: String,

    /// A key-value map to provide extra mount settings.
    pub options: HashMap<String, String>,

    /// A flag set to provide extra mount settings. This vector can also
    /// contain string type parameters.
    pub flags: Vec<String>,

    /// The target mount point.
    pub mount_point: String,
}

#[async_trait]
pub trait SecureMount: Send {
    /// Phase A: Parse `options` and declare which keys this volume needs.
    fn key_requests(&self, options: &HashMap<String, String>) -> Result<Vec<KeyRequest>>;

    /// Phase C: mount the volume to `mount_point` using already-resolved `keys`.
    async fn mount(
        &mut self,
        options: &HashMap<String, String>,
        keys: &ResolvedKeys,
        flags: &[String],
        mount_point: &str,
    ) -> Result<()>;
}

impl Storage {
    pub async fn mount(
        &self,
        key_resolver: &KeyResolver,
        skip_verification: bool,
    ) -> Result<String> {
        let mut plugin: Box<dyn SecureMount> = match Volume::from_str(&self.volume_type)? {
            #[cfg(feature = "aliyun")]
            Volume::AliOss => Box::new(aliyun::Oss::default()),
            Volume::BlockDevice => Box::new(blockdevice::BlockDevice::default()),
        };

        // Phase A: the plugin declares which keys it needs (pure, no side effects).
        let requests = plugin.key_requests(&self.options)?;
        // Phase B: resolve all keys up front, before any mount side effect.
        let keys = resolve_keys(&requests, key_resolver, skip_verification).await?;
        // Phase C: mount with the resolved keys.
        plugin
            .mount(&self.options, &keys, &self.flags, &self.mount_point)
            .await?;
        Ok(self.mount_point.clone())
    }
}
