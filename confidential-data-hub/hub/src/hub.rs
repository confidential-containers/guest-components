// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use std::path::{Path, PathBuf};

/// Base directory for CDH runtime data.
pub(crate) const CDH_BASE_DIR: &str = "/run/confidential-containers/cdh";

use async_trait::async_trait;
use const_format::concatcp;
use image_rs::{builder::ClientBuilder, config::ImageConfig, image::ImageClient};
use tokio::sync::{Mutex, OnceCell};
use tracing::{debug, info, warn};

#[cfg(feature = "ttrpc")]
use protos::ttrpc::aa::attestation_agent::{
    ExtendRuntimeMeasurementRequest, RuntimeMeasurementResult,
};
#[cfg(feature = "ttrpc")]
use protos::ttrpc::aa::attestation_agent_ttrpc::AttestationAgentServiceClient;

use crate::key_resolver::{KbcClient, KeyResolver, KmsClient};
use crate::storage::volume_type::Storage;
use crate::{image, secret, CdhConfig, DataHub, Error, Result};

/// Directory for KBC resources (credentials, etc.) fetched at init, see the `[[credentials]]`
/// sections in CDH's `config.toml` file, for an example, see `example.config.toml`.
const KBS_RESOURCE_STORAGE_DIR: &str = concatcp!(CDH_BASE_DIR, "/kbs");

pub struct Hub {
    key_resolver: KeyResolver,
    image_client: OnceCell<Mutex<ImageClient>>,
    #[cfg(feature = "ttrpc")]
    aa_client: OnceCell<Option<AttestationAgentServiceClient>>,
    config: CdhConfig,
}

impl Hub {
    pub async fn new(config: CdhConfig) -> Result<Self> {
        config
            .set_configuration_envs()
            .map_err(|e| Error::InitializationFailed(format!("set configuration envs: {e:?}")))?;

        let kbc_client = KbcClient::new(&config.kbc, &config.aa.aa_socket)
            .await
            .map_err(|e| Error::KbcClientInitialization { source: e.into() })?;

        let kms_client = match config.kms.clone() {
            Some(kms_config) => Some(KmsClient::new(kms_config).await.map_err(|e| {
                Error::InitializationFailed(format!("create KMS client failed: {e:?}"))
            })?),
            None => None,
        };

        let key_resolver = KeyResolver::new(kbc_client, kms_client);

        let hub = Self {
            key_resolver,
            config,
            image_client: OnceCell::const_new(),
            #[cfg(feature = "ttrpc")]
            aa_client: OnceCell::const_new(),
        };

        hub.init_kbs_resources().await?;

        Ok(hub)
    }

    pub(crate) async fn init_kbs_resources(&self) -> Result<()> {
        let credentials = &self.config.credentials;
        // check the validity of the credential paths.
        for credential in credentials {
            if !is_path_valid(&credential.path) {
                return Err(Error::InitializationFailed(format!(
                    "illegal path to put credential : {}",
                    credential.path
                )));
            }
        }

        tokio::fs::create_dir_all(KBS_RESOURCE_STORAGE_DIR)
            .await
            .map_err(|e| {
                Error::InitializationFailed(format!(
                    "Create {KBS_RESOURCE_STORAGE_DIR} dir failed {e:?}."
                ))
            })?;

        for credential in credentials {
            let content = self
                .key_resolver
                .get_secret(&credential.resource_uri, &Default::default())
                .await
                .map_err(|e| {
                    Error::InitializationFailed(format!("kbs client get resource failed: {e:?}"))
                })?;

            let target_path = PathBuf::from(&credential.path);

            debug!(
                "Get config item {} from KBS and put to {}",
                credential.resource_uri,
                target_path.as_os_str().to_string_lossy()
            );

            if let Some(parent) = target_path.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|e| {
                    Error::InitializationFailed(format!("create dir {parent:?} failed: {e:?}"))
                })?;
            }

            tokio::fs::write(target_path, &*content)
                .await
                .map_err(|e| {
                    Error::InitializationFailed(format!(
                        "write kbs initialization file failed: {e:?}"
                    ))
                })?;
        }

        Ok(())
    }
}

#[async_trait]
impl DataHub for Hub {
    async fn unseal_secret(&self, secret: Vec<u8>) -> Result<Vec<u8>> {
        info!("unseal secret called");

        let res = secret::unseal_secret(
            &secret,
            self.config.skip_sealed_secret_verification,
            &self.key_resolver,
        )
        .await?;

        Ok(res)
    }

    async fn unwrap_key(&self, annotation_packet: &[u8]) -> Result<Vec<u8>> {
        info!("unwrap key called");

        let lek = image::unwrap_key(annotation_packet, &self.key_resolver).await?;
        Ok(lek)
    }

    async fn get_resource(&self, uri: String) -> Result<Vec<u8>> {
        info!("get resource called: {uri}");
        let res = self
            .key_resolver
            .get_secret(&uri, &Default::default())
            .await
            .map_err(|e| Error::GetResource { source: e.into() })?;
        Ok(res.to_vec())
    }

    async fn secure_mount(&self, storage: Storage) -> Result<String> {
        info!("secure mount called");
        let res = storage
            .mount(
                &self.key_resolver,
                self.config.skip_sealed_secret_verification,
            )
            .await?;
        Ok(res)
    }

    async fn pull_image(&self, image_url: &str, bundle_path: &str) -> Result<String> {
        let client = self
            .image_client
            .get_or_try_init(
                || async move { initialize_image_client(self.config.image.clone()).await },
            )
            .await?;

        let image_info = client
            .lock()
            .await
            .pull_image(image_url, Path::new(bundle_path), &None, &None)
            .await?;

        #[cfg(not(feature = "ttrpc"))]
        warn!(
            "`ttrpc` feature is not enabled, so all runtime measurement extension will be skipped."
        );

        #[cfg(feature = "ttrpc")]
        {
            use anyhow::anyhow;
            use ttrpc::context::with_timeout;

            // 10 seconds in nanoseconds
            const EXTEND_RUNTIME_MEASUREMENT_TIMEOUT: i64 = 10 * 1000 * 1000 * 1000;

            let aa_client = self
                .aa_client
                .get_or_try_init(
                    || async move { initialize_aa_client(&self.config.aa.aa_socket).await },
                )
                .await?;

            let Some(aa_client) = aa_client else {
                warn!("Attestation Agent socket file not found, so all runtime measurement extension will be skipped.");
                return Ok(image_info.manifest_digest);
            };

            info!("Extend image pull event via AA's runtime measurement API...");
            debug!("The pulled image information: {image_info:?}");
            // The event follows definition in
            // https://github.com/confidential-containers/trustee/blob/main/kbs/docs/confidential-containers-eventlog.md#confidential-containers-event-spec
            let req = ExtendRuntimeMeasurementRequest {
                Domain: "github.com/confidential-containers".to_string(),
                Operation: "PullImage".to_string(),
                Content: format!(
                    r#"{{"image":"{image_url}", "digest":"{}"}}"#,
                    image_info.manifest_digest
                ),
                ..Default::default()
            };
            let res = aa_client
                .extend_runtime_measurement(with_timeout(EXTEND_RUNTIME_MEASUREMENT_TIMEOUT), &req)
                .await
                .map_err(|e| Error::AttestationAgentClientError {
                    source: anyhow!("failed to extend runtime measurement: {e:?}"),
                })?;

            match res
                .Result
                .enum_value()
                .map_err(|e| Error::AttestationAgentClientError {
                    source: anyhow!("failed to get runtime measurement result: {e:?}"),
                })? {
                RuntimeMeasurementResult::OK => {
                    info!("image pull event extended runtime measurement successfully");
                }
                RuntimeMeasurementResult::NOT_SUPPORTED => {
                    warn!("Current platform does not support runtime measurement, skipping runtime measurement extension.")
                }
                RuntimeMeasurementResult::NOT_ENABLED => {
                    warn!("Runtime measurement is not enabled in Attestation Agent configuration, skipping runtime measurement extension.")
                }
            }
        }

        Ok(image_info.manifest_digest)
    }
}

async fn initialize_image_client(config: ImageConfig) -> Result<Mutex<ImageClient>> {
    debug!("Image client lazy initializing...");

    let image_client = Into::<ClientBuilder>::into(config).build().await?;

    Ok(Mutex::new(image_client))
}

#[cfg(feature = "ttrpc")]
async fn initialize_aa_client(aa_socket: &str) -> Result<Option<AttestationAgentServiceClient>> {
    use anyhow::anyhow;

    let socket_path = aa_socket.strip_prefix("unix://").unwrap_or(aa_socket);
    if !Path::new(socket_path).exists() {
        return Ok(None);
    }

    let c = ttrpc::r#async::Client::connect(aa_socket)
        .await
        .map_err(|e| Error::AttestationAgentClientError {
            source: anyhow!("failed to connect to attestation agent: {e:?}"),
        })?;
    let client = AttestationAgentServiceClient::new(c);
    Ok(Some(client))
}

/// This function helps to check if a path is valid, including:
/// - it does not have any `..`
/// - it does not have any `.`
/// - it starts with [`KBS_RESOURCE_STORAGE_DIR`]
///
/// The checks are done avoid unexpected path attacks, such as putting a file
/// to random path in the guest.
fn is_path_valid(path: &str) -> bool {
    path.starts_with(KBS_RESOURCE_STORAGE_DIR) && !path.split('/').any(|it| it == ".." || it == ".")
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::{is_path_valid, KBS_RESOURCE_STORAGE_DIR};

    #[rstest]
    #[case("/etc/config.toml".into(), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/../../config.toml",), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/../../../config.toml"), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/./config.toml"), false)]
    #[case(format!("{KBS_RESOURCE_STORAGE_DIR}/kms-credential/aliyun/config.toml"), true)]
    fn path_valid(#[case] path: String, #[case] res: bool) {
        assert_eq!(is_path_valid(&path), res);
    }
}
