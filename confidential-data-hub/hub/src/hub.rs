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
use resource_uri::ResourceUri;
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

/// Directory for startup resources, including KMS credentials.
/// See `[[credentials]]` in `example.config.toml` for configuration examples.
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

        let mut hub = Self {
            key_resolver: KeyResolver::new(kbc_client, None),
            config,
            image_client: OnceCell::const_new(),
            #[cfg(feature = "ttrpc")]
            aa_client: OnceCell::const_new(),
        };

        // KMS constructors may read credentials fetched through KBC or file URIs.
        hub.init_resources(false).await?;

        if let Some(kms_config) = hub.config.kms.clone() {
            let kms_client = KmsClient::new(kms_config).await.map_err(|e| {
                Error::InitializationFailed(format!("failed to create KMS client: {e:?}"))
            })?;
            hub.key_resolver.set_kms_client(kms_client);
        }

        // KMS-backed startup resources require the configured client to be ready.
        hub.init_resources(true).await?;

        Ok(hub)
    }

    async fn init_resources(&self, kms_resources: bool) -> Result<()> {
        // Validate all destinations before fetching any startup resources.
        for credential in &self.config.credentials {
            if !is_path_valid(&credential.path) {
                return Err(Error::InitializationFailed(format!(
                    "invalid credential path: {}",
                    credential.path
                )));
            }
        }

        let credentials: Vec<_> = self
            .config
            .credentials
            .iter()
            .filter(|credential| credential.resource_uri.starts_with("kms://") == kms_resources)
            .collect();
        if credentials.is_empty() {
            return Ok(());
        }

        tokio::fs::create_dir_all(KBS_RESOURCE_STORAGE_DIR)
            .await
            .map_err(|e| {
                Error::InitializationFailed(format!(
                    "failed to create directory {KBS_RESOURCE_STORAGE_DIR}: {e:?}",
                ))
            })?;

        for credential in credentials {
            let content = self
                .key_resolver
                .get_secret(&credential.resource_uri, &Default::default())
                .await
                .map_err(|e| {
                    Error::InitializationFailed(format!(
                        "failed to retrieve startup resource: {e:?}"
                    ))
                })?;

            let target_path = PathBuf::from(&credential.path);

            debug!(
                "Fetch configured resource {} and write it to {}",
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
                    Error::InitializationFailed(format!("failed to write startup resource: {e:?}"))
                })?;
        }

        Ok(())
    }
}

#[async_trait]
impl DataHub for Hub {
    async fn unseal_secret(&self, secret: Vec<u8>) -> Result<Vec<u8>> {
        info!("unseal secret called");

        let res = secret::unseal_secret(&secret).await?;

        Ok(res)
    }

    async fn unwrap_key(&self, annotation_packet: &[u8]) -> Result<Vec<u8>> {
        info!("unwrap key called");

        let lek = image::unwrap_key(annotation_packet).await?;
        Ok(lek)
    }

    async fn get_resource(&self, uri: String) -> Result<Vec<u8>> {
        info!("get resource called: {uri}");
        // File URIs are for internal consumers, not the public resource API.
        if ResourceUri::try_from(uri.as_str()).is_err() && !uri.starts_with("kms://") {
            return Err(Error::GetResource {
                source: anyhow::anyhow!("GetResource only accepts KBS and KMS URIs"),
            });
        }
        let res = self
            .key_resolver
            .get_secret(&uri, &Default::default())
            .await
            .map_err(|e| Error::GetResource { source: e.into() })?;
        Ok(res.to_vec())
    }

    async fn secure_mount(&self, storage: Storage) -> Result<String> {
        info!("secure mount called");
        let res = storage.mount().await?;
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
/// These checks restrict credential paths to reduce the risk of writing
/// outside the intended directory.
fn is_path_valid(path: &str) -> bool {
    path.starts_with(KBS_RESOURCE_STORAGE_DIR) && !path.split('/').any(|it| it == ".." || it == ".")
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, sync::Arc};

    use async_trait::async_trait;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use image_rs::config::ImageConfig;
    use rstest::rstest;
    use serial_test::serial;

    use super::{is_path_valid, Hub, KBS_RESOURCE_STORAGE_DIR};
    use crate::key_resolver::{
        kbc::offline_fs::EXTRA_FILE_PATH_ENV_VAR, KbcClient, KeyResolver, KmsClient,
    };
    use crate::{AaConfig, CdhConfig, Credential, DataHub, Error, KbcConfig, KmsConfig, LogConfig};

    struct RestoreEnv(Vec<(&'static str, Option<OsString>)>);

    impl RestoreEnv {
        fn new(names: &[&'static str]) -> Self {
            Self(
                names
                    .iter()
                    .map(|&name| (name, std::env::var_os(name)))
                    .collect(),
            )
        }
    }

    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            for (name, value) in &self.0 {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    fn test_config() -> CdhConfig {
        CdhConfig {
            log: LogConfig::default(),
            aa: AaConfig::default(),
            kbc: KbcConfig::OfflineFs {},
            kms: None,
            credentials: vec![],
            image: ImageConfig::default(),
            socket: "unix:///tmp/test-cdh.sock".into(),
            skip_sealed_secret_verification: false,
        }
    }

    async fn test_hub() -> Hub {
        let kbc = KbcClient::new(&KbcConfig::OfflineFs {}, "").await.unwrap();
        Hub {
            key_resolver: KeyResolver::new(kbc, None),
            config: test_config(),
            image_client: Default::default(),
            #[cfg(feature = "ttrpc")]
            aa_client: Default::default(),
        }
    }

    struct MockKms;

    #[async_trait]
    impl kms::Getter for MockKms {
        async fn get_secret(&self, name: &str, _: &kms::Annotations) -> kms::Result<Vec<u8>> {
            assert_eq!(name, "my-secret");
            Ok(b"resource-data".to_vec())
        }
    }

    #[async_trait]
    impl kms::Decrypter for MockKms {
        async fn decrypt(
            &mut self,
            _: &[u8],
            _: &str,
            _: &kms::Annotations,
        ) -> kms::Result<Vec<u8>> {
            unreachable!("GetResource must not invoke the KMS decrypter")
        }
    }

    fn mock_kms() -> KmsClient {
        KmsClient::from_clients("mock".into(), Arc::new(MockKms), Box::new(MockKms))
    }

    #[rstest]
    #[case("file:///no/such/resource")]
    #[case("file://relative-path")]
    #[case("FILE:///no/such/resource")]
    #[case("https://example.com/resource")]
    #[case("sealed.test")]
    #[case("plain-text")]
    #[case("kbs+:///default/test/1")]
    #[tokio::test]
    async fn get_resource_rejects_unsupported_schemes(#[case] uri: &str) {
        let hub = test_hub().await;
        let err = hub.get_resource(uri.into()).await.unwrap_err();
        assert!(matches!(err, Error::GetResource { .. }));
        assert!(err.to_string().contains("only accepts KBS and KMS URIs"));
    }

    #[tokio::test]
    async fn get_resource_rejects_existing_local_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"local-secret").unwrap();
        let hub = test_hub().await;
        let uri = format!("file://{}", file.path().display());
        let err = hub.get_resource(uri).await.unwrap_err();
        assert!(err.to_string().contains("only accepts KBS and KMS URIs"));
    }

    #[rstest]
    #[case("kbs:///default/test/1")]
    #[case("kbs+resource:///default/test/1")]
    #[case("kms://my-secret")]
    #[tokio::test]
    #[serial]
    async fn get_resource_accepts_remote_schemes(#[case] uri: &str) {
        let _env = RestoreEnv::new(&[EXTRA_FILE_PATH_ENV_VAR]);
        let file = tempfile::NamedTempFile::new().unwrap();
        let resources = serde_json::json!({"default/test/1": STANDARD.encode(b"resource-data")});
        std::fs::write(file.path(), resources.to_string()).unwrap();
        std::env::set_var(EXTRA_FILE_PATH_ENV_VAR, file.path());
        let mut hub = test_hub().await;
        hub.key_resolver.set_kms_client(mock_kms());
        assert_eq!(
            hub.get_resource(uri.into()).await.unwrap(),
            b"resource-data"
        );
    }

    #[tokio::test]
    #[serial]
    async fn invalid_credentials_are_rejected_before_kms_initialization() {
        let _env = RestoreEnv::new(&[
            "OCICRYPT_KEYPROVIDER_CONFIG",
            "AA_KBC_PARAMS",
            "AA_SOCKET",
            "KBS_CERT",
            "SKIP_SEALED_SECRET_VERIFICATION",
        ]);
        std::env::set_var("OCICRYPT_KEYPROVIDER_CONFIG", "/already/set.json");
        let mut config = test_config();
        config.kms = Some(KmsConfig {
            name: "unsupported-test-kms".into(),
            settings: Default::default(),
        });
        config.credentials.push(Credential {
            resource_uri: "kbs:///default/test/1".into(),
            path: "/outside-the-credential-directory".into(),
        });
        let err = match Hub::new(config).await {
            Ok(_) => panic!("an invalid credential destination must fail initialization"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("invalid credential path"));
    }

    #[tokio::test]
    async fn kms_resources_are_deferred_until_client_is_ready() {
        let mut hub = test_hub().await;
        hub.config.credentials.push(Credential {
            resource_uri: "kms://my-secret".into(),
            path: format!("{KBS_RESOURCE_STORAGE_DIR}/test-resource"),
        });
        hub.init_resources(false).await.unwrap();
        assert!(hub.key_resolver.kms_provider().is_none());
        assert!(hub.get_resource("kms://my-secret".into()).await.is_err());
        hub.key_resolver.set_kms_client(mock_kms());
        assert_eq!(
            hub.get_resource("kms://my-secret".into()).await.unwrap(),
            b"resource-data"
        );
    }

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
