// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

//! Unified key resolution layer.
//!
//! [`KeyResolver`] provides a shared interface for CDH services to retrieve
//! secrets and unwrap keys, dispatching on the URI scheme:
//! - `kbs://<addr>/<repo>/<type>/<tag>`: fetched via the KBC client
//!   (cc_kbc or offline_fs_kbc).
//! - `kms://<name-or-key-id>`: served by the KMS client configured in the
//!   `[kms]` section of the CDH config. The operation decides the semantics:
//!   [`KeyResolver::get_secret`] treats it as a secret name (vault Getter),
//!   while [`KeyResolver::unwrap_key`] treats it as a non-exportable key id
//!   (KMS Decrypter).
//! - `file://<path>`: read from the local filesystem (`get_secret` only).
//!   This is for internal callers; the public GetResource API rejects file URIs.

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto::WrapType;
use kms::{new_decryptor, new_getter, Decrypter, Getter};
use resource_uri::ResourceUri;
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use zeroize::Zeroizing;

pub mod kbc;
pub use kbc::KbcClient;
pub use kms::Annotations;

use crate::KmsConfig;

pub type Result<T> = std::result::Result<T, KeyResolverError>;

#[derive(Error, Debug)]
pub enum KeyResolverError {
    #[error("failed to get resource: {source}")]
    GetResource {
        #[source]
        source: anyhow::Error,
    },
    #[error("failed to read file: {source}")]
    FileRead {
        #[source]
        source: std::io::Error,
    },
    #[error("illegal key scheme: {0}")]
    IllegalKeyScheme(String),

    #[error("KMS client not configured. Set `[kms]` section in CDH config to configure.")]
    KmsClientNotConfigured,

    #[error("KMS error ({context}): {source}")]
    KmsError {
        #[source]
        source: kms::Error,
        context: &'static str,
    },

    #[error("base64 decoding failed when {context}")]
    Base64DecodeFailed {
        #[source]
        source: base64::DecodeError,
        context: &'static str,
    },

    #[error("invalid unwrap parameters: {0}")]
    InvalidUnwrapParams(&'static str),

    #[error("failed to decrypt wrapped key: {source}")]
    DecryptFailed {
        #[source]
        source: anyhow::Error,
    },
}

/// A KMS client bundling the two in-guest operations. The decrypter is
/// wrapped in a mutex because [`Decrypter::decrypt`] requires `&mut self`.
pub struct KmsClient {
    provider: String,
    kms_secret_getter: Arc<dyn Getter>,
    key_unwrapper: Arc<Mutex<Box<dyn Decrypter>>>,
}

impl KmsClient {
    pub async fn new(kms_config: KmsConfig) -> Result<Self> {
        let kms_secret_getter = new_getter(&kms_config.name, kms_config.settings.clone())
            .await
            .map_err(|source| KeyResolverError::KmsError {
                context: "create KMS getter",
                source,
            })?;
        let key_unwrapper = new_decryptor(&kms_config.name, kms_config.settings)
            .await
            .map_err(|source| KeyResolverError::KmsError {
                context: "create KMS decrypter",
                source,
            })?;

        Ok(Self::from_clients(
            kms_config.name,
            Arc::from(kms_secret_getter),
            key_unwrapper,
        ))
    }

    /// Assemble a client from pre-built trait objects.
    pub fn from_clients(
        provider: String,
        kms_secret_getter: Arc<dyn Getter>,
        key_unwrapper: Box<dyn Decrypter>,
    ) -> Self {
        Self {
            provider,
            kms_secret_getter,
            key_unwrapper: Arc::new(Mutex::new(key_unwrapper)),
        }
    }
}

/// Extra parameters to unwrap a wrapped DEK, depending on the URI scheme.
#[derive(Default)]
pub struct UnwrapParams {
    /// Algorithm used to wrap the DEK. Required for `kbs://` URIs.
    pub wrap_type: Option<WrapType>,

    /// Base64-encoded IV of the wrapped DEK. Required for `kbs://` URIs.
    pub iv: Option<String>,

    /// KMS-specific crypto context. Used for `kms://` URIs.
    pub annotations: Annotations,
}

pub struct KeyResolver {
    kbc_client: KbcClient,
    kms_client: Option<KmsClient>,
}

impl KeyResolver {
    pub fn new(kbc_client: KbcClient, kms_client: Option<KmsClient>) -> Self {
        Self {
            kbc_client,
            kms_client,
        }
    }

    /// Install the KMS client after its startup credentials have been prepared.
    pub(crate) fn set_kms_client(&mut self, kms_client: KmsClient) {
        self.kms_client = Some(kms_client);
    }

    /// Name of the configured KMS provider, if any.
    pub fn kms_provider(&self) -> Option<&str> {
        self.kms_client.as_ref().map(|c| c.provider.as_str())
    }

    /// Warn if `provider` differs from the configured KMS provider.
    pub fn warn_if_kms_provider_mismatch(&self, provider: &str) {
        match self.kms_provider() {
            Some(configured) if configured == provider => {}
            configured => warn!(
                "provider label `{provider}` differs from the configured KMS provider \
                 `{configured:?}`; the secret may be bound to a different KMS type"
            ),
        }
    }

    /// Get a plaintext secret by URI. Supported schemes:
    /// - `kbs:///uri`: Get the secret using the KBC client (cc_kbc or offline_fs_kbc).
    /// - `kms://name`: Get the secret from the configured KMS (vault semantics).
    /// - `file://path`: Get the secret from the local path, for internal callers.
    ///
    /// `annotations` carries provider-specific per-secret parameters (e.g.
    /// secret version pinning) for `kms://`; it is ignored for `kbs://` and
    /// `file://`. `kms://` requires a KMS client to be configured, otherwise
    /// [`KeyResolverError::KmsClientNotConfigured`] is returned.
    pub async fn get_secret(
        &self,
        secret_uri: &str,
        annotations: &Annotations,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let key = if ResourceUri::try_from(secret_uri).is_ok() {
            debug!("get key from kbs");
            self.kbc_client
                .get_resource(secret_uri)
                .await
                .map_err(|e| KeyResolverError::GetResource { source: e.into() })?
        } else if let Some(path) = secret_uri.strip_prefix("file://") {
            debug!("get key from local path");
            tokio::fs::read(path)
                .await
                .map_err(|source| KeyResolverError::FileRead { source })?
        } else if let Some(secret_name) = secret_uri.strip_prefix("kms://") {
            debug!("get secret from kms");
            self.kms_client
                .as_ref()
                .ok_or(KeyResolverError::KmsClientNotConfigured)?
                .kms_secret_getter
                .get_secret(secret_name, annotations)
                .await
                .map_err(|source| KeyResolverError::KmsError {
                    context: "get secret from KMS",
                    source,
                })?
        } else {
            return Err(KeyResolverError::IllegalKeyScheme(secret_uri.to_string()));
        };

        Ok(Zeroizing::new(key))
    }

    /// Unwrap a base64-encoded wrapped DEK by key URI. Supported schemes:
    /// - `kbs:///uri`: Fetch the KEK via the KBC client, then decrypt the DEK
    ///   locally. [`UnwrapParams::wrap_type`] and [`UnwrapParams::iv`] are required.
    /// - `kms://key-id`: Decrypt the DEK inside the KMS (the KEK never leaves
    ///   the KMS). [`UnwrapParams::annotations`] is passed as crypto context.
    pub async fn unwrap_key(
        &self,
        key_uri: &str,
        wrapped_dek: &str,
        params: UnwrapParams,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let wrapped_dek = STANDARD.decode(wrapped_dek).map_err(|source| {
            KeyResolverError::Base64DecodeFailed {
                context: "decode `wrapped_dek`",
                source,
            }
        })?;

        let dek = if ResourceUri::try_from(key_uri).is_ok() {
            debug!("unwrap key with kek from kbs");
            let wrap_type = params
                .wrap_type
                .ok_or(KeyResolverError::InvalidUnwrapParams(
                    "`wrap_type` is required for kbs:// key URIs",
                ))?;
            let iv = params.iv.ok_or(KeyResolverError::InvalidUnwrapParams(
                "`iv` is required for kbs:// key URIs",
            ))?;
            let iv =
                STANDARD
                    .decode(iv)
                    .map_err(|source| KeyResolverError::Base64DecodeFailed {
                        context: "decode `iv`",
                        source,
                    })?;

            let kek = Zeroizing::new(
                self.kbc_client
                    .get_resource(key_uri)
                    .await
                    .map_err(|e| KeyResolverError::GetResource { source: e.into() })?,
            );

            crypto::decrypt(kek, wrapped_dek, iv, wrap_type)
                .map_err(|source| KeyResolverError::DecryptFailed { source })?
        } else if let Some(key_id) = key_uri.strip_prefix("kms://") {
            debug!("unwrap key inside kms");
            self.kms_client
                .as_ref()
                .ok_or(KeyResolverError::KmsClientNotConfigured)?
                .key_unwrapper
                .lock()
                .await
                .decrypt(&wrapped_dek, key_id, &params.annotations)
                .await
                .map_err(|source| KeyResolverError::KmsError {
                    context: "decrypt DEK inside KMS",
                    source,
                })?
        } else {
            return Err(KeyResolverError::IllegalKeyScheme(key_uri.to_string()));
        };

        Ok(Zeroizing::new(dek))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use crypto::WrapType;
    use kms::Annotations;
    use rstest::rstest;
    use serial_test::serial;
    use zeroize::Zeroizing;

    use super::kbc::{offline_fs::EXTRA_FILE_PATH_ENV_VAR, KbcClient};
    use super::{KeyResolver, KeyResolverError, KmsClient, UnwrapParams};
    use crate::KbcConfig;

    struct MockGetter;

    #[async_trait]
    impl kms::Getter for MockGetter {
        async fn get_secret(&self, name: &str, _: &Annotations) -> kms::Result<Vec<u8>> {
            assert_eq!(name, "my-secret");
            Ok(b"kms-secret".to_vec())
        }
    }

    struct MockDecrypter;

    #[async_trait]
    impl kms::Decrypter for MockDecrypter {
        async fn decrypt(
            &mut self,
            ciphertext: &[u8],
            key_id: &str,
            _: &Annotations,
        ) -> kms::Result<Vec<u8>> {
            assert_eq!(key_id, "my-key");
            assert_eq!(ciphertext, b"wrapped-dek");
            Ok(b"plaintext-dek".to_vec())
        }
    }

    fn mock_kms_client() -> KmsClient {
        KmsClient::from_clients("mock".into(), Arc::new(MockGetter), Box::new(MockDecrypter))
    }

    async fn resolver(kms_client: Option<KmsClient>) -> KeyResolver {
        let kbc_client = KbcClient::new(&KbcConfig::OfflineFs {}, "")
            .await
            .expect("failed to create kbc client");
        KeyResolver::new(kbc_client, kms_client)
    }

    /// Write an offline-fs-kbc resource file and point the env var to it.
    /// Must be used together with `#[serial]`.
    fn provision_offline_fs_resource(resource_path: &str, value: &[u8]) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        let content = serde_json::json!({ resource_path: STANDARD.encode(value) }).to_string();
        std::fs::write(file.path(), content).unwrap();
        std::env::set_var(EXTRA_FILE_PATH_ENV_VAR, file.path());
        file
    }

    #[tokio::test]
    async fn get_secret_from_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"file-passphrase").unwrap();

        let resolver = resolver(None).await;
        let uri = format!("file://{}", file.path().to_str().unwrap());
        let key = resolver
            .get_secret(&uri, &Annotations::default())
            .await
            .unwrap();
        assert_eq!(&*key, b"file-passphrase");
    }

    #[rstest]
    #[case("kms://my-secret", b"kms-secret")]
    #[case("kbs:///default/luks/key", b"kbs-passphrase")]
    #[tokio::test]
    #[serial]
    async fn get_secret_ok(#[case] uri: &str, #[case] expected: &[u8]) {
        use crate::key_resolver::kbc::offline_fs::EXTRA_FILE_PATH_ENV_VAR;

        let _file = provision_offline_fs_resource("default/luks/key", b"kbs-passphrase");
        let resolver = resolver(Some(mock_kms_client())).await;
        let key = resolver
            .get_secret(uri, &Annotations::default())
            .await
            .unwrap();
        assert_eq!(&*key, expected);
        std::env::remove_var(EXTRA_FILE_PATH_ENV_VAR);
    }

    #[tokio::test]
    async fn get_secret_passes_annotations() {
        struct AnnotationChecker;

        #[async_trait]
        impl kms::Getter for AnnotationChecker {
            async fn get_secret(&self, _: &str, annotations: &Annotations) -> kms::Result<Vec<u8>> {
                assert_eq!(
                    annotations.get("version_stage").and_then(|v| v.as_str()),
                    Some("AWSCURRENT")
                );
                Ok(b"kms-secret".to_vec())
            }
        }

        let kms_client = KmsClient::from_clients(
            "mock".into(),
            Arc::new(AnnotationChecker),
            Box::new(MockDecrypter),
        );
        let resolver = resolver(Some(kms_client)).await;
        let annotations =
            Annotations::from_iter([("version_stage".into(), serde_json::json!("AWSCURRENT"))]);
        resolver
            .get_secret("kms://my-secret", &annotations)
            .await
            .unwrap();
    }

    #[rstest]
    #[case("kms://my-secret", KeyResolverError::KmsClientNotConfigured)]
    #[case("sealed.mock-jws", KeyResolverError::IllegalKeyScheme(String::new()))]
    #[case(
        "https://example.com/key",
        KeyResolverError::IllegalKeyScheme(String::new())
    )]
    #[case("plain-text", KeyResolverError::IllegalKeyScheme(String::new()))]
    #[tokio::test]
    async fn get_secret_err(#[case] uri: &str, #[case] expected: KeyResolverError) {
        let resolver = resolver(None).await;
        let err = resolver
            .get_secret(uri, &Annotations::default())
            .await
            .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&err),
            std::mem::discriminant(&expected),
            "unexpected error: {err:?}"
        );
    }

    #[rstest]
    #[case("kms://my-key")]
    #[case("kbs:///default/kek/1")]
    #[tokio::test]
    #[serial]
    async fn unwrap_key_ok(#[case] uri: &str) {
        let plaintext_dek = b"plaintext-dek".to_vec();
        let kek = vec![7u8; 32];
        let iv = vec![3u8; 12];

        // Keep the tempfile guard alive for the whole test: the offline-fs
        // resource file must still exist when the resolver is constructed.
        let _file = uri
            .starts_with("kbs://")
            .then(|| provision_offline_fs_resource("default/kek/1", &kek));

        let (wrapped_dek, params) = if uri.starts_with("kms://") {
            (b"wrapped-dek".to_vec(), UnwrapParams::default())
        } else {
            let wrapped_dek = crypto::encrypt(
                Zeroizing::new(kek),
                plaintext_dek.clone(),
                iv.clone(),
                WrapType::Aes256Gcm,
            )
            .unwrap();
            let params = UnwrapParams {
                wrap_type: Some(WrapType::Aes256Gcm),
                iv: Some(STANDARD.encode(iv)),
                annotations: Annotations::default(),
            };
            (wrapped_dek, params)
        };

        let resolver = resolver(Some(mock_kms_client())).await;
        let dek = resolver
            .unwrap_key(uri, &STANDARD.encode(&wrapped_dek), params)
            .await
            .unwrap();
        assert_eq!(&*dek, &plaintext_dek);
        std::env::remove_var(EXTRA_FILE_PATH_ENV_VAR);
    }

    // The kbs case needs no offline-fs resource: `wrap_type`/`iv` are
    // validated before the KEK is fetched. Only the error variant is
    // compared (`KeyResolverError` is not `PartialEq`), so field values
    // in the expected errors are placeholders.
    #[rstest]
    #[case("kms://my-key", STANDARD.encode(b"wrapped-dek"), KeyResolverError::KmsClientNotConfigured)]
    #[case("file:///tmp/kek", STANDARD.encode(b"wrapped-dek"), KeyResolverError::IllegalKeyScheme(String::new()))]
    #[case("kms://my-key", "not-base64!@#".into(), KeyResolverError::Base64DecodeFailed { source: STANDARD.decode("!").unwrap_err(), context: "" })]
    #[case("kbs:///default/kek/1", STANDARD.encode(b"wrapped-dek"), KeyResolverError::InvalidUnwrapParams(""))]
    #[tokio::test]
    async fn unwrap_key_err(
        #[case] uri: &str,
        #[case] wrapped_dek: String,
        #[case] expected: KeyResolverError,
    ) {
        let resolver = resolver(None).await;
        let err = resolver
            .unwrap_key(uri, &wrapped_dek, UnwrapParams::default())
            .await
            .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&err),
            std::mem::discriminant(&expected),
            "unexpected error: {err:?}"
        );
    }
}
