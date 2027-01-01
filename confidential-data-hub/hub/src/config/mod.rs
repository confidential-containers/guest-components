// Copyright (c) 2024 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{env, fs};

use anyhow::*;
use attestation_agent::config::aa_kbc_params::AaKbcParams;
use config::{Config, File};
use image_rs::config::ImageConfig;
use kms::ProviderSettings;
use serde::Deserialize;
use tracing::debug;

#[cfg(any(feature = "ttrpc", feature = "grpc"))]
mod ocicrypt_config;
#[cfg(any(feature = "ttrpc", feature = "grpc"))]
pub use ocicrypt_config::OCICRYPT_KEYPROVIDER_CONFIG_ENV;

cfg_if::cfg_if! {
    if #[cfg(feature = "ttrpc")] {
        pub const DEFAULT_CDH_SOCKET_ADDR: &str = "unix:///run/confidential-containers/cdh.sock";
    } else {
        pub const DEFAULT_CDH_SOCKET_ADDR: &str = "127.0.0.1:50000";
    }
}

pub const DEFAULT_AA_SOCKET_ADDR: &str =
    "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock";
pub const DEFAULT_LOG_LEVEL: &str = "info";

#[derive(Clone, Deserialize, Debug, PartialEq)]
pub struct KmsConfig {
    pub name: String,
    #[serde(flatten)]
    pub settings: ProviderSettings,
}

#[derive(Clone, Deserialize, Debug, PartialEq)]
#[serde(tag = "name")]
pub enum KbcConfig {
    #[serde(rename = "cc_kbc")]
    Kbs {
        url: String,
        kbs_cert: Option<String>,
    },
    #[serde(rename = "offline_fs_kbc")]
    OfflineFs {},
}

impl KbcConfig {
    fn new() -> Result<Self> {
        debug!("Try to get kbc and url from env and kernel commandline.");
        let aa_kbc_params =
            AaKbcParams::new().context("failed to read aa_kbc_params to initialize KbcConfig")?;
        Self::from_aa_kbc_params(aa_kbc_params)
    }

    pub fn from_aa_kbc_params(aa_kbc_params: AaKbcParams) -> Result<Self> {
        let kbc_config = match &aa_kbc_params.kbc[..] {
            "cc_kbc" => Self::Kbs {
                url: aa_kbc_params.uri,
                kbs_cert: None,
            },
            "offline_fs_kbc" => Self::OfflineFs {},
            _ => return Err(anyhow::anyhow!("unknown kbc name {}", aa_kbc_params.kbc)),
        };

        Ok(kbc_config)
    }
}

#[derive(Clone, Deserialize, Debug, PartialEq)]
pub struct Credential {
    pub resource_uri: String,
    pub path: String,
}

fn default_log_level() -> String {
    DEFAULT_LOG_LEVEL.to_string()
}

#[derive(Clone, Deserialize, Debug, PartialEq)]
pub struct LogConfig {
    /// log level
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: DEFAULT_LOG_LEVEL.to_string(),
        }
    }
}

fn default_aa_socket_addr() -> String {
    DEFAULT_AA_SOCKET_ADDR.to_string()
}

#[derive(Clone, Deserialize, Debug, PartialEq)]
pub struct AaConfig {
    #[serde(default = "default_aa_socket_addr")]
    pub aa_socket: String,
}

impl Default for AaConfig {
    fn default() -> Self {
        Self {
            aa_socket: DEFAULT_AA_SOCKET_ADDR.to_string(),
        }
    }
}

fn default_socket_addr() -> String {
    DEFAULT_CDH_SOCKET_ADDR.to_string()
}

#[derive(Clone, Deserialize, Debug, PartialEq)]
pub struct CdhConfig {
    pub kms: Option<KmsConfig>,

    pub kbc: KbcConfig,

    #[serde(default)]
    pub aa: AaConfig,

    #[serde(default)]
    pub credentials: Vec<Credential>,

    /// Image pull configuration. Note that if `[image]` section is not given,
    /// the image pull configuration will be read from kernel commandline together
    /// with default values.
    #[serde(default = "ImageConfig::from_kernel_cmdline")]
    pub image: ImageConfig,

    /// socket address
    #[serde(default = "default_socket_addr")]
    pub socket: String,

    /// Sealed Secrets use JWS integrity protection to ensure
    /// that the secret cannot be modified while it is stored
    /// by the untrusted control plane.
    /// If needed, this check can be skipped.
    /// The integrity protection applies only to the sealed secret
    /// itself, not to the unsealed secret.
    #[serde(default)]
    pub skip_sealed_secret_verification: bool,

    /// log configuration
    #[serde(default)]
    pub log: LogConfig,
}

impl CdhConfig {
    pub fn default_with_kernel_cmdline() -> Result<Self> {
        Ok(Self {
            kms: None,
            kbc: KbcConfig::new()?,
            aa: AaConfig::default(),
            credentials: Vec::new(),
            socket: default_socket_addr(),
            image: ImageConfig::from_kernel_cmdline(),
            skip_sealed_secret_verification: false,
            log: LogConfig::default(),
        })
    }

    /// Load `CdhConfig` from a configuration file. Supported formats are all formats supported by the
    /// `config` crate.
    pub fn from_file(config_path: &str) -> Result<Self> {
        let c = Config::builder()
            .set_default("socket", DEFAULT_CDH_SOCKET_ADDR)?
            .set_default("aa.aa_socket", DEFAULT_AA_SOCKET_ADDR)?
            .set_default("kbc.url", "")?
            .add_source(File::with_name(config_path))
            .build()?;

        let res = c.try_deserialize().context("invalid config")?;
        Ok(res)
    }

    /// all the resource ids can be from the kernel commandline in the following format:
    /// ```shell
    /// cdh.kbs_resources=<resource id 1>::<target path 1>,<resource id 2>::<target path 2>...
    /// ```
    ///
    /// for example
    /// ```shell
    /// cdh.kbs_resources=kbs:///default/key/1::/run/temp1,kbs:///default/key/2::/run/temp2
    /// ```
    ///
    /// It is supposed that all the `target path` should be with prefix
    /// `/run/confidential-containers/cdh/kbs` or it will be treated as dangerous
    /// path.
    ///
    /// TODO: delete this way after initdata mechanism could cover CDH's launch config.
    pub fn extend_credentials_from_kernel_cmdline(&mut self) -> Result<()> {
        let cmdline = fs::read_to_string("/proc/cmdline").context("read kernel cmdline failed")?;
        let kbs_resources = cmdline
            .split_ascii_whitespace()
            .find(|para| para.starts_with("cdh.kbs_resources="))
            .unwrap_or("cdh.kbs_resources=")
            .strip_prefix("cdh.kbs_resources=")
            .expect("must have one")
            .split(',')
            .filter(|s| !s.is_empty())
            .filter_map(|it| it.split_once("::"))
            .map(|it| Credential {
                resource_uri: it.0.to_owned(),
                path: it.1.to_owned(),
            });

        self.credentials.extend(kbs_resources);
        Ok(())
    }
}

impl CdhConfig {
    pub fn set_configuration_envs(&self) -> Result<()> {
        // Keep the environment bridge for legacy KMS/KBS consumers until migration is complete.
        if env::var("AA_KBC_PARAMS").is_err() {
            let params = match &self.kbc {
                KbcConfig::Kbs { url, .. } => format!("cc_kbc::{url}"),
                KbcConfig::OfflineFs {} => "offline_fs_kbc::".to_string(),
            };
            env::set_var("AA_KBC_PARAMS", params);
        }
        if env::var("AA_SOCKET").is_err() {
            env::set_var("AA_SOCKET", &self.aa.aa_socket);
        }
        if let KbcConfig::Kbs {
            kbs_cert: Some(kbs_cert),
            ..
        } = &self.kbc
        {
            env::set_var("KBS_CERT", kbs_cert);
        }

        if self.skip_sealed_secret_verification {
            env::set_var("SKIP_SEALED_SECRET_VERIFICATION", "true");
        }
        // Only meaningful when an RPC server exposing the KeyProvider service
        // is compiled in. Library-only builds (e.g. cdh-oneshot) have no
        // UnwrapKey RPC listener, so a generated config would point ocicrypt-rs
        // at a socket nobody serves.
        #[cfg(any(feature = "ttrpc", feature = "grpc"))]
        self.ensure_ocicrypt_keyprovider_config()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use image_rs::{
        config::{ImageConfig, ProxyConfig},
        registry::{Config, Mirror, Registry},
    };
    use rstest::rstest;
    use serde_json::Value;
    use serial_test::serial;

    use crate::{
        config::{DEFAULT_AA_SOCKET_ADDR, DEFAULT_CDH_SOCKET_ADDR},
        AaConfig, CdhConfig, KbcConfig, KmsConfig, LogConfig,
    };

    #[rstest]
    #[case(
        r#"
socket = "unix:///run/confidential-containers/cdh.sock"

[aa]
aa_socket = "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"

[kbc]
name = "offline_fs_kbc"
url = ""
kbs_cert = ""

[image]
max_concurrent_layer_downloads_per_image = 3
sigstore_config_uri = "kbs:///default/sigstore-config/test"
image_security_policy_uri = "kbs:///default/security-policy/test"
authenticated_registry_credentials_uri = "kbs:///default/credential/test"
extra_root_certificates = ["cert1", "cert2"]

[image.registry_config]
unqualified-search-registries = ["docker.io", "example1.com"]

[[image.registry_config.registry]]
prefix = "example.com/foo"
insecure = false
blocked = false
location = "internal-registry-for-example.com/bar"

[[image.registry_config.registry.mirror]]
location = "example-mirror-0.local/mirror-for-foo"

[image.image_pull_proxy]
https_proxy = "http://127.0.0.1:8080"
    "#,
        Some(CdhConfig {
            log: LogConfig::default(),
            aa: AaConfig::default(),
            kms: None,
            kbc: KbcConfig::OfflineFs {},
            credentials: vec![],
            image: ImageConfig {
                max_concurrent_layer_downloads_per_image: 3,
                sigstore_config_uri: Some("kbs:///default/sigstore-config/test".to_string()),
                image_security_policy_uri: Some("kbs:///default/security-policy/test".to_string()),
                authenticated_registry_credentials_uri: Some("kbs:///default/credential/test".to_string()),
                registry_config: Some(Config {
                    unqualified_search_registries: vec!["docker.io".to_string(), "example1.com".to_string()],
                    registry: vec![
                        Registry {
                            prefix: "example.com/foo".to_string(),
                            insecure: false,
                            blocked: false,
                            location: "internal-registry-for-example.com/bar".to_string(),
                            mirror: vec![
                                Mirror {
                                    location: "example-mirror-0.local/mirror-for-foo".to_string(),
                                    insecure: false, //default
                                }
                            ],
                        }
                    ],
                }),
                image_pull_proxy: Some(ProxyConfig {
                    https_proxy: Some("http://127.0.0.1:8080".into()),
                    http_proxy: None,
                    no_proxy: None,
                }),
                extra_root_certificates: vec!["cert1".into(), "cert2".into()],
                ..Default::default()
            },
            socket: "unix:///run/confidential-containers/cdh.sock".to_string(),
            skip_sealed_secret_verification: false,
        })
    )]
    #[case(
        r#"
socket = "unix:///run/confidential-containers/cdh.sock"

[kbc]
name = "offline_fs_kbc"
url = ""
kbs_cert = ""

[[credentials]]
    "#,
        None
    )]
    #[case(
        r#"
[kbc]
name = "offline_fs_kbc"

[kms]
name = "aliyun"
region = "cn-hangzhou"
"#,
    Some(CdhConfig {
        log: LogConfig::default(),
        aa: AaConfig::default(),
        kbc: KbcConfig::OfflineFs {},
        kms: Some(KmsConfig {
            name: "aliyun".to_string(),
            settings: [("region".to_string(), Value::String("cn-hangzhou".to_string()))].into_iter().collect(),
        }),
        credentials: vec![],
        image: ImageConfig {
                sigstore_config_uri: None,
                image_security_policy_uri: None,
                authenticated_registry_credentials_uri: None,
                image_pull_proxy: None,
                ..Default::default()
        },
        socket: DEFAULT_CDH_SOCKET_ADDR.to_string(),
        skip_sealed_secret_verification: false,
    })
    )]
    #[case(
        r#"
[log]
level = "warn"

[kbc]
name = "offline_fs_kbc"

[image]
some_undefined_field = "unknown value"
"#,
    Some(CdhConfig {
        log: LogConfig {
            level: "warn".to_string(),
        },
        aa: AaConfig {
            aa_socket: DEFAULT_AA_SOCKET_ADDR.to_string(),
        },
        kbc: KbcConfig::OfflineFs {},
        kms: None,
        credentials: vec![],
        image: ImageConfig {
                sigstore_config_uri: None,
                image_security_policy_uri: None,
                authenticated_registry_credentials_uri: None,
                image_pull_proxy: None,
                ..Default::default()
        },
        socket: DEFAULT_CDH_SOCKET_ADDR.to_string(),
        skip_sealed_secret_verification: false,
    })
    )]
    #[case(
        r#"
[kbc]
name = "offline_fs_kbc"
url = "null"
kbs_cert = "null"

[image]
image_security_policy = """
{
    "default": [
        {
            "type": "reject"
        }
    ]
}
"""
"#,
    Some(CdhConfig {
        log: LogConfig::default(),
        kbc: KbcConfig::OfflineFs {},
        kms: None,
        credentials: vec![],
        image: ImageConfig {
                image_security_policy: Some(
                    "{\n    \"default\": [\n        {\n            \"type\": \"reject\"\n        }\n    ]\n}\n"
                        .to_string(),
                ),
                ..Default::default()
        },
        socket: DEFAULT_CDH_SOCKET_ADDR.to_string(),
        skip_sealed_secret_verification: false,
        aa: AaConfig::default(),
    })
    )]
    #[case(
        r#"
[kbc]
name = "cc_kbc"
url = "http://127.0.0.1:8080"
kbs_cert = "test-cert"
"#,
    Some(CdhConfig {
        log: LogConfig::default(),
        kbc: KbcConfig::Kbs {
            url: "http://127.0.0.1:8080".to_string(),
            kbs_cert: Some("test-cert".to_string()),
        },
        kms: None,
        credentials: vec![],
        image: ImageConfig::default(),
        socket: DEFAULT_CDH_SOCKET_ADDR.to_string(),
        skip_sealed_secret_verification: false,
        aa: AaConfig::default(),
    })
    )]
    #[serial]
    fn read_config(#[case] config: &str, #[case] expected: Option<CdhConfig>) {
        let mut file = tempfile::Builder::new()
            .append(true)
            .suffix(".toml")
            .tempfile()
            .unwrap();
        file.write_all(config.as_bytes()).unwrap();
        let res = CdhConfig::from_file(file.path().to_str().unwrap());
        match expected {
            Some(cfg) => assert_eq!(cfg, res.unwrap()),
            None => assert!(res.is_err()),
        }
    }
}
