// Copyright (c) 2024 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use attestation_agent::config::aa_kbc_params::AaKbcParams;
use jose_jwk::Jwk;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use std::{env, path::Path};
use tracing::warn;
use tracing_subscriber::{fmt::Subscriber, EnvFilter};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use clap::{Args, Parser, Subcommand};
use confidential_data_hub::{
    key_resolver::{KbcClient, KeyResolver, KmsClient},
    secret::{
        layout::{envelope::EnvelopeSecret, vault::VaultSecret},
        Secret, SecretContent, VERSION,
    },
    KbcConfig, KmsConfig, DEFAULT_AA_SOCKET_ADDR,
};
use crypto::WrapType;
#[cfg(feature = "aliyun")]
use kms::plugins::aliyun::AliyunKmsClient;
#[cfg(feature = "aws")]
use kms::plugins::aws::AwsKmsClient;
use kms::{Encrypter, ProviderSettings};
use rand::RngExt;
#[cfg(feature = "aws")]
use serde_json::Value;
use tokio::{fs, io::AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "secret")]
#[command(bin_name = "secret")]
#[command(author, version, about, long_about = None)]
enum Cli {
    /// Seal the secret
    Seal(SealArgs),

    /// Unseal the given secret
    Unseal(UnsealArgs),

    /// Generate a P-256 EC signing keypair in JWK format
    Keygen(KeygenArgs),
}

#[derive(Args)]
#[command(author, version, about, long_about = None)]
struct SealArgs {
    /// Type of the Secret, i.e. `vault` or `envelope`
    #[command(subcommand)]
    r#type: TypeArgs,

    /// The kid of the signing key. This will be used when unsealing
    /// to find the key.
    #[arg(long)]
    signing_kid: String,

    /// A path to a file containing a JWK (with a private component)
    /// for signing the sealed secret.
    #[arg(long)]
    signing_jwk_path: String,
}

#[derive(Args)]
#[command(author, version, about, long_about = None)]
struct UnsealArgs {
    /// path of the file which contains the content to be unsealed
    #[arg(short, long)]
    file_path: String,

    /// path of all credential files used by provider
    #[arg(short, long)]
    key_path: Option<String>,

    /// configuration for connecting to KBS provider
    #[arg(short, long)]
    aa_kbc_params: Option<String>,

    /// Skip validating the signature of the sealed secret.
    #[arg(short, long)]
    skip_verification: bool,
}

#[derive(Args)]
#[command(author, version, about, long_about = None)]
struct KeygenArgs {
    /// Key ID to embed in the JWK
    #[arg(long, default_value = "sealed-signing")]
    kid: String,

    /// Directory to write the key files to
    #[arg(long, default_value = ".")]
    output_dir: String,
}

#[derive(Subcommand)]
enum TypeArgs {
    /// Envelope format secret
    Envelope(EnvelopeCommand),

    /// Vault format secret
    Vault(VaultCommand),
}

#[derive(Args)]
struct EnvelopeCommand {
    #[command(subcommand)]
    command: EnvelopeArgs,

    /// key id used in the KMS
    #[arg(short, long)]
    key_id: String,

    /// path of the file which contains the content to be sealed
    #[arg(short, long)]
    file_path: String,
}

#[derive(Args)]
struct VaultCommand {
    /// The URI of the resource that the secret points to
    #[arg(short, long)]
    resource_uri: String,

    /// The provider that will fulfill the secret e.g. kbs
    #[arg(short, long)]
    provider: String,

    /// Deprecated: ignored. KMS client settings are configured in the
    /// `[kms]` section of the CDH config instead.
    #[arg(long)]
    provider_settings: Option<String>,

    /// Additional fields specific to the secret (as JSON dictionary)
    #[arg(short, long)]
    annotations: Option<String>,
}

#[derive(Subcommand)]
enum EnvelopeArgs {
    /// Alibaba KMS driver to seal the envelope
    #[cfg(feature = "aliyun")]
    Ali(AliProviderArgs),

    /// AWS KMS driver to seal the envelope
    #[cfg(feature = "aws")]
    Aws(AwsProviderArgs),

    /// Dummy driver to prevent an unreachable pattern with no KMS provider
    Dummy,
}

#[cfg(feature = "aliyun")]
#[derive(Args)]
struct AliProviderArgs {
    /// path of the password file
    #[arg(short, long)]
    password_file_path: String,

    /// path of the CA cert of the KMS instance
    #[arg(long)]
    cert_path: String,

    /// id if the kms instance
    #[arg(short, long)]
    kms_instance_id: String,

    /// path of the client key to access the KMS
    #[arg(long)]
    client_key_file_path: String,
}

#[cfg(feature = "aws")]
#[derive(Args)]
struct AwsProviderArgs {
    /// AWS region of the KMS key, e.g. `us-east-1`
    #[arg(short, long)]
    region: String,

    /// path of the credential file (JSON with `access_key_id`,
    /// `secret_access_key` and optional `session_token`)
    #[arg(short, long)]
    credential_file_path: String,
}

#[tokio::main]
async fn main() {
    let env_filter = match std::env::var_os("RUST_LOG") {
        Some(_) => EnvFilter::try_from_default_env().expect("RUST_LOG is present but invalid"),
        None => EnvFilter::new("info"),
    };

    Subscriber::builder()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();
    let args = Cli::parse();
    match args {
        Cli::Unseal(unseal_args) => {
            unseal_secret(&unseal_args).await;
        }
        Cli::Seal(seal_args) => {
            seal_secret(&seal_args).await;
        }
        Cli::Keygen(keygen_args) => {
            generate_keys(&keygen_args);
        }
    }
}

async fn unseal_secret(unseal_args: &UnsealArgs) {
    let secret_string = fs::read_to_string(&unseal_args.file_path)
        .await
        .expect("failed to read sealed secret")
        .trim()
        .to_string();

    let kbc_config = match &unseal_args.aa_kbc_params {
        Some(aa_kbc_params) => {
            let params = AaKbcParams::try_from(aa_kbc_params.clone())
                .expect("Failed to parse AA_KBC_PARAMS.");
            KbcConfig::from_aa_kbc_params(params).expect("Failed to parse AA_KBC_PARAMS.")
        }
        None => {
            warn!("No AA_KBC_PARAMS provided, using default offline_fs_kbc.");
            KbcConfig::OfflineFs {}
        }
    };
    let kbc_client = KbcClient::new(&kbc_config, DEFAULT_AA_SOCKET_ADDR)
        .await
        .expect("Failed to create KbcClient.");
    let key_resolver = KeyResolver::new(kbc_client, None);
    let secret = Secret::from_signed_base64_string(
        secret_string,
        unseal_args.skip_verification,
        &key_resolver,
    )
    .await
    .expect("Failed to parse secret.");

    // Setup secret provider
    let (secret_provider, provider_settings) = match secret.r#type {
        SecretContent::Envelope(ref envelope) => (
            envelope.provider.clone(),
            envelope.provider_settings.clone(),
        ),
        SecretContent::Vault(ref vault) => {
            (vault.provider.clone(), vault.provider_settings.clone())
        }
    };

    match secret_provider.as_str() {
        "aliyun" => env::set_var(
            "ALIYUN_IN_GUEST_KEY_PATH",
            unseal_args.key_path.as_ref().expect("Key Path Required"),
        ),
        "aws" => env::set_var(
            "AWS_IN_GUEST_KEY_PATH",
            unseal_args.key_path.as_ref().expect("Key Path Required"),
        ),
        _ => {}
    }

    // Unseal the secret. Unlike in-guest CDH (which takes KMS client settings
    // from its measured `[kms]` config), this offline CLI still builds the
    // client from the deprecated settings embedded in the secret.
    let blob = if secret_provider.eq_ignore_ascii_case("kbs") {
        secret.unseal(&key_resolver).await.expect("unseal failed")
    } else {
        if !provider_settings.is_empty() {
            warn!(
                "`provider_settings` embedded in the secret is deprecated; \
                 in-guest CDH reads KMS client settings from its `[kms]` config section"
            );
        }
        let kms_client = KmsClient::new(KmsConfig {
            name: secret_provider,
            settings: provider_settings,
        })
        .await
        .expect("Failed to create KmsClient.");
        let kbc_client = KbcClient::new(&kbc_config, DEFAULT_AA_SOCKET_ADDR)
            .await
            .expect("Failed to create KbcClient.");
        let key_resolver = KeyResolver::new(kbc_client, Some(kms_client));
        secret.unseal(&key_resolver).await.expect("unseal failed")
    };

    // Write the unsealed secret to the filesystem
    let output_file_name = Path::new(&format!("{}.unsealed", unseal_args.file_path)).to_owned();
    if output_file_name.exists() {
        panic!("{}", format!("{:?} already exists", output_file_name));
    }
    let mut output_file = fs::File::create(&output_file_name)
        .await
        .expect("failed to create unsealed secret file");

    output_file
        .write_all(&blob)
        .await
        .expect("failed to write unsealed secret");

    println!(
        "unseal success, secret is saved in newly generated file: '{:?}'",
        output_file_name
    );
}

async fn seal_secret(seal_args: &SealArgs) {
    let sc = match &seal_args.r#type {
        TypeArgs::Envelope(env) => {
            let blob = fs::read(env.file_path.clone())
                .await
                .expect("failed to read sealed secret");

            let (mut encrypter, provider) = handle_envelope_provider(&env.command).await;
            let mut iv = [0u8; 12];
            rand::rng().fill(&mut iv);
            let mut key = [0u8; 32];
            rand::rng().fill(&mut key);
            let encrypted_data = crypto::encrypt(
                Zeroizing::new(key.to_vec()),
                blob,
                iv.to_vec(),
                WrapType::Aes256Gcm,
            )
            .expect("encryption failed");

            let (encrypted_key, annotations) = encrypter
                .encrypt(&key, &env.key_id)
                .await
                .expect("encrypt the key using kms failed");

            SecretContent::Envelope(EnvelopeSecret {
                key_id: env.key_id.clone(),
                encrypted_key: STANDARD.encode(encrypted_key),
                encrypted_data: STANDARD.encode(encrypted_data),
                wrap_type: WrapType::Aes256Gcm,
                iv: STANDARD.encode(iv),
                provider,
                // Deprecated field, kept empty: the unsealing side reads KMS
                // client settings from its `[kms]` config section.
                provider_settings: ProviderSettings::default(),
                annotations,
            })
        }
        TypeArgs::Vault(args) => {
            println!("Warning: Secrets must be provisioned to provider separately.");

            if args.provider_settings.is_some() {
                warn!(
                    "`--provider-settings` is deprecated and ignored; configure the \
                     KMS client in the `[kms]` section of the CDH config instead"
                );
            }

            let annotations = match &args.annotations {
                Some(annotations_string) => {
                    serde_json::from_str(annotations_string).expect("Annotations Malformed")
                }
                None => serde_json::Map::new(),
            };

            SecretContent::Vault(VaultSecret {
                name: args.resource_uri.clone(),
                provider: args.provider.clone(),
                provider_settings: ProviderSettings::default(),
                annotations,
            })
        }
    };

    let signing_jwk =
        std::fs::read_to_string(&seal_args.signing_jwk_path).expect("Could not find signing JWK");
    let signing_jwk: Jwk = serde_json::from_str(&signing_jwk).expect("Could not parse signing JWK");

    let secret = Secret {
        version: VERSION.into(),
        r#type: sc,
    };
    let secret_string = secret
        .to_signed_base64_string(signing_jwk, seal_args.signing_kid.clone())
        .expect("failed to serialize secret");
    println!("{secret_string}");
}

fn generate_keys(args: &KeygenArgs) {
    let mut scalar_bytes = [0u8; 32];
    rand::rng().fill(&mut scalar_bytes);

    let secret_key =
        p256::SecretKey::from_slice(&scalar_bytes).expect("Failed to generate valid P-256 key");
    let public_key = secret_key.public_key();
    let point = public_key.to_encoded_point(false);

    let d = URL_SAFE_NO_PAD.encode(secret_key.to_bytes());
    let x = URL_SAFE_NO_PAD.encode(
        point
            .x()
            .expect("uncompressed point must have x coordinate"),
    );
    let y = URL_SAFE_NO_PAD.encode(
        point
            .y()
            .expect("uncompressed point must have y coordinate"),
    );

    let private_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": args.kid,
        "d": d,
        "x": x,
        "y": y,
    });

    let public_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": args.kid,
        "x": x,
        "y": y,
    });

    let output_dir = Path::new(&args.output_dir);
    let private_path = output_dir.join(format!("{}-private.json", args.kid));
    let public_path = output_dir.join(format!("{}-public.json", args.kid));

    if private_path.exists() {
        panic!("{:?} already exists", private_path);
    }
    if public_path.exists() {
        panic!("{:?} already exists", public_path);
    }

    std::fs::write(
        &private_path,
        serde_json::to_string_pretty(&private_jwk).expect("Failed to serialize JWK") + "\n",
    )
    .unwrap_or_else(|e| panic!("Failed to write {}: {e}", private_path.display()));

    std::fs::write(
        &public_path,
        serde_json::to_string_pretty(&public_jwk).expect("Failed to serialize JWK") + "\n",
    )
    .unwrap_or_else(|e| panic!("Failed to write {}: {e}", public_path.display()));

    println!(
        "Generated {} and {}",
        private_path.display(),
        public_path.display()
    );
}

async fn handle_envelope_provider(args: &EnvelopeArgs) -> (Box<dyn Encrypter>, String) {
    match args {
        #[cfg(feature = "aliyun")]
        EnvelopeArgs::Ali(arg) => {
            let client_key = fs::read_to_string(&arg.client_key_file_path)
                .await
                .expect("read client key");
            let password = fs::read_to_string(&arg.password_file_path)
                .await
                .expect("read password");
            let cert_pem = fs::read_to_string(&arg.cert_path)
                .await
                .expect("read kms ca cert");
            let client = AliyunKmsClient::new(
                &client_key[..],
                &arg.kms_instance_id,
                &password[..],
                &cert_pem[..],
            )
            .expect("create aliyun client");
            (Box::new(client), "aliyun".into())
        }
        #[cfg(feature = "aws")]
        EnvelopeArgs::Aws(arg) => {
            let cred = fs::read_to_string(&arg.credential_file_path)
                .await
                .expect("read aws credential file");
            let cred_parsed: Value =
                serde_json::from_str(&cred).expect("parse aws credential file");
            let access_key_id = cred_parsed
                .get("access_key_id")
                .and_then(Value::as_str)
                .expect("get access_key_id string");
            let secret_access_key = cred_parsed
                .get("secret_access_key")
                .and_then(Value::as_str)
                .expect("get secret_access_key string");
            let session_token = cred_parsed.get("session_token").and_then(Value::as_str);

            let client =
                AwsKmsClient::new(&arg.region, access_key_id, secret_access_key, session_token)
                    .expect("create aws client");
            (Box::new(client), "aws".into())
        }
        _ => {
            panic!("no kms provider is supported, please rebuild the secret cli tool!")
        }
    }
}
