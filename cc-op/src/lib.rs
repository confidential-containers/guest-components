// Copyright (c) 2026 IBM Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io::Cursor;
use std::sync::OnceLock;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose, Engine as _};
use hkdf::Hkdf;
use p256::{
    ecdsa::VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    PublicKey as P256PublicKey, SecretKey as P256SecretKey,
};
use sha2::Sha256;

//use p256::pkcs8::der::Encode;
use rmp_serde;
use serde::Deserialize;
use toml;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::Pem;

pub mod hpke;
pub mod processors;
pub mod replay;

/// Sizes in bytes of the parts of an encrypted output frame.
pub const MAGIC_SZ: usize = 4;
pub const HEADER_SZ: usize = 8; // length (4B) + seq (4B)
pub const NONCE_SZ: usize = 12;
pub const TAG_SZ: usize = 16;

/// Maximum per-frame overhead in bytes added to agent -> client output by the AES-GCM
/// (non-TTY) processor. This is the minimal size the output buffer must have, and
/// must match the largest frame layout, the stderr frame emitted by
/// `AesGcmProcessor::process_error()`:
/// magic (4B) + header (length 4B + seq 4B) + nonce (12B) + GCM tag (16B) = 40B.
/// The stdout frame (`process_output()`) and the TTY processor have no magic, so their
/// overhead is `CCOP_OUTPUT_OVERHEAD - MAGIC_SZ`.
pub const CCOP_OUTPUT_OVERHEAD: usize = MAGIC_SZ + HEADER_SZ + NONCE_SZ + TAG_SZ;

static VERIFYING_KEY: OnceLock<VerifyingKey> = OnceLock::new();
static RECEIVER_PRIVATE_KEY: OnceLock<P256SecretKey> = OnceLock::new();
static RANDOM_BYTES: OnceLock<Vec<u8>> = OnceLock::new();

// Expected cc-op toml format
#[derive(Debug, Deserialize)]
struct Config {
    auth_cert: String,
}

#[derive(Debug, Default, PartialEq)]
struct ArgsConfig {
    payload: Option<String>,
}

/// Version of the exec payload format that this agent accepts. It must match the version the
/// ccop client puts in the payload and in the HPKE AAD (`payloadVerion` in the client).
///
/// Version 2: the pod name and namespace are no longer part of the payload or of the AAD, and
/// the timestamp is in nanoseconds.
pub const PAYLOAD_VERSION: u8 = 2;

/// Reject a payload whose version is not `PAYLOAD_VERSION`, with an error that says which side
/// to update. Without this check, a payload from an older or newer client would fail later with
/// a generic decryption error, because the AAD layout differs between versions.
fn check_payload_version(version: u8) -> Result<()> {
    if version != PAYLOAD_VERSION {
        return Err(anyhow!(
            "cc-op: unsupported payload version {}, this agent supports version {}; \
             the ccop client and the agent must be updated together",
            version,
            PAYLOAD_VERSION
        ));
    }

    Ok(())
}

// Structures for payload
#[derive(serde::Deserialize)]
struct Header {
    r#type: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Payload {
    r#type: String,
    version: u8,
    containername: String,
    timestamp: u64,
    encapsulatedkey: Vec<u8>,
    ciphertext: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum CryptoRunData {
    AttachLogsMode {
        enabled: bool,
        has_sandbox_id: bool,
        in_key: Vec<u8>,
        out_key: Vec<u8>,
    },

    ExecMode {
        args: Vec<String>,
        enabled: bool,
        in_key: Vec<u8>,
        out_key: Vec<u8>,
        error_key: Vec<u8>,
    },
}

impl CryptoRunData {
    pub fn enabled(&self) -> bool {
        match self {
            CryptoRunData::AttachLogsMode { enabled, .. } => *enabled,
            CryptoRunData::ExecMode { enabled, .. } => *enabled,
        }
    }

    pub fn has_sandbox_id(&self) -> bool {
        match self {
            CryptoRunData::AttachLogsMode { has_sandbox_id, .. } => *has_sandbox_id,
            CryptoRunData::ExecMode { .. } => false,
        }
    }

    /// Sets `has_sandbox_id`; only meaningful for `AttachLogsMode`, ignored otherwise.
    pub fn set_has_sandbox_id(&mut self, value: bool) {
        if let CryptoRunData::AttachLogsMode { has_sandbox_id, .. } = self {
            *has_sandbox_id = value;
        }
    }

    /// Returns `(args, enabled, in_key, out_key)` for `ExecMode`, `None` otherwise.
    pub fn as_exec_mode(&self) -> Option<(&Vec<String>, &bool, &Vec<u8>, &Vec<u8>, &Vec<u8>)> {
        match self {
            CryptoRunData::ExecMode {
                args,
                enabled,
                in_key,
                out_key,
                error_key,
            } => Some((args, enabled, in_key, out_key, error_key)),
            _ => None,
        }
    }
}

pub fn init_ccop(config_toml_path: &str) -> Result<()> {
    match get_toml_content(config_toml_path) {
        Ok(c) => {
            set_auth_public_key(&c.auth_cert)?;
            Ok(())
        }
        Err(e) => return Err(anyhow::Error::from(e)),
    }
}

pub fn get_ccop_address() -> *const OnceLock<VerifyingKey> {
    &VERIFYING_KEY
}

pub fn set_random_bytes(data: Vec<u8>) -> Result<()> {
    if data.len() < 32 {
        return Err(anyhow::anyhow!("cc-op: random bytes must be at least 32B"));
    }

    RANDOM_BYTES
        .set(data)
        .map_err(|_| anyhow::anyhow!("cc-op: random bytes already initialized"))?;

    Ok(())
}

pub fn get_init_crypto() -> Result<CryptoRunData> {
    let ikm = RANDOM_BYTES
        .get()
        .ok_or_else(|| anyhow::anyhow!("cc-op: random bytes have not initialized"))?;

    let hk = Hkdf::<Sha256>::new(None, ikm);

    let mut in_key = vec![0u8; 32];
    hk.expand(b"ccop attach logs in_key v1", &mut in_key)
        .map_err(|e| anyhow::anyhow!("cc-op: HKDF expand in_key failed: {:?}", e))?;

    let mut out_key = vec![0u8; 32];
    hk.expand(b"ccop attach logs out_key v1", &mut out_key)
        .map_err(|e| anyhow::anyhow!("cc-op: HKDF expand out_key failed: {:?}", e))?;

    Ok(CryptoRunData::AttachLogsMode {
        enabled: is_ccop_set(),
        has_sandbox_id: false,
        in_key,
        out_key,
    })
}

// VERIFYING_KEY is set via initdata
pub fn is_ccop_set() -> bool {
    VERIFYING_KEY.get().is_some()
}

pub fn is_agent_private_key_set() -> bool {
    RECEIVER_PRIVATE_KEY.get().is_some()
}

/// Set the receiver's private key from str
/// This should be called once during initialization
pub fn set_agent_private_key(pem_data: &str) -> Result<()> {
    // Try PKCS#8 format first
    match P256SecretKey::from_pkcs8_pem(&pem_data) {
        Ok(key) => match RECEIVER_PRIVATE_KEY.set(key) {
            Ok(()) => eprintln!("RECEIVER_PRIVATE_KEY stored OK"),
            Err(_) => {
                return Err(anyhow::anyhow!(
                    "cc-op: agent private key is already initialized"
                ));
            }
        },
        Err(_pkcs8_err) => {
            // Try SEC1 format
            match P256SecretKey::from_sec1_pem(&pem_data) {
                Ok(key) => match RECEIVER_PRIVATE_KEY.set(key) {
                    Ok(()) => eprintln!("RECEIVER_PRIVATE_KEY stored OK"),
                    Err(_) => {
                        return Err(anyhow::anyhow!(
                            "cc-op: agent private key is already initialized"
                        ));
                    }
                },
                Err(_sec1_err) => {
                    return Err(anyhow::anyhow!(
                        "cc-op: failed to parse P-256 private key from PEM (tried both PKCS#8 and SEC1 formats)"
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Set the receiver's private key from PEM file content
/// This should be called once during initialization
pub fn set_receiver_private_key_file(filename: &str) -> Result<()> {
    if RECEIVER_PRIVATE_KEY.get().is_some() {
        return Err(anyhow::anyhow!("cc-op: agent private key is already set"));
    }

    let pem_data = std::fs::read_to_string(filename)
        .context(format!("cc-op: failed to read key file {}", filename))?;

    // Try PKCS#8 format first
    let secret_key = if let Ok(key) = P256SecretKey::from_pkcs8_pem(&pem_data) {
        key
    } else if let Ok(key) = P256SecretKey::from_sec1_pem(&pem_data) {
        // Try SEC1 format
        key
    } else {
        return Err(anyhow::anyhow!(
            "cc-op: failed to parse P-256 private key from PEM (tried both PKCS#8 and SEC1 formats)"
        ));
    };

    RECEIVER_PRIVATE_KEY
        .set(secret_key)
        .map_err(|_| anyhow::anyhow!("cc-op: agent private key is already initialized"))?;

    Ok(())
}

/// Verify and decrypt an exec payload.
///
/// `container_name` is the name of the container the exec request targets. The payload is
/// rejected if it was made for a different container, or if it is a replay.
pub fn verify_ccop_args(args: Vec<String>, container_name: &str) -> Result<CryptoRunData> {
    let cfg = parse_args(&args)?;

    let payload = cfg.payload.unwrap();

    let _ = general_purpose::STANDARD.decode(&payload)?;

    let decoded_args = get_exec_crypto(&payload, container_name)?;
    Ok(decoded_args)
}

fn get_exec_crypto(base64str: &str, container_name: &str) -> Result<CryptoRunData> {
    if VERIFYING_KEY.get().is_none() {
        return Err(anyhow::anyhow!("cc-op: user auth public key is not set"));
    }

    if RECEIVER_PRIVATE_KEY.get().is_none() {
        return Err(anyhow::anyhow!("cc-op: agent private key is not set"));
    }

    let decoded_bytes = general_purpose::STANDARD.decode(base64str)?;

    let header: Header = rmp_serde::from_slice(&decoded_bytes)?;

    match header.r#type.as_str() {
        "C" => {
            let unpacked_payload: Payload = rmp_serde::from_slice(&decoded_bytes)?;

            // Reject an unsupported payload version before doing any cryptography.
            check_payload_version(unpacked_payload.version)?;

            // Reject a payload made for another container before doing any cryptography.
            replay::cache::check_container_name(container_name, &unpacked_payload.containername)?;

            let aad = hpke::decrypt::AAD {
                version: unpacked_payload.version,
                container_name: unpacked_payload.containername.clone(),
                timestamp: unpacked_payload.timestamp,
            };

            let aad_bytes = hpke::decrypt::encode_aad(&aad);
            let info = b"ccop->agent command v1";
            let receiver_key = RECEIVER_PRIVATE_KEY
                .get()
                .ok_or_else(|| anyhow::anyhow!("cc-op: agent private key is not initialized"))?;

            let sender_verifying_key = VERIFYING_KEY
                .get()
                .ok_or_else(|| anyhow::anyhow!("cc-op: use auth key is not initialized"))?;

            // Convert VerifyingKey to PublicKey
            let sender_public_key = P256PublicKey::from(sender_verifying_key);

            let (plaintext, mut opener) = hpke::decrypt::hpke_auth_decrypt_with_context(
                &receiver_key,
                &sender_public_key,
                &unpacked_payload.encapsulatedkey,
                &unpacked_payload.ciphertext,
                &aad_bytes,
                info,
            )?;

            // The timestamp is authenticated only now that decryption succeeded. Detect replays
            // here, and not earlier, so that a forged payload cannot update the replay cache.
            replay::cache::validate_timestamp(container_name, unpacked_payload.timestamp)?;

            let args: Vec<String> = rmp_serde::from_slice(&plaintext)?;

            let channel_keys: hpke::decrypt::ChannelKeys =
                hpke::decrypt::derive_channel_keys_from_opener(&mut opener)?;

            let return_data = CryptoRunData::ExecMode {
                enabled: is_ccop_set(),
                args: args.clone(),
                in_key: channel_keys.decrypt_key.to_vec().clone(),
                out_key: channel_keys.encrypt_key.to_vec().clone(),
                error_key: channel_keys.error_key.to_vec().clone(),
            };
            Ok(return_data)
        }
        _ => {
            return Err(anyhow::anyhow!("cc-op: unknown type type"));
        }
    }
}

fn get_toml_content(config_toml_path: &str) -> Result<Config> {
    let content = std::fs::read_to_string(&config_toml_path)
        .map_err(|e| anyhow!("cc-op: failed to read {}: {}", &config_toml_path, e))?;
    let config: Config = toml::from_str(&content)
        .map_err(|e| anyhow!("cc-op: failed to parse {}: {}", &config_toml_path, e))?;
    Ok(config)
}

fn parse_args(args: &[String]) -> Result<ArgsConfig> {
    let mut cfg = ArgsConfig::default();
    let mut iter = args.iter().peekable();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--payload" => {
                if let Some(val) = iter.peek() {
                    cfg.payload = Some((*val).clone());
                }
            }
            _ => {} // ignore unknowns
        }
    }

    // Build a detailed error message if anything is missing
    let mut missing = Vec::new();
    if cfg.payload.is_none() {
        missing.push("--payload");
    }

    if !missing.is_empty() {
        Err(anyhow::anyhow!(
            "cc-op error: missing arguments: {}",
            missing.join(", ")
        ))
    } else {
        Ok(cfg)
    }
}

/// This should be called once during initialization
fn set_auth_public_key(pem_public_cert: &str) -> Result<()> {
    // Wrap the byte slice in a Cursor to provide Read + Seek
    if !VERIFYING_KEY.get().is_none() {
        return Err(anyhow::anyhow!(
            "cc-op: user auth public key is already set"
        ));
    }

    let cursor = Cursor::new(pem_public_cert.as_bytes());

    let (pem, _rest) = Pem::read(cursor).context("cc-op: failed to parse PEM")?;

    if pem.label != "CERTIFICATE" {
        return Err(anyhow::anyhow!("cc-op: PEM does not contain a certificate"));
    }

    // Parse X.509 cert from DER bytes
    let (_, cert) =
        //parse_x509_certificate(&pem.contents).map_err(|_| "Failed to parse X509 certificate")?;
        parse_x509_certificate(&pem.contents).context("cc-op: failed to parse X509 certificate")?;

    // Extract the ECDSA public key DER bytes
    let spki_der = cert.tbs_certificate.subject_pki.raw;

    // First decode into an EC PublicKey
    let pubkey = P256PublicKey::from_public_key_der(spki_der)?;

    // Wrap as an ECDSA VerifyingKey
    let verifying_key = VerifyingKey::from(pubkey);

    let result = VERIFYING_KEY.set(verifying_key);
    match result {
        Ok(_) => Ok(()),
        Err(_) => {
            return Err(anyhow::anyhow!(
                "cc-op: user auth public key is already initialized"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_both_missing() {
        let args: Vec<String> = vec![];
        let result = parse_args(&args);
        println!("test_both_missing: {:?}", result);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "cc-op error: missing arguments: --payload"
        );
    }

    #[test]
    fn test_args_present() {
        let args = vec!["--payload".into(), "payload".into()];
        let cfg = parse_args(&args).unwrap();
        println!("test_both_present: {:?}", cfg);
        assert_eq!(
            cfg,
            ArgsConfig {
                payload: Some("payload".into()),
            }
        );
    }

    #[test]
    fn test_payload_version_supported() {
        assert!(check_payload_version(PAYLOAD_VERSION).is_ok());
    }

    #[test]
    fn test_payload_version_old_is_rejected() {
        let err = check_payload_version(PAYLOAD_VERSION - 1).unwrap_err();
        assert!(err.to_string().contains("unsupported payload version"));
    }

    #[test]
    fn test_payload_version_newer_is_rejected() {
        assert!(check_payload_version(PAYLOAD_VERSION + 1).is_err());
    }

    // Write `content` to a unique temp file, run init_ccop() on it, and return the result.
    // Only error cases are tested, so the process-wide VERIFYING_KEY is never set.
    fn init_ccop_with(name: &str, content: &str) -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("cc-op-test-{}-{}.toml", std::process::id(), name));
        std::fs::write(&path, content).unwrap();
        let result = init_ccop(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        println!("{}: {:?}", name, result);
        assert!(!is_ccop_set());
        result
    }

    #[test]
    fn test_init_ccop_empty_file() {
        assert!(init_ccop_with("empty_file", "").is_err());
    }

    #[test]
    fn test_init_ccop_empty_auth_cert() {
        assert!(init_ccop_with("empty_auth_cert", "auth_cert = \"\"\n").is_err());
    }

    #[test]
    fn test_init_ccop_random_auth_cert() {
        assert!(init_ccop_with(
            "random_auth_cert",
            "auth_cert = \"not-a-certificate-1234\"\n"
        )
        .is_err());
    }

    #[test]
    fn test_init_ccop_missing_file() {
        let path = std::env::temp_dir().join(format!(
            "cc-op-test-{}-does-not-exist.toml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let result = init_ccop(path.to_str().unwrap());
        println!("missing_file: {:?}", result);
        assert!(result.is_err());
        assert!(!is_ccop_set());
    }
}
