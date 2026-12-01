// Copyright (c) 2023 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, InitDataResult, TeeEvidence};
use crate::{
    az_snp_vtpm::utils::REPORT_FETCHER,
    utils::{read_eventlog, truncate_digest},
};
use anyhow::{Context, Result, anyhow, bail};
use az_snp_vtpm::{imds, vtpm};
use kbs_types::HashAlgorithm;
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, hex::Hex, serde_as};
use tokio::task::spawn_blocking;
use tracing::warn;

type UrlSafeBase64 = Base64<serde_with::base64::UrlSafe>;

pub fn detect_platform() -> bool {
    match REPORT_FETCHER.lock() {
        Ok(lock) => lock.is_snp_cvm(),
        Err(_) => {
            warn!(
                "detect Azure SNP CVM failed because get hcl report failed because the lock poisoned. defaults to `false`"
            );
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct AzSnpVtpmAttester;

const EVIDENCE_VERSION: u32 = 2;

/// TPM quote containing PCR values and attestation data.
///
/// # Fields (in hex representation)
/// - `signature` - RSA signature over the quote message
/// - `message` - TPM attestation structure containing nonce and PCR digest
/// - `pcrs` - SHA-256 PCR values (24 registers, 32 bytes each)
#[serde_as]
#[derive(Serialize, Deserialize)]
pub(crate) struct TpmQuote {
    #[serde_as(as = "Hex")]
    signature: Vec<u8>,
    #[serde_as(as = "Hex")]
    message: Vec<u8>,
    #[serde_as(as = "Vec<Hex>")]
    pcrs: Vec<Vec<u8>>,
}

impl From<vtpm::Quote> for TpmQuote {
    fn from(quote: vtpm::Quote) -> Self {
        let pcrs = quote.pcrs_sha256().map(|p| p.to_vec()).collect();

        TpmQuote {
            signature: quote.signature(),
            message: quote.message(),
            pcrs,
        }
    }
}

/// Attestation evidence for Azure SNP vTPM.
///
/// This struct contains all the cryptographic evidence needed to verify
/// that code is running in a genuine AMD SEV-SNP confidential VM on Azure.
///
/// # Fields (vcek + hcl_report in URL-safe base64 representation)
/// - `version` - Schema version for forward compatibility
/// - `tpm_quote` - TPM quote containing PCR values and a signature
/// - `hcl_report` - Hardware Compatibility Layer report containing the
///    Hardware attestation report from the AMD SEV-SNP platform
/// - `vcek` - Versioned Chip Endorsement Key certificate (DER-encoded)
/// - `cc_eventlog` - Base64-encoded runtime eventlog (AAEL in TCG2 encoding),
///    or `None` when no runtime eventlog has been recorded. Mirrors the shape
///    used by the TDX attester so the verifier can consume it uniformly.
#[serde_as]
#[derive(Serialize, Deserialize)]
struct Evidence {
    version: u32,
    tpm_quote: TpmQuote,
    #[serde_as(as = "UrlSafeBase64")]
    hcl_report: Vec<u8>,
    #[serde_as(as = "UrlSafeBase64")]
    vcek: Vec<u8>,
    cc_eventlog: Option<String>,
}

/// Convert a PEM-encoded certificate to DER format
fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let (label, der) =
        pem_rfc7468::decode_vec(pem.as_bytes()).context("Failed to decode VCEK PEM")?;
    if label != "CERTIFICATE" {
        bail!("Expected CERTIFICATE label in PEM, got {}", label);
    }

    Ok(der)
}

fn get_evidence_sync(
    report_data: &[u8],
    cc_eventlog: Option<String>,
) -> anyhow::Result<TeeEvidence> {
    let tpm_quote = REPORT_FETCHER
        .lock()
        .map_err(|_| anyhow!("get hcl report failed because the lock poisoned"))?
        .get_quote(report_data)?
        .into();
    let hcl_report = REPORT_FETCHER
        .lock()
        .map_err(|_| anyhow!("get hcl report failed because the lock poisoned"))?
        .get_hcl_report(report_data)?;

    let certs = imds::get_certs()?;
    let vcek = pem_to_der(&certs.vcek)?;

    let evidence = Evidence {
        version: EVIDENCE_VERSION,
        tpm_quote,
        hcl_report,
        vcek,
        cc_eventlog,
    };

    Ok(serde_json::to_value(&evidence)?)
}

#[async_trait::async_trait]
impl Attester for AzSnpVtpmAttester {
    async fn get_evidence(&self, report_data: Vec<u8>) -> anyhow::Result<TeeEvidence> {
        // Read the runtime eventlog (AAEL) before entering the blocking section:
        // `read_eventlog` is async, whereas the vTPM calls below are blocking.
        let cc_eventlog = read_eventlog().await?;
        spawn_blocking(move || get_evidence_sync(&report_data, cc_eventlog)).await?
    }

    fn supports_runtime_measurement(&self) -> bool {
        true
    }

    async fn bind_init_data(&self, init_data_digest: &[u8]) -> anyhow::Result<InitDataResult> {
        let sha256 = truncate_digest::<32>(init_data_digest)?;
        spawn_blocking(move || utils::extend_pcr_sync(&sha256, utils::INIT_DATA_PCR)).await??;
        Ok(InitDataResult::Ok)
    }

    async fn extend_runtime_measurement(
        &self,
        event_digest: Vec<u8>,
        register_index: u64,
    ) -> Result<()> {
        let sha256 = truncate_digest::<32>(&event_digest)?;
        spawn_blocking(move || utils::extend_pcr_sync(&sha256, register_index as u8)).await??;
        Ok(())
    }

    fn pcr_to_ccmr(&self, pcr_index: u64) -> u64 {
        pcr_index
    }

    fn ccel_hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }

    /// Read the current value of a runtime measurement register (PCR).
    /// This is the read counterpart of [`extend_runtime_measurement`]
    async fn get_runtime_measurement(&self, pcr_index: u64) -> Result<Vec<u8>> {
        spawn_blocking(move || utils::read_pcr_sync(pcr_index)).await?
    }
}

pub(crate) mod utils {
    use std::sync::Mutex;

    use az_snp_vtpm::{is_snp_cvm, vtpm::Quote};
    use az_tdx_vtpm::is_tdx_cvm;
    use azure_tpm::{Tpm, TpmCommandExt};
    use tracing::{debug, info};

    use super::*;

    pub const INIT_DATA_PCR: u8 = 8;
    pub(crate) struct ReportFetcher;

    // A report can only be fetched once within 3s due to rate limiting
    pub(crate) static REPORT_FETCHER: Mutex<ReportFetcher> = Mutex::new(ReportFetcher);

    impl ReportFetcher {
        pub(crate) fn get_hcl_report(&self, report_data: &[u8]) -> Result<Vec<u8>> {
            let report = vtpm::get_report_with_report_data(report_data)?;
            Ok(report)
        }

        pub(crate) fn get_quote(&self, report_data: &[u8]) -> Result<Quote> {
            let quote = vtpm::get_quote(report_data)?;
            Ok(quote)
        }

        pub(crate) fn is_snp_cvm(&self) -> bool {
            is_snp_cvm()
                .inspect_err(|e| {
                    debug!("Couldn't perform Azure SNP platform detection thus defaults to `false`: {e}");
                })
                .unwrap_or(false)
        }

        pub(crate) fn is_tdx_cvm(&self) -> bool {
            is_tdx_cvm()
                .inspect_err(|e| {
                    debug!("Couldn't perform Azure TDX platform detection thus defaults to `false`: {e}");
                })
                .unwrap_or(false)
        }
    }

    pub fn extend_pcr_sync(digest: &[u8; 32], pcr: u8) -> Result<()> {
        if pcr > 23 {
            bail!("Invalid PCR index: {pcr}");
        }
        info!("Extending PCR {} with {}", pcr, hex::encode(digest));
        vtpm::extend_pcr(pcr, digest)?;

        Ok(())
    }

    /// Read the current SHA-256 value of PCR `pcr_index`.
    /// This is the read counterpart of [`extend_pcr_sync`].
    pub fn read_pcr_sync(pcr_index: u64) -> Result<Vec<u8>> {
        if pcr_index > 23 {
            bail!("Invalid PCR index: {pcr_index}");
        }
        let tpm = Tpm::open().context("open TPM device")?;
        let (_, digest) = tpm
            .read_pcrs_sha256(&[pcr_index as u32])
            .with_context(|| format!("read SHA-256 PCR {pcr_index} from TPM"))?
            .into_iter()
            .next()
            .context("TPM returned no value for the requested PCR")?;
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    const TEST_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIB0zCCAXqgAwIBAgIJALg0
-----END CERTIFICATE-----";

    #[test]
    fn test_pem_to_der() {
        let der = pem_to_der(TEST_PEM).unwrap();
        // "MIIB0zCCAXqgAwIBAgIJALg0" decodes to these bytes
        assert_eq!(
            der,
            base64::engine::general_purpose::STANDARD
                .decode("MIIB0zCCAXqgAwIBAgIJALg0")
                .unwrap()
        );
    }

    #[test]
    fn test_tpm_quote_hex_serialization() {
        let json = serde_json::json!({
            "signature": "deadbeef",
            "message": "cafebabe",
            "pcrs": ["00112233", "44556677"]
        });

        let tpm_quote: TpmQuote = serde_json::from_value(json).unwrap();
        assert_eq!(tpm_quote.signature, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(tpm_quote.message, vec![0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(
            tpm_quote.pcrs,
            vec![vec![0x00, 0x11, 0x22, 0x33], vec![0x44, 0x55, 0x66, 0x77]]
        );
    }

    #[test]
    fn test_base64_urlsafe_serialization() {
        // URL-safe base64 of [0xde, 0xad, 0xbe, 0xef] is "3q2-7w=="
        // URL-safe base64 of [0xca, 0xfe, 0xba, 0xbe] is "yv66vg=="
        let json = serde_json::json!({
            "version": 1,
            "report": "3q2-7w==",
            "vcek": "yv66vg=="
        });

        #[serde_as]
        #[derive(Deserialize)]
        struct TestEvidence {
            version: u32,
            #[serde_as(as = "UrlSafeBase64")]
            report: Vec<u8>,
            #[serde_as(as = "UrlSafeBase64")]
            vcek: Vec<u8>,
        }

        let evidence: TestEvidence = serde_json::from_value(json).unwrap();
        assert_eq!(evidence.version, 1);
        assert_eq!(evidence.report, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(evidence.vcek, vec![0xca, 0xfe, 0xba, 0xbe]);

        #[serde_as]
        #[derive(Serialize)]
        struct TestEvidenceOut {
            #[serde_as(as = "UrlSafeBase64")]
            report: Vec<u8>,
        }

        let out = TestEvidenceOut {
            report: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let json_out = serde_json::to_value(&out).unwrap();
        assert_eq!(json_out["report"], "3q2-7w==");
    }
}
