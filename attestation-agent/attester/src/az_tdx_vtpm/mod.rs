// Copyright (c) 2023 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, InitDataResult, TeeEvidence};
use crate::az_snp_vtpm::{TpmQuote, utils};
use crate::az_tdx_vtpm::utils::REPORT_FETCHER;
use crate::utils::{read_eventlog, truncate_digest};
use anyhow::*;
use az_tdx_vtpm::{hcl, tdx::TdReport};
use azure_guest_attestation_sdk::guest_attest::ImdsClient;
use kbs_types::HashAlgorithm;
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, serde_as};
use std::result::Result::Ok;
use tokio::task::spawn_blocking;
use tracing::warn;
use zerocopy::IntoBytes;

type UrlSafeBase64 = Base64<serde_with::base64::UrlSafe>;

pub fn detect_platform() -> bool {
    match REPORT_FETCHER.lock() {
        Ok(lock) => lock.is_tdx_cvm(),
        Err(_) => {
            warn!(
                "detect Azure TDX CVM failed because get hcl report failed because the lock poisoned. defaults to `false`"
            );
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct AzTdxVtpmAttester;

const EVIDENCE_VERSION: u32 = 2;

/// Attestation evidence for Azure TDX vTPM.
///
/// This struct contains all the cryptographic evidence needed to verify
/// that code is running in a genuine Intel TDX confidential VM on Azure.
///
/// # Fields (hcl_report and td_quote are base64-url encoded)
/// - `version` - Schema version for forward compatibility
/// - `tpm_quote` - TPM quote containing PCR values and a signature
/// - `hcl_report` - Hardware Compatibility Layer report containing the TD report
/// - `td_quote` - Intel TDX quote signed by the Quoting Enclave
/// - `cc_eventlog` - Base64-encoded runtime eventlog (AAEL in TCG2 encoding),
///    or `None` when no runtime eventlog has been recorded. Mirrors the shape
///    used by the SNP attester so the verifier can consume it uniformly.
#[serde_as]
#[derive(Serialize, Deserialize)]
struct Evidence {
    version: u32,
    tpm_quote: TpmQuote,
    #[serde_as(as = "UrlSafeBase64")]
    hcl_report: Vec<u8>,
    #[serde_as(as = "UrlSafeBase64")]
    td_quote: Vec<u8>,
    cc_eventlog: Option<String>,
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

    let td_report: TdReport = hcl::HclReport::new(hcl_report.clone())?.try_into()?;
    let td_quote = ImdsClient::new().get_td_quote(td_report.as_bytes())?;

    let evidence = Evidence {
        version: EVIDENCE_VERSION,
        tpm_quote,
        hcl_report,
        td_quote,
        cc_eventlog,
    };
    Ok(serde_json::to_value(&evidence)?)
}

#[async_trait::async_trait]
impl Attester for AzTdxVtpmAttester {
    async fn get_evidence(&self, report_data: Vec<u8>) -> Result<TeeEvidence> {
        // Read the runtime eventlog (AAEL) before entering the blocking section:
        // `read_eventlog` is async, whereas the vTPM calls below are blocking.
        let cc_eventlog = read_eventlog().await?;
        spawn_blocking(move || get_evidence_sync(&report_data, cc_eventlog)).await?
    }

    async fn bind_init_data(&self, init_data_digest: &[u8]) -> anyhow::Result<InitDataResult> {
        let sha256 = truncate_digest::<32>(init_data_digest)?;
        spawn_blocking(move || utils::extend_pcr_sync(&sha256, utils::INIT_DATA_PCR)).await??;
        Ok(InitDataResult::Ok)
    }

    fn supports_runtime_measurement(&self) -> bool {
        true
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
