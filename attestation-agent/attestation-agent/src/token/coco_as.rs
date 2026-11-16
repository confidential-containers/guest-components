// Copyright (c) 2024 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use crate::config::coco_as::CoCoASConfig;

use anyhow::*;
use attester::BoxedAttester;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kbs_types::Tee;

pub struct CoCoASTokenGetter {
    as_uri: String,
    attester: BoxedAttester,
    tee: String,
}

impl CoCoASTokenGetter {
    pub async fn get_token(&self) -> Result<Vec<u8>> {
        let evidence = self.attester.get_evidence(vec![]).await?;

        let request_body = serde_json::json!({
            "verification_requests": [{
                "tee": self.tee,
                "evidence": URL_SAFE_NO_PAD.encode(serde_json::to_string(&evidence)?.as_bytes()),
            }],
            "policy_ids": [],
        });

        let client = reqwest::Client::new();
        let attest_endpoint = format!("{}/attestation", self.as_uri);
        let res = client
            .post(attest_endpoint)
            .header("Content-Type", "application/json")
            .json(&request_body)
            .send()
            .await?;

        match res.status() {
            reqwest::StatusCode::OK => {
                let token = res.text().await?;
                Ok(token.as_bytes().to_vec())
            }
            _ => {
                bail!(
                    "Remote Attestation Failed, AS Response: {:?}",
                    res.text().await?
                );
            }
        }
    }
}

impl CoCoASTokenGetter {
    pub fn new(config: &CoCoASConfig, primary_tee: Tee) -> Result<Self> {
        let tee = serde_json::to_string(&primary_tee)?
            .trim_end_matches('"')
            .trim_start_matches('"')
            .to_string();
        let attester = BoxedAttester::try_from(primary_tee)?;

        Ok(Self {
            as_uri: config.url.clone(),
            attester,
            tee,
        })
    }
}
