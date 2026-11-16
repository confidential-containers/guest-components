// Copyright (c) 2024 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use crate::config::kbs::KbsConfig;

use anyhow::*;
use kbs_protocol::{
    KbsClientBuilder,
    client::KbsClient,
    evidence_provider::{EvidenceProvider, NativeEvidenceProvider},
};
use kbs_types::Tee;
use serde::Serialize;

#[derive(Serialize)]
struct Message {
    token: String,
    tee_keypair: String,
}

pub struct KbsTokenGetter {
    client: KbsClient<Box<dyn EvidenceProvider>>,
}

impl KbsTokenGetter {
    pub fn new(
        config: &KbsConfig,
        primary_tee: Tee,
        additional_tees: Vec<Tee>,
        initdata: Option<&str>,
    ) -> Result<Self> {
        let evidence_provider = Box::new(NativeEvidenceProvider::new_with_tees(
            primary_tee,
            additional_tees,
        )?);

        let mut builder = KbsClientBuilder::with_evidence_provider(evidence_provider, &config.url);

        if let Some(cert) = &config.cert {
            builder = builder.add_kbs_cert(cert);
        }
        builder = builder.set_tee_key_algorithm(config.tee_key_algorithm);

        if !config.attestation_policy_selector.is_empty() {
            builder = builder.set_attestation_policy_selector(&config.attestation_policy_selector);
        }

        if let Some(initdata) = initdata {
            builder = builder.add_initdata(initdata.to_string());
        }

        Ok(Self {
            client: builder.build()?,
        })
    }

    pub async fn get_token(&mut self) -> Result<Vec<u8>> {
        let (token, tee_keypair) = self.client.get_token().await?;
        let message = Message {
            token: token.content,
            tee_keypair: tee_keypair.to_pem()?.to_string(),
        };

        let res = serde_json::to_vec(&message)?;
        Ok(res)
    }
}
