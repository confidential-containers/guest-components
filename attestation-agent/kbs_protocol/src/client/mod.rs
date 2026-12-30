// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

//! # KBS Clients
//!
//! There are two different kinds of KBS clients:
//! - `RCAR Client`: s.t. `KbsClient<Box<dyn EvidenceProvider>>`. It can
//!   perform RCAR handshaking, get token and get resource using the
//!   authenticated http session.
//! - `Token Client`: s.t. `KbsClient<Box<dyn TokenProvider>>`. It is a
//!   simpler client. It can only get resource with a valid token as its
//!   authentication materials.

#[cfg(feature = "background_check")]
pub mod rcar_client;

#[cfg(feature = "passport")]
pub mod token_client;

use async_trait::async_trait;
use kbs_types::{ErrorInformation, Response, Tee};
use reqwest::{RequestBuilder, StatusCode};
use tracing::{debug, warn};

use crate::{
    Error, KbsClientCapabilities, ResourceUri, Result, keypair::TeeKeyPair, token_provider::Token,
};

pub(crate) enum ClientTee {
    Uninitialized,
    _Initialized(Tee),
}

/// This Client is used to connect to the remote KBS.
pub struct KbsClient<T> {
    /// TEE Type
    pub(crate) _tee: ClientTee,

    /// The asymmetric key pair inside the TEE
    pub(crate) tee_key: TeeKeyPair,

    pub(crate) provider: T,

    /// Http client
    pub(crate) http_client: reqwest::Client,

    /// KBS Host URL
    pub(crate) kbs_host_url: String,

    /// token
    pub(crate) token: Option<Token>,

    /// initdata toml plaintext (if any)
    pub(crate) _initdata: Option<String>,

    /// id selecting the attestation policies that evaluate this client's
    /// evidence (if any)
    pub(crate) _attestation_policy_selector: Option<String>,
}

pub const KBS_PROTOCOL_VERSION: &str = "0.4.0";

pub const KBS_GET_RESOURCE_MAX_ATTEMPT: u64 = 3;

pub const KBS_PREFIX: &str = "kbs/v0";

#[async_trait]
trait ResourceAuthentication: Send {
    /// Apply the credentials for this request, obtaining them if needed.
    async fn prepare_request(&mut self, request: RequestBuilder) -> Result<RequestBuilder>;

    /// Establish a new session or obtain a fresh token and key pair.
    async fn authenticate(&mut self) -> Result<()>;
}

#[async_trait]
impl<T> KbsClientCapabilities for KbsClient<T>
where
    Self: ResourceAuthentication,
{
    async fn get_resource(&mut self, resource_uri: ResourceUri) -> Result<Vec<u8>> {
        let mut remote_url = format!(
            "{}/{KBS_PREFIX}/{}/{}",
            self.kbs_host_url,
            resource_uri.plugin(),
            resource_uri.resource_path(),
        );
        if let Some(ref q) = resource_uri.query {
            remote_url = format!("{remote_url}?{q}");
        }

        for attempt in 1..=KBS_GET_RESOURCE_MAX_ATTEMPT {
            debug!("KBS client: trying to request KBS, attempt {attempt}");
            let request = self.http_client.get(&remote_url);
            let res = self
                .prepare_request(request)
                .await?
                .send()
                .await
                .map_err(|e| Error::HttpError(format!("get failed: {e:?}")))?;

            let status = res.status();
            if status == StatusCode::OK {
                let response = res
                    .json::<Response>()
                    .await
                    .map_err(|e| Error::KbsResponseDeserializationFailed(e.to_string()))?;
                return self
                    .tee_key
                    .decrypt_response(response)
                    .map_err(|e| Error::DecryptResponseFailed(e.to_string()));
            }

            let error = res
                .json::<ErrorInformation>()
                .await
                .map_err(|e| Error::KbsResponseDeserializationFailed(e.to_string()))?;
            match status {
                StatusCode::UNAUTHORIZED => {
                    warn!("Authenticating with KBS failed. Reauthenticating: {error:#?}");
                    self.authenticate().await?;
                }
                StatusCode::NOT_FOUND => {
                    return Err(Error::ResourceNotFound(format!(
                        "KBS resource Not Found (Error 404): {error:#?}"
                    )));
                }
                _ => {
                    return Err(Error::KbsInternalError(format!(
                        "KBS Server Internal Failed, Response: {error:#?}"
                    )));
                }
            }
        }

        Err(Error::UnAuthorized)
    }
}
