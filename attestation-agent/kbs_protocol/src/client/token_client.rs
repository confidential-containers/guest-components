// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use async_trait::async_trait;
use reqwest::RequestBuilder;

use crate::{
    Error, Result,
    client::{KbsClient, ResourceAuthentication},
    token_provider::TokenProvider,
};

#[async_trait]
impl ResourceAuthentication for KbsClient<Box<dyn TokenProvider>> {
    async fn prepare_request(&mut self, request: RequestBuilder) -> Result<RequestBuilder> {
        if self.token.is_none() {
            self.authenticate().await?;
        }

        let token = self.token.as_ref().ok_or(Error::UnAuthorized)?;
        Ok(request.bearer_auth(&token.content))
    }

    async fn authenticate(&mut self) -> Result<()> {
        let (token, teekey) = self
            .provider
            .get_token()
            .await
            .map_err(|e| Error::GetTokenFailed(e.to_string()))?;
        self.token = Some(token);
        self.tee_key = teekey;
        Ok(())
    }
}
