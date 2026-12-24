// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use thiserror::Error;

use crate::key_resolver::KeyResolverError;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Unknown WrapType: {0}")]
    UnknownWrapType(String),

    #[error("resolve image key failed")]
    KeyResolver(#[from] KeyResolverError),

    #[error("malwared AnnotationPacket format")]
    ParseAnnotationPacket {
        #[source]
        source: anyhow::Error,
    },
}
