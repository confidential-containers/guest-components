// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod annotation_packet;
pub mod error;

use crypto::WrapType;
use tracing::warn;

pub use annotation_packet::{AnnotationPacketV1, AnnotationPacketV2};
use anyhow::anyhow;
pub use error::{Error, Result};

use crate::key_resolver::{KeyResolver, UnwrapParams};

pub async fn unwrap_key(annotation_packet: &[u8], key_resolver: &KeyResolver) -> Result<Vec<u8>> {
    let annotation_packet: AnnotationPacketV2 =
        serde_json::from_slice(annotation_packet).map_err(|e| Error::ParseAnnotationPacket {
            source: anyhow!("deserialize failed, {e:?}"),
        })?;

    if !annotation_packet.provider_settings.is_empty() {
        warn!(
            "`provider_settings` in the annotation packet is ignored; \
             KMS client settings come from the `[kms]` section of the CDH config"
        );
    }

    let provider = annotation_packet.provider.clone();
    let lek = match provider.as_str() {
        "kbs" => {
            // kbs: fetch the KEK via the kbc client and decrypt the LEK locally.
            let packet_v1: AnnotationPacketV1 = annotation_packet.try_into()?;
            let wrap_type = WrapType::try_from(&packet_v1.wrap_type[..])
                .map_err(|_| Error::UnknownWrapType(packet_v1.wrap_type.clone()))?;
            key_resolver
                .unwrap_key(
                    &packet_v1.kid.whole_uri(),
                    &packet_v1.wrapped_data,
                    UnwrapParams {
                        wrap_type: Some(wrap_type),
                        iv: Some(packet_v1.iv),
                        ..Default::default()
                    },
                )
                .await?
        }
        other => {
            // KMS: decrypt the LEK inside the KMS; the KEK never leaves the KMS.
            warn!("Unwrap key called. The `provider` of the AnnotationPacket is {other}, but will be ignored and use the one specified by the `[kms]` section of the CDH config.");
            key_resolver.warn_if_kms_provider_mismatch(other);
            key_resolver
                .unwrap_key(
                    &format!("kms://{}", annotation_packet.kid),
                    &annotation_packet.wrapped_data,
                    UnwrapParams {
                        annotations: annotation_packet.annotations.clone(),
                        ..Default::default()
                    },
                )
                .await?
        }
    };

    Ok(lek.to_vec())
}
