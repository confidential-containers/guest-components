// Copyright (c) 2026 IBM Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use anyhow::{anyhow, Result};

/// Maps a container name to the timestamp of the last exec payload accepted for it.
/// The cache lives for the lifetime of the agent process.
static REPLAY_CACHE: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

/// Check that an exec payload was made for the container the request targets.
///
/// `container_name` is the name of the container the exec request targets, as recorded by
/// the agent when the container was created. `payload_container_name` is the name carried
/// in the payload.
///
/// This check has no side effects and does no cryptography, so it can run before the payload
/// is decrypted and reject a payload for another container early. The name is also part of the
/// HPKE AAD, so decryption fails if it was altered.
pub fn check_container_name(container_name: &str, payload_container_name: &str) -> Result<()> {
    if container_name.is_empty() {
        return Err(anyhow!("cc-op: target container has no name"));
    }

    if container_name != payload_container_name {
        return Err(anyhow!(
            "cc-op: payload container name '{}' does not match target container '{}'",
            payload_container_name,
            container_name
        ));
    }

    Ok(())
}

/// Detect a replayed exec payload.
///
/// The payload is accepted only if its timestamp is strictly greater than the last accepted
/// timestamp for the container. The client generates timestamps in nanoseconds, and
/// successive payloads come from separate runs of a command-line tool, so they are
/// strictly increasing in normal use. A payload with a newer timestamp is accepted once it
/// has been authenticated. The timestamp is not compared with the local clock, so payloads
/// that are too far in the future or excessively delayed are not rejected. This is a
/// deliberate trade-off to keep the logic simple.
///
/// This function updates the cache, so it must only be called after the payload has been
/// authenticated (HPKE decryption succeeded). Otherwise the host could send a forged
/// payload with a large timestamp and make every later legitimate exec be rejected.
///
/// The check and the update are done under one lock, so two concurrent copies of the same
/// payload cannot both be accepted.
pub fn validate_timestamp(container_name: &str, timestamp: u64) -> Result<()> {
    let mut cache = REPLAY_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| anyhow!("cc-op: replay cache lock is poisoned"))?;

    match cache.entry(container_name.to_string()) {
        Entry::Occupied(mut entry) => {
            if timestamp <= *entry.get() {
                return Err(anyhow!(
                    "cc-op: replayed payload detected for container '{}'",
                    container_name
                ));
            }
            entry.insert(timestamp);
        }
        Entry::Vacant(entry) => {
            entry.insert(timestamp);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The cache is process-wide, so every test uses its own container name.

    #[test]
    fn first_payload_is_accepted() {
        assert!(validate_timestamp("t-first", 100).is_ok());
    }

    #[test]
    fn same_timestamp_is_rejected() {
        assert!(validate_timestamp("t-same", 100).is_ok());
        assert!(validate_timestamp("t-same", 100).is_err());
    }

    #[test]
    fn older_timestamp_is_rejected() {
        assert!(validate_timestamp("t-older", 100).is_ok());
        assert!(validate_timestamp("t-older", 99).is_err());
    }

    #[test]
    fn newer_timestamp_is_accepted() {
        assert!(validate_timestamp("t-newer", 100).is_ok());
        assert!(validate_timestamp("t-newer", 101).is_ok());
        assert!(validate_timestamp("t-newer", 101).is_err());
    }

    #[test]
    fn containers_are_independent() {
        assert!(validate_timestamp("t-ind-a", 100).is_ok());
        assert!(validate_timestamp("t-ind-b", 100).is_ok());
    }

    #[test]
    fn matching_container_name_is_accepted() {
        assert!(check_container_name("busybox", "busybox").is_ok());
    }

    #[test]
    fn container_name_mismatch_is_rejected() {
        assert!(check_container_name("busybox", "other").is_err());
    }

    #[test]
    fn empty_target_name_is_rejected() {
        assert!(check_container_name("", "").is_err());
    }

    #[test]
    fn empty_payload_name_is_rejected() {
        assert!(check_container_name("busybox", "").is_err());
    }
}
