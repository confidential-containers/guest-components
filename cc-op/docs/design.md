# cc-op Crate — Design Document

## Overview

The `cc-op` crate is the guest-side cryptographic library for Confidential Container Operations.
It provides the HPKE payload decryption, stream key derivation, and stream encryption/decryption
logic used by the `kata-agent` when the `cc-op` feature is enabled.

The crate is consumed by the `kata-agent-cc-op` wrapper crate, which re-exports its public API
conditionally on the `cc-op` Cargo feature flag. The high-level design rationale and threat model
are documented in the kata-agent cc-op design document.

---

## Crate Structure

```
cc-op/
├── src/
│   ├── lib.rs              # Public API, global state, payload dispatch
│   ├── main.rs             # CLI test harness (development only)
│   ├── hpke/
│   │   ├── mod.rs          # Re-exports decrypt module
│   │   └── decrypt.rs      # HPKE auth-decrypt + channel key derivation
│   ├── replay/
│   │   ├── mod.rs          # Re-exports cache module
│   │   └── cache.rs        # Container-name check + per-container timestamp replay cache
│   └── processors/
│       ├── mod.rs          # StreamProcessor trait
│       ├── aesgcm.rs       # AES-256-GCM framed processor (non-TTY exec) — with reassembly buffer
│       ├── aesgcmtty.rs    # AES-256-GCM framed processor (TTY exec) — with reassembly buffer
│       └── null.rs         # Pass-through processor (disabled / testing)
```

---

## Global State

`lib.rs` holds three process-wide singletons using `std::sync::OnceLock`:

| Static | Type | Set by | Purpose |
|---|---|---|---|
| `VERIFYING_KEY` | `ecdsa::VerifyingKey` | `init_ccop` (reads `ccop.toml` from initdata) | Authenticates the workload owner's HPKE sender identity |
| `RECEIVER_PRIVATE_KEY` | `P256SecretKey` | `set_agent_private_key` (called from the agent after CDH provisioning) | HPKE receiver key; used to decrypt the exec payload |
| `RANDOM_BYTES` | `Vec<u8>` | `set_random_bytes` (called from the agent after CDH provisioning; ≥ 32 bytes) | Input keying material (HKDF-SHA-256 IKM) for the attach/logs stream keys |

`is_ccop_set()` returns `true` when `VERIFYING_KEY` is present. cc-op protection is active for
any `ExecProcess` request once this condition holds, even if `RECEIVER_PRIVATE_KEY` has not yet
been set — the payload decryption path (`get_exec_crypto`) checks both and returns an error if
either is absent.

---

## Initialization Flow

```
kata-agent boot
  │
  ├─ read initdata / ccop.toml
  │    └─ init_ccop(path)
  │         └─ set_auth_public_key(pem_cert)
  │              └─ parse X.509 cert → extract P-256 SubjectPublicKeyInfo
  │                   → store in VERIFYING_KEY (OnceLock)
  │
  └─ CreateContainer (sandbox container)
       ├─ get_cdh_resource("kbs+credgen:///credentials?name={pod_name}&ns={pod_namespace}&secret_name=ccop_p256&secret_type=cert&kind=self_signed_ca&algorithm=ec_p256")
       │    │   (CDH → AA → Trustee remote attestation)
       │    └─ set_agent_private_key(pem_str)   (`private_key` field of the returned ServerSecret JSON, PKCS#8 PEM bytes)
       │         └─ parse PKCS#8 or SEC1 PEM → store in RECEIVER_PRIVATE_KEY (OnceLock)
       │
       └─ get_cdh_resource("kbs+credgen:///credentials?name={pod_name}&ns={pod_namespace}&secret_name=ccop_symmetric&secret_type=symmetric")
            └─ set_random_bytes(key)   (`key` field of the returned Symmetric ServerSecret JSON)
                 └─ require ≥ 32 bytes → store in RANDOM_BYTES (OnceLock)
```

All three `OnceLock` values are write-once. A second call to any setter returns an error,
preventing accidental re-initialization.

---

## Exec Payload Processing — `verify_ccop_args`

When the agent receives an `ExecProcess` RPC that carries a `--payload <base64>` argument,
`verify_ccop_args(args, container_name)` is called. `container_name` is the name the agent
recorded for the container the request targets, looked up by container ID.

1. `parse_args` extracts the base64 string from the argument list.
2. `get_exec_crypto` dispatches on the payload type field (currently only type `"C"` is supported).
3. For type `"C"`:
   - The raw bytes are deserialized from MessagePack into a `Payload` struct containing the
     encapsulated key, ciphertext, and AAD fields (version, container name, timestamp).
   - `check_payload_version` rejects any payload whose version is not `PAYLOAD_VERSION`.
   - `check_container_name` rejects a payload made for a different container.
   - `encode_aad` serializes the AAD fields into a deterministic byte string.
   - `hpke_auth_decrypt_with_context` decrypts the payload using HPKE Auth mode
     (KEM: P-256 / HKDF-SHA-256, KDF: HKDF-SHA-256, AEAD: AES-256-GCM).
   - `validate_timestamp` rejects a replayed payload. It runs only after decryption succeeds.
   - The HPKE opener context is retained and passed to `derive_channel_keys_from_opener`.
4. The returned `CryptoRunData::ExecMode` carries the decrypted argument list and three 32-byte
   session keys (`in_key`, `out_key`, `error_key`). `AesGcmProcessor` (non-TTY) uses all three,
   one per stream. `AesGcmTtyProcessor` (TTY) uses only `in_key` and `out_key`, because a PTY
   merges stderr into the single output stream, so `error_key` is unused. No IVs are needed:
   both processors generate per-frame nonces internally.

The checks are ordered so that the cheap, side-effect-free ones (version, container name) run
before any cryptography, and the only check that changes state (the replay cache) runs after the
payload has been authenticated. See [Replay Protection](#replay-protection).

### Payload wire format (type `"C"`, MessagePack)

| Field | Type | Description |
|---|---|---|
| `type` | `String` | `"C"` — authenticated+encrypted exec payload |
| `version` | `u8` | Payload format version (AAD). Must equal `PAYLOAD_VERSION` (currently 2) |
| `containername` | `String` | Container name (AAD) |
| `timestamp` | `u64` | Unix timestamp in nanoseconds (AAD — used for replay detection) |
| `encapsulatedkey` | `Vec<u8>` | HPKE encapsulated sender key (65 bytes, uncompressed P-256 point) |
| `ciphertext` | `Vec<u8>` | HPKE-encrypted and authenticated command arguments |

Version 2 removed the pod name and namespace from the payload and the AAD, and changed the
timestamp unit from seconds to nanoseconds. Pod identity is not carried in the payload. It is
bound through the agent's receiver key: the HPKE envelope is encrypted to the public key of
`ccop_p256`, which Trustee's `credgen` plugin generates for the attested pod identity (see the
kata-agent cc-op design document, "Pod identity binding").

The agent accepts exactly one payload version. A different version is rejected with an explicit
error before any cryptography, because the AAD layout differs between versions and the payload
would otherwise fail with a generic decryption error. The ccop client and this crate must be
updated together whenever the payload format changes; no backward compatibility is provided.

### Replay Protection

Exec payload replay is handled by `replay/cache.rs`. HPKE is a one-shot mechanism and each
payload is independent, so without these checks a host that captures a payload can submit it
again and the command runs again.

**Container check — `check_container_name(container_name, payload_container_name)`.** Compares the
name the agent recorded when the container was created with the name in the payload. It rejects a
mismatch, an empty target name and an empty payload name. It has no side effects and does no
cryptography, so it runs before decryption. The container name is also in the AAD, so an altered
name would fail decryption anyway; the early check only fails faster and gives a clearer error.
The agent looks the container up by container ID, which is unique, and not by name, which is not
guaranteed to be.

**Timestamp check — `validate_timestamp(container_name, timestamp)`.** The agent keeps, in a
process-wide `Mutex<HashMap<String, u64>>`, the timestamp of the last payload it accepted for each
container name. A payload is accepted only if its timestamp is strictly greater than the stored
value, and the stored value is updated in the same step under one lock. Two copies of the same
payload therefore cannot both be accepted. The function updates state, so it is called only after
HPKE decryption has authenticated the timestamp. Otherwise a forged payload with a very large
timestamp could make every later legitimate exec for that container fail.

The client takes the timestamp from `UnixNano`. Each payload is produced by a separate run of a
command-line tool, so successive payloads for a container have strictly increasing timestamps in
normal use.

**Properties and limits.** This is a deliberately simple design.

- There is no freshness window. The timestamp is never compared with the agent's clock, so a payload
  whose timestamp is too far in the future, or that was excessively delayed, is not rejected.
- A payload the agent has never seen is accepted once, however old it is, as long as no payload
  with a higher timestamp has been accepted for that container. A payload that has already been
  accepted can never run again.
- Once a payload is accepted, every payload with an equal or lower timestamp is rejected for that
  container until the agent restarts. Only the holder of the authentication key can create a valid
  payload, so a far-future timestamp can only come from the user's own client.
- Two payloads that reach the agent out of order are not both accepted. A client clock that moves
  backwards produces payloads that are rejected for the same reason.
- The cache lives in memory for the lifetime of the `kata-agent` process. The agent is PID 1, so a
  restart is a restart of the VM, which also receives a new receiver key; payloads made for the
  earlier VM cannot be decrypted.
- The cache is keyed by container name. If a container is removed and another is created with the
  same name in the same VM, the entry remains.
- The container name comes from the CRI annotation recorded at container creation, which the host
  supplies. The container check is therefore only as strong as the controls on container creation,
  for example an agent policy that constrains it. It does not protect pod identity.
- The agent policy is not replay protection. The policy runs on the encrypted request before the
  payload is decrypted and the default rules record no state for `ExecProcessRequest`.

---

## HPKE Module — `hpke/decrypt.rs`

### Algorithm Suite

| Parameter | Value |
|---|---|
| KEM | `DhP256HkdfSha256` |
| KDF | `HkdfSha256` |
| AEAD | `AesGcm256` |
| Mode | `Auth` (sender public key is cryptographically bound to the ciphertext) |
| Info string | `b"ccop->agent command v1"` |

### `hpke_auth_decrypt_with_context`

Sets up an HPKE Auth receiver context using the agent's P-256 private key and the workload
owner's P-256 public key (extracted from `VERIFYING_KEY`). Decrypts and authenticates the
ciphertext in a single call, then returns both the plaintext and the live `AeadCtxR` opener.

### `derive_channel_keys_from_opener`

Exports three 32-byte secrets from the HPKE exporter interface using
fixed label strings. The receiver deliberately swaps the `encrypt`/`decrypt` labels relative
to the sender so that both sides derive a matching asymmetric key pair for the session:

| Export label | Assigned to receiver field | Used for |
|---|---|---|
| `"channel-decrypt-key"` | `encrypt_key` | Encrypting outbound stdout (and the merged TTY output) |
| `"channel-encrypt-key"` | `decrypt_key` | Decrypting inbound data (stdin) |
| `"channel-error-key"` | `error_key` | Encrypting outbound stderr (non-TTY only) |

The three labels give three independent keys, one per stream. Because each stream has its own
key and its own sequence counter, a record cannot be accepted on a different stream than the
one it was produced for, so no stream identifier is needed in the frame or in the AAD.

No IV or nonce material is exported here. Both `AesGcmProcessor` (non-TTY) and
`AesGcmTtyProcessor` (TTY) generate per-frame nonces internally (8 random bytes || 4-byte
big-endian sequence counter), so a session-level IV is not required.

### AAD Encoding — `encode_aad`

The AAD byte string is assembled in a deterministic big-endian format:

```
[ version:1B ]
[ container_len:2B ][ container:N ]
[ timestamp:8B     ]
```

---

## Stream Processors

After the HPKE payload is decrypted, the agent installs a `StreamProcessor` on the exec session.
All processors implement the same three-method trait:

```rust
pub trait StreamProcessor: Send + Sync + std::fmt::Debug {
    fn process_input(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn process_output(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>>;
    fn process_error(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>>;
}
```

`process_input` handles data arriving from the client (stdin — decrypt).
`process_output` handles stdout leaving the guest toward the client (encrypt).
`process_error` handles stderr leaving the guest toward the client (encrypt). In the non-TTY
processor it uses the separate `error_key` and its own counter; in the TTY processor it is a
pass-through, because a PTY merges stderr into the single output stream.

### `AesGcmProcessor` (non-TTY exec, `aesgcm.rs`)

Used for non-TTY exec sessions. Stdin, stdout and stderr each use AES-256-GCM with an independent key and a
monotonically increasing 32-bit counter embedded in the 12-byte nonce. The counter occupies the
last four bytes of the nonce; the first eight bytes carry random material for each output frame.
The framing follows the same approach as `AesGcmTtyProcessor`: an 8-byte header carrying the
frame length and sequence number is authenticated as AAD.

**Input (decrypt) frame format:**
```
[ header:8B ][ nonce:12B ][ ciphertext+auth_tag ]

  header = [ length:4B BE ][ seq:4B BE ]
  nonce  = [ random:8B    ][ seq:4B BE ]
```

`length` covers `nonce + ciphertext + auth_tag` (i.e. everything after the header).

**Output (stdout, encrypt) frame format:**
```
[ header:8B ][ nonce:12B ][ ciphertext+auth_tag ]

  header = [ length:4B BE ][ seq:4B BE ]
  nonce  = [ random:8B    ][ seq:4B BE ]
```

The stdout frame has the same layout as the input frame and carries no magic. Every byte on the
stdout stream must belong to an authenticated frame: the client has no plaintext fallback, so
injected, truncated or malformed data is an error and is never written to the terminal. The
client also bounds `length` (at least `nonce + auth_tag`, at most 1 MiB) before it allocates
the frame buffer.

The header is fed as AAD, so tampering with the length or sequence number is detected by the
authentication tag. On input, the sequence number in the header must match the one embedded in
the nonce, and must be strictly greater than the last accepted value — frames with a
sequence ≤ the last accepted one are rejected before decryption, providing replay and reordering
protection within a session. A single `process_input` call may carry several concatenated
frames, and a frame may be split across calls: like `AesGcmTtyProcessor`, the processor keeps an
internal reassembly buffer (`input_buf: Vec<u8>`) and holds partial trailing bytes until the next
call. The `WriteStreamRequest` RPCs that carry stdin do not preserve frame boundaries, so a
frame can arrive split at any byte offset. The input counter advances only after a frame
authenticates, so a forged frame cannot consume a sequence number.

**Stderr frames** (`process_error`) are prefixed by the magic value `0xD1A2E3B4`:

```
[ MAGIC:4B 0xD1A2E3B4 ][ header:8B ][ nonce:12B ][ ciphertext+auth_tag ]
```

They are encrypted with `error_key` and numbered by a separate counter (`error_counter`,
starting at 1). The client decrypts them with its own `ErrorKey` and tracks a separate last-seen
sequence. The magic is kept on this stream only, because `kubectl` writes its own plaintext
diagnostics (for example `Error from server (Forbidden)`) to the same pipe, and the client uses
the magic to tell them from agent frames. The magic is not part of the AAD; the 8-byte header
is. Plaintext that does not start with the magic is printed as kubectl output and is never
treated as agent data: only a verified frame decides the outcome of the session.

### `AesGcmTtyProcessor` (TTY exec, `aesgcmtty.rs`)

Used for TTY exec sessions (`ccop exec -it`), where stdin, stdout, and stderr are multiplexed
over a single PTY channel. Provides both confidentiality and integrity via AES-256-GCM with
per-record framing. Both directions use the same frame layout:

```
[ header:8B ][ nonce:12B ][ ciphertext+auth_tag ]

  header = [ length:4B BE ][ seq:4B BE ]
  nonce  = [ random:8B    ][ seq:4B BE ]
```

The header is fed as AAD so tampering with the length or sequence number is detected by the
authentication tag. Both sides enforce strict monotonic ordering of `seq` to prevent replay
and reordering attacks.

Like `AesGcmProcessor`, this processor maintains an internal `input_buf: Vec<u8>` reassembly
buffer, so a frame split across multiple `WriteStreamRequest` RPCs is handled correctly (for
example, a 45-byte frame arriving as 20 bytes then 25 bytes). The buffer accumulates bytes
across calls and drains complete verified frames; partial trailing bytes are held for the next
call. The input counter advances only after a frame authenticates.

The TTY transport is a PTY master (`StreamType::TermMaster`), not a pipe, and the PTY
line-discipline may also split or coalesce writes. The processor takes only `in_key` and
`out_key`. It has no `error_key` and no error counter, and its `process_error` is a
pass-through, because the PTY merges stderr into the single output stream. Its output frames
carry no magic.

### `NullProcessor` (`null.rs`)

Pass-through: both directions return the input data unchanged. Used when cc-op is not active
or in test scenarios.

---

## `CryptoRunData` Enum

The return value of `verify_ccop_args` (exec path) and `get_init_crypto` (attach/logs path):

```rust
pub enum CryptoRunData {
    AttachLogsMode {
        enabled: bool,
        has_sandbox_id: bool,
        in_key: Vec<u8>,     // 32B — derived from RANDOM_BYTES
        out_key: Vec<u8>,    // 32B — derived from RANDOM_BYTES
    },
    ExecMode {
        args: Vec<String>,   // decrypted command-line arguments
        enabled: bool,
        in_key: Vec<u8>,     // 32B — decrypt stdin (AesGcmProcessor / AesGcmTtyProcessor)
        out_key: Vec<u8>,    // 32B — encrypt stdout (and the merged TTY output)
        error_key: Vec<u8>,  // 32B — encrypt stderr (AesGcmProcessor only; unused for TTY)
        // No IVs: both AesGcmProcessor and AesGcmTtyProcessor generate per-frame nonces
        // internally (random(8B) || seq(4B BE)); a session-level IV is not required.
    },
}
```

`get_init_crypto` derives the `AttachLogsMode` keys from `RANDOM_BYTES` (provisioned by Trustee
via the CDH) using HKDF-SHA-256 with no salt, `RANDOM_BYTES` as the input keying material, and
distinct `info` labels:

| Key | HKDF info label | Length |
|---|---|---|
| `in_key` | `b"ccop attach logs in_key v1"` | 32 B |
| `out_key` | `b"ccop attach logs out_key v1"` | 32 B |

It returns an error if `RANDOM_BYTES` has not been set.

---

## Known Limitations and Future Work

| Area | Status |
|---|---|
| Attach/logs support | Provide Stream Processors to protect `attach` and `logs`. |
| Exec payload freshness | The agent rejects replayed exec payloads using a per-container, strictly increasing timestamp, but does not reject payloads whose timestamp is too far in the future or that were excessively delayed (see [Replay Protection](#replay-protection)). |
| Payload version compatibility | The agent accepts exactly one payload version. The ccop client and this crate must be updated together. |
| Stream completeness | The host can truncate the end of a stream at a record boundary, and the receiver sees a normal end of stream. cc-op does not guarantee that command output, or the result of `cp`, is complete. Planned: an authenticated final record, with a FINAL bit in a flags byte of the record header that is covered by the AAD; the receiver reports an error if a stream ends without it. Until then, users who need completeness can verify the result, for example with a checksum computed inside the command. |
| Contiguous sequence numbers | The receiver rejects a sequence number that is not greater than the last one accepted, but accepts a skipped number, so a record dropped from the middle of a stream is not detected. Planned: require `seq == last + 1` on every stream. |
| Key rotation | Neither the agent receiver key nor the user auth key can be rotated without restarting the VM. |
