// Copyright (c) 2026 IBM Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fmt;
use std::io;
use std::io::ErrorKind;

use anyhow::anyhow;

use aes_gcm::aead::rand_core::{OsRng, RngCore};
use aes_gcm::{
    aead::{generic_array::GenericArray, Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};

use super::StreamProcessor;
use crate::{CCOP_OUTPUT_OVERHEAD, MAGIC_SZ, TAG_SZ};

pub struct AesGcmProcessor {
    input_cipher: Aes256Gcm,
    output_cipher: Aes256Gcm,
    error_cipher: Aes256Gcm,
    input_counter: u32, // counters are mutable and assume the sender starts at 1
    output_counter: u32,
    error_counter: u32,
    /// Reassembly buffer for partial frames arriving across multiple RPCs.
    input_buf: Vec<u8>,
}

const MAGIC: [u8; 4] = [0xD1, 0xA2, 0xE3, 0xB4];

impl AesGcmProcessor {
    pub fn new(
        in_key: Vec<u8>,
        out_key: Vec<u8>,
        error_key: Vec<u8>,
    ) -> Result<Self, std::io::Error> {
        let in_key: [u8; 32] = in_key
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "gcm key must be 32 bytes"))?;
        let key_in = Key::<Aes256Gcm>::from_slice(&in_key);
        let input_cipher = Aes256Gcm::new(&key_in);

        let out_key: [u8; 32] = out_key
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "key must be 32 bytes"))?;
        let out_key = Key::<Aes256Gcm>::from_slice(&out_key);
        let output_cipher = Aes256Gcm::new(&out_key);

        let error_key: [u8; 32] = error_key
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "key must be 32 bytes"))?;
        let error_key = Key::<Aes256Gcm>::from_slice(&error_key);
        let error_cipher = Aes256Gcm::new(&error_key);

        Ok(Self {
            input_cipher,
            output_cipher,
            error_cipher,
            input_counter: 0,
            output_counter: 1,
            error_counter: 1,
            input_buf: Vec::new(),
        })
    }
}

impl StreamProcessor for AesGcmProcessor {
    fn process_input(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        // do_write_stream() -> Decrypt
        //
        // Bytes are appended to an internal reassembly buffer so that frames
        // split across multiple WriteStreamRequest RPCs are handled correctly.
        // Only verified, decrypted plaintext from complete frames is returned;
        // partial trailing bytes are held for the next call.
        //
        // Wire format (one or more frames):
        //   header(8B): length(4B BE) | seq(4B BE)  — used as AAD
        //   frame body: nonce(12B: random(8B) | seq(4B BE)) | ciphertext+tag

        self.input_buf.extend_from_slice(data);

        let mut output = Vec::new();

        loop {
            let buf = &self.input_buf;

            // Need at least 8 bytes for the header.
            if buf.len() < 8 {
                break;
            }

            let header: [u8; 8] = buf[..8].try_into().unwrap();
            let frame_len = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
            let seq = u32::from_be_bytes(header[4..8].try_into().unwrap());

            // frame_len must cover at least nonce(12) + tag(16).
            if frame_len < 28 {
                return Err(anyhow!(
                    "stream_processor: gcm frame too small: {} bytes (min 28)",
                    frame_len
                ));
            }

            // Pre-crypto replay / reorder detection.
            if seq <= self.input_counter {
                return Err(anyhow!(
                    "stream_processor: gcm replay/reorder seq={} last={}",
                    seq,
                    self.input_counter
                ));
            }

            // Wait for the rest of the frame body (nonce + ciphertext+tag).
            let total = 8 + frame_len;
            if buf.len() < total {
                break;
            }

            // Consume exactly one frame from the front of the buffer.
            let frame = buf[8..total].to_vec();
            self.input_buf.drain(..total);

            let nonce_bytes = &frame[..12];
            let ciphertext = &frame[12..];

            // Cross-check: nonce[8:12] must carry the same seq as the header.
            let nonce_seq = u32::from_be_bytes(nonce_bytes[8..12].try_into().unwrap());
            if nonce_seq != seq {
                return Err(anyhow!(
                    "stream_processor: gcm nonce/seq mismatch header_seq={} nonce_seq={}",
                    seq,
                    nonce_seq
                ));
            }

            let nonce = GenericArray::from_slice(nonce_bytes);
            let plaintext = self
                .input_cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &header,
                    },
                )
                .map_err(|e| {
                    anyhow!(
                        "stream_processor: gcm decryption failed (seq={}): {:?}",
                        seq,
                        e
                    )
                })?;

            // Advance the counter only after the frame authenticated, so a
            // forged frame cannot consume a sequence number.
            self.input_counter = seq;
            output.extend_from_slice(&plaintext);
        }

        Ok(output)
    }

    fn process_output(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        // do_read_stream() -> Encrypt, writing to the client.
        //
        // Wire format emitted (no magic: every byte on the stdout stream must be
        // part of an authenticated frame, so the client never has to guess
        // whether bytes are plaintext):
        //   header(8B: length(4B BE) | seq(4B BE)) | nonce(12B) | ciphertext+tag
        //   header is used as AAD.

        let seq = self.output_counter;
        self.output_counter = self
            .output_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("stream_processor: gcm output counter overflow"))?;

        // Build nonce: 8 random bytes || seq (4B BE).
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes[..8]);
        nonce_bytes[8..12].copy_from_slice(&seq.to_be_bytes());

        let nonce = Nonce::from_slice(&nonce_bytes);

        // Build header (AAD): length(4B BE) | seq(4B BE).
        // length = nonce(12) + plaintext.len() + tag(16)
        let payload_len = (12 + data.len() + 16) as u32;
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&payload_len.to_be_bytes());
        header[4..8].copy_from_slice(&seq.to_be_bytes());

        let ciphertext = self
            .output_cipher
            .encrypt(
                nonce,
                Payload {
                    msg: data,
                    aad: &header,
                },
            )
            .map_err(|e| {
                anyhow!(
                    "stream_processor: gcm encryption failed (seq={}): {:?}",
                    seq,
                    e
                )
            })?;

        // Emit: header(8B) | nonce(12B) | ciphertext+tag
        // Note: any changes to the frame size must be reflected in agent's rpc.rs, see do_read_stream()
        // ciphertext already includes the tag, so do not count it twice:
        let mut output =
            Vec::with_capacity(CCOP_OUTPUT_OVERHEAD - MAGIC_SZ - TAG_SZ + ciphertext.len());
        output.extend_from_slice(&header);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        Ok(output)
    }

    fn process_error(&mut self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        // do_read_stream() -> Encrypt, writing to the client.
        //
        // The magic is kept on the stderr stream only: kubectl writes its own plaintext
        // diagnostics to the same pipe, and the client uses the magic to tell them
        // apart from agent frames.
        //
        // Wire format emitted:
        //   magic(4B) | header(8B: length(4B BE) | seq(4B BE)) | nonce(12B) | ciphertext+tag
        //   header is used as AAD.
        let seq = self.error_counter;
        self.error_counter = self
            .error_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("stream_processor: gcm error counter overflow"))?;

        // Build nonce: 8 random bytes || seq (4B BE).
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes[..8]);
        nonce_bytes[8..12].copy_from_slice(&seq.to_be_bytes());

        let nonce = Nonce::from_slice(&nonce_bytes);

        // Build header (AAD): length(4B BE) | seq(4B BE).
        // length = nonce(12) + plaintext.len() + tag(16)
        let payload_len = (12 + data.len() + 16) as u32;
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&payload_len.to_be_bytes());
        header[4..8].copy_from_slice(&seq.to_be_bytes());

        let ciphertext = self
            .error_cipher
            .encrypt(
                nonce,
                Payload {
                    msg: data,
                    aad: &header,
                },
            )
            .map_err(|e| {
                anyhow!(
                    "stream_processor: gcm encryption failed (seq={}): {:?}",
                    seq,
                    e
                )
            })?;

        // Emit: magic(4B) | header(8B) | nonce(12B) | ciphertext+tag
        // Note: any changes to the frame size must be reflected in agent's rpc.rs, see do_read_stream()
        // ciphertext already includes the tag, so do not count it twice:
        let mut output = Vec::with_capacity(CCOP_OUTPUT_OVERHEAD - TAG_SZ + ciphertext.len());
        output.extend_from_slice(&MAGIC);
        output.extend_from_slice(&header);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        Ok(output)
    }
}

impl fmt::Debug for AesGcmProcessor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmProcessor")
            .field("input_cipher", &"<hidden>")
            .field("output_cipher", &"<hidden>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns (sender, receiver) processors sharing keys in opposite directions.
    fn pair() -> (AesGcmProcessor, AesGcmProcessor) {
        let k1 = vec![1u8; 32];
        let k2 = vec![2u8; 32];
        let k3 = vec![3u8; 32];
        (
            AesGcmProcessor::new(k2.clone(), k1.clone(), k3.clone()).unwrap(),
            AesGcmProcessor::new(k1, k2, k3).unwrap(),
        )
    }

    /// Encrypt `data` as the client would send it. stdout frames carry no magic, so
    /// process_output() is already in the client -> agent input format.
    fn frame(sender: &mut AesGcmProcessor, data: &[u8]) -> Vec<u8> {
        sender.process_output(data).unwrap()
    }

    #[test]
    fn input_frame_split_across_calls() {
        let (mut tx, mut rx) = pair();
        let wire = frame(&mut tx, b"hello world");

        // Split inside the 8-byte header, then inside the body.
        let (a, rest) = wire.split_at(3);
        let (b, c) = rest.split_at(10);

        assert!(rx.process_input(a).unwrap().is_empty());
        assert!(rx.process_input(b).unwrap().is_empty());
        assert_eq!(rx.process_input(c).unwrap(), b"hello world");
    }

    #[test]
    fn input_frame_split_at_every_offset() {
        let payload = b"split me anywhere";
        let (mut probe, _) = pair();
        let len = frame(&mut probe, payload).len();

        for split in 0..=len {
            let (mut tx, mut rx) = pair();
            let wire = frame(&mut tx, payload);
            let (a, b) = wire.split_at(split);

            let mut out = rx.process_input(a).unwrap();
            out.extend(rx.process_input(b).unwrap());
            assert_eq!(out, payload, "split at offset {}", split);
        }
    }

    #[test]
    fn input_frame_one_byte_at_a_time() {
        let (mut tx, mut rx) = pair();
        let wire = frame(&mut tx, b"byte by byte");

        let mut out = Vec::new();
        for byte in &wire {
            out.extend(rx.process_input(std::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(out, b"byte by byte");
    }

    #[test]
    fn input_multiple_frames_with_trailing_partial() {
        let (mut tx, mut rx) = pair();
        let mut wire = frame(&mut tx, b"one");
        wire.extend(frame(&mut tx, b"two"));
        let third = frame(&mut tx, b"three");
        wire.extend_from_slice(&third[..5]);

        assert_eq!(rx.process_input(&wire).unwrap(), b"onetwo");
        assert_eq!(rx.process_input(&third[5..]).unwrap(), b"three");
    }

    #[test]
    fn input_replay_is_rejected() {
        let (mut tx, mut rx) = pair();
        let wire = frame(&mut tx, b"once");

        assert_eq!(rx.process_input(&wire).unwrap(), b"once");
        assert!(rx.process_input(&wire).is_err());
    }

    #[test]
    fn input_tampered_frame_is_rejected() {
        let (mut tx, mut rx) = pair();
        let mut wire = frame(&mut tx, b"secret");
        let last = wire.len() - 1;
        wire[last] ^= 0x01;

        assert!(rx.process_input(&wire).is_err());
    }

    #[test]
    fn input_forged_frame_does_not_advance_counter() {
        let (mut tx, mut rx) = pair();
        let good = frame(&mut tx, b"secret");
        let mut forged = good.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;

        // The forged frame fails authentication and must not consume seq 1,
        // so the genuine frame with the same seq is still accepted.
        assert!(rx.process_input(&forged).is_err());
        assert_eq!(rx.process_input(&good).unwrap(), b"secret");
    }

    /// Decrypt one agent -> client frame with `key`, as the client does: the 8-byte
    /// header is the AAD. `magic` says whether the stream marks frames with the magic
    /// (stderr does, stdout does not). Returns (seq, plaintext).
    fn open_frame(key: &[u8], wire: &[u8], magic: bool) -> Result<(u32, Vec<u8>), aes_gcm::Error> {
        let wire = if magic {
            assert_eq!(wire[..MAGIC.len()], MAGIC);
            &wire[MAGIC.len()..]
        } else {
            assert_ne!(wire[..MAGIC.len()], MAGIC);
            wire
        };
        let header = &wire[..8];
        let seq = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let body = &wire[8..];
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        let plaintext = cipher.decrypt(
            Nonce::from_slice(&body[..12]),
            Payload {
                msg: &body[12..],
                aad: header,
            },
        )?;
        Ok((seq, plaintext))
    }

    /// Open an agent -> client stdout frame (no magic).
    fn open_output(key: &[u8], wire: &[u8]) -> Result<(u32, Vec<u8>), aes_gcm::Error> {
        open_frame(key, wire, false)
    }

    /// Open an agent -> client stderr frame (magic included).
    fn open_error(key: &[u8], wire: &[u8]) -> Result<(u32, Vec<u8>), aes_gcm::Error> {
        open_frame(key, wire, true)
    }

    #[test]
    fn error_round_trip_uses_error_key() {
        let (mut tx, _) = pair();
        let k3 = vec![3u8; 32];

        let wire = tx.process_error(b"oops").unwrap();
        assert_eq!(open_error(&k3, &wire).unwrap(), (1, b"oops".to_vec()));

        let wire = tx.process_error(b"again").unwrap();
        assert_eq!(open_error(&k3, &wire).unwrap(), (2, b"again".to_vec()));
    }

    #[test]
    fn output_round_trip_has_no_magic() {
        let (mut tx, _) = pair();
        let k1 = vec![1u8; 32];

        let wire = tx.process_output(b"hello").unwrap();
        assert_eq!(open_output(&k1, &wire).unwrap(), (1, b"hello".to_vec()));
    }

    #[test]
    fn error_frame_has_output_overhead() {
        let (mut tx, _) = pair();
        let wire = tx.process_error(b"oops").unwrap();
        assert_eq!(wire.len(), CCOP_OUTPUT_OVERHEAD + 4);
    }

    #[test]
    fn output_frame_has_overhead_without_magic() {
        let (mut tx, _) = pair();
        let wire = tx.process_output(b"data").unwrap();
        assert_eq!(wire.len(), CCOP_OUTPUT_OVERHEAD - MAGIC_SZ + 4);
    }

    #[test]
    fn error_counter_is_independent_of_output_counter() {
        let (mut tx, _) = pair();
        let k1 = vec![1u8; 32];
        let k3 = vec![3u8; 32];

        let out1 = tx.process_output(b"a").unwrap();
        let out2 = tx.process_output(b"b").unwrap();
        let err1 = tx.process_error(b"c").unwrap();

        assert_eq!(open_output(&k1, &out1).unwrap().0, 1);
        assert_eq!(open_output(&k1, &out2).unwrap().0, 2);
        assert_eq!(open_error(&k3, &err1).unwrap().0, 1);
    }

    #[test]
    fn stderr_frame_is_not_accepted_as_stdout() {
        let (mut tx, _) = pair();
        let k1 = vec![1u8; 32];

        let wire = tx.process_error(b"oops").unwrap();
        // The stdout key must not open a stderr frame.
        assert!(open_error(&k1, &wire).is_err());
    }

    #[test]
    fn stdout_frame_is_not_accepted_as_stderr() {
        let (mut tx, _) = pair();
        let k3 = vec![3u8; 32];

        let wire = tx.process_output(b"data").unwrap();
        // The stderr key must not open a stdout frame.
        assert!(open_output(&k3, &wire).is_err());
    }

    #[test]
    fn stderr_frame_is_not_accepted_as_stdin() {
        let (mut tx, mut rx) = pair();

        // The agent's input cipher must not accept a stderr frame either.
        let wire = tx.process_error(b"oops").unwrap();
        assert!(rx.process_input(&wire[MAGIC.len()..]).is_err());
    }
}
