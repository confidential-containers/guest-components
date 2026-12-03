// Copyright (c) 2024 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod tcg2;

use std::{
    fmt::Display,
    fs::{File, remove_file},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use attester::BoxedAttester;
use const_format::concatcp;

use kbs_types::HashAlgorithm;
use tracing::warn;

use crate::eventlog::tcg2::Tcg2EventEntry;

/// AA's eventlog will be put into this parent directory
pub const EVENTLOG_PARENT_DIR_PATH: &str = "/run/attestation-agent";

/// AA's eventlog will be stored inside the file
pub const EVENTLOG_PATH: &str = concatcp!(EVENTLOG_PARENT_DIR_PATH, "/eventlog");

/// A new log entry will be cached in this file before writing to the eventlog file.
pub const WAL_CACHE: &str = concatcp!(EVENTLOG_PARENT_DIR_PATH, "/.wal_event_entry");

pub struct EventLog {
    writer: Box<dyn Writer>,
    rtmr_extender: Arc<BoxedAttester>,
    alg: HashAlgorithm,
    log_path: PathBuf,
    wal_path: PathBuf,
}

trait Writer: Sync + Send {
    fn write(&mut self, data: &[u8]) -> Result<()>;
    fn seek(&mut self, pos: u64) -> Result<()>;
    fn current_pos(&self) -> u64;
}

pub struct FileWriter {
    file: File,
    pos: u64,
}

impl FileWriter {
    /// Open the log file for writing, positioned at its end. No `O_APPEND`,
    /// so that recovery can rewrite an entry at its recorded offset.
    fn open(path: &Path) -> Result<Self> {
        let mut file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .context("open log file")?;
        let pos = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, pos })
    }
}

impl Writer for FileWriter {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.file.write_all(data).context("failed to write log")?;
        self.file
            .sync_data()
            .context("failed to flush log to I/O media")?;
        self.pos += data.len() as u64;
        Ok(())
    }

    fn seek(&mut self, pos: u64) -> Result<()> {
        self.file
            .seek(SeekFrom::Start(pos))
            .context("failed to seek log")?;
        self.pos = pos;
        Ok(())
    }

    fn current_pos(&self) -> u64 {
        self.pos
    }
}

/// Write Ahead Log
struct WalCache {
    /// The target PCR value after the log is written.
    expected_pcr: Vec<u8>,

    /// The event data to be written.
    event_data: String,

    /// The offset of the event data in the event log.
    event_offset: u64,

    /// The PCR being extended.
    pcr: u64,
}

impl EventLog {
    /// Serialize an AAEL event into TCG2 entry bytes and its digest.
    fn serialize_tcg2_event(event: Event<'_>, rtmr: u64, alg: HashAlgorithm) -> (Vec<u8>, Vec<u8>) {
        let (tcg2_event, digest) = Into::<Tcg2EventEntry>::into(event)
            .with_target_measurement_register(rtmr as u32)
            .digest(alg);
        (tcg2_event.to_le_bytes(), digest)
    }

    pub async fn new(rtmr_extender: Arc<BoxedAttester>) -> Result<Self> {
        tokio::fs::create_dir_all(EVENTLOG_PARENT_DIR_PATH)
            .await
            .context("create eventlog parent dir")?;
        Self::open(rtmr_extender, Path::new(EVENTLOG_PATH), WAL_CACHE.into()).await
    }

    pub(crate) async fn open(
        rtmr_extender: Arc<BoxedAttester>,
        log_path: &Path,
        wal_path: PathBuf,
    ) -> Result<Self> {
        let writer = Box::new(FileWriter::open(log_path).context("open AAEL file")?);
        let alg = rtmr_extender.ccel_hash_algorithm();
        let mut eventlog = Self {
            writer,
            rtmr_extender,
            alg,
            log_path: log_path.to_path_buf(),
            wal_path,
        };
        // if any WAL cache file exists, we should handle recovering from crash
        eventlog.recover().await?;
        Ok(eventlog)
    }

    /// Deal with the entry described by the WAL cache file, if one was left behind: write it to
    /// the eventlog when its PCR extend happened, and drop it when the extend never happened.
    async fn recover(&mut self) -> Result<()> {
        let wal_cache = match Self::read_wal_cache_from(&self.wal_path, self.alg.digest_len()) {
            Ok(Some(wal_cache)) => wal_cache,
            Ok(None) => return Ok(()),
            Err(_) => bail!(
                "Failed to read wal cache. This is a significant error caused by a previous crash. Please try delete `{WAL_CACHE}` and restart the attestation agent."
            ),
        };

        warn!("Recover an eventlog entry that was not completed.");
        let wal_pcr = wal_cache.pcr;
        let current_pcr = self
            .rtmr_extender
            .get_runtime_measurement(wal_pcr)
            .await
            .context("get runtime measurement")?;
        let aael_event = Event::try_from(&wal_cache.event_data[..])?;
        let rtmr = self.rtmr_extender.pcr_to_ccmr(wal_pcr);
        let (tcg2_event_data, tcg2_event_digest) =
            Self::serialize_tcg2_event(aael_event, rtmr, self.alg);

        // The PCR is not at the value this entry extends it to.
        if current_pcr != wal_cache.expected_pcr {
            let mut pcr_status = current_pcr.clone();
            let mut tcg2_event_digest_clone = tcg2_event_digest.clone();
            pcr_status.append(&mut tcg2_event_digest_clone);
            let digest_to_be_updated = self.alg.digest(&pcr_status);

            if digest_to_be_updated != wal_cache.expected_pcr {
                bail!(
                    "fatal error when recovering. The eventlog file {EVENTLOG_PATH} is probably corrupted, or other process has extend the target PCR {wal_pcr}."
                )
            }

            // The PCR was never extended, so the request that left this WAL did not succeed
            // and there is nothing to complete.
            warn!("Drop the eventlog entry for PCR {wal_pcr}: its extend never happened.");
            remove_file(&self.wal_path)?;
            return Ok(());
        }

        // The PCR was extended: write the entry that is still missing.
        self.writer.seek(wal_cache.event_offset)?;
        self.writer.write(&tcg2_event_data)?;
        remove_file(&self.wal_path)?;
        Ok(())
    }

    /// Contents of the logged events with this domain and operation, oldest first.
    /// Only meaningful after WAL recovery, which `open` performs before returning.
    pub fn logged_contents(&self, domain: &str, operation: &str) -> Result<Vec<String>> {
        let path = self.log_path.display();
        let log =
            std::fs::read(&self.log_path).with_context(|| format!("read AAEL file {path}"))?;
        let entries =
            tcg2::aael_plaintexts(&log).with_context(|| format!("parse AAEL file {path}"))?;
        let prefix = format!("{domain} {operation} ");
        Ok(entries
            .into_iter()
            .filter_map(|e| e.strip_prefix(&prefix).map(str::to_owned))
            .collect())
    }

    /// Record the event and the target digest into cache file before write, this would do
    /// help when there is a crash between extending PCR and logging event.
    fn write_wal_cache(&self, wal_cache: WalCache) -> Result<()> {
        let mut file = File::create(&self.wal_path)?;
        file.write_all(&wal_cache.event_offset.to_be_bytes())?;
        file.write_all(&wal_cache.pcr.to_be_bytes())?;
        file.write_all(wal_cache.expected_pcr.as_ref())?;
        file.write_all(wal_cache.event_data.as_ref())?;
        file.sync_data()?;
        Ok(())
    }

    fn read_wal_cache_from(path: &Path, digest_len: usize) -> Result<Option<WalCache>> {
        if !path.exists() {
            return Ok(None);
        }
        let mut file = File::open(path)?;
        let mut event_offset = [0u8; 8];
        file.read_exact(&mut event_offset)?;
        let event_offset = u64::from_be_bytes(event_offset);

        let mut pcr = [0u8; 8];
        file.read_exact(&mut pcr)?;
        let pcr = u64::from_be_bytes(pcr);

        let mut expected_pcr = vec![0u8; digest_len];
        file.read_exact(&mut expected_pcr)?;

        let mut event_data = String::new();
        let _ = file.read_to_string(&mut event_data)?;

        Ok(Some(WalCache {
            expected_pcr,
            event_data,
            event_offset,
            pcr,
        }))
    }

    /// This an atomic operation, which will both extend the PCR and write the eventlog to disk.
    /// We should bring in a little transection mechanism (WAL, Write Ahead Log) to make sure the atomicity.
    ///
    /// The logical order:
    ///
    /// 1. write expected PCR and AAEL event data to WAL cache file on filesystem (memory backend)
    /// 2. Extend PCR
    /// 3. Write eventlog entry to AAEL file on filesystem (memory backend)
    /// 4. delete WAL cache file on filesystem (memory backend)
    ///
    /// Once kernel provides a more robust way (atomic) to maintain an eventlog,
    /// we can remove the WAL cache file mechanism.
    pub async fn extend_entry(&mut self, log_entry: Event<'_>, pcr: u64) -> Result<()> {
        // An entry left unfinished by an earlier failure comes first, or this one would
        // overwrite its WAL and the eventlog would no longer replay.
        self.recover().await?;

        let aael_event_data = log_entry.to_string();
        let rtmr = self.rtmr_extender.pcr_to_ccmr(pcr);
        let (tcg2_event_data, event_digest) = Self::serialize_tcg2_event(log_entry, rtmr, self.alg);
        let mut current_pcr = self.rtmr_extender.get_runtime_measurement(pcr).await?;

        current_pcr.extend_from_slice(&event_digest);
        let expected_pcr = self.alg.digest(&current_pcr);

        let event_offset = self.writer.current_pos();
        let wal_cache = WalCache {
            expected_pcr,
            event_data: aael_event_data,
            event_offset,
            pcr,
        };
        self.write_wal_cache(wal_cache)
            .context("write wal cache file failed")?;

        self.rtmr_extender
            .extend_runtime_measurement(event_digest, pcr)
            .await?;
        self.writer
            .write(&tcg2_event_data)
            .context("write log entry")?;

        remove_file(&self.wal_path).context("remove wal cache file failed")?;
        Ok(())
    }
}

pub struct Content<'a>(&'a str);

impl<'a> TryFrom<&'a str> for Content<'a> {
    type Error = anyhow::Error;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        if value.chars().any(|c| c == '\n') {
            bail!("content contains newline");
        }
        Ok(Content(value))
    }
}

pub struct Event<'a> {
    domain: &'a str,
    operation: &'a str,
    content: Content<'a>,
}

impl<'a> Event<'a> {
    pub fn new(domain: &'a str, operation: &'a str, content: &'a str) -> Result<Self> {
        for (name, value) in [("domain", domain), ("operation", operation)] {
            if value.is_empty() {
                bail!("{name} is empty");
            }
            if value.chars().any(char::is_whitespace) {
                bail!("{name} contains whitespace");
            }
        }
        let content = Content::try_from(content)?;
        Ok(Event {
            domain,
            operation,
            content,
        })
    }
}

impl<'a> TryFrom<&'a str> for Event<'a> {
    type Error = anyhow::Error;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        let first_sp = s
            .find(' ')
            .ok_or(anyhow!("No space found in event string"))?;
        let after_first = &s[first_sp + 1..];
        let second_sp_rel = after_first
            .find(' ')
            .ok_or(anyhow!("No second space found in event string"))?;
        let second_sp = first_sp + 1 + second_sp_rel;

        let domain = &s[..first_sp];
        let operation = &s[first_sp + 1..second_sp];
        let content = &s[second_sp + 1..];
        Ok(Event {
            domain,
            operation,
            content: Content::try_from(content)?,
        })
    }
}

impl Display for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.domain, self.operation, self.content.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attester::detect_tee_type;
    use attester::test_utils::FakeTdx;
    use rstest::rstest;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn test_event_rejects_whitespace_in_fields() {
        for whitespace in [' ', '\t', '\n', '\r', '\x0b', '\x0c'] {
            let invalid = format!("a{whitespace}b");
            assert!(
                Event::new(&invalid, "op", "content").is_err(),
                "domain accepted whitespace {whitespace:?}"
            );
            assert!(
                Event::new("domain", &invalid, "content").is_err(),
                "operation accepted whitespace {whitespace:?}"
            );
        }
    }

    #[test]
    fn test_event_rejects_empty_fields() {
        for (domain, operation, expected_error) in [
            ("", "PullImage", "domain is empty"),
            (
                "github.com/confidential-containers",
                "",
                "operation is empty",
            ),
            ("", "", "domain is empty"),
        ] {
            let error = Event::new(domain, operation, "content")
                .err()
                .expect("empty fields must be rejected");
            assert_eq!(error.to_string(), expected_error);
        }
    }

    #[test]
    fn test_event_accepts_valid_fields() {
        let event = Event::new(
            "github.com/confidential-containers",
            "PullImage",
            "c with spaces",
        )
        .unwrap();
        assert_eq!(event.domain, "github.com/confidential-containers");
        assert_eq!(event.operation, "PullImage");
        assert_eq!(event.content.0, "c with spaces");
    }

    struct TestWriter {
        content: Arc<Mutex<Vec<u8>>>,
        pos: u64,
    }

    impl Writer for TestWriter {
        fn write(&mut self, data: &[u8]) -> Result<()> {
            self.content.lock().unwrap().extend_from_slice(data);
            Ok(())
        }

        fn seek(&mut self, pos: u64) -> Result<()> {
            self.pos = pos;
            Ok(())
        }

        fn current_pos(&self) -> u64 {
            self.pos
        }
    }

    #[test]
    fn test_wal_cache_offset_is_big_endian() {
        let tmp = tempfile::tempdir().unwrap();
        let wal_path = tmp.path().join("wal_cache");

        let mut raw = vec![0u8, 0, 0, 0, 0, 0, 2, 0];
        raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 8]);
        raw.extend_from_slice(&[0xab; 32]);
        raw.extend_from_slice(b"domain operation content");
        std::fs::write(&wal_path, raw).unwrap();

        let wal_cache = EventLog::read_wal_cache_from(&wal_path, 32)
            .unwrap()
            .unwrap();
        assert_eq!(wal_cache.event_offset, 512);
        assert_eq!(wal_cache.pcr, 8);
        assert_eq!(wal_cache.expected_pcr, vec![0xab; 32]);
        assert_eq!(wal_cache.event_data, "domain operation content");
    }

    #[test]
    fn test_file_writer_reopen_and_rewrite() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("eventlog");
        std::fs::write(&log_path, b"0123456789").unwrap();

        let mut writer = FileWriter::open(&log_path).unwrap();
        assert_eq!(writer.current_pos(), 10);

        writer.seek(2).unwrap();
        writer.write(b"AB").unwrap();
        assert_eq!(std::fs::read(&log_path).unwrap(), b"01AB456789");
    }

    async fn open_fake(dir: &Path, fake: FakeTdx) -> Result<EventLog> {
        let attester: BoxedAttester = Box::new(fake);
        EventLog::open(Arc::new(attester), &dir.join("eventlog"), dir.join("wal")).await
    }

    fn event() -> Event<'static> {
        Event::new("domain", "operation", "content").unwrap()
    }

    /// The target register recorded in each entry. Each entry is laid out as
    /// `Tcg2EventEntry::to_le_bytes` writes it:
    ///
    /// | field            | type | bytes | notes                                 |
    /// |------------------|------|-------|---------------------------------------|
    /// | target register  | u32  | 4     | CC MR index, e.g. 3 (RTMR2) for PCR 8 |
    /// | event type       | u32  | 4     |                                       |
    /// | digest count     | u32  | 4     | always 1: one SHA-384 digest          |
    /// | algorithm ID     | u16  | 2     | 0x000C = SHA-384                      |
    /// | digest           |      | 48    | SHA-384 output                        |
    /// | event data len   | u32  | 4     |                                       |
    /// | event data       |      | len   |                                       |
    fn logged_registers(log: &[u8]) -> Vec<u32> {
        // target register + event type + digest count
        const HEADER_LEN: usize = 4 + 4 + 4;
        const ALG_ID_LEN: usize = 2;

        let mut registers = vec![];
        let mut i = 0;
        while i < log.len() {
            registers.push(u32::from_le_bytes(log[i..i + 4].try_into().unwrap()));
            let data_len_at = i + HEADER_LEN + ALG_ID_LEN + HashAlgorithm::Sha384.digest_len();
            let data_len =
                u32::from_le_bytes(log[data_len_at..data_len_at + 4].try_into().unwrap()) as usize;
            i = data_len_at + 4 + data_len;
        }
        registers
    }

    fn extended_pcrs(registers: &Mutex<HashMap<u64, Vec<u8>>>) -> Vec<u64> {
        let mut pcrs: Vec<_> = registers.lock().unwrap().keys().copied().collect();
        pcrs.sort();
        pcrs
    }

    #[tokio::test]
    async fn test_extend_entry_logs_the_register_it_extends() {
        let tmp = tempfile::tempdir().unwrap();
        let registers = Arc::new(Mutex::new(HashMap::new()));
        let fake = FakeTdx {
            registers: registers.clone(),
            ..Default::default()
        };
        let mut eventlog = open_fake(tmp.path(), fake).await.unwrap();
        eventlog.extend_entry(event(), 8).await.unwrap();

        let log = std::fs::read(tmp.path().join("eventlog")).unwrap();
        assert_eq!(logged_registers(&log), vec![3]);
        assert_eq!(extended_pcrs(&registers), [8]);
    }

    #[tokio::test]
    async fn test_wal_recovery_extends_the_register_it_was_given() {
        let tmp = tempfile::tempdir().unwrap();
        let registers = Arc::new(Mutex::new(HashMap::new()));
        let crashing = FakeTdx {
            registers: registers.clone(),
            crash_after_extend: true,
            ..Default::default()
        };
        let mut eventlog = open_fake(tmp.path(), crashing).await.unwrap();
        assert!(eventlog.extend_entry(event(), 8).await.is_err());
        drop(eventlog);
        let pcr8 = registers.lock().unwrap()[&8].clone();

        let fake = FakeTdx {
            registers: registers.clone(),
            ..Default::default()
        };
        open_fake(tmp.path(), fake).await.unwrap();

        assert_eq!(extended_pcrs(&registers), [8]);
        assert_eq!(
            registers.lock().unwrap()[&8],
            pcr8,
            "PCR 8 must not be extended twice"
        );
        let log = std::fs::read(tmp.path().join("eventlog")).unwrap();
        assert_eq!(logged_registers(&log), vec![3]);
    }

    #[tokio::test]
    async fn test_refused_extend_does_not_block_the_next_start() {
        let tmp = tempfile::tempdir().unwrap();
        let registers = Arc::new(Mutex::new(HashMap::new()));
        let refusing = || FakeTdx {
            registers: registers.clone(),
            refuse_extend: true,
            ..Default::default()
        };
        let mut eventlog = open_fake(tmp.path(), refusing()).await.unwrap();
        assert!(eventlog.extend_entry(event(), 8).await.is_err());
        drop(eventlog);

        open_fake(tmp.path(), refusing()).await.unwrap();

        assert!(extended_pcrs(&registers).is_empty());
        let log = std::fs::read(tmp.path().join("eventlog")).unwrap();
        assert!(log.is_empty());
    }

    #[tokio::test]
    async fn test_entry_whose_extend_never_happened_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let registers = Arc::new(Mutex::new(HashMap::new()));
        let refusing = FakeTdx {
            registers: registers.clone(),
            refuse_extend: true,
            ..Default::default()
        };
        let mut eventlog = open_fake(tmp.path(), refusing).await.unwrap();
        assert!(eventlog.extend_entry(event(), 8).await.is_err());
        drop(eventlog);

        // This attester accepts extends, so a retry of the entry would show in the registers.
        let accepting = FakeTdx {
            registers: registers.clone(),
            ..Default::default()
        };
        let mut eventlog = open_fake(tmp.path(), accepting).await.unwrap();

        assert!(extended_pcrs(&registers).is_empty());
        assert!(!tmp.path().join("wal").exists());
        let log = std::fs::read(tmp.path().join("eventlog")).unwrap();
        assert!(log.is_empty());

        eventlog.extend_entry(event(), 9).await.unwrap();
        assert_eq!(extended_pcrs(&registers), [9]);
    }

    /// Fails the first write, as a full filesystem would.
    struct FailOnceWriter {
        content: Arc<Mutex<Vec<u8>>>,
        failed: bool,
    }

    impl Writer for FailOnceWriter {
        fn write(&mut self, data: &[u8]) -> Result<()> {
            if !self.failed {
                self.failed = true;
                bail!("write failed");
            }
            self.content.lock().unwrap().extend_from_slice(data);
            Ok(())
        }

        fn seek(&mut self, pos: u64) -> Result<()> {
            self.content.lock().unwrap().truncate(pos as usize);
            Ok(())
        }

        fn current_pos(&self) -> u64 {
            self.content.lock().unwrap().len() as u64
        }
    }

    #[tokio::test]
    async fn test_entry_that_failed_to_log_is_logged_before_the_next_one() {
        let tmp = tempfile::tempdir().unwrap();
        let content = Arc::new(Mutex::new(vec![]));
        let registers = Arc::new(Mutex::new(HashMap::new()));
        let attester: BoxedAttester = Box::new(FakeTdx {
            registers: registers.clone(),
            ..Default::default()
        });
        let mut eventlog = EventLog {
            writer: Box::new(FailOnceWriter {
                content: content.clone(),
                failed: false,
            }),
            rtmr_extender: Arc::new(attester),
            alg: HashAlgorithm::Sha384,
            log_path: tmp.path().join("eventlog"),
            wal_path: tmp.path().join("wal"),
        };

        assert!(eventlog.extend_entry(event(), 8).await.is_err());
        let pcr8 = registers.lock().unwrap()[&8].clone();
        eventlog.extend_entry(event(), 9).await.unwrap();

        assert_eq!(logged_registers(&content.lock().unwrap()), vec![3, 3]);
        assert_eq!(extended_pcrs(&registers), [8, 9]);
        assert_eq!(
            registers.lock().unwrap()[&8],
            pcr8,
            "PCR 8 must not be extended twice"
        );
    }

    #[test]
    fn test_content() {
        let a_str = "hello";
        let _: Content = a_str.try_into().unwrap();
        let b_str = "hello\nworld";
        let content: Result<Content, _> = b_str.try_into();
        assert!(content.is_err());
    }

    /// The eventlog will influence the underlying hardware
    #[ignore]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_log_events() {
        std::fs::create_dir_all(EVENTLOG_PARENT_DIR_PATH).unwrap();
        let lines = Arc::new(Mutex::new(vec![]));
        let tw = TestWriter {
            content: lines.clone(),
            pos: 0,
        };
        let tee = detect_tee_type();
        let rtmr_extender =
            BoxedAttester::try_from(tee).expect("Failed to create BoxedAttester from Tee type");

        let mut el = EventLog {
            writer: Box::new(tw),
            rtmr_extender: Arc::new(rtmr_extender),
            alg: HashAlgorithm::Sha384,
            log_path: EVENTLOG_PATH.into(),
            wal_path: WAL_CACHE.into(),
        };

        el.extend_entry(
            Event {
                domain: "domain",
                operation: "operation",
                content: "content1".try_into().unwrap(),
            },
            17,
        )
        .await
        .unwrap();
        el.extend_entry(
            Event {
                domain: "domain",
                operation: "operation",
                content: "content2".try_into().unwrap(),
            },
            17,
        )
        .await
        .unwrap();

        let expected = tokio::fs::read("./test/aael.bin").await.unwrap();
        assert_eq!(expected, lines.lock().unwrap().to_vec());
    }

    #[rstest]
    #[case(
        "domain",
        "operation",
        "content",
        "46df8dacf00a07d34a83cdf56d7978697790787cf2ba1432ef7c38f22cd96351",
        HashAlgorithm::Sha256
    )]
    #[case(
        "domain",
        "operation",
        "content",
        "dad5f0e226318ffa9839b75a472c6aa7fdb5834949d0a0a22990cf04d5692440fb00f3aa0609db7e49cd8d793f670d02",
        HashAlgorithm::Sha384
    )]
    #[case(
        "domain",
        "operation",
        "content",
        "b708d222ca8bd44dfe6ba0c4ca2cbb72379276fba8091025217064be45a813e5d6124ccf073219edb617d1faf007d55061465bdf34b7437dbdc9a7405bd4e9c0",
        HashAlgorithm::Sha512
    )]
    fn test_event_digest(
        #[case] domain: &str,
        #[case] operation: &str,
        #[case] content: &str,
        #[case] digest: &str,
        #[case] hash_alg: HashAlgorithm,
    ) {
        let event = Event {
            domain,
            operation,
            content: content.try_into().unwrap(),
        };

        let (_, dig) = Into::<Tcg2EventEntry>::into(event).digest(hash_alg);
        let dig_hex = dig.iter().map(|c| format!("{c:02x}")).collect::<String>();
        assert_eq!(dig_hex, digest);
    }

    // skip this test because it will depend/influence the underlying hardware
    #[ignore]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_eventlog_from_nothing() {
        if std::path::Path::new(EVENTLOG_PATH).exists() {
            std::fs::remove_file(EVENTLOG_PATH).unwrap();
        }
        let tee = detect_tee_type();
        let rtmr_extender =
            BoxedAttester::try_from(tee).expect("Failed to create BoxedAttester from Tee type");
        let mut eventlog = EventLog::new(Arc::new(rtmr_extender)).await.unwrap();
        eventlog
            .extend_entry(
                Event {
                    domain: "domain",
                    operation: "operation",
                    content: "content".try_into().unwrap(),
                },
                17,
            )
            .await
            .unwrap();
        drop(eventlog);
        std::fs::remove_file(EVENTLOG_PATH).unwrap();
    }

    // skip this test because it will depend/influence the underlying hardware
    #[ignore]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_eventlog_from_empty_file() {
        if !Path::new(EVENTLOG_PARENT_DIR_PATH).exists() {
            std::fs::create_dir_all(EVENTLOG_PARENT_DIR_PATH).unwrap();
        }
        let f = std::fs::File::options()
            .create(true)
            .truncate(true)
            .write(true)
            .open(EVENTLOG_PATH)
            .unwrap();
        f.sync_all().unwrap();
        drop(f);

        let tee = detect_tee_type();
        let rtmr_extender =
            BoxedAttester::try_from(tee).expect("Failed to create BoxedAttester from Tee type");
        let mut eventlog = EventLog::new(Arc::new(rtmr_extender)).await.unwrap();
        eventlog
            .extend_entry(
                Event {
                    domain: "domain",
                    operation: "operation",
                    content: "content".try_into().unwrap(),
                },
                17,
            )
            .await
            .unwrap();
        drop(eventlog);
        std::fs::remove_file(EVENTLOG_PATH).unwrap();
    }
}
