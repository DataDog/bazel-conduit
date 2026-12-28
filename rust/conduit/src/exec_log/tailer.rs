// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Live tail-follow of Bazel's compact execution log.
//!
//! Bazel writes the compact log via
//! `AsynchronousMessageOutputStream → ZstdOutputStream → BufferedOutputStream(default 8 KiB) → FileOutputStream`
//! ([`CompactSpawnLogContext.java:204`]). zstd-jni's `ZstdOutputStream` only
//! emits a compressed block once its internal input buffer fills at 128 KiB
//! of *uncompressed* proto data, so this is "best-effort streaming" rather
//! than "every spawn live": a chunk lands every ~200–600 spawns on big
//! builds, and the last <128 KiB of input is always invisible until
//! `close()` at `BuildCompleteEvent`.
//!
//! The tailer is one [`tokio::task::spawn_blocking`] worker per invocation:
//!
//! 1. Open the file (with backoff if Bazel hasn't created or truncated it
//!    yet — BEP `OptionsParsed` arrives before `SpawnLogModule.executorInit`).
//! 2. Wrap in a small `Read` adapter that **blocks** (sleeps 100 ms then
//!    retries) when the inner file is momentarily at EOF, instead of
//!    propagating `Ok(0)`. This is the linchpin: `zstd::Decoder<R: Read>`
//!    keeps asking `R::read()` for bytes; as long as we never falsely
//!    signal EOF, the decoder happily resumes when Bazel flushes the next
//!    block.
//! 3. Drive [`compact::State::ingest`] over each length-delimited
//!    [`ExecLogEntry`], forwarding any [`SpawnExec`] it resolves through
//!    an mpsc to the mapper.
//!
//! Cooperative shutdown via [`TailerHandle::shutdown`] or dropping the
//! handle: the adapter checks the flag on every sleep tick. The mapper sets
//! the flag from `finish()` after giving the tailer a bounded drain window
//! (so the post-`close()` final chunk + frame terminator can flow through
//! first).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::logging::safe;
use prost::Message;
use spawn_proto::tools::protos::{ExecLogEntry, SpawnExec};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use super::compact::{LimitedReader, State};
use super::{
    DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES, DEFAULT_EXECLOG_MAX_MESSAGE_BYTES, read_message_len,
};

/// How long to wait between EOF-poll attempts when the inner file has no
/// new bytes. Matched to Bazel's ~seconds-scale flush cadence (one chunk
/// per 128 KiB of input means flushes are typically several seconds apart).
const TAIL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long to wait between attempts to open the file when it doesn't exist
/// yet. There is no retry cap: loading and analysis can run for minutes
/// before Bazel creates or truncates the log, so only shutdown ends the wait.
const OPEN_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// Channel depth between the tailer and the mapper. Sized large enough to
/// hold the final post-`close()` burst — a 128 KiB chunk holds roughly
/// 200–600 spawn entries, and we want the tailer to never block on send
/// once `close()` has flushed the tail.
const CHANNEL_DEPTH: usize = 4096;

/// Sets the shutdown flag when dropped. A handle dropped without an explicit
/// [`TailerHandle::shutdown`] (e.g. its worker task aborted) would otherwise
/// leave the blocking thread waiting at EOF, and the runtime cannot exit
/// while it runs.
struct ShutdownOnDrop(Arc<AtomicBool>);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Handle returned by [`spawn`] so the mapper can shut the tailer down and
/// receive the stream of [`SpawnExec`] records as they're decoded.
pub struct TailerHandle {
    /// Stream of `SpawnExec` records, in the order they appeared in the
    /// compact log. A dropped receiver also stops the tailer at its next
    /// `send`.
    pub rx: mpsc::Receiver<SpawnExec>,
    shutdown: ShutdownOnDrop,
    /// Terminal error from the worker, populated once `run()` returns Err.
    /// Read by the mapper after shutdown to surface a diagnostic event on
    /// the root span.
    last_error: Arc<Mutex<Option<String>>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl TailerHandle {
    /// Signal the tailer to terminate. The adapter wakes from its 100 ms
    /// sleep, observes the flag, returns `Ok(0)` to the decoder, the
    /// decoder finalises the frame, and the task exits cleanly.
    pub fn shutdown(&self) {
        self.shutdown.0.store(true, Ordering::SeqCst);
    }

    /// Take the worker's terminal error, if any. Called by the mapper after
    /// [`Self::shutdown`] + drain has completed.
    pub fn take_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|mut g| g.take())
    }

    /// True once the spawn_blocking worker thread has returned. The mapper
    /// polls this after [`Self::shutdown`] to know when [`Self::take_error`]
    /// will reflect the final state — without it, a worker mid-sleep at
    /// shutdown time can race the error-slot write against the read.
    pub fn is_finished(&self) -> bool {
        self.join
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    }

    /// Await the worker's exit without consuming the handle, so
    /// [`Self::take_error`] can still be read afterwards. Safe to wrap in
    /// `tokio::time::timeout` and idempotent once the worker has exited.
    pub async fn wait(&mut self) -> Result<(), tokio::task::JoinError> {
        if let Some(join) = &mut self.join {
            let res = join.await;
            self.join = None;
            res
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_worker(
        rx: mpsc::Receiver<SpawnExec>,
        join: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            rx,
            shutdown: ShutdownOnDrop(Arc::new(AtomicBool::new(false))),
            last_error: Arc::new(Mutex::new(None)),
            join: Some(join),
        }
    }
}

/// Spawn a tailer worker. Returns a handle the mapper drives.
///
/// `not_before` is the invocation start: a file last modified earlier is the
/// previous invocation's log, which Bazel truncates in place only once
/// execution starts, so the tailer waits rather than reading stale spawns.
///
/// `max_message_bytes` and `max_decompressed_bytes` cap pathological logs
/// (length-prefix attack and zstd zip-bomb respectively); both default to
/// the same values as the post-build batch reader so a config that worked
/// for `read_all` will also work live.
pub fn spawn(
    path: PathBuf,
    not_before: Option<SystemTime>,
    max_message_bytes: usize,
    max_decompressed_bytes: usize,
) -> TailerHandle {
    let root = default_trusted_root(&path);
    let trusted_root = crate::filesystem::TrustedRoot::new(&root).expect("valid exec-log root");
    spawn_beneath(
        path,
        trusted_root,
        not_before,
        max_message_bytes,
        max_decompressed_bytes,
    )
}

pub(crate) fn spawn_beneath(
    path: PathBuf,
    trusted_root: crate::filesystem::TrustedRoot,
    not_before: Option<SystemTime>,
    max_message_bytes: usize,
    max_decompressed_bytes: usize,
) -> TailerHandle {
    let (tx, rx) = mpsc::channel(CHANNEL_DEPTH);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_for_task = Arc::clone(&shutdown);
    let last_error = Arc::new(Mutex::new(None));
    let last_error_for_task = Arc::clone(&last_error);

    let join = tokio::task::spawn_blocking(move || {
        if let Err(err) = run(
            &path,
            &trusted_root,
            not_before,
            max_message_bytes,
            max_decompressed_bytes,
            &shutdown_for_task,
            &tx,
        ) {
            warn!(
                path = %safe(&path.display().to_string()),
                error = %safe(&err.to_string()),
                "Compact exec log tailer aborted",
            );
            if let Ok(mut slot) = last_error_for_task.lock() {
                *slot = Some(err.to_string());
            }
        } else {
            debug!(
                path = %safe(&path.display().to_string()),
                "Compact exec log tailer exited cleanly"
            );
        }
    });

    TailerHandle {
        rx,
        shutdown: ShutdownOnDrop(shutdown),
        last_error,
        join: Some(join),
    }
}

/// Same as [`spawn`] but with the default caps. Convenience for callers
/// that don't override.
pub fn spawn_with_defaults(path: PathBuf) -> TailerHandle {
    spawn(
        path,
        None,
        DEFAULT_EXECLOG_MAX_MESSAGE_BYTES,
        DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES,
    )
}

fn default_trusted_root(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.parent()
            .and_then(|parent| parent.canonicalize().ok())
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}

fn run(
    path: &Path,
    trusted_root: &crate::filesystem::TrustedRoot,
    not_before: Option<SystemTime>,
    max_message_bytes: usize,
    max_decompressed_bytes: usize,
    shutdown: &Arc<AtomicBool>,
    tx: &mpsc::Sender<SpawnExec>,
) -> std::io::Result<()> {
    let file = open_with_backoff(path, trusted_root, not_before, shutdown)?;
    let tailed = TailingReader::new(file, Arc::clone(shutdown));
    let decoder = zstd::Decoder::new(tailed)?;
    let limited = LimitedReader::new(decoder, max_decompressed_bytes);
    let mut reader = BufReader::with_capacity(64 * 1024, limited);

    let mut state = State::default();
    let mut buf = Vec::new();

    while let Some(len) = read_message_len(&mut reader, max_message_bytes)? {
        buf.resize(len, 0);
        reader.read_exact(&mut buf)?;
        let entry = ExecLogEntry::decode(buf.as_slice())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(spawn) = state.ingest(entry)?
            && tx.blocking_send(spawn).is_err()
        {
            // Receiver dropped: mapper is gone. Exit quietly.
            return Ok(());
        }
    }
    Ok(())
}

fn open_with_backoff(
    path: &Path,
    trusted_root: &crate::filesystem::TrustedRoot,
    not_before: Option<SystemTime>,
    shutdown: &Arc<AtomicBool>,
) -> std::io::Result<File> {
    let mut stale = None;
    loop {
        let not_ready = match trusted_root.open_read(path) {
            Ok(f) => {
                let meta = f.metadata()?;
                let seen = (meta.modified()?, meta.len());
                // A change since the first (stale) sighting is Bazel's
                // truncation, even where coarse mtimes hide it from `not_before`.
                let rewritten = stale.is_some_and(|first| first != seen);
                if rewritten || not_before.is_none_or(|t| seen.0 >= t) {
                    return Ok(f);
                }
                stale.get_or_insert(seen);
                "predates this invocation"
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "not found",
            Err(e) => return Err(e),
        };
        if shutdown.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("compact exec log {not_ready}"),
            ));
        }
        std::thread::sleep(OPEN_RETRY_INTERVAL);
    }
}

/// A synchronous [`Read`] over a `File` that **blocks on EOF** instead of
/// propagating it. zstd's `Decoder` calls `read()` repeatedly; if we
/// returned `Ok(0)` mid-frame the decoder would treat the frame as
/// truncated and either fail or stop. Instead we sleep 100 ms and retry —
/// when Bazel flushes the next compressed block (or runs `close()`), the
/// underlying file returns new bytes and the decoder keeps going. The
/// shutdown flag is the one and only way to break out: once set, we
/// propagate `Ok(0)` so the decoder finalises the frame and we exit.
struct TailingReader {
    file: File,
    shutdown: Arc<AtomicBool>,
}

impl TailingReader {
    fn new(file: File, shutdown: Arc<AtomicBool>) -> Self {
        Self { file, shutdown }
    }
}

impl Read for TailingReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.file.read(out)?;
            if n != 0 {
                return Ok(n);
            }
            if self.shutdown.load(Ordering::SeqCst) {
                return Ok(0);
            }
            std::thread::sleep(TAIL_POLL_INTERVAL);
        }
    }
}

#[cfg(test)]
pub(crate) fn write_test_compact_log(path: &Path, spawns: &[(&str, &str)]) {
    use spawn_proto::tools::protos::exec_log_entry::{
        Invocation, Spawn as SpawnEntry, Type as EntryType,
    };
    use std::io::Write;

    let file = std::fs::File::create(path).unwrap();
    let mut enc = zstd::Encoder::new(file, 0).unwrap();
    let mut entries = vec![ExecLogEntry {
        id: 0,
        r#type: Some(EntryType::Invocation(Invocation {
            hash_function_name: "SHA256".into(),
            workspace_runfiles_directory: "_main".into(),
            sibling_repository_layout: false,
            id: "inv".into(),
        })),
    }];
    for (idx, (label, mnemonic)) in spawns.iter().enumerate() {
        entries.push(ExecLogEntry {
            id: (idx + 1) as u32,
            r#type: Some(EntryType::Spawn(SpawnEntry {
                target_label: (*label).into(),
                mnemonic: (*mnemonic).into(),
                runner: "linux-sandbox".into(),
                ..Default::default()
            })),
        });
    }
    for entry in &entries {
        enc.write_all(&entry.encode_length_delimited_to_vec())
            .unwrap();
    }
    enc.finish().unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use spawn_proto::tools::protos::exec_log_entry::{
        File as FileEntryProto, Invocation, Output, Spawn as SpawnEntry, Type as EntryType,
        output::Type as OutputType,
    };
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn encode_varint(mut value: u64, buf: &mut [u8; 10]) -> usize {
        let mut i = 0;
        while value >= 0x80 {
            buf[i] = (value as u8) | 0x80;
            value >>= 7;
            i += 1;
        }
        buf[i] = value as u8;
        i + 1
    }

    /// Encode entries through a fresh zstd frame and append to `path`.
    /// Each call closes its own frame — Bazel only ever emits one frame
    /// per invocation, but our decoder doesn't actually care because the
    /// underlying file is read as a continuous byte stream.
    fn append_frame(path: &Path, entries: &[ExecLogEntry]) {
        let file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        let mut enc = zstd::Encoder::new(file, 0).unwrap();
        for e in entries {
            let len = e.encoded_len() as u64;
            let mut tmp = [0u8; 10];
            let n = encode_varint(len, &mut tmp);
            enc.write_all(&tmp[..n]).unwrap();
            let mut buf = Vec::with_capacity(e.encoded_len());
            e.encode(&mut buf).unwrap();
            enc.write_all(&buf).unwrap();
        }
        enc.finish().unwrap();
    }

    fn entry(id: u32, t: EntryType) -> ExecLogEntry {
        ExecLogEntry {
            id,
            r#type: Some(t),
        }
    }

    /// End-to-end: write a frame, spawn the tailer, drain the channel,
    /// shut down. Catches that the blocking-on-EOF reader actually wakes
    /// up when shutdown fires.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drains_existing_frame_then_shuts_down() {
        let f = NamedTempFile::new().unwrap();
        append_frame(
            f.path(),
            &[
                entry(
                    0,
                    EntryType::Invocation(Invocation {
                        hash_function_name: "SHA256".into(),
                        workspace_runfiles_directory: "_main".into(),
                        sibling_repository_layout: false,
                        id: "inv".into(),
                    }),
                ),
                entry(
                    1,
                    EntryType::File(FileEntryProto {
                        path: "bazel-out/k8/bin/foo.o".into(),
                        digest: None,
                    }),
                ),
                entry(
                    2,
                    EntryType::Spawn(SpawnEntry {
                        target_label: "//pkg:foo".into(),
                        mnemonic: "CppCompile".into(),
                        runner: "linux-sandbox".into(),
                        outputs: vec![Output {
                            r#type: Some(OutputType::OutputId(1)),
                        }],
                        ..Default::default()
                    }),
                ),
            ],
        );

        let mut handle = spawn_with_defaults(f.path().to_path_buf());
        // Allow the worker to read the closed frame.
        let spawn = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("tailer should produce a spawn within 2s")
            .expect("tailer should not drop the channel before shutdown");
        assert_eq!(spawn.target_label, "//pkg:foo");
        assert_eq!(spawn.runner, "linux-sandbox");
        handle.shutdown();
        handle.wait().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_drains_records_already_on_disk() {
        let f = NamedTempFile::new().unwrap();
        append_frame(
            f.path(),
            &[
                entry(
                    0,
                    EntryType::Invocation(Invocation {
                        hash_function_name: "SHA256".into(),
                        workspace_runfiles_directory: "_main".into(),
                        sibling_repository_layout: false,
                        id: "inv".into(),
                    }),
                ),
                entry(
                    1,
                    EntryType::Spawn(SpawnEntry {
                        target_label: "//pkg:final".into(),
                        mnemonic: "Rustc".into(),
                        ..Default::default()
                    }),
                ),
            ],
        );

        let mut handle = spawn_with_defaults(f.path().to_path_buf());
        handle.shutdown();

        let spawn = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("tailer should stop within 2s")
            .expect("record already on disk must survive shutdown");
        assert_eq!(spawn.target_label, "//pkg:final");
        handle.wait().await.unwrap();
    }

    /// File doesn't exist at spawn time. Tailer retries the open until
    /// the file appears.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waits_for_file_to_appear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-yet.log.zst");
        let mut handle = spawn_with_defaults(path.clone());

        // Wait a bit longer than the open backoff, then create the file.
        tokio::time::sleep(Duration::from_millis(400)).await;
        append_frame(
            {
                std::fs::File::create(&path).unwrap();
                &path
            },
            &[
                entry(
                    0,
                    EntryType::Invocation(Invocation {
                        hash_function_name: "SHA256".into(),
                        workspace_runfiles_directory: "_main".into(),
                        sibling_repository_layout: false,
                        id: "inv".into(),
                    }),
                ),
                entry(
                    1,
                    EntryType::Spawn(SpawnEntry {
                        target_label: "//pkg:late".into(),
                        mnemonic: "GoCompile".into(),
                        ..Default::default()
                    }),
                ),
            ],
        );

        let spawn = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("tailer should produce a spawn once file exists")
            .expect("tailer should not drop the channel before shutdown");
        assert_eq!(spawn.target_label, "//pkg:late");
        handle.shutdown();
        handle.wait().await.unwrap();
    }

    fn spawn_log(label: &str) -> Vec<ExecLogEntry> {
        vec![
            entry(
                0,
                EntryType::Invocation(Invocation {
                    hash_function_name: "SHA256".into(),
                    workspace_runfiles_directory: "_main".into(),
                    sibling_repository_layout: false,
                    id: "inv".into(),
                }),
            ),
            entry(
                1,
                EntryType::Spawn(SpawnEntry {
                    target_label: label.into(),
                    mnemonic: "Genrule".into(),
                    ..Default::default()
                }),
            ),
        ]
    }

    /// The previous invocation's log is still on disk when the tailer starts;
    /// Bazel truncates and rewrites it in place later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waits_for_stale_log_to_be_rewritten() {
        assert_reads_rewritten_log(Duration::ZERO).await;
    }

    /// The rewrite is detected even when its mtime is still below the cutoff.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn detects_rewrite_despite_coarse_mtime() {
        assert_reads_rewritten_log(Duration::from_secs(3600)).await;
    }

    async fn assert_reads_rewritten_log(cutoff_after_start: Duration) {
        let f = NamedTempFile::new().unwrap();
        append_frame(f.path(), &spawn_log("//pkg:stale"));
        let start = SystemTime::now();
        f.as_file()
            .set_modified(start - Duration::from_secs(60))
            .unwrap();

        let mut handle = spawn(
            f.path().to_path_buf(),
            Some(start + cutoff_after_start),
            DEFAULT_EXECLOG_MAX_MESSAGE_BYTES,
            DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES,
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        std::fs::File::create(f.path()).unwrap();
        append_frame(f.path(), &spawn_log("//pkg:fresh"));

        let got = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv()).await;
        // Stop the blocking worker before asserting, or a failure hangs runtime drop.
        handle.shutdown();
        handle.wait().await.unwrap();
        let spawn = got
            .expect("tailer should read the rewritten log")
            .expect("tailer should not drop the channel before shutdown");
        assert_eq!(spawn.target_label, "//pkg:fresh");
    }

    /// A routing worker aborted on shutdown drops its handle without calling
    /// `shutdown()`; the runtime must still be able to exit.
    #[test]
    fn dropping_the_handle_stops_the_blocked_worker() {
        let f = NamedTempFile::new().unwrap();
        let path = f.path().to_path_buf();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let handle = rt.block_on(async { spawn_with_defaults(path) });
            rt.spawn(async move {
                let _owned = handle;
                std::future::pending::<()>().await
            });
            std::thread::sleep(Duration::from_millis(300));
            drop(rt);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("runtime drop must not wait on an orphaned tailer");
    }

    /// A compressible log stays under the cap on disk; the cap must bound
    /// what the decoder produces.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn decompressed_cap_applies_after_zstd() {
        const CAP: usize = 4096;
        let f = NamedTempFile::new().unwrap();
        append_frame(
            f.path(),
            &spawn_log(&format!("//pkg:{}", "a".repeat(4 * CAP))),
        );
        assert!(std::fs::metadata(f.path()).unwrap().len() < CAP as u64);

        let mut handle = spawn(
            f.path().to_path_buf(),
            None,
            DEFAULT_EXECLOG_MAX_MESSAGE_BYTES,
            CAP,
        );
        let got = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv()).await;
        handle.shutdown();
        let error = loop {
            if handle.is_finished() {
                break handle.take_error();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        handle.wait().await.unwrap();
        assert!(
            matches!(got, Ok(None)),
            "oversized spawn must not be delivered"
        );
        assert!(error.is_some_and(|e| e.contains("exceeds cap")));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_fails_fast_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("exec.log");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());

        let trusted_root = crate::filesystem::TrustedRoot::new(dir.path()).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = open_with_backoff(&fifo, &trusted_root, None, &shutdown).map(|_| ());
            let _ = tx.send(res);
        });

        let err = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("tailer must not block opening a FIFO")
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
