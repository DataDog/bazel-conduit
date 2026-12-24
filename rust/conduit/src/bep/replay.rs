// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Replay of Bazel's `--build_event_binary_file`: varint length-delimited
//! `BuildEvent` protos.

use super::EventRouter;
use crate::build_event_stream::BuildEvent;
use crate::exec_log::read_message_len;
use crate::logging::safe;
use crate::otel::Exporter;
use crate::otel::export::REPLAY_PACING_IDLE_TIMEOUT;
use prost::Message;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

/// Per-event cap; a corrupt length prefix must not drive the allocation.
const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;
// One-frame handoff so large BEP messages (up to MAX_EVENT_BYTES) cannot retain
// multiple decoded frames in flight simultaneously.
const REPLAY_CHANNEL_CAPACITY: usize = 1;

fn read_next_event<R: Read>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
) -> anyhow::Result<Option<BuildEvent>> {
    let Some(len) = read_message_len(reader, MAX_EVENT_BYTES)? else {
        return Ok(None);
    };
    buf.resize(len, 0);
    reader.read_exact(buf)?;
    Ok(Some(BuildEvent::decode(buf.as_slice())?))
}

/// Route every event from `reader` until EOF or `last_message`. Returns the
/// number of events read. The file carries no BES event times, so spans
/// timed only by those (targets) are stamped at replay wall-clock.
pub fn replay<R: Read>(reader: R, router: &mut EventRouter) -> anyhow::Result<usize> {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut count = 0;
    while let Some(event) = read_next_event(&mut reader, &mut buf)? {
        count += 1;
        if let Err(e) = router.route_build_event(&event, None) {
            warn!(error = %safe(&e.to_string()), "Failed to route BEP event");
        }
        if event.last_message {
            break;
        }
    }
    Ok(count)
}

/// Async equivalent of [`replay`]: reads and decodes BEP events on a blocking
/// thread while pacing against `exporter` so replay yields to the async
/// exporter instead of overflowing its queue.
pub async fn replay_async<R: Read + Send + 'static>(
    reader: R,
    router: &mut EventRouter,
    exporter: Option<&Exporter>,
) -> anyhow::Result<usize> {
    replay_async_with_timeout(reader, router, exporter, REPLAY_PACING_IDLE_TIMEOUT).await
}

/// Open `path` and replay its binary BEP events on a detached OS thread so a
/// stalled filesystem or FIFO neither blocks Tokio workers nor hangs
/// `Runtime::drop`.
pub async fn replay_file(
    path: impl AsRef<Path>,
    router: &mut EventRouter,
    exporter: Option<&Exporter>,
) -> anyhow::Result<usize> {
    let path = path.as_ref().to_path_buf();
    let (rx, done_rx) = spawn_replay_reader(move |tx| match File::open(&path) {
        Ok(file) => read_events(file, tx),
        Err(err) => {
            let _ = tx.blocking_send(Err(anyhow::Error::from(err)));
        }
    })?;
    replay_from_channel(rx, done_rx, router, exporter, REPLAY_PACING_IDLE_TIMEOUT).await
}

fn spawn_replay_reader<F>(
    work: F,
) -> anyhow::Result<(
    mpsc::Receiver<anyhow::Result<BuildEvent>>,
    tokio::sync::oneshot::Receiver<()>,
)>
where
    F: FnOnce(&mpsc::Sender<anyhow::Result<BuildEvent>>) + Send + 'static,
{
    let (tx, rx) = mpsc::channel(REPLAY_CHANNEL_CAPACITY);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("conduit-replay-reader".into())
        .spawn(move || {
            work(&tx);
            let _ = done_tx.send(());
        })
        .map_err(|e| anyhow::anyhow!("failed to spawn replay reader thread: {e}"))?;
    Ok((rx, done_rx))
}

fn read_events<R: Read>(reader: R, tx: &mpsc::Sender<anyhow::Result<BuildEvent>>) {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        let item = match read_next_event(&mut reader, &mut buf) {
            Ok(Some(event)) => Ok(event),
            Ok(None) => return,
            Err(err) => Err(err),
        };
        let stop = item.as_ref().map_or(true, |e| e.last_message);
        if tx.blocking_send(item).is_err() || stop {
            return;
        }
    }
}

async fn replay_async_with_timeout<R: Read + Send + 'static>(
    reader: R,
    router: &mut EventRouter,
    exporter: Option<&Exporter>,
    pacing_idle_timeout: Duration,
) -> anyhow::Result<usize> {
    let (rx, done_rx) = spawn_replay_reader(move |tx| read_events(reader, tx))?;
    replay_from_channel(rx, done_rx, router, exporter, pacing_idle_timeout).await
}

async fn replay_from_channel(
    mut rx: mpsc::Receiver<anyhow::Result<BuildEvent>>,
    done_rx: tokio::sync::oneshot::Receiver<()>,
    router: &mut EventRouter,
    exporter: Option<&Exporter>,
    pacing_idle_timeout: Duration,
) -> anyhow::Result<usize> {
    let mut count = 0usize;
    let mut stalled_at: Option<u64> = None;
    let mut read_err = None;
    while let Some(item) = rx.recv().await {
        let event = match item {
            Ok(event) => event,
            Err(err) => {
                read_err = Some(err);
                break;
            }
        };
        if let Some(exporter) = exporter {
            let should_pace = match stalled_at {
                None => true,
                Some(prev) if exporter.exported_total() > prev => {
                    stalled_at = None;
                    true
                }
                Some(_) => false,
            };
            if should_pace
                && let Err(stalled) = exporter.wait_for_replay_capacity(pacing_idle_timeout).await
            {
                stalled_at = Some(stalled);
            }
        }
        count += 1;
        if let Err(e) = router.route_build_event(&event, None) {
            warn!(error = %safe(&e.to_string()), "Failed to route BEP event");
        }
        router.wait_workspace_metadata().await;
        if event.last_message {
            break;
        }
    }
    drop(rx);
    let done = done_rx.await;
    if let Some(err) = read_err {
        return Err(err);
    }
    done.map_err(|_| anyhow::anyhow!("replay reader thread exited unexpectedly"))?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_event_stream::build_event::Payload;
    use crate::build_event_stream::build_event_id::{BuildFinishedId, BuildStartedId, Id};
    use crate::build_event_stream::{BuildEventId, BuildFinished, BuildStarted};

    fn encode(events: &[BuildEvent]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in events {
            e.encode_length_delimited(&mut out).unwrap();
        }
        out
    }

    fn event(id: Id, payload: Payload, last_message: bool) -> BuildEvent {
        BuildEvent {
            id: Some(BuildEventId { id: Some(id) }),
            payload: Some(payload),
            last_message,
            ..Default::default()
        }
    }

    fn started() -> BuildEvent {
        let started = BuildStarted {
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            command: "build".into(),
            ..Default::default()
        };
        event(
            Id::Started(BuildStartedId {}),
            Payload::Started(started),
            false,
        )
    }

    fn finished() -> BuildEvent {
        let finished = BuildFinished {
            exit_code: Some(Default::default()),
            ..Default::default()
        };
        event(
            Id::BuildFinished(BuildFinishedId {}),
            Payload::Finished(finished),
            true,
        )
    }

    #[test]
    fn replays_until_last_message() {
        let bytes = encode(&[started(), finished(), started()]);
        let mut router = EventRouter::new();
        assert_eq!(replay(bytes.as_slice(), &mut router).unwrap(), 2);
        assert_eq!(router.summary().command.as_deref(), Some("build"));
        assert_eq!(router.summary().exit_code, Some(0));
    }

    #[test]
    fn truncated_event_is_an_error() {
        let mut bytes = encode(&[started()]);
        bytes.truncate(bytes.len() - 1);
        assert!(replay(bytes.as_slice(), &mut EventRouter::new()).is_err());
    }

    #[test]
    fn truncated_varint_prefix_is_an_error() {
        let mut bytes = encode(&[started()]);
        bytes.push(0x80);
        let err = replay(bytes.as_slice(), &mut EventRouter::new()).unwrap_err();
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    fn action_event(i: usize) -> BuildEvent {
        use crate::build_event_stream::ActionExecuted;
        use crate::build_event_stream::build_event_id::ActionCompletedId;
        event(
            Id::ActionCompleted(ActionCompletedId {
                primary_output: format!("bazel-out/a{i}.o"),
                label: "//pkg:target".into(),
                configuration: None,
            }),
            Payload::Action(ActionExecuted {
                success: true,
                r#type: "CppCompile".into(),
                ..Default::default()
            }),
            false,
        )
    }

    fn started_in_workspace(workspace_dir: &Path) -> BuildEvent {
        let started = BuildStarted {
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            command: "build".into(),
            workspace_directory: workspace_dir.display().to_string(),
            ..Default::default()
        };
        event(
            Id::Started(BuildStartedId {}),
            Payload::Started(started),
            false,
        )
    }

    async fn assert_zero_drop_replay() {
        use crate::state::{TracePolicy, TraceProfile};
        use std::sync::{Arc, Mutex};

        struct SlowCaptureWriter {
            buf: Arc<Mutex<Vec<u8>>>,
        }

        impl std::io::Write for SlowCaptureWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const ACTION_COUNT: usize = 120;
        let mut events = Vec::with_capacity(ACTION_COUNT + 2);
        events.push(started());
        for i in 0..ACTION_COUNT {
            events.push(action_event(i));
        }
        events.push(finished());
        let bytes = encode(&events);

        let buf = Arc::new(Mutex::new(Vec::new()));
        // Queue capacity (8) is far smaller than ACTION_COUNT (120), so replay
        // must yield to the exporter task to avoid queue-full drops.
        let exporter = Exporter::start_stdout_with_writer_and_batch_size(
            SlowCaptureWriter { buf: buf.clone() },
            4,
            8,
        )
        .unwrap();
        let mut router = EventRouter::new()
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(exporter.tracer(), exporter.logger());

        let count = replay_async(std::io::Cursor::new(bytes), &mut router, Some(&exporter))
            .await
            .unwrap();
        assert_eq!(count, ACTION_COUNT + 2);
        router.drain_exec_log().await;
        router.finish();
        exporter.finish_replay().await.unwrap();

        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(
            output.matches("\"action CppCompile ").count(),
            ACTION_COUNT,
            "every replayed action span must reach stdout without drops"
        );
        assert_eq!(router.summary().actions, ACTION_COUNT);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_async_yields_to_exporter_without_dropping_spans_on_single_thread() {
        assert_zero_drop_replay().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replay_async_yields_to_exporter_without_dropping_spans_on_two_threads() {
        assert_zero_drop_replay().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_file_preserves_partial_events_on_truncated_tail() {
        use crate::state::{TracePolicy, TraceProfile};

        let mut bytes = encode(&[started(), action_event(0), action_event(1)]);
        let mut truncated = encode(&[action_event(2)]);
        truncated.truncate(truncated.len() - 2);
        bytes.extend_from_slice(&truncated);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep.bin");
        std::fs::write(&path, &bytes).unwrap();

        let exporter = Exporter::start_stdout_with_writer(std::io::sink(), 16).unwrap();
        let mut router = EventRouter::new()
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(exporter.tracer(), exporter.logger());

        let err = replay_file(&path, &mut router, Some(&exporter))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(router.summary().command.as_deref(), Some("build"));
        assert_eq!(router.summary().actions, 2);

        router.drain_exec_log().await;
        router.finish();
        exporter.finish_replay().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_async_stops_pacing_promptly_against_stalled_exporter() {
        use crate::state::{TracePolicy, TraceProfile};
        use std::sync::{Arc, Condvar, Mutex};

        struct BlockingWriter {
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl std::io::Write for BlockingWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                let (lock, cvar) = &*self.release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cvar.wait(released).unwrap();
                }
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const ACTION_COUNT: usize = 40;
        let mut events = Vec::with_capacity(ACTION_COUNT + 2);
        events.push(started());
        for i in 0..ACTION_COUNT {
            events.push(action_event(i));
        }
        events.push(finished());
        let bytes = encode(&events);

        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let exporter = Exporter::start_stdout_with_writer_and_batch_size(
            BlockingWriter {
                release: release.clone(),
            },
            2,
            4,
        )
        .unwrap();
        let mut router = EventRouter::new()
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(exporter.tracer(), exporter.logger());

        let started_at = std::time::Instant::now();
        let count = replay_async_with_timeout(
            std::io::Cursor::new(bytes),
            &mut router,
            Some(&exporter),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        let elapsed = started_at.elapsed();
        assert_eq!(count, ACTION_COUNT + 2);
        assert!(
            elapsed >= Duration::from_millis(80),
            "expected at least one stall timeout wait, took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(600),
            "replay should stop pacing after first stall timeout, took {elapsed:?}"
        );

        router.finish();
        // finish_replay must not spend a second full idle budget when replay
        // pacing already stalled with zero progress since.
        let finish_err = exporter.finish_replay().await.unwrap_err();
        assert!(
            finish_err.to_string().contains("incomplete replay export"),
            "unexpected error: {finish_err}"
        );
        let total_elapsed = started_at.elapsed();
        assert!(
            total_elapsed < Duration::from_millis(600),
            "replay + finish_replay should stay within one idle budget, took {total_elapsed:?}"
        );

        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_async_paces_through_transient_stall_without_dropping_spans() {
        use crate::state::{TracePolicy, TraceProfile};
        use std::sync::{Arc, Mutex};

        // Default pacing idle timeout must cover a full 3-attempt OTLP retry
        // cycle (3 * 2 s + 250 ms + 500 ms = 6.75 s).
        assert!(REPLAY_PACING_IDLE_TIMEOUT > Duration::from_millis(6_750));

        struct TransientPauseWriter {
            paused_once: bool,
            buf: Arc<Mutex<Vec<u8>>>,
        }

        impl std::io::Write for TransientPauseWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if !self.paused_once {
                    self.paused_once = true;
                    std::thread::sleep(Duration::from_millis(150));
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const ACTION_COUNT: usize = 80;
        let mut events = Vec::with_capacity(ACTION_COUNT + 2);
        events.push(started());
        for i in 0..ACTION_COUNT {
            events.push(action_event(i));
        }
        events.push(finished());
        let bytes = encode(&events);

        let buf = Arc::new(Mutex::new(Vec::new()));
        let exporter = Exporter::start_stdout_with_writer_and_batch_size(
            TransientPauseWriter {
                paused_once: false,
                buf: buf.clone(),
            },
            4,
            8,
        )
        .unwrap();
        let mut router = EventRouter::new()
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(exporter.tracer(), exporter.logger());

        let count = replay_async_with_timeout(
            std::io::Cursor::new(bytes),
            &mut router,
            Some(&exporter),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert_eq!(count, ACTION_COUNT + 2);
        router.drain_exec_log().await;
        router.finish();
        exporter.finish_replay().await.unwrap();

        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("\"action CppCompile ").count(), ACTION_COUNT);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_async_reenables_pacing_after_exporter_recovers_from_stall() {
        use crate::state::{TracePolicy, TraceProfile};
        use std::sync::{Arc, Condvar, Mutex, mpsc as std_mpsc};

        struct ChannelReader {
            rx: std_mpsc::Receiver<Vec<u8>>,
            cur: Vec<u8>,
            pos: usize,
        }

        impl std::io::Read for ChannelReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                while self.pos >= self.cur.len() {
                    match self.rx.recv() {
                        Ok(chunk) => {
                            self.cur = chunk;
                            self.pos = 0;
                        }
                        Err(_) => return Ok(0),
                    }
                }
                let n = out.len().min(self.cur.len() - self.pos);
                out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        struct RecoverableWriter {
            entered: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
            stalled_once: bool,
            buf: Arc<Mutex<Vec<u8>>>,
        }

        impl std::io::Write for RecoverableWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if !self.stalled_once {
                    self.stalled_once = true;
                    {
                        let (lock, cvar) = &*self.entered;
                        *lock.lock().unwrap() = true;
                        cvar.notify_all();
                    }
                    let (lock, cvar) = &*self.release;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = cvar.wait(released).unwrap();
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let buf = Arc::new(Mutex::new(Vec::new()));

        let exporter = Exporter::start_stdout_with_writer_and_batch_size(
            RecoverableWriter {
                entered: entered.clone(),
                release: release.clone(),
                stalled_once: false,
                buf: buf.clone(),
            },
            4,
            8,
        )
        .unwrap();
        let mut router = EventRouter::new()
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(exporter.tracer(), exporter.logger());

        let (wave_tx, wave_rx) = std_mpsc::channel::<Vec<u8>>();
        let reader = ChannelReader {
            rx: wave_rx,
            cur: Vec::new(),
            pos: 0,
        };

        const WAVE1: usize = 20;
        const WAVE2: usize = 120;
        let mut wave1 = Vec::with_capacity(WAVE1 + 1);
        wave1.push(started());
        for i in 0..WAVE1 {
            wave1.push(action_event(i));
        }
        wave_tx.send(encode(&wave1)).unwrap();

        let replay_fut = replay_async_with_timeout(
            reader,
            &mut router,
            Some(&exporter),
            Duration::from_millis(80),
        );
        let coordinator = async {
            // Wait until the first batch enters the writer and the 80 ms stall
            // timeout has fired so `stalled_at` is recorded.
            while !*entered.0.lock().unwrap() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(160)).await;

            // Unblock the writer and wait until exports visibly advance.
            {
                let (lock, cvar) = &*release;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while exporter.exported_total() == 0 && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(exporter.exported_total() > 0, "exporter should recover");

            // Send wave 2 (>10x queue capacity); pacing must re-enable and
            // deliver every wave-2 span without drops.
            let mut wave2 = Vec::with_capacity(WAVE2 + 1);
            for i in WAVE1..WAVE1 + WAVE2 {
                wave2.push(action_event(i));
            }
            wave2.push(finished());
            wave_tx.send(encode(&wave2)).unwrap();
            drop(wave_tx);
        };

        let (count_res, ()) = tokio::join!(replay_fut, coordinator);
        assert_eq!(count_res.unwrap(), WAVE1 + WAVE2 + 2);
        router.drain_exec_log().await;
        router.finish();
        let _ = exporter.shutdown().await;

        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        for i in WAVE1..WAVE1 + WAVE2 {
            let needle = format!("\"bazel-out/a{i}.o\"");
            assert!(
                output.contains(&needle),
                "missing wave-2 span {needle} after pacing should have re-enabled"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_async_awaits_workspace_git_metadata_for_early_spans() {
        use crate::otel::attributes::{GIT_BRANCH, GIT_COMMIT_SHA, VCS_REPOSITORY_NAME};
        use crate::otel::span::{Logger, Sink, Tracer};
        use crate::state::{TracePolicy, TraceProfile};

        let ws = tempfile::tempdir().unwrap();
        let ws_dir = ws.path().join("demo");
        std::fs::create_dir_all(ws_dir.join(".git/refs/heads")).unwrap();
        std::fs::write(ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let sha = "1111111111111111111111111111111111111111";
        std::fs::write(ws_dir.join(".git/refs/heads/main"), sha).unwrap();
        std::fs::write(
            ws_dir.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
        )
        .unwrap();

        let bytes = encode(&[started_in_workspace(&ws_dir), action_event(0), finished()]);
        let (sink, spans) = Sink::memory();
        let mut router = EventRouter::new()
            .with_workspace_root(Some(ws.path().to_path_buf()))
            .with_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX))
            .with_export(Tracer::new(sink.clone()), Logger::new(sink));

        replay_async(std::io::Cursor::new(bytes), &mut router, None)
            .await
            .unwrap();
        router.drain_exec_log().await;
        router.finish();

        let spans = spans.snapshot();
        assert!(!spans.is_empty());
        for span in &spans {
            let get = |k: &str| {
                span.attributes
                    .iter()
                    .find(|kv| kv.key == k)
                    .map(|kv| kv.value.to_string())
            };
            assert_eq!(
                get(VCS_REPOSITORY_NAME).as_deref(),
                Some("bazel-conduit"),
                "span {} missing repo name",
                span.name
            );
            assert_eq!(
                get(GIT_COMMIT_SHA).as_deref(),
                Some(sha),
                "span {} missing git commit",
                span.name
            );
            assert_eq!(
                get(GIT_BRANCH).as_deref(),
                Some("main"),
                "span {} missing git branch",
                span.name
            );
        }
    }

    #[test]
    fn dropping_replay_async_on_blocked_reader_does_not_hang_runtime_shutdown() {
        use std::sync::{Arc, Condvar, Mutex};

        struct BlockingReader {
            entered: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl Read for BlockingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                let (lock, cv) = &*self.entered;
                *lock.lock().unwrap() = true;
                cv.notify_all();

                let (lock, cv) = &*self.release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cv.wait(released).unwrap();
                }
                Ok(0)
            }
        }

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let reader = BlockingReader {
            entered: entered.clone(),
            release: release.clone(),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut router = EventRouter::new();
            let res = tokio::time::timeout(
                Duration::from_millis(25),
                replay_async(reader, &mut router, None),
            )
            .await;
            assert!(res.is_err(), "blocked reader must time out");
        });

        let (lock, cv) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cv.wait(started).unwrap();
        }
        drop(started);

        let drop_start = std::time::Instant::now();
        drop(rt);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "Tokio runtime shutdown must not wait on a blocked replay reader thread"
        );

        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
}
