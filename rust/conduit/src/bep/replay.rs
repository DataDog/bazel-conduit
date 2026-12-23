// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Replay of Bazel's `--build_event_binary_file`: varint length-delimited
//! `BuildEvent` protos.

use super::EventRouter;
use crate::build_event_stream::BuildEvent;
use crate::exec_log::read_message_len;
use crate::logging::safe;
use crate::otel::Exporter;
use crate::otel::export::SHUTDOWN_IDLE_TIMEOUT;
use prost::Message;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

/// Per-event cap; a corrupt length prefix must not drive the allocation.
const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;
const REPLAY_CHANNEL_CAPACITY: usize = 128;

/// Route every event from `reader` until EOF or `last_message`. Returns the
/// number of events read. The file carries no BES event times, so spans
/// timed only by those (targets) are stamped at replay wall-clock.
pub fn replay<R: Read>(reader: R, router: &mut EventRouter) -> anyhow::Result<usize> {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut count = 0;
    while let Some(len) = read_message_len(&mut reader, MAX_EVENT_BYTES)? {
        buf.resize(len, 0);
        reader.read_exact(&mut buf)?;
        let event = BuildEvent::decode(buf.as_slice())?;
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
    replay_async_with_timeout(reader, router, exporter, SHUTDOWN_IDLE_TIMEOUT).await
}

/// Open `path` and replay its binary BEP events off Tokio worker threads.
pub async fn replay_file(
    path: impl AsRef<Path>,
    router: &mut EventRouter,
    exporter: Option<&Exporter>,
) -> anyhow::Result<usize> {
    let path = path.as_ref().to_path_buf();
    let file = tokio::task::spawn_blocking(move || File::open(path))
        .await
        .map_err(|e| anyhow::anyhow!("replay file open task failed: {e}"))??;
    replay_async(file, router, exporter).await
}

fn read_events<R: Read>(reader: R, tx: &mpsc::Sender<anyhow::Result<BuildEvent>>) {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        let event = match read_message_len(&mut reader, MAX_EVENT_BYTES) {
            Ok(Some(len)) => {
                buf.resize(len, 0);
                match reader.read_exact(&mut buf) {
                    Ok(()) => BuildEvent::decode(buf.as_slice()).map_err(anyhow::Error::from),
                    Err(err) => Err(anyhow::Error::from(err)),
                }
            }
            Ok(None) => return,
            Err(err) => Err(anyhow::Error::from(err)),
        };
        let is_last = event.as_ref().is_ok_and(|e| e.last_message);
        let is_err = event.is_err();
        if tx.blocking_send(event).is_err() || is_last || is_err {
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
    let (tx, mut rx) = mpsc::channel(REPLAY_CHANNEL_CAPACITY);
    let reader_task = tokio::task::spawn_blocking(move || read_events(reader, &tx));

    let mut count = 0usize;
    let mut pacing = exporter.is_some();
    let mut read_err = None;
    while let Some(item) = rx.recv().await {
        let event = match item {
            Ok(event) => event,
            Err(err) => {
                read_err = Some(err);
                break;
            }
        };
        if pacing
            && let Some(exporter) = exporter
            && !exporter
                .wait_for_replay_capacity_with_timeout(pacing_idle_timeout)
                .await
        {
            pacing = false;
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
    let join_res = reader_task.await;
    if let Some(err) = read_err {
        return Err(err);
    }
    join_res.map_err(|e| anyhow::anyhow!("replay reader task failed: {e}"))?;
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

        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        router.finish();
        let _ = exporter.shutdown().await;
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
}
