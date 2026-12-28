// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Batching exporter: OTLP gRPC, or OTLP-JSON lines on stdout.
//!
//! Spans and log records are queued as they end. One task batches them and
//! exports with bounded retry; anything that cannot be queued or exported is
//! dropped and counted, never buffered without bound.

use super::span::{
    Item, KeyValue, LogData, Logger, Severity, Sink, SpanData, SpanKind, Status, Tracer, Value,
};
use crate::logging::safe;
use otlp_proto::opentelemetry::proto as otlp;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

/// Default max records per OTLP export RPC. Sized below gRPC's 4 MiB default
/// receive limit so conduit works against off-the-shelf receivers.
pub const DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE: usize = 512;
/// Log records are up to 64 KiB each and spans with exec-log attributes can be
/// multiple KiB each, so batches are also bounded by byte size with headroom
/// under gRPC's 4 MiB default receive limit.
const MAX_LOG_BATCH_BYTES: usize = 3 << 20;
const MAX_SPAN_BATCH_BYTES: usize = MAX_LOG_BATCH_BYTES;

const QUEUE_SIZE: usize = 65_536;
const FLUSH_INTERVAL: Duration = Duration::from_millis(200);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(2);
const EXPORT_ATTEMPTS: u32 = 3;
const RETRY_BACKOFF: Duration = Duration::from_millis(250);
const SHUTDOWN_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
// 3 s gRPC drain + 10 s exporter flush fits inside the 15 s Kubernetes grace period.
const SHUTDOWN_MAX_DURATION: Duration = Duration::from_secs(10);
// Exceeds a full 3-attempt OTLP retry cycle (3 * 2 s + 250 ms + 500 ms = 6.75 s)
// so transient retries do not trip replay stall detection.
pub(crate) const REPLAY_PACING_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// W3C trace flags: every span conduit emits is sampled.
const SAMPLED: u32 = 1;

#[derive(Debug, Clone)]
pub enum ExportConfig {
    None,
    /// OTLP-JSON, one export request per line, on stdout.
    Stdout,
    Otlp {
        endpoint: String,
        max_export_batch_size: usize,
    },
}

/// Upper bound on in-flight items held in the overflow channel so a
/// permanently stalled exporter cannot grow memory unboundedly across
/// invocations while still absorbing bounded burst flushes into a tight queue.
const MAX_OVERFLOW_ITEMS: usize = 16_384;

/// Whatever was submitted but not exported by shutdown counts as dropped.
#[derive(Default)]
struct Stats {
    submitted_spans: AtomicU64,
    submitted_logs: AtomicU64,
    exported_spans: AtomicU64,
    exported_logs: AtomicU64,
    queue_full_drops: AtomicU64,
    queue_full_warned: AtomicBool,
    overflow_len: std::sync::atomic::AtomicUsize,
}

#[derive(Clone)]
pub(crate) struct Queue {
    tx: mpsc::Sender<Item>,
    overflow_tx: mpsc::UnboundedSender<Item>,
    overflow_cap: usize,
    stats: Arc<Stats>,
}

impl Queue {
    pub(crate) fn push(&self, item: Item) {
        let submitted = match item {
            Item::Span(_) => &self.stats.submitted_spans,
            Item::Log(_) => &self.stats.submitted_logs,
        };
        submitted.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(item) {
            Ok(()) => {
                if self.stats.queue_full_warned.load(Ordering::Relaxed) {
                    self.stats.queue_full_warned.store(false, Ordering::Relaxed);
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.queue_full_drops.fetch_add(1, Ordering::Relaxed);
                if !self.stats.queue_full_warned.swap(true, Ordering::Relaxed) {
                    warn!(
                        capacity = QUEUE_SIZE,
                        "Exporter queue full; dropping telemetry until exporter catches up"
                    );
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    pub(crate) fn push_overflow(&self, item: Item) {
        let submitted = match item {
            Item::Span(_) => &self.stats.submitted_spans,
            Item::Log(_) => &self.stats.submitted_logs,
        };
        submitted.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(item) {
            Ok(()) => {
                if self.stats.queue_full_warned.load(Ordering::Relaxed) {
                    self.stats.queue_full_warned.store(false, Ordering::Relaxed);
                }
            }
            Err(mpsc::error::TrySendError::Full(item)) => {
                let acquired = self
                    .stats
                    .overflow_len
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        (cur < self.overflow_cap).then_some(cur + 1)
                    })
                    .is_ok();
                if acquired {
                    if self.overflow_tx.send(item).is_err() {
                        self.stats.overflow_len.fetch_sub(1, Ordering::Release);
                    }
                } else {
                    self.stats.queue_full_drops.fetch_add(1, Ordering::Relaxed);
                    if !self.stats.queue_full_warned.swap(true, Ordering::Relaxed) {
                        warn!(
                            capacity = self.overflow_cap,
                            "Exporter overflow queue full; dropping telemetry until exporter catches up"
                        );
                    }
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExportCounts {
    pub exported_spans: u64,
    pub dropped_spans: u64,
    pub exported_logs: u64,
    pub dropped_logs: u64,
}

pub struct Exporter {
    queue: Queue,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    // Exact `exported_total` observed when replay pacing timed out without progress;
    // lets `finish_replay` avoid waiting a second full idle budget when still stalled.
    replay_stalled_at: std::sync::Mutex<Option<u64>>,
}

impl Exporter {
    /// Starts the export task on the current Tokio runtime. `None` for
    /// [`ExportConfig::None`].
    pub fn start(config: &ExportConfig) -> anyhow::Result<Option<Exporter>> {
        Self::start_with_capacity(config, QUEUE_SIZE)
    }

    fn start_with_capacity(
        config: &ExportConfig,
        queue_size: usize,
    ) -> anyhow::Result<Option<Exporter>> {
        let (backend, batch_size) = match config {
            ExportConfig::None => return Ok(None),
            ExportConfig::Stdout => (
                Backend::Stdout(StdoutWriter::spawn(std::io::stdout())?),
                DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
            ),
            ExportConfig::Otlp {
                endpoint,
                max_export_batch_size,
            } => {
                let channel = tonic::transport::Endpoint::from_shared(endpoint.clone())?
                    .connect_timeout(EXPORT_TIMEOUT)
                    .connect_lazy();
                (Backend::Otlp(channel), (*max_export_batch_size).max(1))
            }
        };
        Ok(Some(Self::start_with_backend(
            backend, batch_size, queue_size,
        )))
    }

    fn start_with_backend(backend: Backend, batch_size: usize, queue_size: usize) -> Exporter {
        Self::start_with_backend_and_overflow_cap(
            backend,
            batch_size,
            queue_size,
            MAX_OVERFLOW_ITEMS,
        )
    }

    fn start_with_backend_and_overflow_cap(
        backend: Backend,
        batch_size: usize,
        queue_size: usize,
        overflow_cap: usize,
    ) -> Exporter {
        let (tx, rx) = mpsc::channel(queue_size);
        let (overflow_tx, overflow_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Stats::default());
        let (stop, stop_rx) = oneshot::channel();
        let task = tokio::spawn(run(
            rx,
            overflow_rx,
            stop_rx,
            backend,
            batch_size,
            stats.clone(),
        ));
        Exporter {
            queue: Queue {
                tx,
                overflow_tx,
                overflow_cap,
                stats,
            },
            stop,
            task,
            replay_stalled_at: std::sync::Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn start_stdout_with_writer<W: std::io::Write + Send + 'static>(
        writer: W,
        queue_size: usize,
    ) -> anyhow::Result<Exporter> {
        Self::start_stdout_with_writer_and_batch_size(
            writer,
            DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
            queue_size,
        )
    }

    #[cfg(test)]
    pub(crate) fn start_stdout_with_writer_and_batch_size<W: std::io::Write + Send + 'static>(
        writer: W,
        batch_size: usize,
        queue_size: usize,
    ) -> anyhow::Result<Exporter> {
        Ok(Self::start_with_backend(
            Backend::Stdout(StdoutWriter::spawn(writer)?),
            batch_size.max(1),
            queue_size,
        ))
    }

    /// Total spans and logs successfully exported so far.
    pub(crate) fn exported_total(&self) -> u64 {
        let s = &self.queue.stats;
        s.exported_spans.load(Ordering::Relaxed) + s.exported_logs.load(Ordering::Relaxed)
    }

    /// Yield until the primary export queue has enough free capacity for
    /// replay to continue without dropping items. Returns `Err(exported_total)`
    /// carrying the exact counter observed when `idle_timeout` fired if the
    /// exporter stalled without making progress.
    pub(crate) async fn wait_for_replay_capacity(&self, idle_timeout: Duration) -> Result<(), u64> {
        let low_water = (self.queue.tx.max_capacity() / 2).max(1);
        if self.queue.tx.capacity() >= low_water {
            *self.replay_stalled_at.lock().unwrap() = None;
            return Ok(());
        }
        let mut last = self.exported_total();
        loop {
            match tokio::time::timeout(idle_timeout, self.queue.tx.reserve_many(low_water)).await {
                Ok(Ok(_permits)) => {
                    *self.replay_stalled_at.lock().unwrap() = None;
                    return Ok(());
                }
                Ok(Err(_closed)) => {
                    let now = self.exported_total();
                    *self.replay_stalled_at.lock().unwrap() = Some(now);
                    return Err(now);
                }
                Err(_elapsed) => {
                    let now = self.exported_total();
                    if now > last {
                        last = now;
                        continue;
                    }
                    warn!(
                        "Exporter did not make progress within {idle_timeout:?}; pausing replay pacing until exports resume"
                    );
                    *self.replay_stalled_at.lock().unwrap() = Some(now);
                    return Err(now);
                }
            }
        }
    }

    pub fn tracer(&self) -> Tracer {
        Tracer::new(Sink::export(self.queue.clone()))
    }

    pub fn logger(&self) -> Logger {
        Logger::new(Sink::export(self.queue.clone()))
    }

    /// Exports everything queued so far, giving up if no records are exported
    /// for [`SHUTDOWN_IDLE_TIMEOUT`] or total elapsed time reaches
    /// [`SHUTDOWN_MAX_DURATION`]. Later records are dropped.
    pub async fn shutdown(self) -> ExportCounts {
        self.shutdown_with_timeouts(SHUTDOWN_IDLE_TIMEOUT, Some(SHUTDOWN_MAX_DURATION))
            .await
    }

    /// Offline replay has no server termination deadline. Keep draining while
    /// exports make progress, but still stop if the receiver stalls. If replay
    /// pacing already exhausted an idle budget with no progress since, do not
    /// wait a second full idle timeout.
    pub async fn finish_replay(self) -> anyhow::Result<()> {
        let still_stalled = self
            .replay_stalled_at
            .lock()
            .unwrap()
            .is_some_and(|stalled| self.exported_total() <= stalled);
        let idle_timeout = if still_stalled {
            Duration::ZERO
        } else {
            REPLAY_PACING_IDLE_TIMEOUT
        };
        let counts = self.shutdown_with_timeouts(idle_timeout, None).await;
        anyhow::ensure!(
            counts.dropped_spans == 0 && counts.dropped_logs == 0,
            "incomplete replay export: dropped_spans={} dropped_logs={}",
            counts.dropped_spans,
            counts.dropped_logs,
        );
        Ok(())
    }

    async fn shutdown_with_timeouts(
        self,
        idle_timeout: Duration,
        max_duration: Option<Duration>,
    ) -> ExportCounts {
        let _ = self.stop.send(());
        let mut task = self.task;
        let progress = |s: &Stats| {
            s.exported_spans.load(Ordering::Relaxed) + s.exported_logs.load(Ordering::Relaxed)
        };
        let mut last = progress(&self.queue.stats);
        let deadline = max_duration.map(|duration| tokio::time::Instant::now() + duration);
        loop {
            let idle_deadline = tokio::time::Instant::now() + idle_timeout;
            let step_deadline = deadline.map_or(idle_deadline, |end| end.min(idle_deadline));
            if tokio::time::timeout_at(step_deadline, &mut task)
                .await
                .is_ok()
            {
                break;
            }
            if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
                warn!("Exporter reached overall shutdown deadline");
            } else {
                let now = progress(&self.queue.stats);
                if now > last {
                    last = now;
                    continue;
                }
                warn!("Exporter did not make progress within {idle_timeout:?}");
            }
            task.abort();
            let _ = task.await;
            break;
        }
        let s = &self.queue.stats;
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let queue_full_drops = load(&s.queue_full_drops);
        let counts = ExportCounts {
            exported_spans: load(&s.exported_spans),
            dropped_spans: load(&s.submitted_spans).saturating_sub(load(&s.exported_spans)),
            exported_logs: load(&s.exported_logs),
            dropped_logs: load(&s.submitted_logs).saturating_sub(load(&s.exported_logs)),
        };
        info!(
            exported_spans = counts.exported_spans,
            exported_logs = counts.exported_logs,
            dropped_spans = counts.dropped_spans,
            dropped_logs = counts.dropped_logs,
            queue_full_drops,
            "Exporter stopped"
        );
        counts
    }
}

/// Dedicated OS writer thread so backpressured stdout neither stalls a Tokio
/// worker nor hangs `Runtime::drop` on shutdown.
struct StdoutWriter {
    tx: mpsc::Sender<(String, oneshot::Sender<bool>)>,
}

impl StdoutWriter {
    fn spawn<W: std::io::Write + Send + 'static>(mut writer: W) -> anyhow::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<(String, oneshot::Sender<bool>)>(1);
        std::thread::Builder::new()
            .name("conduit-stdout-export".into())
            .spawn(move || {
                while let Some((line, ack)) = rx.blocking_recv() {
                    let ok = writer
                        .write_all(line.as_bytes())
                        .and_then(|_| writer.flush())
                        .is_ok();
                    let _ = ack.send(ok);
                }
            })?;
        Ok(Self { tx })
    }

    async fn write_line(&self, mut line: String) -> bool {
        line.push('\n');
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send((line, ack_tx)).await.is_err() {
            return false;
        }
        ack_rx.await.unwrap_or(false)
    }
}

enum Backend {
    Stdout(StdoutWriter),
    Otlp(tonic::transport::Channel),
}

fn push_item(item: Item, spans: &mut Vec<SpanData>, logs: &mut Vec<LogData>) {
    match item {
        Item::Span(s) => spans.push(s),
        Item::Log(l) => logs.push(l),
    }
}

async fn drain_and_flush(
    rx: &mut mpsc::Receiver<Item>,
    overflow_rx: &mut mpsc::UnboundedReceiver<Item>,
    backend: &Backend,
    spans: &mut Vec<SpanData>,
    logs: &mut Vec<LogData>,
    batch_size: usize,
    stats: &Stats,
) {
    while let Some(item) = rx.recv().await {
        push_item(item, spans, logs);
        if spans.len() >= batch_size || logs.len() >= batch_size {
            flush(backend, spans, logs, batch_size, stats).await;
        }
    }
    while let Some(item) = overflow_rx.recv().await {
        stats.overflow_len.fetch_sub(1, Ordering::Release);
        push_item(item, spans, logs);
        if spans.len() >= batch_size || logs.len() >= batch_size {
            flush(backend, spans, logs, batch_size, stats).await;
        }
    }
    flush(backend, spans, logs, batch_size, stats).await;
}

async fn run(
    mut rx: mpsc::Receiver<Item>,
    mut overflow_rx: mpsc::UnboundedReceiver<Item>,
    mut stop: oneshot::Receiver<()>,
    backend: Backend,
    batch_size: usize,
    stats: Arc<Stats>,
) {
    let mut spans = Vec::new();
    let mut logs = Vec::new();
    let mut tick = tokio::time::interval(FLUSH_INTERVAL);
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some(item) => push_item(item, &mut spans, &mut logs),
                    None => break,
                }
                if spans.len() < batch_size && logs.len() < batch_size {
                    continue;
                }
            }
            item = overflow_rx.recv() => {
                match item {
                    Some(item) => {
                        stats.overflow_len.fetch_sub(1, Ordering::Release);
                        push_item(item, &mut spans, &mut logs);
                    }
                    None => break,
                }
                if spans.len() < batch_size && logs.len() < batch_size {
                    continue;
                }
            }
            _ = tick.tick() => {}
            _ = &mut stop => {
                break;
            }
        }
        flush(&backend, &mut spans, &mut logs, batch_size, &stats).await;
    }
    rx.close();
    overflow_rx.close();
    drain_and_flush(
        &mut rx,
        &mut overflow_rx,
        &backend,
        &mut spans,
        &mut logs,
        batch_size,
        &stats,
    )
    .await;
}

async fn flush(
    backend: &Backend,
    spans: &mut Vec<SpanData>,
    logs: &mut Vec<LogData>,
    batch_size: usize,
    stats: &Stats,
) {
    let max_bytes = match backend {
        Backend::Stdout(_) => usize::MAX,
        Backend::Otlp(_) => MAX_SPAN_BATCH_BYTES,
    };
    while !spans.is_empty() {
        let n = span_batch_len(spans, batch_size, max_bytes);
        if n == 0 {
            warn!(
                bytes = span_size(&spans[0]),
                "Dropping span over the export size limit"
            );
            spans.remove(0);
            continue;
        }
        let batch: Vec<SpanData> = spans.drain(..n).collect();
        let exported = match backend {
            Backend::Stdout(writer) => {
                if writer.write_line(spans_json(&batch)).await {
                    batch.len() as u64
                } else {
                    0
                }
            }
            Backend::Otlp(channel) => export_spans(channel, batch).await,
        };
        stats.exported_spans.fetch_add(exported, Ordering::Relaxed);
    }
    while !logs.is_empty() {
        let n = log_batch_len(logs, batch_size, max_bytes);
        if n == 0 {
            warn!(
                bytes = log_size(&logs[0]),
                "Dropping log record over the export size limit"
            );
            logs.remove(0);
            continue;
        }
        let batch: Vec<LogData> = logs.drain(..n).collect();
        let exported = match backend {
            Backend::Stdout(writer) => {
                if writer.write_line(logs_json(&batch)).await {
                    batch.len() as u64
                } else {
                    0
                }
            }
            Backend::Otlp(channel) => export_logs(channel, batch).await,
        };
        stats.exported_logs.fetch_add(exported, Ordering::Relaxed);
    }
}

/// Leading items that fit one request: at most `batch_size` and an estimated
/// `max_bytes`. 0 when the first item alone is over it; a retry of that
/// request would fail the same way.
fn batch_len<T>(items: &[T], batch_size: usize, max_bytes: usize, size: fn(&T) -> usize) -> usize {
    let mut bytes = 0usize;
    items
        .iter()
        .take(batch_size)
        .take_while(|item| {
            bytes = bytes.saturating_add(size(item));
            bytes <= max_bytes
        })
        .count()
}

fn span_batch_len(spans: &[SpanData], batch_size: usize, max_bytes: usize) -> usize {
    batch_len(spans, batch_size, max_bytes, span_size)
}

fn log_batch_len(logs: &[LogData], batch_size: usize, max_bytes: usize) -> usize {
    batch_len(logs, batch_size, max_bytes, log_size)
}

/// Upper bound of an encoded attribute; the allowance covers nested
/// KeyValue/AnyValue tags, length prefixes, and scalar payloads.
fn attr_size(kv: &KeyValue) -> usize {
    const ATTRIBUTE_OVERHEAD: usize = 32;
    let val_len = match &kv.value {
        Value::String(s) => s.len(),
        Value::Bool(_) => 1,
        Value::I64(_) => 10,
        Value::F64(_) => 8,
    };
    kv.key.len() + val_len + ATTRIBUTE_OVERHEAD
}

fn span_size(s: &SpanData) -> usize {
    const SPAN_OVERHEAD: usize = 128;
    const EVENT_OVERHEAD: usize = 64;
    let attrs: usize = s.attributes.iter().map(attr_size).sum();
    let events: usize = s
        .events
        .iter()
        .map(|e| {
            let ea: usize = e.attributes.iter().map(attr_size).sum();
            e.name.len() + ea + EVENT_OVERHEAD
        })
        .sum();
    let status_len = match &s.status {
        Status::Error { description } => description.len(),
        _ => 0,
    };
    s.name.len() + status_len + attrs + events + SPAN_OVERHEAD
}

fn log_size(l: &LogData) -> usize {
    const RECORD_OVERHEAD: usize = 128;
    let attrs: usize = l.attributes.iter().map(attr_size).sum();
    l.body.len() + attrs + RECORD_OVERHEAD
}

/// Returns how many spans the receiver accepted.
async fn export_spans(channel: &tonic::transport::Channel, batch: Vec<SpanData>) -> u64 {
    use otlp::collector::trace::v1::ExportTraceServiceRequest;
    use otlp::collector::trace::v1::trace_service_client::TraceServiceClient;
    let n = batch.len() as u64;
    let request = ExportTraceServiceRequest {
        resource_spans: vec![otlp::trace::v1::ResourceSpans {
            resource: Some(resource()),
            scope_spans: vec![otlp::trace::v1::ScopeSpans {
                scope: Some(scope()),
                spans: batch.into_iter().map(span_proto).collect(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let mut client = TraceServiceClient::new(channel.clone());
    for attempt in 1..=EXPORT_ATTEMPTS {
        let result = tokio::time::timeout(EXPORT_TIMEOUT, client.export(request.clone())).await;
        let result = result.map(|r| {
            r.map(|resp| {
                resp.into_inner()
                    .partial_success
                    .map(|p| (p.rejected_spans, p.error_message))
            })
        });
        if let Some(accepted) = outcome("spans", attempt, n, result) {
            return accepted;
        }
        tokio::time::sleep(RETRY_BACKOFF * 2u32.pow(attempt - 1)).await;
    }
    0
}

/// Returns how many log records the receiver accepted.
async fn export_logs(channel: &tonic::transport::Channel, batch: Vec<LogData>) -> u64 {
    use otlp::collector::logs::v1::ExportLogsServiceRequest;
    use otlp::collector::logs::v1::logs_service_client::LogsServiceClient;
    let n = batch.len() as u64;
    let request = ExportLogsServiceRequest {
        resource_logs: vec![otlp::logs::v1::ResourceLogs {
            resource: Some(resource()),
            scope_logs: vec![otlp::logs::v1::ScopeLogs {
                scope: Some(scope()),
                log_records: batch.into_iter().map(log_proto).collect(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let mut client = LogsServiceClient::new(channel.clone());
    for attempt in 1..=EXPORT_ATTEMPTS {
        let result = tokio::time::timeout(EXPORT_TIMEOUT, client.export(request.clone())).await;
        let result = result.map(|r| {
            r.map(|resp| {
                resp.into_inner()
                    .partial_success
                    .map(|p| (p.rejected_log_records, p.error_message))
            })
        });
        if let Some(accepted) = outcome("logs", attempt, n, result) {
            return accepted;
        }
        tokio::time::sleep(RETRY_BACKOFF * 2u32.pow(attempt - 1)).await;
    }
    0
}

/// Partial success: (rejected count, receiver message).
type Rejected = Option<(i64, String)>;

/// `Some(accepted)` when done, `None` to retry. Only codes OTLP marks
/// retryable are retried, at most [`EXPORT_ATTEMPTS`] times, so a dead
/// receiver can't stall the queue.
fn outcome(
    what: &str,
    attempt: u32,
    n: u64,
    result: Result<Result<Rejected, tonic::Status>, tokio::time::error::Elapsed>,
) -> Option<u64> {
    use tonic::Code;
    let status = match result {
        Ok(Ok(Some((rejected, message)))) if rejected > 0 => {
            warn!(
                rejected,
                message = %safe(&message),
                "Receiver rejected part of a {what} batch"
            );
            return Some(n.saturating_sub(rejected as u64));
        }
        Ok(Ok(_)) => return Some(n),
        Ok(Err(status)) => status,
        Err(_) => tonic::Status::deadline_exceeded("export timed out"),
    };
    let retryable = matches!(
        status.code(),
        Code::Cancelled
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
            | Code::OutOfRange
            | Code::Unavailable
            | Code::DataLoss
    );
    if retryable && attempt < EXPORT_ATTEMPTS {
        return None;
    }
    warn!(
        code = ?status.code(),
        message = %safe(status.message()),
        attempt,
        "Dropping {what} batch"
    );
    Some(0)
}

fn unix_nanos(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

fn resource_attrs() -> Vec<KeyValue> {
    vec![
        KeyValue::new("service.name", "bazel"),
        KeyValue::new("telemetry.sdk.name", "conduit"),
        KeyValue::new("telemetry.sdk.version", env!("CARGO_PKG_VERSION")),
    ]
}

fn kind_code(kind: SpanKind) -> i32 {
    match kind {
        SpanKind::Internal => 1,
        SpanKind::Client => 3,
    }
}

fn status_parts(status: &Status) -> (i32, &str) {
    match status {
        Status::Unset => (0, ""),
        Status::Ok => (1, ""),
        Status::Error { description } => (2, description),
    }
}

// ---- OTLP protobuf ----

fn resource() -> otlp::resource::v1::Resource {
    otlp::resource::v1::Resource {
        attributes: resource_attrs().into_iter().map(kv_proto).collect(),
        ..Default::default()
    }
}

fn scope() -> otlp::common::v1::InstrumentationScope {
    otlp::common::v1::InstrumentationScope {
        name: "conduit".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        ..Default::default()
    }
}

fn kv_proto(kv: KeyValue) -> otlp::common::v1::KeyValue {
    use otlp::common::v1::any_value::Value as V;
    let value = match kv.value {
        Value::Bool(v) => V::BoolValue(v),
        Value::I64(v) => V::IntValue(v),
        Value::F64(v) => V::DoubleValue(v),
        Value::String(v) => V::StringValue(v.into_owned()),
    };
    otlp::common::v1::KeyValue {
        key: kv.key.into_owned(),
        value: Some(otlp::common::v1::AnyValue { value: Some(value) }),
        ..Default::default()
    }
}

fn span_proto(s: SpanData) -> otlp::trace::v1::Span {
    use otlp::trace::v1::{Status as PStatus, span::Event};
    let (code, message) = status_parts(&s.status);
    let status = PStatus {
        code,
        message: message.to_string(),
    };
    let parent = s.parent_span_id.to_bytes();
    otlp::trace::v1::Span {
        trace_id: s.span_context.trace_id().to_bytes().to_vec(),
        span_id: s.span_context.span_id().to_bytes().to_vec(),
        parent_span_id: if parent == [0; 8] {
            Vec::new()
        } else {
            parent.to_vec()
        },
        flags: SAMPLED,
        name: s.name.into_owned(),
        kind: kind_code(s.span_kind),
        start_time_unix_nano: unix_nanos(s.start_time),
        end_time_unix_nano: unix_nanos(s.end_time),
        attributes: s.attributes.into_iter().map(kv_proto).collect(),
        events: s
            .events
            .into_iter()
            .map(|e| Event {
                time_unix_nano: unix_nanos(e.timestamp),
                name: e.name.into_owned(),
                attributes: e.attributes.into_iter().map(kv_proto).collect(),
                ..Default::default()
            })
            .collect(),
        status: Some(status),
        ..Default::default()
    }
}

fn log_proto(l: LogData) -> otlp::logs::v1::LogRecord {
    let t = unix_nanos(l.timestamp);
    otlp::logs::v1::LogRecord {
        time_unix_nano: t,
        observed_time_unix_nano: t,
        severity_number: severity_number(l.severity),
        severity_text: severity_text(l.severity).into(),
        body: Some(otlp::common::v1::AnyValue {
            value: Some(otlp::common::v1::any_value::Value::StringValue(l.body)),
        }),
        attributes: l.attributes.into_iter().map(kv_proto).collect(),
        trace_id: l.span_context.trace_id().to_bytes().to_vec(),
        span_id: l.span_context.span_id().to_bytes().to_vec(),
        flags: SAMPLED,
        ..Default::default()
    }
}

// ---- OTLP-JSON (https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding) ----

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_attrs(out: &mut String, attrs: &[KeyValue]) {
    out.push('[');
    for (i, kv) in attrs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"key\":");
        json_str(out, &kv.key);
        out.push_str(",\"value\":");
        json_value(out, &kv.value);
        out.push('}');
    }
    out.push(']');
}

fn json_value(out: &mut String, value: &Value) {
    match value {
        Value::Bool(v) => {
            let _ = write!(out, "{{\"boolValue\":{v}}}");
        }
        Value::I64(v) => {
            let _ = write!(out, "{{\"intValue\":\"{v}\"}}");
        }
        Value::F64(v) if v.is_finite() => {
            let _ = write!(out, "{{\"doubleValue\":{v}}}");
        }
        Value::F64(v) => {
            let s = if v.is_nan() {
                "NaN"
            } else if *v > 0.0 {
                "Infinity"
            } else {
                "-Infinity"
            };
            let _ = write!(out, "{{\"doubleValue\":\"{s}\"}}");
        }
        Value::String(v) => {
            out.push_str("{\"stringValue\":");
            json_str(out, v);
            out.push('}');
        }
    }
}

fn json_envelope(out: &mut String, resource_key: &str, scope_key: &str, items_key: &str) {
    let _ = write!(
        out,
        "{{\"{resource_key}\":[{{\"resource\":{{\"attributes\":"
    );
    json_attrs(out, &resource_attrs());
    let _ = write!(
        out,
        "}},\"{scope_key}\":[{{\"scope\":{{\"name\":\"conduit\",\"version\":\"{}\"}},\"{items_key}\":[",
        env!("CARGO_PKG_VERSION")
    );
}

fn spans_json(spans: &[SpanData]) -> String {
    let mut out = String::new();
    json_envelope(&mut out, "resourceSpans", "scopeSpans", "spans");
    for (i, s) in spans.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"traceId\":\"{}\",\"spanId\":\"{}\",",
            s.span_context.trace_id(),
            s.span_context.span_id()
        );
        if s.parent_span_id.to_bytes() != [0; 8] {
            let _ = write!(out, "\"parentSpanId\":\"{}\",", s.parent_span_id);
        }
        let _ = write!(out, "\"flags\":{SAMPLED},\"name\":");
        json_str(&mut out, &s.name);
        let _ = write!(
            out,
            ",\"kind\":{},\"startTimeUnixNano\":\"{}\",\"endTimeUnixNano\":\"{}\",\"attributes\":",
            kind_code(s.span_kind),
            unix_nanos(s.start_time),
            unix_nanos(s.end_time)
        );
        json_attrs(&mut out, &s.attributes);
        out.push_str(",\"events\":[");
        for (j, e) in s.events.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"timeUnixNano\":\"{}\",\"name\":",
                unix_nanos(e.timestamp)
            );
            json_str(&mut out, &e.name);
            out.push_str(",\"attributes\":");
            json_attrs(&mut out, &e.attributes);
            out.push('}');
        }
        let (code, message) = status_parts(&s.status);
        let _ = write!(out, "],\"status\":{{\"code\":{code},\"message\":");
        json_str(&mut out, message);
        out.push_str("}}");
    }
    out.push_str("]}]}]}");
    out
}

fn severity_number(s: Severity) -> i32 {
    use otlp::logs::v1::SeverityNumber;
    match s {
        Severity::Info => SeverityNumber::Info as i32,
        Severity::Warn => SeverityNumber::Warn as i32,
        Severity::Error => SeverityNumber::Error as i32,
    }
}

fn severity_text(s: Severity) -> &'static str {
    match s {
        Severity::Info => "INFO",
        Severity::Warn => "WARN",
        Severity::Error => "ERROR",
    }
}

fn logs_json(logs: &[LogData]) -> String {
    let mut out = String::new();
    json_envelope(&mut out, "resourceLogs", "scopeLogs", "logRecords");
    for (i, l) in logs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let t = unix_nanos(l.timestamp);
        let _ = write!(
            out,
            "{{\"timeUnixNano\":\"{t}\",\"observedTimeUnixNano\":\"{t}\",\"severityNumber\":{},\
             \"severityText\":\"{}\",\"flags\":{SAMPLED},\"traceId\":\"{}\",\"spanId\":\"{}\",\
             \"body\":{{\"stringValue\":",
            severity_number(l.severity),
            severity_text(l.severity),
            l.span_context.trace_id(),
            l.span_context.span_id()
        );
        json_str(&mut out, &l.body);
        out.push_str("},\"attributes\":");
        json_attrs(&mut out, &l.attributes);
        out.push('}');
    }
    out.push_str("]}]}]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otel::span::{Context, Sink, Tracer};

    #[test]
    fn spans_json_is_otlp_shaped() {
        let (sink, spans) = Sink::memory();
        let tracer = Tracer::new(sink);
        let mut span = tracer.build_with_context(tracer.span_builder("a \"q\"\n"), &Context::new());
        span.set_attribute(KeyValue::new("n", 7_i64));
        span.set_attribute(KeyValue::new("b", true));
        span.set_status(Status::error("boom"));
        span.end();
        let json = spans_json(&spans.snapshot());
        assert!(json.starts_with(
            "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\""
        ));
        assert!(json.contains("\"name\":\"a \\\"q\\\"\\n\""));
        assert!(json.contains("{\"key\":\"n\",\"value\":{\"intValue\":\"7\"}}"));
        assert!(json.contains("{\"key\":\"b\",\"value\":{\"boolValue\":true}}"));
        assert!(json.contains("\"status\":{\"code\":2,\"message\":\"boom\"}"));
        assert!(!json.contains("parentSpanId"));
        assert!(json.contains("\"flags\":1,"));
        assert!(json.ends_with("]}]}]}"));
    }

    #[test]
    fn receiver_messages_are_logged_escaped() {
        let forged = crate::logging::FORGED;
        let capture = crate::logging::LogCapture::start();
        assert_eq!(
            outcome("log", 1, 2, Ok(Ok(Some((1, forged.into()))))),
            Some(1)
        );
        capture.assert_escaped();

        let capture = crate::logging::LogCapture::start();
        let status = tonic::Status::internal(forged);
        assert_eq!(outcome("log", EXPORT_ATTEMPTS, 2, Ok(Err(status))), Some(0));
        capture.assert_escaped();
    }

    #[tokio::test]
    async fn unreachable_receiver_drops_and_counts() {
        let config = ExportConfig::Otlp {
            endpoint: "http://127.0.0.1:1".into(),
            max_export_batch_size: 10,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let tracer = exporter.tracer();
        tracer
            .build_with_context(tracer.span_builder("s"), &Context::new())
            .end();
        let counts = exporter.shutdown().await;
        assert_eq!((counts.exported_spans, counts.dropped_spans), (0, 1));
    }

    #[tokio::test]
    async fn partial_success_counts_rejected_spans_as_dropped() {
        use otlp::collector::trace::v1::trace_service_server::{TraceService, TraceServiceServer};
        use otlp::collector::trace::v1::{
            ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
        };

        struct RejectBad;
        #[tonic::async_trait]
        impl TraceService for RejectBad {
            async fn export(
                &self,
                request: tonic::Request<ExportTraceServiceRequest>,
            ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
                let rejected = request.into_inner().resource_spans[0].scope_spans[0]
                    .spans
                    .iter()
                    .filter(|s| s.name == "bad" && s.flags == SAMPLED)
                    .count();
                Ok(tonic::Response::new(ExportTraceServiceResponse {
                    partial_success: Some(ExportTracePartialSuccess {
                        rejected_spans: rejected as i64,
                        error_message: "bad span".into(),
                    }),
                }))
            }
        }

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TraceServiceServer::new(RejectBad))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: 10,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let tracer = exporter.tracer();
        for name in ["good", "bad", "good"] {
            tracer
                .build_with_context(tracer.span_builder(name), &Context::new())
                .end();
        }
        let counts = exporter.shutdown().await;
        assert_eq!((counts.exported_spans, counts.dropped_spans), (2, 1));
    }

    /// tonic's default 4 MiB receive limit, as on off-the-shelf receivers.
    #[tokio::test]
    async fn log_batches_fit_the_receiver_message_limit() {
        use otlp::collector::logs::v1::logs_service_server::{LogsService, LogsServiceServer};
        use otlp::collector::logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse};

        struct Accept;
        #[tonic::async_trait]
        impl LogsService for Accept {
            async fn export(
                &self,
                _: tonic::Request<ExportLogsServiceRequest>,
            ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
                Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
            }
        }

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(LogsServiceServer::new(Accept))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let logger = exporter.logger();
        let log = |len: usize| LogData {
            timestamp: SystemTime::now(),
            span_context: Default::default(),
            severity: Severity::Error,
            body: "x".repeat(len),
            attributes: Vec::new(),
        };
        logger.emit(log(5 << 20));
        // Small payload, but each attribute's protobuf framing adds up past 4 MiB.
        logger.emit(LogData {
            attributes: vec![KeyValue::new("k", "v"); 450_000],
            ..log(0)
        });
        for _ in 0..100 {
            logger.emit(log(64 << 10));
        }
        let counts = exporter.shutdown().await;
        assert_eq!((counts.exported_logs, counts.dropped_logs), (100, 2));
    }

    #[test]
    fn stdout_log_batches_have_no_size_limit() {
        let big = LogData {
            timestamp: SystemTime::now(),
            span_context: Default::default(),
            severity: Severity::Info,
            body: "x".repeat(5 << 20),
            attributes: Vec::new(),
        };
        assert_eq!(
            log_batch_len(std::slice::from_ref(&big), 512, MAX_LOG_BATCH_BYTES),
            0
        );
        assert_eq!(log_batch_len(&[big.clone(), big], 512, usize::MAX), 2);
    }

    #[tokio::test]
    async fn hung_receiver_is_abandoned_at_shutdown_timeout() {
        // Accepts TCP but never speaks HTTP/2, so every attempt times out.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            max_export_batch_size: 10,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let tracer = exporter.tracer();
        tracer
            .build_with_context(tracer.span_builder("s"), &Context::new())
            .end();
        let started = std::time::Instant::now();
        let counts = exporter.shutdown().await;
        assert!(started.elapsed() < SHUTDOWN_IDLE_TIMEOUT + Duration::from_secs(1));
        assert_eq!((counts.exported_spans, counts.dropped_spans), (0, 1));
    }

    #[tokio::test]
    async fn span_batches_fit_the_receiver_message_limit() {
        use otlp::collector::trace::v1::trace_service_server::{TraceService, TraceServiceServer};
        use otlp::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};
        use std::sync::atomic::AtomicUsize;

        struct CountRpcs(Arc<AtomicUsize>);
        #[tonic::async_trait]
        impl TraceService for CountRpcs {
            async fn export(
                &self,
                _: tonic::Request<ExportTraceServiceRequest>,
            ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
            }
        }

        let rpcs = Arc::new(AtomicUsize::new(0));
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TraceServiceServer::new(CountRpcs(rpcs.clone())))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let tracer = exporter.tracer();

        // Single oversized span is dropped before hitting the 4 MiB gRPC limit.
        let mut huge = tracer.build_with_context(tracer.span_builder("huge"), &Context::new());
        huge.set_attribute(KeyValue::new("payload", "x".repeat(5 << 20)));
        huge.end();

        // 512 spans * 8 KiB > 4 MiB if sent in one RPC; must split under MAX_SPAN_BATCH_BYTES.
        let payload = "y".repeat(8 << 10);
        for _ in 0..DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE {
            let mut s = tracer.build_with_context(tracer.span_builder("s"), &Context::new());
            s.set_attribute(KeyValue::new("cmd", payload.clone()));
            s.end();
        }

        let counts = exporter.shutdown().await;
        assert_eq!(
            (counts.exported_spans, counts.dropped_spans),
            (DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE as u64, 1)
        );
        assert!(
            rpcs.load(Ordering::Relaxed) >= 2,
            "expected multiple span RPCs"
        );
    }

    #[test]
    fn stdout_span_batches_have_no_size_limit() {
        let (sink, spans) = Sink::memory();
        let tracer = Tracer::new(sink);
        let mut big = tracer.build_with_context(tracer.span_builder("big"), &Context::new());
        big.set_attribute(KeyValue::new("payload", "x".repeat(5 << 20)));
        big.end();
        let one = spans.snapshot();
        assert_eq!(span_batch_len(&one, 512, MAX_SPAN_BATCH_BYTES), 0);
        let two = vec![one[0].clone(), one[0].clone()];
        assert_eq!(span_batch_len(&two, 512, usize::MAX), 2);
    }

    #[test]
    fn queue_overflow_counts_drops_and_warns_once_per_burst() {
        let (tx, mut rx) = mpsc::channel(2);
        let (overflow_tx, _overflow_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(Stats::default());
        let queue = Queue {
            tx,
            overflow_tx,
            overflow_cap: MAX_OVERFLOW_ITEMS,
            stats: stats.clone(),
        };
        let tracer = Tracer::new(Sink::export(queue));

        let capture = crate::logging::LogCapture::start();
        for _ in 0..5 {
            tracer
                .build_with_context(tracer.span_builder("s"), &Context::new())
                .end();
        }
        assert_eq!(stats.submitted_spans.load(Ordering::Relaxed), 5);
        assert_eq!(stats.queue_full_drops.load(Ordering::Relaxed), 3);
        let first_warnings = capture.output().matches("Exporter queue full").count();
        assert_eq!(first_warnings, 1);

        // Drain one item, enqueue one success (clears burst flag), then overflow again.
        let _ = rx.try_recv().unwrap();
        tracer
            .build_with_context(tracer.span_builder("ok"), &Context::new())
            .end();
        tracer
            .build_with_context(tracer.span_builder("drop2"), &Context::new())
            .end();
        assert_eq!(stats.queue_full_drops.load(Ordering::Relaxed), 4);
        assert_eq!(capture.output().matches("Exporter queue full").count(), 2);
    }

    #[tokio::test]
    async fn shutdown_drains_multi_batch_backlog_while_making_progress() {
        use otlp::collector::trace::v1::trace_service_server::{TraceService, TraceServiceServer};
        use otlp::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};

        struct SlowAccept;
        #[tonic::async_trait]
        impl TraceService for SlowAccept {
            async fn export(
                &self,
                _: tonic::Request<ExportTraceServiceRequest>,
            ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
            }
        }

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TraceServiceServer::new(SlowAccept))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: 2,
        };
        let exporter = Exporter::start(&config).unwrap().unwrap();
        let tracer = exporter.tracer();
        // 10 spans / batch_size 2 = 5 batches * 60ms = ~300ms > 150ms idle timeout.
        for _ in 0..10 {
            tracer
                .build_with_context(tracer.span_builder("s"), &Context::new())
                .end();
        }
        let counts = exporter
            .shutdown_with_timeouts(Duration::from_millis(150), None)
            .await;
        assert_eq!((counts.exported_spans, counts.dropped_spans), (10, 0));
    }

    #[tokio::test]
    async fn shutdown_honors_overall_deadline_against_trickle_receiver() {
        use otlp::collector::trace::v1::trace_service_server::{TraceService, TraceServiceServer};
        use otlp::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};

        struct SlowAccept;
        #[tonic::async_trait]
        impl TraceService for SlowAccept {
            async fn export(
                &self,
                _: tonic::Request<ExportTraceServiceRequest>,
            ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
            }
        }

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TraceServiceServer::new(SlowAccept))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: 2,
        };
        let exporter = Exporter::start_with_capacity(&config, 4).unwrap().unwrap();
        let stats = exporter.queue.stats.clone();
        let tracer = exporter.tracer();
        let total: u64 = 40;
        // Fill the primary queue, then spill the rest into the finalization overflow queue.
        for _ in 0..4 {
            tracer
                .build_with_context(tracer.span_builder("s"), &Context::new())
                .end();
        }
        {
            let _guard = tracer.enter_finalization();
            for _ in 4..total {
                tracer
                    .build_with_context(tracer.span_builder("s"), &Context::new())
                    .end();
            }
        }
        // 40 spans / batch_size 2 = 20 batches * 100 ms = ~2 s if unbounded.
        let started = std::time::Instant::now();
        let counts = exporter
            .shutdown_with_timeouts(Duration::from_millis(500), Some(Duration::from_millis(600)))
            .await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(850),
            "shutdown exceeded overall deadline: {elapsed:?}"
        );
        assert!(
            counts.exported_spans > 0,
            "expected partial progress before deadline"
        );
        assert!(
            counts.dropped_spans > 0,
            "expected remaining backlog to be dropped"
        );
        assert_eq!(counts.exported_spans + counts.dropped_spans, total);
        assert_eq!(stats.queue_full_drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn finalization_burst_overflows_without_dropping_spans() {
        use otlp::collector::trace::v1::trace_service_server::{TraceService, TraceServiceServer};
        use otlp::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};

        struct Accept;
        #[tonic::async_trait]
        impl TraceService for Accept {
            async fn export(
                &self,
                _: tonic::Request<ExportTraceServiceRequest>,
            ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
                Ok(tonic::Response::new(ExportTraceServiceResponse::default()))
            }
        }

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TraceServiceServer::new(Accept))
                .serve(addr),
        );
        let config = ExportConfig::Otlp {
            endpoint: format!("http://{addr}"),
            max_export_batch_size: 8,
        };
        let exporter = Exporter::start_with_capacity(&config, 4).unwrap().unwrap();
        let stats = exporter.queue.stats.clone();
        let mut mapper = crate::otel::mapper::OtelMapper::new(exporter.tracer(), None);
        mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);
        mapper.compact_streaming_active = true;
        for i in 0..48 {
            mapper.on_action_completed(crate::otel::mapper::ActionCompletedEvent {
                label: Some("//pkg:t".into()),
                mnemonic: Some("CppCompile".into()),
                success: true,
                primary_output: Some(format!("bazel-out/a{i}.o")),
                start_time_nanos: Some(1_100_000_000),
                end_time_nanos: Some(1_200_000_000),
                ..Default::default()
            });
        }
        mapper.finish();
        let counts = exporter.shutdown().await;
        // 48 deferred actions + 1 synthetic target + 1 root span, all ended synchronously in finish().
        assert_eq!((counts.exported_spans, counts.dropped_spans), (50, 0));
        assert_eq!(stats.queue_full_drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stdout_exporter_flushes_spans_and_logs_on_dedicated_thread() {
        use std::sync::Mutex;

        struct RecordingWriter {
            buf: Arc<Mutex<Vec<u8>>>,
            thread_id: Arc<Mutex<Option<std::thread::ThreadId>>>,
        }

        impl std::io::Write for RecordingWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                *self.thread_id.lock().unwrap() = Some(std::thread::current().id());
                self.buf.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let worker_thread = std::thread::current().id();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer_thread = Arc::new(Mutex::new(None));
        let exporter = Exporter::start_stdout_with_writer(
            RecordingWriter {
                buf: buf.clone(),
                thread_id: writer_thread.clone(),
            },
            16,
        )
        .unwrap();

        let tracer = exporter.tracer();
        tracer
            .build_with_context(tracer.span_builder("stdout-span"), &Context::new())
            .end();
        exporter.logger().emit(LogData {
            timestamp: SystemTime::now(),
            span_context: Default::default(),
            severity: Severity::Info,
            body: "stdout-log".into(),
            attributes: Vec::new(),
        });

        let counts = exporter.shutdown().await;
        assert_eq!(
            counts,
            ExportCounts {
                exported_spans: 1,
                dropped_spans: 0,
                exported_logs: 1,
                dropped_logs: 0,
            }
        );
        assert_ne!(
            writer_thread.lock().unwrap().expect("writer ran"),
            worker_thread,
            "stdout write must run off the Tokio worker thread"
        );
        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected one span line and one log line: {output}"
        );
        assert!(lines[0].contains("\"stdout-span\""));
        assert!(lines[1].contains("\"stdout-log\""));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stdout_exporter_counts_broken_pipe_writes_as_dropped() {
        struct BrokenPipeWriter;

        impl std::io::Write for BrokenPipeWriter {
            fn write(&mut self, _data: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let exporter = Exporter::start_stdout_with_writer(BrokenPipeWriter, 16).unwrap();
        let tracer = exporter.tracer();
        for _ in 0..2 {
            tracer
                .build_with_context(tracer.span_builder("s"), &Context::new())
                .end();
        }
        exporter.logger().emit(LogData {
            timestamp: SystemTime::now(),
            span_context: Default::default(),
            severity: Severity::Error,
            body: "err".into(),
            attributes: Vec::new(),
        });

        let counts = exporter.shutdown().await;
        assert_eq!(
            counts,
            ExportCounts {
                exported_spans: 0,
                dropped_spans: 2,
                exported_logs: 0,
                dropped_logs: 1,
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stdout_exporter_shutdown_does_not_hang_when_backpressured() {
        use std::sync::{Condvar, Mutex};

        struct BlockingWriter {
            entered: Option<oneshot::Sender<()>>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl std::io::Write for BlockingWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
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

        let (entered_tx, entered_rx) = oneshot::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let exporter = Exporter::start_stdout_with_writer(
            BlockingWriter {
                entered: Some(entered_tx),
                release: release.clone(),
            },
            16,
        )
        .unwrap();

        let tracer = exporter.tracer();
        tracer
            .build_with_context(tracer.span_builder("blocked"), &Context::new())
            .end();

        entered_rx.await.expect("writer entered write()");
        // Prove the single Tokio worker remains responsive while stdout is blocked.
        tokio::time::sleep(Duration::from_millis(10)).await;

        let started = std::time::Instant::now();
        let counts = exporter
            .shutdown_with_timeouts(Duration::from_millis(100), Some(Duration::from_millis(200)))
            .await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "shutdown hung on backpressured stdout: {:?}",
            started.elapsed()
        );
        assert_eq!((counts.exported_spans, counts.dropped_spans), (0, 1));

        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn release_held_telemetry_does_not_drop_into_tight_queue() {
        let exporter =
            Exporter::start_stdout_with_writer_and_batch_size(std::io::sink(), 4, 2).unwrap();

        let tracer = exporter.tracer();
        tracer.hold_telemetry(64);
        for i in 0..32 {
            tracer
                .build_with_context(tracer.span_builder(format!("held-{i}")), &Context::new())
                .end();
        }
        // Release all 32 buffered spans at once into a 2-slot primary queue.
        tracer.release_held_telemetry();

        let counts = exporter.shutdown().await;
        assert_eq!(counts.exported_spans, 32);
        assert_eq!(counts.dropped_spans, 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn overflow_queue_cap_bounds_memory_and_accounts_drops_when_stalled() {
        use std::sync::{Condvar, Mutex};

        struct BlockingWriter {
            entered: Option<oneshot::Sender<()>>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl std::io::Write for BlockingWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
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

        let (entered_tx, entered_rx) = oneshot::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let exporter = Exporter::start_with_backend_and_overflow_cap(
            Backend::Stdout(
                StdoutWriter::spawn(BlockingWriter {
                    entered: Some(entered_tx),
                    release: release.clone(),
                })
                .unwrap(),
            ),
            1,
            2,
            4,
        );

        let tracer = exporter.tracer();
        tracer
            .build_with_context(tracer.span_builder("blocker"), &Context::new())
            .end();
        entered_rx.await.expect("writer entered write()");

        // Release 20 held spans while the exporter task is stalled on the writer:
        // 2 fit in primary queue, 4 fit in overflow queue, 14 must be dropped.
        tracer.hold_telemetry(64);
        for i in 0..20 {
            tracer
                .build_with_context(tracer.span_builder(format!("held-{i}")), &Context::new())
                .end();
        }
        tracer.release_held_telemetry();

        assert_eq!(exporter.queue.stats.overflow_len.load(Ordering::Acquire), 4);
        assert_eq!(
            exporter
                .queue
                .stats
                .queue_full_drops
                .load(Ordering::Relaxed),
            14
        );

        let counts = exporter
            .shutdown_with_timeouts(Duration::from_millis(50), Some(Duration::from_millis(100)))
            .await;
        assert_eq!((counts.exported_spans, counts.dropped_spans), (0, 21));

        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
}
