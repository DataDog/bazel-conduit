// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! BES gRPC server implementation
//!
//! Implements the Google Build Event Service (BES) gRPC API.
//! Bazel connects to this server via --bes_backend=grpc://127.0.0.1:<port>

use crate::bep::EventRouter;
use crate::bes_events::build_event::Event as BesEvent;
use crate::bes_proto::publish_build_event_server::{PublishBuildEvent, PublishBuildEventServer};
use crate::bes_proto::{
    PublishBuildToolEventStreamRequest, PublishBuildToolEventStreamResponse,
    PublishLifecycleEventRequest,
};
use crate::logging::safe;
use crate::proto_types::Empty;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, error, info, trace, warn};

/// (BES sequence number, optional BEP event, BES event time in nanos).
/// `None` advances sequence tracking for acknowledged non-BEP/malformed BES envelopes.
type RoutedEvent = (
    i64,
    Option<crate::build_event_stream::BuildEvent>,
    Option<i64>,
);

/// BES `StreamId` as (build_id, invocation_id, component).
type SessionKey = (String, String, i32);

/// Default cap on concurrent BES invocations per server process.
pub const DEFAULT_MAX_SESSIONS: usize = 256;

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Session {
    tx: mpsc::WeakSender<RoutedEvent>,
    resumed: watch::Sender<u64>,
    malformed: Arc<AtomicU64>,
    finished: watch::Sender<bool>,
}

#[derive(Debug)]
struct AttachedSession {
    tx: mpsc::Sender<RoutedEvent>,
    resumed: watch::Receiver<u64>,
    malformed: Arc<AtomicU64>,
    finished: watch::Sender<bool>,
}

/// One routing worker (and [`EventRouter`]) per Bazel invocation, keyed by
/// the full BES `StreamId`. The map holds weak senders:
/// a worker finalizes once every stream feeding it is gone, so no separate
/// reaper.
struct Sessions {
    make_router: Box<dyn Fn() -> EventRouter + Send + Sync>,
    live: Mutex<HashMap<SessionKey, Session>>,
    workers: Mutex<JoinSet<()>>,
    stop: watch::Receiver<bool>,
    max_sessions: usize,
}

impl Sessions {
    fn new(
        make_router: impl Fn() -> EventRouter + Send + Sync + 'static,
        stop: watch::Receiver<bool>,
        max_sessions: usize,
    ) -> Self {
        Self {
            make_router: Box::new(make_router),
            live: Mutex::new(HashMap::new()),
            workers: Mutex::new(JoinSet::new()),
            stop,
            max_sessions,
        }
    }

    /// Wait (up to `timeout`) for every routing worker to finalize its trace.
    async fn drain(&self, timeout: Duration) -> Result<usize, tokio::time::error::Elapsed> {
        let mut workers = std::mem::take(&mut *lock_or_recover(&self.workers));
        while workers.try_join_next().is_some() {}
        let count = workers.len();
        tokio::time::timeout(timeout, async {
            while workers.join_next().await.is_some() {}
        })
        .await
        .map(|()| count)
    }

    /// Sender into the invocation's worker; a retried stream for a live
    /// invocation resumes it instead of starting a partial trace. The watch
    /// receiver fires when a later stream resumes the same invocation. No
    /// key gets a private worker that nothing can resume.
    fn attach(&self, key: Option<SessionKey>) -> Result<AttachedSession, Status> {
        let mut live = lock_or_recover(&self.live);
        let stopped = self.stop.borrow();
        // Hold `stop`'s read guard across live resume so shutdown cannot race with upgrade.
        if *stopped {
            return Err(Status::unavailable("conduit is shutting down"));
        }
        live.retain(|_, s| s.tx.strong_count() > 0);
        if let Some(s) = key.as_ref().and_then(|k| live.get(k))
            && let Some(tx) = s.tx.upgrade()
        {
            info!(?key, "Resuming BES stream for live invocation");
            s.resumed.send_modify(|n| *n += 1);
            return Ok(AttachedSession {
                tx,
                resumed: s.resumed.subscribe(),
                malformed: Arc::clone(&s.malformed),
                finished: s.finished.clone(),
            });
        }
        drop(stopped);
        let mut workers = lock_or_recover(&self.workers);
        // Checked under the workers lock so `drain` never misses a worker.
        if *self.stop.borrow() {
            return Err(Status::unavailable("conduit is shutting down"));
        }
        while workers.try_join_next().is_some() {}
        if workers.len() >= self.max_sessions {
            warn!(
                active = workers.len(),
                max_sessions = self.max_sessions,
                "Rejecting new BES session: concurrent session limit reached"
            );
            return Err(Status::resource_exhausted(format!(
                "maximum concurrent BES sessions ({}) reached",
                self.max_sessions
            )));
        }
        let (tx, rx) = mpsc::channel(ROUTE_CHANNEL_CAPACITY);
        let malformed = Arc::new(AtomicU64::new(0));
        let (finished, _) = watch::channel(false);
        let worker = route_stream(
            (self.make_router)(),
            rx,
            self.stop.clone(),
            Arc::clone(&malformed),
        );
        workers.spawn(async move {
            worker.await;
        });
        let (resumed, resumed_rx) = watch::channel(0);
        if let Some(key) = key {
            live.insert(
                key,
                Session {
                    tx: tx.downgrade(),
                    resumed,
                    malformed: Arc::clone(&malformed),
                    finished: finished.clone(),
                },
            );
        }
        Ok(AttachedSession {
            tx,
            resumed: resumed_rx,
            malformed,
            finished,
        })
    }
}

/// Session key: the full BES `StreamId`, or `None` (unresumable) without one.
fn stream_key(ordered: &crate::bes_proto::OrderedBuildEvent) -> Option<SessionKey> {
    ordered
        .stream_id
        .as_ref()
        .filter(|s| !s.invocation_id.is_empty())
        .map(|s| (s.build_id.clone(), s.invocation_id.clone(), s.component))
}

fn format_stream_id(id: Option<&crate::bes_events::StreamId>) -> String {
    match id {
        Some(s) => format!(
            "({}, {}, {})",
            safe(&s.build_id),
            safe(&s.invocation_id),
            s.component
        ),
        None => "none".to_string(),
    }
}

fn is_bes_stream_finished(ordered: &crate::bes_proto::OrderedBuildEvent) -> bool {
    matches!(
        ordered.event.as_ref().and_then(|e| e.event.as_ref()),
        Some(BesEvent::ComponentStreamFinished(_))
    )
}

/// BES gRPC server.
pub struct BesServer {
    sessions: Arc<Sessions>,
}

/// Route one invocation's events in order, then finalize. `stop` ends the
/// invocation early (conduit shutdown). Returns the router so callers
/// (tests) can inspect the per-invocation state.
pub(crate) async fn route_stream(
    mut router: EventRouter,
    mut route_rx: mpsc::Receiver<RoutedEvent>,
    mut stop: watch::Receiver<bool>,
    malformed: Arc<AtomicU64>,
) -> EventRouter {
    let mut routed: u64 = 0;
    let mut sequences = SequenceTracker::default();
    let first_pump = tokio::time::Instant::now() + EXEC_LOG_PUMP_INTERVAL;
    let mut exec_log_tick = tokio::time::interval_at(first_pump, EXEC_LOG_PUMP_INTERVAL);
    exec_log_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = route_rx.recv() => {
                let Some(event) = event else { break };
                routed += u64::from(route_event(&mut router, &mut sequences, event));
            }
            _ = exec_log_tick.tick() => router.pump_exec_log(),
            Ok(_) = stop.wait_for(|stopped| *stopped) => break,
        }
    }
    // Events already ACKed to Bazel must still reach the trace.
    route_rx.close();
    while let Ok(event) = route_rx.try_recv() {
        routed += u64::from(route_event(&mut router, &mut sequences, event));
    }
    // Outside the select: the stream may close in the same instant as stop.
    if *stop.borrow() {
        router.shutdown();
    }
    router.drain_exec_log_until(&mut stop).await;
    if *stop.borrow() {
        router.shutdown();
    }
    router.finish();
    info!(
        routed,
        malformed = malformed.load(Ordering::Relaxed),
        summary = %safe(&router.summary().to_string()),
        "Routing worker drained"
    );
    router
}

#[derive(Default)]
struct SequenceTracker {
    contiguous: i64,
    highest: i64,
    // Disjoint, non-adjacent inclusive [start, end] intervals above contiguous + 1.
    ahead: BTreeMap<i64, i64>,
    gaps: u64,
    regressions: u64,
    evictions: u64,
}

impl SequenceTracker {
    fn accept(&mut self, sequence: i64) -> bool {
        // Non-positive sequences (e.g. proto3 default 0) are not deduplicated.
        if sequence <= 0 {
            return true;
        }
        if sequence <= self.contiguous || self.contains_ahead(sequence) {
            debug!(sequence, "Skipping retransmitted BES event");
            return false;
        }
        if let Some(expected) = self.highest.checked_add(1)
            && sequence > expected
        {
            self.gaps += 1;
            if self.gaps.is_power_of_two() {
                warn!(
                    sequence,
                    expected,
                    gaps = self.gaps,
                    "BES sequence gap detected"
                );
            }
        } else if sequence < self.highest {
            self.regressions += 1;
            if self.regressions.is_power_of_two() {
                warn!(
                    sequence,
                    highest = self.highest,
                    regressions = self.regressions,
                    "Out-of-order BES sequence regression"
                );
            }
        }
        self.highest = self.highest.max(sequence);
        if self.contiguous.checked_add(1) == Some(sequence) {
            self.contiguous = sequence;
            self.drain_ahead();
        } else {
            self.insert_ahead(sequence);
            // Evict the furthest interval without advancing contiguous so unseen gaps are never dropped.
            if self.ahead.len() > MAX_OUT_OF_ORDER_INTERVALS
                && let Some((evicted_start, evicted_end)) = self.ahead.pop_last()
            {
                self.evictions += 1;
                if self.evictions.is_power_of_two() {
                    warn!(
                        evicted_start,
                        evicted_end,
                        evictions = self.evictions,
                        "Out-of-order BES sequence window full; evicting furthest interval"
                    );
                }
            }
        }
        true
    }

    fn contains_ahead(&self, sequence: i64) -> bool {
        self.ahead
            .range(..=sequence)
            .next_back()
            .is_some_and(|(_, &end)| sequence <= end)
    }

    fn insert_ahead(&mut self, sequence: i64) {
        let right_end = sequence
            .checked_add(1)
            .and_then(|next| self.ahead.remove(&next))
            .unwrap_or(sequence);
        if let Some((&left_start, &left_end)) = self.ahead.range(..sequence).next_back()
            && left_end.checked_add(1) == Some(sequence)
        {
            self.ahead.insert(left_start, right_end);
        } else {
            self.ahead.insert(sequence, right_end);
        }
    }

    fn drain_ahead(&mut self) {
        while let Some(next) = self.contiguous.checked_add(1)
            && let Some(end) = self.ahead.remove(&next)
        {
            self.contiguous = end;
        }
    }
}

/// Route one event unless it is a retransmission; returns whether a BEP event was routed.
fn route_event(
    router: &mut EventRouter,
    sequences: &mut SequenceTracker,
    (sequence, build_event, event_time_nanos): RoutedEvent,
) -> bool {
    if !sequences.accept(sequence) {
        return false;
    }
    let Some(build_event) = build_event else {
        return false;
    };
    if let Err(e) = router.route_build_event(&build_event, event_time_nanos) {
        warn!(error = %safe(&e.to_string()), "Failed to route BEP event");
    }
    true
}

#[tonic::async_trait]
impl PublishBuildEvent for BesServer {
    /// Handle lifecycle events (BuildEnqueued, InvocationAttemptStarted, etc.)
    async fn publish_lifecycle_event(
        &self,
        request: Request<PublishLifecycleEventRequest>,
    ) -> Result<Response<Empty>, Status> {
        let req = request.into_inner();
        info!(
            project_id = %safe(&req.project_id),
            "Received lifecycle event"
        );

        if let Some(ordered) = &req.build_event
            && let Some(bes_event) = &ordered.event
            && let Some(event) = &bes_event.event
        {
            match event {
                BesEvent::InvocationAttemptStarted(s) => {
                    info!(attempt = s.attempt_number, "Invocation attempt started");
                }
                BesEvent::InvocationAttemptFinished(_) => {
                    info!("Invocation attempt finished");
                }
                BesEvent::BuildEnqueued(_) => {
                    info!("Build enqueued");
                }
                BesEvent::BuildFinished(_) => {
                    info!("Build finished (lifecycle)");
                }
                _ => {
                    debug!("Other lifecycle event");
                }
            }
        }

        Ok(Response::new(Empty {}))
    }

    /// Server streaming response type for PublishBuildToolEventStream
    type PublishBuildToolEventStreamStream =
        ReceiverStream<Result<PublishBuildToolEventStreamResponse, Status>>;

    /// Handle the bidirectional stream of build tool events
    ///
    /// Receive loop is decoupled from routing: incoming events are decoded,
    /// queued to the invocation's worker task (which calls into the OTel
    /// mapper serially, preserving order), then ACKed. This keeps Bazel's BES
    /// upload timer bounded by network + decode latency rather than span
    /// emission cost.
    async fn publish_build_tool_event_stream(
        &self,
        request: Request<Streaming<PublishBuildToolEventStreamRequest>>,
    ) -> Result<Response<Self::PublishBuildToolEventStreamStream>, Status> {
        let stream = request.into_inner();
        let (ack_tx, ack_rx) = mpsc::channel(128);
        let sessions = self.sessions.clone();

        info!("Build tool event stream started");

        tokio::spawn(handle_event_stream(stream, ack_tx, sessions));

        Ok(Response::new(ReceiverStream::new(ack_rx)))
    }
}

async fn handle_event_stream<S>(
    mut stream: S,
    ack_tx: mpsc::Sender<Result<PublishBuildToolEventStreamResponse, Status>>,
    sessions: Arc<Sessions>,
) where
    S: Stream<Item = Result<PublishBuildToolEventStreamRequest, Status>> + Unpin,
{
    let mut event_count: u64 = 0;
    let mut saw_terminal_ack = false;
    let mut session: Option<(Option<crate::bes_events::StreamId>, bool, AttachedSession)> = None;
    let completed = loop {
        match stream.next().await {
            Some(Ok(req)) => {
                event_count += 1;
                let Some(ordered) = req.ordered_build_event.as_ref() else {
                    let status = Status::invalid_argument("missing ordered_build_event");
                    let _ = ack_tx.send(Err(status)).await;
                    break true;
                };
                trace!(
                    sequence = ordered.sequence_number,
                    event_count, "Received build tool event"
                );

                let attached = match session.as_ref() {
                    Some((expected_stream_id, _, attached)) => {
                        if *expected_stream_id != ordered.stream_id {
                            warn!(
                                expected = %format_stream_id(expected_stream_id.as_ref()),
                                actual = %format_stream_id(ordered.stream_id.as_ref()),
                                sequence = ordered.sequence_number,
                                "Mismatched stream_id on BES stream"
                            );
                            let status = Status::invalid_argument(
                                "stream_id does not match attached session",
                            );
                            let _ = ack_tx.send(Err(status)).await;
                            break true;
                        }
                        attached
                    }
                    None => {
                        let key = stream_key(ordered);
                        let resumable = key.is_some();
                        match sessions.attach(key) {
                            Ok(attached) => {
                                &session
                                    .insert((ordered.stream_id.clone(), resumable, attached))
                                    .2
                            }
                            Err(status) => {
                                let _ = ack_tx.send(Err(status)).await;
                                break true;
                            }
                        }
                    }
                };

                let mut is_terminal = is_bes_stream_finished(ordered);
                let routed_event = match decode_bep_event_from_request(&req) {
                    DecodedEvent::Event(event, time) => {
                        // BuildFinished is followed by BuildMetrics/BuildToolLogs; only last_message ends BEP.
                        is_terminal |= event.last_message;
                        (ordered.sequence_number, Some(event), time)
                    }
                    DecodedEvent::Ignored => (ordered.sequence_number, None, None),
                    DecodedEvent::Malformed { type_url, error } => {
                        let count = attached.malformed.fetch_add(1, Ordering::Relaxed) + 1;
                        if count.is_power_of_two() {
                            warn!(
                                sequence = ordered.sequence_number,
                                malformed = count,
                                type_url = %safe(type_url),
                                error = %safe(&error.to_string()),
                                "Malformed BazelEvent payload; dropping event while preserving ACK"
                            );
                        }
                        (ordered.sequence_number, None, None)
                    }
                };
                // Enqueue before ACK so every ACKed sequence reaches the worker and trace.
                if attached.tx.send(routed_event).await.is_err() {
                    warn!("Routing worker channel closed");
                    let status = Status::unavailable("conduit is shutting down");
                    let _ = ack_tx.send(Err(status)).await;
                    break true;
                }

                let response = PublishBuildToolEventStreamResponse {
                    stream_id: ordered.stream_id.clone(),
                    sequence_number: ordered.sequence_number,
                };
                if ack_tx.send(Ok(response)).await.is_err() {
                    debug!("ACK channel closed");
                    break false;
                }
                if is_terminal {
                    saw_terminal_ack = true;
                }
            }
            None => {
                info!("gRPC stream completed ({event_count} events received)");
                break match session.as_ref() {
                    // Publish completion only on clean EOF so broken streams cannot poison retries.
                    Some((_, _, attached)) if saw_terminal_ack => {
                        attached.finished.send_replace(true);
                        true
                    }
                    Some((_, _, attached)) => *attached.finished.borrow(),
                    None => false,
                };
            }
            Some(Err(e)) => {
                error!(error = %safe(&e.to_string()), "Stream error");
                let _ = ack_tx
                    .send(Err(Status::internal(format!("Stream error: {e}"))))
                    .await;
                break false;
            }
        }
    };
    // Mark resume notifications from while this stream was active as seen before closing
    // ack_tx so a retry triggered by ACK EOF still wakes the grace wait.
    if let Some((_, true, attached)) = session.as_mut() {
        attached.resumed.borrow_and_update();
    }
    // Close the response stream before waiting so clients do not block on grace.
    drop(ack_tx);
    // Hold resumable sessions open until a retry attaches, a peer completes cleanly,
    // shutdown starts, or grace expires.
    if let (false, Some((_, true, mut attached))) = (completed, session) {
        let mut stop = sessions.stop.clone();
        let mut finished = attached.finished.subscribe();
        tokio::select! {
            _ = tokio::time::sleep(STREAM_RESUME_GRACE) => {}
            _ = attached.resumed.changed() => {}
            Ok(_) = finished.wait_for(|done| *done) => {}
            Ok(_) = stop.wait_for(|stopped| *stopped) => {}
        }
        drop(attached.tx);
    }
}

/// Bound on the receive→worker hand-off; sized to match the OTel batch queue
/// so even a fully-cached giant build never backpressures the BES ACK path.
const ROUTE_CHANNEL_CAPACITY: usize = 65536;

/// Compact-log decode runs off-thread; pump completed chunks into spans
/// independently of the BEP event cadence.
const EXEC_LOG_PUMP_INTERVAL: Duration = Duration::from_millis(100);

/// Cap on disjoint out-of-order positive sequence intervals per invocation.
const MAX_OUT_OF_ORDER_INTERVALS: usize = 1024;

/// How long an invocation outlives a broken stream. Bazel retransmits only
/// un-ACKed events on retry, backing off 1s * 1.6^n over 4 attempts (~10s).
const STREAM_RESUME_GRACE: Duration = Duration::from_secs(60);

/// Budget for finalizing live invocations on SIGTERM. Leaves room inside a
/// typical 5s+ termination grace for the exporter flush that follows.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Per-message cap for inbound BES events. BEP `BuildMetrics`, action stderr,
/// or fat `OptionsParsed` blobs occasionally reach hundreds of KiB; 8 MiB
/// leaves an order of magnitude of headroom while preventing a single
/// hostile / malformed event from OOM'ing the process via tonic's decode path.
const MAX_INCOMING_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// HTTP/2 hard cap on concurrent streams per TCP connection. Bazel uses a
/// single streaming RPC for the whole build plus the occasional lifecycle
/// unary RPC, so 64 covers any realistic workload while bounding fanout
/// from a misbehaving / malicious peer.
const MAX_CONCURRENT_STREAMS: u32 = 64;

/// Tower-level cap on concurrently executing RPCs per connection. Pairs
/// with [`MAX_CONCURRENT_STREAMS`] to also bound work performed by
/// long-running handlers.
const CONCURRENCY_LIMIT_PER_CONNECTION: usize = 32;

/// HTTP/2 keepalive interval. Combined with [`KEEPALIVE_TIMEOUT`], this
/// detects half-open / slow-loris clients without forcing a request-level
/// deadline on the long-lived BES stream (which can legitimately run for
/// hours on big builds).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

// Hot path: boxing Event would heap-allocate on every live BEP event only to immediately unbox on channel send.
#[allow(clippy::large_enum_variant)]
pub(crate) enum DecodedEvent<'a> {
    Event(crate::build_event_stream::BuildEvent, Option<i64>),
    Ignored,
    Malformed {
        type_url: &'a str,
        error: prost::DecodeError,
    },
}

/// Extract a BEP event from a PublishBuildToolEventStreamRequest.
///
/// The BES protocol wraps events as:
///   PublishBuildToolEventStreamRequest
///     -> ordered_build_event: OrderedBuildEvent
///       -> event: build_events.BuildEvent (BES-level)
///         -> event: BazelEvent(google.protobuf.Any)
///           -> value: serialized build_event_stream.BuildEvent (BEP)
/// Decode a BEP BuildEvent from the request (gRPC path). Returns the proto
/// and BES-level event time for direct routing without JSON round-trip.
pub(crate) fn decode_bep_event_from_request(
    req: &PublishBuildToolEventStreamRequest,
) -> DecodedEvent<'_> {
    let Some(ordered) = req.ordered_build_event.as_ref() else {
        return DecodedEvent::Ignored;
    };
    let Some(bes_event) = ordered.event.as_ref() else {
        return DecodedEvent::Ignored;
    };

    let event_time_nanos = bes_event
        .event_time
        .as_ref()
        .map(|ts| ts.seconds * 1_000_000_000 + ts.nanos as i64);

    let Some(event) = bes_event.event.as_ref() else {
        return DecodedEvent::Ignored;
    };

    match event {
        BesEvent::BazelEvent(any) => {
            if !any.type_url.contains("BuildEvent") && !any.type_url.contains("build_event_stream")
            {
                debug!(type_url = %safe(&any.type_url), "Unexpected type_url");
                return DecodedEvent::Ignored;
            }
            use prost::Message;
            match crate::build_event_stream::BuildEvent::decode(any.value.as_ref()) {
                Ok(build_event) => DecodedEvent::Event(build_event, event_time_nanos),
                Err(error) => {
                    debug!(
                        type_url = %safe(&any.type_url),
                        error = %safe(&error.to_string()),
                        "Could not decode BuildEvent"
                    );
                    DecodedEvent::Malformed {
                        type_url: &any.type_url,
                        error,
                    }
                }
            }
        }
        BesEvent::ConsoleOutput(co) => {
            trace!("Console output event (ignored)");
            let _ = co;
            DecodedEvent::Ignored
        }
        BesEvent::ComponentStreamFinished(_) => {
            debug!("Component stream finished");
            DecodedEvent::Ignored
        }
        BesEvent::BuildToolLogs(_) => {
            debug!("Build tool logs event");
            DecodedEvent::Ignored
        }
        _ => {
            debug!("Non-BazelEvent BES event type");
            DecodedEvent::Ignored
        }
    }
}

/// Extract URI from a BEP File oneof, if present.
pub(crate) fn bep_file_uri(f: &crate::build_event_stream::File) -> Option<String> {
    use crate::build_event_stream::file::File as FileContent;
    f.file.as_ref().and_then(|c| match c {
        FileContent::Uri(u) => Some(u.clone()),
        _ => None,
    })
}

/// Run the BES gRPC server until `shutdown` resolves, then finalize every
/// live invocation (root span marked as cut short) before returning.
pub async fn run_server(
    addr: SocketAddr,
    max_sessions: usize,
    make_router: impl Fn() -> EventRouter + Send + Sync + 'static,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let sessions = Arc::new(Sessions::new(make_router, stop_rx, max_sessions));
    let server = BesServer {
        sessions: sessions.clone(),
    };

    info!(max_sessions, "Starting BES gRPC server on {}", addr);
    if !addr.ip().is_unspecified() {
        info!("Connect Bazel with: --bes_backend=grpc://{}", addr);
    }

    let service =
        PublishBuildEventServer::new(server).max_decoding_message_size(MAX_INCOMING_MESSAGE_BYTES);

    let serve = tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .max_concurrent_streams(Some(MAX_CONCURRENT_STREAMS))
        .concurrency_limit_per_connection(CONCURRENCY_LIMIT_PER_CONNECTION)
        .add_service(service)
        .serve(addr);

    // Not serve_with_shutdown: that waits for open BES streams, which last as
    // long as the build.
    tokio::select! {
        result = serve => return result.map_err(Into::into),
        () = shutdown => {}
    }

    stop_tx.send_replace(true);
    match sessions.drain(SHUTDOWN_DRAIN_TIMEOUT).await {
        Ok(count) => info!("Shutdown: finalized {count} invocation(s)"),
        Err(_) => warn!(
            "Shutdown: invocations still finalizing after {SHUTDOWN_DRAIN_TIMEOUT:?}; their traces may be incomplete"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_event_stream::build_event::Payload;
    use crate::build_event_stream::build_event_id::{BuildStartedId, Id};
    use crate::build_event_stream::{BuildEvent, BuildEventId, BuildStarted};

    fn started(sequence: i64, uuid: &str, command: &str) -> RoutedEvent {
        let event = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(BuildStartedId {})),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: uuid.to_string(),
                command: command.to_string(),
                ..Default::default()
            })),
            ..Default::default()
        };
        (sequence, Some(event), None)
    }

    fn no_stop() -> watch::Receiver<bool> {
        watch::channel(false).1
    }

    fn key(invocation_id: &str) -> Option<SessionKey> {
        Some((String::new(), invocation_id.to_string(), 0))
    }

    #[test]
    fn stream_key_keeps_fields_apart() {
        let ordered = |build_id: &str, invocation_id: &str| crate::bes_proto::OrderedBuildEvent {
            stream_id: Some(crate::bes_events::StreamId {
                build_id: build_id.into(),
                invocation_id: invocation_id.into(),
                component: 0,
            }),
            ..Default::default()
        };
        assert_ne!(
            stream_key(&ordered("a/b", "c")),
            stream_key(&ordered("a", "b/c"))
        );
        assert_eq!(stream_key(&ordered("a", "")), None);
    }

    #[tokio::test]
    async fn concurrent_streams_do_not_share_state() {
        let (tx_a, rx_a) = mpsc::channel(8);
        let (tx_b, rx_b) = mpsc::channel(8);
        let a = tokio::spawn(route_stream(
            EventRouter::new(),
            rx_a,
            no_stop(),
            Arc::default(),
        ));
        let b = tokio::spawn(route_stream(
            EventRouter::new(),
            rx_b,
            no_stop(),
            Arc::default(),
        ));

        tx_a.send(started(1, "uuid-a", "build")).await.unwrap();
        tx_b.send(started(1, "uuid-b", "test")).await.unwrap();
        drop((tx_a, tx_b));

        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        assert_eq!(a.summary().invocation_id.as_deref(), Some("uuid-a"));
        assert_eq!(a.summary().command.as_deref(), Some("build"));
        assert_eq!(b.summary().invocation_id.as_deref(), Some("uuid-b"));
        assert_eq!(b.summary().command.as_deref(), Some("test"));
    }

    #[tokio::test]
    async fn retransmitted_sequence_is_skipped() {
        let (tx, rx) = mpsc::channel(8);
        let worker = tokio::spawn(route_stream(
            EventRouter::new(),
            rx,
            no_stop(),
            Arc::default(),
        ));
        tx.send(started(1, "uuid-a", "build")).await.unwrap();
        tx.send(started(1, "uuid-dup", "test")).await.unwrap();
        drop(tx);

        let router = worker.await.unwrap();
        assert_eq!(router.summary().invocation_id.as_deref(), Some("uuid-a"));
    }

    #[tokio::test]
    async fn retried_stream_resumes_live_invocation() {
        let sessions = Sessions::new(EventRouter::new, no_stop(), DEFAULT_MAX_SESSIONS);
        let tx = |key| sessions.attach(key).unwrap().tx;
        let first = sessions.attach(key("inv-1")).unwrap();
        assert!(!first.resumed.has_changed().unwrap());
        let resumed = sessions.attach(key("inv-1")).unwrap();
        assert!(first.tx.same_channel(&resumed.tx));
        assert!(
            first.resumed.has_changed().unwrap(),
            "broken stream must see the resume"
        );
        assert!(!resumed.resumed.has_changed().unwrap());
        assert!(!first.tx.same_channel(&tx(key("inv-2"))));
        assert!(!tx(None).same_channel(&tx(None)));

        let weak = first.tx.downgrade();
        drop((first, resumed));
        assert!(
            weak.upgrade().is_none(),
            "worker must finalize once all streams are gone"
        );
        assert_eq!(tx(key("inv-1")).strong_count(), 1);
    }

    #[tokio::test]
    async fn shutdown_routes_already_buffered_events() {
        let (stop_tx, stop_rx) = watch::channel(true);
        let (tx, rx) = mpsc::channel(8);
        tx.send(started(1, "uuid-a", "build")).await.unwrap();

        let router = route_stream(EventRouter::new(), rx, stop_rx, Arc::default()).await;
        assert_eq!(router.summary().invocation_id.as_deref(), Some("uuid-a"));
        assert!(tx.is_closed());
        drop(stop_tx);
    }

    #[tokio::test]
    async fn lifecycle_project_id_is_logged_escaped() {
        let capture = crate::logging::LogCapture::start();
        let server = BesServer {
            sessions: Arc::new(Sessions::new(
                EventRouter::new,
                no_stop(),
                DEFAULT_MAX_SESSIONS,
            )),
        };
        let request = PublishLifecycleEventRequest {
            project_id: crate::logging::FORGED.into(),
            ..Default::default()
        };
        server
            .publish_lifecycle_event(Request::new(request))
            .await
            .unwrap();
        capture.assert_escaped();
    }

    #[tokio::test]
    async fn resumed_session_key_is_logged_escaped() {
        let capture = crate::logging::LogCapture::start();
        let sessions = Sessions::new(EventRouter::new, no_stop(), DEFAULT_MAX_SESSIONS);
        let _first = sessions.attach(key(crate::logging::FORGED)).unwrap();
        let _resumed = sessions.attach(key(crate::logging::FORGED)).unwrap();
        capture.assert_escaped();
    }

    #[test]
    fn bazel_event_type_url_is_logged_escaped() {
        for (type_url, value, expect_malformed) in [
            (crate::logging::FORGED.to_string(), Vec::new(), false),
            (
                format!("BuildEvent{}", crate::logging::FORGED),
                vec![0xff, 0xff],
                true,
            ),
        ] {
            let capture = crate::logging::LogCapture::start();
            let request = PublishBuildToolEventStreamRequest {
                ordered_build_event: Some(crate::bes_proto::OrderedBuildEvent {
                    event: Some(crate::bes_events::BuildEvent {
                        event: Some(BesEvent::BazelEvent(crate::proto_types::Any {
                            type_url,
                            value,
                        })),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let decoded = decode_bep_event_from_request(&request);
            assert_eq!(
                matches!(decoded, DecodedEvent::Malformed { .. }),
                expect_malformed
            );
            capture.assert_escaped();
        }
    }

    #[tokio::test]
    async fn shutdown_finalizes_attached_invocations() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let sessions = Arc::new(Sessions::new(
            EventRouter::new,
            stop_rx,
            DEFAULT_MAX_SESSIONS,
        ));
        let attached = sessions.attach(key("inv-1")).unwrap();
        attached
            .tx
            .send(started(1, "uuid-a", "build"))
            .await
            .unwrap();

        // Hold `stop`'s write lock until the resume thread acquires `live` and
        // blocks on `self.stop.borrow()`, then set `*stopped = true`.
        let mut waiter = None;
        stop_tx.send_modify(|stopped| {
            let s = Arc::clone(&sessions);
            let handle = tokio::runtime::Handle::current();
            waiter = Some(std::thread::spawn(move || {
                let _enter = handle.enter();
                s.attach(key("inv-1"))
            }));
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match sessions.live.try_lock() {
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    Ok(guard) => {
                        drop(guard);
                        assert!(
                            std::time::Instant::now() < deadline,
                            "resume thread did not acquire live mutex in time"
                        );
                        std::thread::yield_now();
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => panic!("live mutex poisoned"),
                }
            }
            *stopped = true;
        });

        let waited_err = waiter
            .expect("resume thread spawned")
            .join()
            .expect("resume thread should not panic")
            .expect_err("resume blocked on stop read guard must not succeed after stop");
        assert_eq!(waited_err.code(), tonic::Code::Unavailable);

        assert_eq!(
            sessions.attach(key("inv-2")).unwrap_err().code(),
            tonic::Code::Unavailable,
            "no new invocations once stopping"
        );
        assert_eq!(
            sessions.attach(key("inv-1")).unwrap_err().code(),
            tonic::Code::Unavailable,
            "live invocations must not resume once stopping"
        );
        let drained = sessions.drain(Duration::from_secs(1)).await;
        assert_eq!(drained.ok(), Some(1), "live stream must not block shutdown");
        assert!(attached.tx.is_closed());
    }

    #[tokio::test]
    async fn session_cap_rejects_new_without_spawning_and_allows_live_resume() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
            },
            no_stop(),
            2,
        );

        let first = sessions.attach(key("inv-1")).unwrap();
        let unkeyed = sessions.attach(None).unwrap();
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        let err = sessions.attach(key("inv-2")).unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        let err = sessions.attach(None).unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        let resumed = sessions.attach(key("inv-1")).unwrap();
        assert!(first.tx.same_channel(&resumed.tx));
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        drop(unkeyed);
        let reclaimed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(attached) = sessions.attach(key("inv-3")) {
                    return attached;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping a live session must free a slot once its worker exits");
        assert_eq!(spawned.load(Ordering::SeqCst), 3);

        drop((first, resumed, reclaimed));
        sessions.drain(Duration::from_secs(1)).await.unwrap();
    }

    #[tokio::test]
    async fn poisoned_session_locks_recover_for_next_invocation() {
        let sessions = Arc::new(Sessions::new(
            EventRouter::new,
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));

        let s = Arc::clone(&sessions);
        let _ = std::thread::spawn(move || {
            let _guard = s.live.lock().unwrap();
            panic!("poison live mutex");
        })
        .join();
        assert!(sessions.live.is_poisoned());

        let s = Arc::clone(&sessions);
        let _ = std::thread::spawn(move || {
            let _guard = s.workers.lock().unwrap();
            panic!("poison workers mutex");
        })
        .join();
        assert!(sessions.workers.is_poisoned());

        let attached = sessions.attach(key("inv-after-poison")).unwrap();
        attached
            .tx
            .send(started(1, "uuid-after-poison", "build"))
            .await
            .unwrap();
        drop(attached);
        sessions.drain(Duration::from_secs(1)).await.unwrap();
    }

    #[tokio::test]
    async fn malformed_bazel_event_is_counted_and_rate_limited() {
        use prost::Message;

        let capture = crate::logging::LogCapture::start();
        let sessions = Arc::new(Sessions::new(
            EventRouter::new,
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-malformed".into(),
            invocation_id: "inv-malformed".into(),
            component: 0,
        };
        let req = |sequence_number: i64, event: BesEvent| PublishBuildToolEventStreamRequest {
            ordered_build_event: Some(crate::bes_proto::OrderedBuildEvent {
                stream_id: Some(stream_id.clone()),
                sequence_number,
                event: Some(crate::bes_events::BuildEvent {
                    event: Some(event),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        };

        let (_, valid_event, _) = started(1, "uuid-malformed", "build");
        let valid_bazel_event = BesEvent::BazelEvent(crate::proto_types::Any {
            type_url: "type.googleapis.com/build_event_stream.BuildEvent".into(),
            value: valid_event.unwrap().encode_to_vec(),
        });
        let malformed_bazel_event = || {
            BesEvent::BazelEvent(crate::proto_types::Any {
                type_url: "type.googleapis.com/build_event_stream.BuildEvent".into(),
                value: vec![0xff, 0xff],
            })
        };

        let requests = vec![
            req(1, valid_bazel_event),
            req(2, malformed_bazel_event()),
            req(3, malformed_bazel_event()),
            req(4, malformed_bazel_event()),
            req(5, malformed_bazel_event()),
            req(6, malformed_bazel_event()),
            req(7, BesEvent::ConsoleOutput(Default::default())),
            req(8, BesEvent::ComponentStreamFinished(Default::default())),
            req(
                9,
                BesEvent::BazelEvent(crate::proto_types::Any {
                    type_url: "type.googleapis.com/other.Event".into(),
                    value: vec![0xff, 0xff],
                }),
            ),
        ];

        let (ack_tx, mut ack_rx) = mpsc::channel(16);
        handle_event_stream(
            tokio_stream::iter(requests.into_iter().map(Ok)),
            ack_tx,
            Arc::clone(&sessions),
        )
        .await;

        let mut acked = Vec::new();
        while let Some(res) = ack_rx.recv().await {
            acked.push(
                res.expect("malformed events must keep ACK behavior")
                    .sequence_number,
            );
        }
        assert_eq!(acked, (1..=9).collect::<Vec<_>>());

        // Guard against racing a parallel test's first registration of the drain callsite.
        tracing::callsite::rebuild_interest_cache();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        let logs = capture.output();
        let drained_line = logs
            .lines()
            .find(|l| l.contains("Routing worker drained"))
            .unwrap_or_else(|| panic!("expected drained summary log, got:\n{logs}"));
        assert!(drained_line.contains("routed=1"), "{drained_line}");
        assert!(drained_line.contains("malformed=5"), "{drained_line}");

        let warn_count = logs
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("Malformed BazelEvent payload"))
            .count();
        assert!(
            (1..5).contains(&warn_count),
            "expected rate-limited malformed warnings (1..5), got {warn_count}:\n{logs}"
        );
    }

    #[test]
    fn route_stream_drains_exec_log_on_current_thread_runtime() {
        use crate::build_event_stream::OptionsParsed;
        use crate::build_event_stream::build_event_id::OptionsParsedId;
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicBool, Ordering};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();

        rt.block_on(async {
            let ws = tempfile::tempdir().unwrap();
            let log_path = ws.path().join("exec.log");
            crate::exec_log::tailer::write_test_compact_log(
                &log_path,
                &[("//pkg:stream_final", "Rustc")],
            );

            // Occupy the single blocking thread so the tailer cannot start
            // until the sibling Tokio task runs and releases it. Bounded
            // recv_timeout keeps teardown finite if a failure occurs.
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            });
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("blocking slot should start");

            let (sink, collector) = Sink::memory();
            let router = EventRouter::new()
                .with_exec_log(true)
                .with_trace_policy(crate::state::TracePolicy::new(
                    crate::state::TraceProfile::Full,
                    0,
                    200,
                ))
                .with_workspace_root(Some(ws.path().to_path_buf()))
                .with_mapper(OtelMapper::new(Tracer::new(sink), None));

            // Pre-fill and close the channel before calling route_stream so
            // the select! loop never returns Poll::Pending;
            // drain_exec_log().await is therefore the only yield point that
            // can run the sibling task and unblock the tailer.
            let (tx, rx) = mpsc::channel(8);
            let started_event = BuildEvent {
                id: Some(BuildEventId {
                    id: Some(Id::Started(BuildStartedId {})),
                }),
                payload: Some(Payload::Started(BuildStarted {
                    uuid: "uuid-stream".into(),
                    command: "build".into(),
                    workspace_directory: ws.path().to_string_lossy().into_owned(),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let options_event = BuildEvent {
                id: Some(BuildEventId {
                    id: Some(Id::OptionsParsed(OptionsParsedId {})),
                }),
                payload: Some(Payload::OptionsParsed(OptionsParsed {
                    cmd_line: vec![format!(
                        "--execution_log_compact_file={}",
                        log_path.display()
                    )],
                    ..Default::default()
                })),
                ..Default::default()
            };
            tx.send((1, Some(started_event), None)).await.unwrap();
            tx.send((2, Some(options_event), None)).await.unwrap();
            drop(tx);

            let sibling_ran = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&sibling_ran);
            let sibling_release = release_tx.clone();
            let sibling = tokio::spawn(async move {
                flag.store(true, Ordering::SeqCst);
                let _ = sibling_release.send(());
            });

            let start = std::time::Instant::now();
            let _router = route_stream(router, rx, no_stop(), Arc::default()).await;
            let elapsed = start.elapsed();
            let ran_during_drain = sibling_ran.load(Ordering::SeqCst);

            let _ = release_tx.send(());
            blocker.await.unwrap();

            assert!(
                ran_during_drain,
                "route_stream must yield to Tokio while draining the exec-log tailer",
            );
            sibling.await.unwrap();
            assert!(
                elapsed < Duration::from_secs(1),
                "route_stream should drain promptly, took {elapsed:?}",
            );
            let spans = collector.snapshot();
            assert!(
                spans
                    .iter()
                    .any(|s| s.name.contains("Rustc") && s.name.contains("stream_final")),
                "expected compact-log spawn span from route_stream, got: {:?}",
                spans.iter().map(|s| s.name.as_ref()).collect::<Vec<_>>(),
            );
        });
    }

    fn target_configured(label: &str) -> BuildEvent {
        use crate::build_event_stream::TargetConfigured;
        use crate::build_event_stream::build_event_id::TargetConfiguredId;

        BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::TargetConfigured(TargetConfiguredId {
                    label: label.to_string(),
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::Configured(TargetConfigured {
                target_kind: "rust_library rule".into(),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn target_completed(sequence: i64, label: &str) -> RoutedEvent {
        use crate::build_event_stream::TargetComplete;
        use crate::build_event_stream::build_event_id::TargetCompletedId;

        let event = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::TargetCompleted(TargetCompletedId {
                    label: label.to_string(),
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::Completed(TargetComplete {
                success: true,
                ..Default::default()
            })),
            ..Default::default()
        };
        (sequence, Some(event), None)
    }

    fn finished_event(last_message: bool) -> BuildEvent {
        use crate::build_event_stream::BuildFinished;
        use crate::build_event_stream::build_event_id::BuildFinishedId;

        BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::BuildFinished(BuildFinishedId {})),
            }),
            payload: Some(Payload::Finished(BuildFinished {
                exit_code: Some(Default::default()),
                ..Default::default()
            })),
            last_message,
            ..Default::default()
        }
    }

    fn bes_request(
        stream_id: Option<crate::bes_events::StreamId>,
        sequence_number: i64,
        event: BesEvent,
    ) -> PublishBuildToolEventStreamRequest {
        PublishBuildToolEventStreamRequest {
            ordered_build_event: Some(crate::bes_proto::OrderedBuildEvent {
                stream_id,
                sequence_number,
                event: Some(crate::bes_events::BuildEvent {
                    event: Some(event),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        }
    }

    fn bazel_event_request(
        stream_id: Option<crate::bes_events::StreamId>,
        sequence_number: i64,
        event: &BuildEvent,
    ) -> PublishBuildToolEventStreamRequest {
        use prost::Message;

        bes_request(
            stream_id,
            sequence_number,
            BesEvent::BazelEvent(crate::proto_types::Any {
                type_url: "type.googleapis.com/build_event_stream.BuildEvent".into(),
                value: event.encode_to_vec(),
            }),
        )
    }

    #[tokio::test]
    async fn clean_eof_before_build_finished_holds_session_for_reconnect() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-eof".into(),
            invocation_id: "inv-eof".into(),
            component: 3,
        };

        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_bep = target_configured("//pkg:rejoined");
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let stream1 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    1,
                    &started_bep,
                )),
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    2,
                    &configured_bep,
                )),
            ]),
            ack_tx1,
            Arc::clone(&sessions),
        ));

        assert_eq!(
            ack_rx1
                .recv()
                .await
                .expect("seq 1 ack")
                .unwrap()
                .sequence_number,
            1
        );
        assert_eq!(
            ack_rx1
                .recv()
                .await
                .expect("seq 2 ack")
                .unwrap()
                .sequence_number,
            2
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(1), ack_rx1.recv())
                .await
                .expect("ack stream must close before grace wait")
                .is_none()
        );
        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        assert!(
            collector.snapshot().is_empty(),
            "trace must stay open during grace"
        );

        let (_, target_bep, _) = target_completed(3, "//pkg:rejoined");
        let target_bep = target_bep.unwrap();
        let finish_bep = finished_event(true);
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(Some(stream_id.clone()), 3, &target_bep)),
                Ok(bazel_event_request(Some(stream_id), 4, &finish_bep)),
            ]),
            ack_tx2,
            Arc::clone(&sessions),
        )
        .await;

        let mut acked2 = Vec::new();
        while let Some(res) = ack_rx2.recv().await {
            acked2.push(res.unwrap().sequence_number);
        }
        assert_eq!(acked2, vec![3, 4]);

        tokio::time::timeout(Duration::from_secs(1), stream1)
            .await
            .expect("grace wait must wake when retry attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(
            spawned.load(Ordering::SeqCst),
            1,
            "reconnect within grace must reuse the same EventRouter"
        );
        let spans = collector.snapshot();
        assert!(
            spans.iter().any(|s| s.name == "bazel build"),
            "missing root span: {:?}",
            spans.iter().map(|s| s.name.as_ref()).collect::<Vec<_>>()
        );
        assert!(
            spans.iter().any(|s| s.name == "target //pkg:rejoined"),
            "missing target span from resumed stream: {:?}",
            spans.iter().map(|s| s.name.as_ref()).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn clean_eof_after_completion_finalizes_immediately() {
        let stream_id = |inv: &str| crate::bes_events::StreamId {
            build_id: "build-done".into(),
            invocation_id: inv.into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "uuid-done", "build");
        let started_bep = started_bep.unwrap();
        let mut last_message_bep = started_bep.clone();
        last_message_bep.last_message = true;

        let cases = [
            (
                "inv-finished-last-message",
                vec![
                    bazel_event_request(
                        Some(stream_id("inv-finished-last-message")),
                        1,
                        &started_bep,
                    ),
                    bazel_event_request(
                        Some(stream_id("inv-finished-last-message")),
                        2,
                        &finished_event(true),
                    ),
                ],
            ),
            (
                "inv-last-message",
                vec![bazel_event_request(
                    Some(stream_id("inv-last-message")),
                    1,
                    &last_message_bep,
                )],
            ),
            (
                "inv-component-finished",
                vec![
                    bazel_event_request(Some(stream_id("inv-component-finished")), 1, &started_bep),
                    bes_request(
                        Some(stream_id("inv-component-finished")),
                        2,
                        BesEvent::ComponentStreamFinished(Default::default()),
                    ),
                ],
            ),
        ];

        for (label, requests) in cases {
            let sessions = Arc::new(Sessions::new(
                EventRouter::new,
                no_stop(),
                DEFAULT_MAX_SESSIONS,
            ));
            let (ack_tx, mut ack_rx) = mpsc::channel(8);
            tokio::time::timeout(
                Duration::from_secs(1),
                handle_event_stream(
                    tokio_stream::iter(requests.into_iter().map(Ok)),
                    ack_tx,
                    Arc::clone(&sessions),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("{label}: must finalize immediately without grace sleep"));
            while let Some(res) = ack_rx.recv().await {
                res.unwrap();
            }
            sessions
                .drain(Duration::from_secs(1))
                .await
                .unwrap_or_else(|_| panic!("{label}: worker must finalize immediately"));
        }
    }

    #[tokio::test]
    async fn clean_eof_grace_wakes_on_shutdown() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let sessions = Arc::new(Sessions::new(
            EventRouter::new,
            stop_rx,
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-stop".into(),
            invocation_id: "inv-stop".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "uuid-stop", "build");
        let started_bep = started_bep.unwrap();
        let (ack_tx, mut ack_rx) = mpsc::channel(8);
        let task = tokio::spawn(handle_event_stream(
            tokio_stream::iter([Ok(bazel_event_request(Some(stream_id), 1, &started_bep))]),
            ack_tx,
            Arc::clone(&sessions),
        ));
        assert_eq!(ack_rx.recv().await.unwrap().unwrap().sequence_number, 1);
        assert!(ack_rx.recv().await.is_none());

        stop_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("grace wait must wake on shutdown")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn clean_eof_without_reconnect_finalizes_after_grace() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let (sink, collector) = Sink::memory();
        let sessions = Arc::new(Sessions::new(
            move || {
                EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-expire".into(),
            invocation_id: "inv-expire".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let (ack_tx, mut ack_rx) = mpsc::channel(8);
        let task = tokio::spawn(handle_event_stream(
            tokio_stream::iter([Ok(bazel_event_request(Some(stream_id), 1, &started_bep))]),
            ack_tx,
            Arc::clone(&sessions),
        ));

        assert_eq!(ack_rx.recv().await.unwrap().unwrap().sequence_number, 1);
        assert!(ack_rx.recv().await.is_none());

        // Just before the grace deadline: handler and worker must still be alive.
        tokio::time::advance(STREAM_RESUME_GRACE - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "grace wait must not end before deadline"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must stay open before grace expires"
        );

        // Once the grace deadline passes: handler exits and worker finalizes the trace.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            task.is_finished(),
            "grace wait must end once deadline passes"
        );
        task.await.unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();
        assert!(
            collector.snapshot().iter().any(|s| s.name == "bazel build"),
            "worker must finalize after grace expires"
        );
    }

    #[tokio::test]
    async fn mismatched_stream_id_is_rejected_and_ends_stream() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let base = crate::bes_events::StreamId {
            build_id: "build-a".into(),
            invocation_id: "inv-a".into(),
            component: 3,
        };
        let unresumable = crate::bes_events::StreamId {
            build_id: "build-u".into(),
            invocation_id: String::new(),
            component: 3,
        };
        let oversized = "x".repeat(8192);
        let mismatches = [
            (
                Some(base.clone()),
                Some(crate::bes_events::StreamId {
                    invocation_id: crate::logging::FORGED.into(),
                    ..base.clone()
                }),
            ),
            (
                Some(base.clone()),
                Some(crate::bes_events::StreamId {
                    invocation_id: oversized.clone(),
                    ..base.clone()
                }),
            ),
            (
                Some(base.clone()),
                Some(crate::bes_events::StreamId {
                    build_id: "build-b".into(),
                    ..base.clone()
                }),
            ),
            (
                Some(base.clone()),
                Some(crate::bes_events::StreamId {
                    component: 2,
                    ..base.clone()
                }),
            ),
            (Some(base.clone()), None),
            // Unresumable stream (empty invocation_id) must still reject field or presence mutations.
            (
                Some(unresumable.clone()),
                Some(crate::bes_events::StreamId {
                    build_id: "build-u2".into(),
                    ..unresumable.clone()
                }),
            ),
            (
                Some(unresumable.clone()),
                Some(crate::bes_events::StreamId {
                    component: 2,
                    ..unresumable.clone()
                }),
            ),
            (
                Some(unresumable.clone()),
                Some(crate::bes_events::StreamId {
                    invocation_id: "inv-late".into(),
                    ..unresumable.clone()
                }),
            ),
            (Some(unresumable.clone()), None),
            (None, Some(unresumable)),
            (None, Some(base)),
        ];

        for (initial_id, bad_id) in mismatches {
            let capture = crate::logging::LogCapture::start();
            let check_forged = bad_id
                .as_ref()
                .is_some_and(|id| id.invocation_id == crate::logging::FORGED);
            let check_oversized = bad_id
                .as_ref()
                .is_some_and(|id| id.invocation_id == oversized);
            let (sink, collector) = Sink::memory();
            let sessions = Arc::new(Sessions::new(
                move || {
                    EventRouter::new()
                        .with_trace_policy(crate::state::TracePolicy::new(
                            crate::state::TraceProfile::Full,
                            0,
                            200,
                        ))
                        .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
                },
                no_stop(),
                DEFAULT_MAX_SESSIONS,
            ));
            let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
            let started_bep = started_bep.unwrap();
            let configured_foreign = target_configured("//pkg:foreign");
            let configured_trailing = target_configured("//pkg:after_mismatch");
            let (_, bad_target, _) = target_completed(4, "//pkg:foreign");
            let bad_target = bad_target.unwrap();
            let (_, trailing_target, _) = target_completed(5, "//pkg:after_mismatch");
            let trailing_target = trailing_target.unwrap();

            let (ack_tx, mut ack_rx) = mpsc::channel(8);
            tokio::time::timeout(
                Duration::from_secs(1),
                handle_event_stream(
                    tokio_stream::iter([
                        Ok(bazel_event_request(initial_id.clone(), 1, &started_bep)),
                        Ok(bazel_event_request(
                            initial_id.clone(),
                            2,
                            &configured_foreign,
                        )),
                        Ok(bazel_event_request(
                            initial_id.clone(),
                            3,
                            &configured_trailing,
                        )),
                        Ok(bazel_event_request(bad_id, 4, &bad_target)),
                        Ok(bazel_event_request(initial_id, 5, &trailing_target)),
                    ]),
                    ack_tx,
                    Arc::clone(&sessions),
                ),
            )
            .await
            .expect("stream_id mismatch must end stream immediately");

            for expected_seq in 1..=3 {
                assert_eq!(
                    ack_rx
                        .recv()
                        .await
                        .expect("valid ack")
                        .unwrap()
                        .sequence_number,
                    expected_seq
                );
            }
            let err = ack_rx.recv().await.expect("mismatch status").unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert!(
                ack_rx.recv().await.is_none(),
                "stream must end after mismatch"
            );

            sessions.drain(Duration::from_secs(1)).await.unwrap();
            let spans = collector.snapshot();
            assert!(!spans.iter().any(|s| s.name.contains("foreign")));
            assert!(!spans.iter().any(|s| s.name.contains("after_mismatch")));
            if check_forged {
                capture.assert_escaped();
            }
            let logs = capture.output();
            assert!(
                logs.contains("Mismatched stream_id"),
                "expected mismatch warning"
            );
            if check_oversized {
                assert!(logs.contains('…'), "oversized stream_id must be truncated");
                assert!(
                    !logs.contains(&oversized),
                    "oversized stream_id must not be logged unbounded"
                );
            }
        }
    }

    #[tokio::test]
    async fn interleaved_ignored_events_preserve_sequence_continuity() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let capture = crate::logging::LogCapture::start();
        let (sink, collector) = Sink::memory();
        let sessions = Arc::new(Sessions::new(
            move || {
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-interleaved".into(),
            invocation_id: "inv-interleaved".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_a = target_configured("//pkg:a");
        let configured_dup = target_configured("//pkg:dup");
        let (_, target_a, _) = target_completed(5, "//pkg:a");
        let target_a = target_a.unwrap();
        let (_, target_dup, _) = target_completed(5, "//pkg:dup");
        let target_dup = target_dup.unwrap();
        let malformed = BesEvent::BazelEvent(crate::proto_types::Any {
            type_url: "type.googleapis.com/build_event_stream.BuildEvent".into(),
            value: vec![0xff, 0xff, 0xff, 0xff, 0xff],
        });
        let finish_bep = finished_event(true);

        let requests = vec![
            bazel_event_request(Some(stream_id.clone()), 1, &started_bep),
            bazel_event_request(Some(stream_id.clone()), 2, &configured_a),
            bazel_event_request(Some(stream_id.clone()), 3, &configured_dup),
            bes_request(
                Some(stream_id.clone()),
                4,
                BesEvent::ConsoleOutput(Default::default()),
            ),
            bazel_event_request(Some(stream_id.clone()), 5, &target_a),
            bes_request(
                Some(stream_id.clone()),
                4,
                BesEvent::ConsoleOutput(Default::default()),
            ),
            bazel_event_request(Some(stream_id.clone()), 5, &target_dup),
            bes_request(Some(stream_id.clone()), 6, malformed),
            bazel_event_request(Some(stream_id), 7, &finish_bep),
        ];

        let (ack_tx, mut ack_rx) = mpsc::channel(16);
        handle_event_stream(
            tokio_stream::iter(requests.into_iter().map(Ok)),
            ack_tx,
            Arc::clone(&sessions),
        )
        .await;

        let mut acked = Vec::new();
        while let Some(res) = ack_rx.recv().await {
            acked.push(res.unwrap().sequence_number);
        }
        assert_eq!(acked, vec![1, 2, 3, 4, 5, 4, 5, 6, 7]);
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        let spans = collector.snapshot();
        assert!(spans.iter().any(|s| s.name == "target //pkg:a"));
        assert!(!spans.iter().any(|s| s.name == "target //pkg:dup"));

        let logs = capture.output();
        assert!(
            !logs.contains("BES sequence gap detected"),
            "interleaved ignored envelopes must not trigger false gap warnings:
{logs}"
        );
        assert!(
            !logs.contains("Out-of-order BES sequence regression"),
            "retransmissions must not trigger out-of-order warnings:
{logs}"
        );
    }

    #[tokio::test]
    async fn sequence_zero_events_are_not_deduplicated() {
        let (tx, rx) = mpsc::channel(8);
        let worker = tokio::spawn(route_stream(
            EventRouter::new(),
            rx,
            no_stop(),
            Arc::default(),
        ));
        tx.send(started(0, "uuid-zero", "build")).await.unwrap();
        tx.send(target_completed(0, "//pkg:a")).await.unwrap();
        tx.send(target_completed(0, "//pkg:b")).await.unwrap();
        tx.send((0, Some(finished_event(true)), None))
            .await
            .unwrap();
        drop(tx);

        let router = worker.await.unwrap();
        assert_eq!(router.summary().invocation_id.as_deref(), Some("uuid-zero"));
        assert_eq!(router.summary().targets, 2);
        assert_eq!(router.summary().exit_code, Some(0));
    }

    #[tokio::test]
    async fn sequence_gap_warns_and_routes_retransmitted_missing_event() {
        let capture = crate::logging::LogCapture::start();
        let (tx, rx) = mpsc::channel(16);
        let worker = tokio::spawn(route_stream(
            EventRouter::new(),
            rx,
            no_stop(),
            Arc::default(),
        ));

        tx.send(started(1, "uuid-gap", "build")).await.unwrap();
        tx.send(target_completed(3, "//pkg:third")).await.unwrap();
        tx.send(target_completed(3, "//pkg:third_dup"))
            .await
            .unwrap();
        tx.send(target_completed(2, "//pkg:second")).await.unwrap();
        tx.send(target_completed(2, "//pkg:second_dup"))
            .await
            .unwrap();
        tx.send((4, Some(finished_event(true)), None))
            .await
            .unwrap();
        drop(tx);

        let router = worker.await.unwrap();
        assert_eq!(router.summary().targets, 2);
        assert_eq!(router.summary().exit_code, Some(0));

        let logs = capture.output();
        assert!(logs.contains("BES sequence gap detected"), "{logs}");
        assert!(
            logs.contains("Out-of-order BES sequence regression"),
            "{logs}"
        );
    }

    #[tokio::test]
    async fn long_contiguous_run_after_gap_routes_retransmitted_missing_event() {
        let (tx, rx) = mpsc::channel(2048);
        let worker = tokio::spawn(route_stream(
            EventRouter::new(),
            rx,
            no_stop(),
            Arc::default(),
        ));

        tx.send(started(1, "uuid-long-gap", "build")).await.unwrap();
        for seq in 3..=1030 {
            if seq == 500 {
                tx.send(target_completed(seq, "//pkg:mid")).await.unwrap();
            } else {
                tx.send((seq, None, None)).await.unwrap();
            }
        }
        tx.send(target_completed(500, "//pkg:mid_dup"))
            .await
            .unwrap();
        tx.send(target_completed(2, "//pkg:missing")).await.unwrap();
        tx.send((1031, Some(finished_event(true)), None))
            .await
            .unwrap();
        drop(tx);

        let router = worker.await.unwrap();
        assert_eq!(router.summary().targets, 2);
        assert_eq!(router.summary().exit_code, Some(0));
    }

    #[test]
    fn sequence_tracker_coalesces_intervals_and_bounds_disjoint_gaps() {
        let mut tracker = SequenceTracker::default();
        assert!(tracker.accept(1));
        for seq in 3..=1030 {
            assert!(tracker.accept(seq));
        }
        assert_eq!(tracker.ahead.len(), 1);
        assert!(!tracker.accept(3));
        assert!(!tracker.accept(500));
        assert!(!tracker.accept(1030));
        assert!(tracker.accept(2));
        assert_eq!(tracker.contiguous, 1030);
        assert!(tracker.ahead.is_empty());
        assert!(!tracker.accept(2));

        // Bridging two disjoint intervals collapses them into one.
        assert!(tracker.accept(1032));
        assert!(tracker.accept(1034));
        assert_eq!(tracker.ahead.len(), 2);
        assert!(tracker.accept(1033));
        assert_eq!(tracker.ahead.len(), 1);
        assert!(tracker.accept(1031));
        assert_eq!(tracker.contiguous, 1034);
        assert!(tracker.ahead.is_empty());

        // Adversarial alternating gaps stay bounded without advancing contiguous over unseen gaps,
        // and gap/regression/eviction warnings are power-of-two rate-limited.
        let capture = crate::logging::LogCapture::start();
        let mut sparse = SequenceTracker::default();
        for i in 1..=(MAX_OUT_OF_ORDER_INTERVALS as i64 + 5) {
            assert!(sparse.accept(i * 2));
            assert!(sparse.ahead.len() <= MAX_OUT_OF_ORDER_INTERVALS);
        }
        assert_eq!(sparse.ahead.len(), MAX_OUT_OF_ORDER_INTERVALS);
        assert_eq!(sparse.contiguous, 0);
        // Deliver 5 unseen odd sequences to exercise regression warning rate-limiting.
        for seq in [1, 3, 5, 7, 9] {
            assert!(sparse.accept(seq));
        }
        assert_eq!(sparse.contiguous, 10);

        let logs = capture.output();
        // 5 evictions -> powers of two 1, 2, 4 = 3 warnings.
        assert_eq!(
            logs.matches("Out-of-order BES sequence window full")
                .count(),
            3
        );
        // 1029 gaps -> powers of two 1, 2, 4, ..., 1024 = 11 warnings.
        assert_eq!(logs.matches("BES sequence gap detected").count(), 11);
        // 5 regressions -> powers of two 1, 2, 4 = 3 warnings.
        assert_eq!(
            logs.matches("Out-of-order BES sequence regression").count(),
            3
        );

        // i64::MAX does not overflow.
        let mut max_tracker = SequenceTracker::default();
        assert!(max_tracker.accept(i64::MAX - 1));
        assert!(max_tracker.accept(i64::MAX));
        assert!(!max_tracker.accept(i64::MAX));
        assert_eq!(max_tracker.ahead.len(), 1);
    }

    #[tokio::test]
    async fn overlapping_retry_after_build_finished_finalizes_without_grace() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let (sink, collector) = Sink::memory();
        let sessions = Arc::new(Sessions::new(
            move || {
                EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-overlap".into(),
            invocation_id: "inv-overlap".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let finish_bep = finished_event(true);

        let (req_tx1, req_rx1) = mpsc::channel(8);
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let rpc1 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx1),
            ack_tx1,
            Arc::clone(&sessions),
        ));

        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                1,
                &started_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);

        // Overlapping retry attaches before RPC 1 sends BuildFinished or closes.
        let (req_tx2, req_rx2) = mpsc::channel(8);
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        let rpc2 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx2),
            ack_tx2,
            Arc::clone(&sessions),
        ));

        req_tx2
            .send(Ok(bes_request(
                Some(stream_id.clone()),
                2,
                BesEvent::ConsoleOutput(Default::default()),
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 2);

        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                3,
                &finish_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 3);
        drop(req_tx1);
        tokio::time::timeout(Duration::from_secs(1), rpc1)
            .await
            .expect("RPC 1 must finish promptly after BuildFinished")
            .unwrap();

        // RPC 2 sees only a trailing event and closes cleanly: must not wait 60s grace.
        req_tx2
            .send(Ok(bes_request(
                Some(stream_id),
                4,
                BesEvent::ConsoleOutput(Default::default()),
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 4);
        drop(req_tx2);
        tokio::time::timeout(Duration::from_secs(1), rpc2)
            .await
            .expect("overlapping retry must observe shared completion and skip grace")
            .unwrap();

        sessions
            .drain(Duration::from_secs(1))
            .await
            .expect("worker must finalize immediately once both RPCs close");
        assert!(
            collector.snapshot().iter().any(|s| s.name == "bazel build"),
            "root span must be finalized"
        );
    }

    #[tokio::test]
    async fn overlapping_rpc_sleeping_in_grace_wakes_when_peer_sees_completion() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let (sink, collector) = Sink::memory();
        let sessions = Arc::new(Sessions::new(
            move || {
                EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-wake".into(),
            invocation_id: "inv-wake".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let finish_bep = finished_event(true);

        let (req_tx1, req_rx1) = mpsc::channel(8);
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let rpc1 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx1),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                1,
                &started_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);

        // Overlapping RPC 2 attaches, sends one event, and hits clean EOF before completion.
        let (req_tx2, req_rx2) = mpsc::channel(8);
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        let rpc2 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx2),
            ack_tx2,
            Arc::clone(&sessions),
        ));
        req_tx2
            .send(Ok(bes_request(
                Some(stream_id.clone()),
                2,
                BesEvent::ConsoleOutput(Default::default()),
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 2);
        drop(req_tx2);
        assert!(ack_rx2.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(
            !rpc2.is_finished(),
            "RPC 2 should enter grace before peer observes completion"
        );

        // RPC 1 then observes BuildFinished and closes; RPC 2 must wake from grace promptly.
        req_tx1
            .send(Ok(bazel_event_request(Some(stream_id), 3, &finish_bep)))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 3);
        drop(req_tx1);

        tokio::time::timeout(Duration::from_secs(1), rpc1)
            .await
            .expect("RPC 1 must finish promptly")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rpc2)
            .await
            .expect("RPC 2 sleeping in grace must wake when RPC 1 observes completion")
            .unwrap();

        sessions
            .drain(Duration::from_secs(1))
            .await
            .expect("worker must finalize without waiting 60s grace");
        assert!(
            collector.snapshot().iter().any(|s| s.name == "bazel build"),
            "root span must be finalized"
        );
    }

    #[tokio::test]
    async fn clean_eof_after_non_terminal_build_finished_holds_session_for_trailing_events() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-trailing".into(),
            invocation_id: "inv-trailing".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_bep = target_configured("//pkg:trailing");
        // BuildFinished with last_message = false: Bazel still sends BuildMetrics/BuildToolLogs after.
        let non_terminal_finished = finished_event(false);

        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let stream1 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    1,
                    &started_bep,
                )),
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    2,
                    &configured_bep,
                )),
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    3,
                    &non_terminal_finished,
                )),
            ]),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        for expected in 1..=3 {
            assert_eq!(
                ack_rx1.recv().await.unwrap().unwrap().sequence_number,
                expected
            );
        }
        assert!(ack_rx1.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(
            !stream1.is_finished(),
            "clean EOF after non-terminal BuildFinished must hold grace"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must stay live for trailing BEP events"
        );

        let (_, mut trailing_bep, _) = target_completed(4, "//pkg:trailing");
        let trailing_bep = trailing_bep.take().unwrap();
        let terminal_metrics = BuildEvent {
            last_message: true,
            ..Default::default()
        };

        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_event_stream(
                tokio_stream::iter([
                    Ok(bazel_event_request(
                        Some(stream_id.clone()),
                        4,
                        &trailing_bep,
                    )),
                    Ok(bazel_event_request(Some(stream_id), 5, &terminal_metrics)),
                ]),
                ack_tx2,
                Arc::clone(&sessions),
            ),
        )
        .await
        .expect("retry ending with last_message = true must finalize promptly");
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 4);
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 5);
        assert!(ack_rx2.recv().await.is_none());

        tokio::time::timeout(Duration::from_secs(1), stream1)
            .await
            .expect("stream1 grace wait must wake when retry attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        let spans = collector.snapshot();
        assert!(spans.iter().any(|s| s.name == "bazel build"));
        assert!(spans.iter().any(|s| s.name == "target //pkg:trailing"));
    }

    #[tokio::test]
    async fn stream_error_after_terminal_event_holds_resume_grace() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-err".into(),
            invocation_id: "inv-err".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_bep = target_configured("//pkg:after_err");
        let finish_bep = finished_event(true);

        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let stream1 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    1,
                    &started_bep,
                )),
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    2,
                    &configured_bep,
                )),
                Ok(bazel_event_request(Some(stream_id.clone()), 3, &finish_bep)),
                Err(Status::unavailable("connection reset")),
            ]),
            ack_tx1,
            Arc::clone(&sessions),
        ));

        for expected in 1..=3 {
            assert_eq!(
                ack_rx1.recv().await.unwrap().unwrap().sequence_number,
                expected
            );
        }
        assert_eq!(
            ack_rx1.recv().await.unwrap().unwrap_err().code(),
            tonic::Code::Internal
        );
        assert!(ack_rx1.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(
            !stream1.is_finished(),
            "broken stream after terminal event must still hold resume grace"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must stay open during broken-stream grace"
        );

        let (_, target_bep, _) = target_completed(4, "//pkg:after_err");
        let target_bep = target_bep.unwrap();
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_event_stream(
                tokio_stream::iter([
                    Ok(bazel_event_request(Some(stream_id.clone()), 4, &target_bep)),
                    Ok(bes_request(
                        Some(stream_id),
                        5,
                        BesEvent::ComponentStreamFinished(Default::default()),
                    )),
                ]),
                ack_tx2,
                Arc::clone(&sessions),
            ),
        )
        .await
        .expect("retry after stream error must complete promptly");
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 4);
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 5);
        assert!(ack_rx2.recv().await.is_none());

        tokio::time::timeout(Duration::from_secs(1), stream1)
            .await
            .expect("broken stream grace wait must wake when retry attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        let spans = collector.snapshot();
        assert!(spans.iter().any(|s| s.name == "bazel build"));
        assert!(spans.iter().any(|s| s.name == "target //pkg:after_err"));
    }

    #[tokio::test]
    async fn lost_ack_on_terminal_event_holds_resume_grace_without_marking_finished() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-lost-ack".into(),
            invocation_id: "inv-lost-ack".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let finish_bep = finished_event(true);

        let (req_tx1, req_rx1) = mpsc::channel(8);
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let stream1 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx1),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                1,
                &started_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);

        // Drop ack_rx1 before the terminal event so sending its ACK fails.
        drop(ack_rx1);
        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                2,
                &finish_bep,
            )))
            .await
            .unwrap();
        drop(req_tx1);
        tokio::task::yield_now().await;
        assert!(
            !stream1.is_finished(),
            "failed ACK on terminal event must still hold resume grace"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must stay live while waiting for retry"
        );

        // Retry sends a non-terminal event and closes cleanly: because stream1's terminal ACK
        // failed, session.finished must still be false, so stream2 also holds grace.
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        let stream2 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([Ok(bes_request(
                Some(stream_id.clone()),
                3,
                BesEvent::ConsoleOutput(Default::default()),
            ))]),
            ack_tx2,
            Arc::clone(&sessions),
        ));
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 3);
        assert!(ack_rx2.recv().await.is_none());
        tokio::time::timeout(Duration::from_secs(1), stream1)
            .await
            .expect("stream1 must wake when stream2 attaches")
            .unwrap();
        tokio::task::yield_now().await;
        assert!(
            !stream2.is_finished(),
            "failed terminal ACK must not have marked session finished"
        );

        // Final retry delivers ComponentStreamFinished and gets ACKed cleanly.
        let (ack_tx3, mut ack_rx3) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_event_stream(
                tokio_stream::iter([Ok(bes_request(
                    Some(stream_id),
                    4,
                    BesEvent::ComponentStreamFinished(Default::default()),
                ))]),
                ack_tx3,
                Arc::clone(&sessions),
            ),
        )
        .await
        .expect("acked ComponentStreamFinished must finalize promptly");
        assert_eq!(ack_rx3.recv().await.unwrap().unwrap().sequence_number, 4);
        assert!(ack_rx3.recv().await.is_none());

        tokio::time::timeout(Duration::from_secs(1), stream2)
            .await
            .expect("stream2 must wake when stream3 attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        assert!(
            collector.snapshot().iter().any(|s| s.name == "bazel build"),
            "root span must be finalized"
        );
    }

    #[tokio::test]
    async fn stale_resume_notification_before_grace_does_not_skip_grace() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-stale-resume".into(),
            invocation_id: "inv-stale-resume".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_bep = target_configured("//pkg:rejoined_after_stale");

        let (req_tx1, req_rx1) = mpsc::channel(8);
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let rpc1 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx1),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                1,
                &started_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);

        // RPC 2 attaches while RPC 1 is active (bumping resumed) and exits immediately on an
        // invalid follow-up message, leaving RPC 1 as the only holder of the session channel.
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    2,
                    &configured_bep,
                )),
                Ok(PublishBuildToolEventStreamRequest {
                    ordered_build_event: None,
                    ..Default::default()
                }),
            ]),
            ack_tx2,
            Arc::clone(&sessions),
        )
        .await;
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 2);
        assert_eq!(
            ack_rx2.recv().await.unwrap().unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert!(ack_rx2.recv().await.is_none());

        // RPC 1 now closes cleanly without a terminal event and must still enter grace rather
        // than waking immediately on RPC 2's stale resumed notification.
        drop(req_tx1);
        assert!(ack_rx1.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(
            !rpc1.is_finished(),
            "stale resumed notification from earlier overlapping RPC must not skip grace"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must remain live during grace for RPC 3"
        );

        let (_, target_bep, _) = target_completed(3, "//pkg:rejoined_after_stale");
        let target_bep = target_bep.unwrap();
        let finish_bep = finished_event(true);
        let (ack_tx3, mut ack_rx3) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_event_stream(
                tokio_stream::iter([
                    Ok(bazel_event_request(Some(stream_id.clone()), 3, &target_bep)),
                    Ok(bazel_event_request(Some(stream_id), 4, &finish_bep)),
                ]),
                ack_tx3,
                Arc::clone(&sessions),
            ),
        )
        .await
        .expect("RPC 3 ending with last_message = true must finalize promptly");
        assert_eq!(ack_rx3.recv().await.unwrap().unwrap().sequence_number, 3);
        assert_eq!(ack_rx3.recv().await.unwrap().unwrap().sequence_number, 4);
        assert!(ack_rx3.recv().await.is_none());

        tokio::time::timeout(Duration::from_secs(1), rpc1)
            .await
            .expect("RPC 1 must wake when RPC 3 attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        let spans = collector.snapshot();
        assert!(spans.iter().any(|s| s.name == "bazel build"));
        assert!(
            spans
                .iter()
                .any(|s| s.name == "target //pkg:rejoined_after_stale")
        );
    }

    #[tokio::test]
    async fn broken_stream_after_terminal_ack_does_not_mark_session_finished() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-broken-term".into(),
            invocation_id: "inv-broken-term".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let finish_bep = finished_event(true);

        // RPC 1 enqueues a terminal ACK and then breaks with a stream error.
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let rpc1 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([
                Ok(bazel_event_request(
                    Some(stream_id.clone()),
                    1,
                    &started_bep,
                )),
                Ok(bazel_event_request(Some(stream_id.clone()), 2, &finish_bep)),
                Err(Status::unavailable("connection reset")),
            ]),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 2);
        assert_eq!(
            ack_rx1.recv().await.unwrap().unwrap_err().code(),
            tonic::Code::Internal
        );
        assert!(ack_rx1.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(!rpc1.is_finished(), "broken RPC 1 must hold resume grace");

        // RPC 2 attaches (releasing RPC 1), sends a non-terminal event, and closes cleanly:
        // because RPC 1 broke, session.finished must remain false so RPC 2 still holds grace.
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        let rpc2 = tokio::spawn(handle_event_stream(
            tokio_stream::iter([Ok(bes_request(
                Some(stream_id.clone()),
                3,
                BesEvent::ConsoleOutput(Default::default()),
            ))]),
            ack_tx2,
            Arc::clone(&sessions),
        ));
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 3);
        assert!(ack_rx2.recv().await.is_none());
        tokio::time::timeout(Duration::from_secs(1), rpc1)
            .await
            .expect("RPC 1 must wake when RPC 2 attaches")
            .unwrap();
        tokio::task::yield_now().await;
        assert!(
            !rpc2.is_finished(),
            "RPC 2 must still enter grace because RPC 1 broke instead of completing cleanly"
        );
        assert!(
            collector.snapshot().is_empty(),
            "worker must stay open for RPC 3"
        );

        // RPC 3 delivers ComponentStreamFinished cleanly and finalizes the session.
        let (ack_tx3, mut ack_rx3) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_event_stream(
                tokio_stream::iter([Ok(bes_request(
                    Some(stream_id),
                    4,
                    BesEvent::ComponentStreamFinished(Default::default()),
                ))]),
                ack_tx3,
                Arc::clone(&sessions),
            ),
        )
        .await
        .expect("RPC 3 ending with ComponentStreamFinished must finalize promptly");
        assert_eq!(ack_rx3.recv().await.unwrap().unwrap().sequence_number, 4);
        assert!(ack_rx3.recv().await.is_none());

        tokio::time::timeout(Duration::from_secs(1), rpc2)
            .await
            .expect("RPC 2 must wake when RPC 3 attaches")
            .unwrap();
        sessions.drain(Duration::from_secs(1)).await.unwrap();

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        assert!(
            collector.snapshot().iter().any(|s| s.name == "bazel build"),
            "root span must be finalized"
        );
    }

    #[tokio::test]
    async fn broken_stream_wakes_when_overlapping_peer_completes() {
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (sink, collector) = Sink::memory();
        let spawned = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&spawned);
        let sessions = Arc::new(Sessions::new(
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                EventRouter::new()
                    .with_trace_policy(crate::state::TracePolicy::new(
                        crate::state::TraceProfile::Full,
                        0,
                        200,
                    ))
                    .with_mapper(OtelMapper::new(Tracer::new(sink.clone()), None))
            },
            no_stop(),
            DEFAULT_MAX_SESSIONS,
        ));
        let stream_id = crate::bes_events::StreamId {
            build_id: "build-broken-peer-done".into(),
            invocation_id: "inv-broken-peer-done".into(),
            component: 3,
        };
        let (_, started_bep, _) = started(1, "11111111-1111-1111-1111-111111111111", "build");
        let started_bep = started_bep.unwrap();
        let configured_bep = target_configured("//pkg:peer_done");

        let (req_tx1, req_rx1) = mpsc::channel(8);
        let (ack_tx1, mut ack_rx1) = mpsc::channel(8);
        let rpc1 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx1),
            ack_tx1,
            Arc::clone(&sessions),
        ));
        req_tx1
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                1,
                &started_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx1.recv().await.unwrap().unwrap().sequence_number, 1);

        // Overlapping retry RPC 2 attaches while RPC 1 is still active (bumping resumed).
        let (req_tx2, req_rx2) = mpsc::channel(8);
        let (ack_tx2, mut ack_rx2) = mpsc::channel(8);
        let rpc2 = tokio::spawn(handle_event_stream(
            ReceiverStream::new(req_rx2),
            ack_tx2,
            Arc::clone(&sessions),
        ));
        req_tx2
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                2,
                &configured_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 2);

        // RPC 1 now breaks with a stream error and enters grace (borrow_and_update consumed
        // RPC 2's attach notification).
        req_tx1
            .send(Err(Status::unavailable("connection reset")))
            .await
            .unwrap();
        drop(req_tx1);
        assert_eq!(
            ack_rx1.recv().await.unwrap().unwrap_err().code(),
            tonic::Code::Internal
        );
        assert!(ack_rx1.recv().await.is_none());
        tokio::task::yield_now().await;
        assert!(!rpc1.is_finished(), "broken RPC 1 must enter grace");

        // RPC 2 delivers a terminal event and closes cleanly: RPC 1 must wake from grace
        // immediately rather than sleeping 60s.
        let (_, target_bep, _) = target_completed(3, "//pkg:peer_done");
        let target_bep = target_bep.unwrap();
        let finish_bep = finished_event(true);
        req_tx2
            .send(Ok(bazel_event_request(
                Some(stream_id.clone()),
                3,
                &target_bep,
            )))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 3);
        req_tx2
            .send(Ok(bazel_event_request(Some(stream_id), 4, &finish_bep)))
            .await
            .unwrap();
        assert_eq!(ack_rx2.recv().await.unwrap().unwrap().sequence_number, 4);
        drop(req_tx2);

        tokio::time::timeout(Duration::from_secs(1), rpc2)
            .await
            .expect("RPC 2 must finalize promptly")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), rpc1)
            .await
            .expect("broken RPC 1 sleeping in grace must wake when peer completes cleanly")
            .unwrap();
        sessions
            .drain(Duration::from_secs(1))
            .await
            .expect("worker must finalize immediately once peer completes");

        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        let spans = collector.snapshot();
        assert!(spans.iter().any(|s| s.name == "bazel build"));
        assert!(spans.iter().any(|s| s.name == "target //pkg:peer_done"));
    }
}
