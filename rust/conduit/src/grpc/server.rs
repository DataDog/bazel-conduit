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
use std::collections::HashMap;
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

/// (BES sequence number, BEP event, BES event time in nanos)
type RoutedEvent = (i64, crate::build_event_stream::BuildEvent, Option<i64>);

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
}

#[derive(Debug)]
struct AttachedSession {
    tx: mpsc::Sender<RoutedEvent>,
    resumed: watch::Receiver<u64>,
    malformed: Arc<AtomicU64>,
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
                },
            );
        }
        Ok(AttachedSession {
            tx,
            resumed: resumed_rx,
            malformed,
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
    let mut last_sequence = None;
    let first_pump = tokio::time::Instant::now() + EXEC_LOG_PUMP_INTERVAL;
    let mut exec_log_tick = tokio::time::interval_at(first_pump, EXEC_LOG_PUMP_INTERVAL);
    exec_log_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = route_rx.recv() => {
                let Some(event) = event else { break };
                routed += u64::from(route_event(&mut router, &mut last_sequence, event));
            }
            _ = exec_log_tick.tick() => router.pump_exec_log(),
            Ok(_) = stop.wait_for(|stopped| *stopped) => break,
        }
    }
    // Events already ACKed to Bazel must still reach the trace.
    route_rx.close();
    while let Ok(event) = route_rx.try_recv() {
        routed += u64::from(route_event(&mut router, &mut last_sequence, event));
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

/// Route one event unless it is a retransmission; returns whether it was routed.
fn route_event(
    router: &mut EventRouter,
    last_sequence: &mut Option<i64>,
    (sequence, build_event, event_time_nanos): RoutedEvent,
) -> bool {
    // A resumed stream retransmits events whose ACK was lost in flight.
    if last_sequence.is_some_and(|last| sequence <= last) {
        debug!(sequence, "Skipping retransmitted BES event");
        return false;
    }
    *last_sequence = Some(sequence);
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
    let mut session = None;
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

                if session.is_none() {
                    match sessions.attach(stream_key(ordered)) {
                        Ok(attached) => session = Some(attached),
                        Err(status) => {
                            let _ = ack_tx.send(Err(status)).await;
                            break true;
                        }
                    }
                }
                let attached = session.as_ref().expect("session attached above");

                // Enqueue before ACK: an ACKed event must reach the trace.
                match decode_bep_event_from_request(&req) {
                    DecodedEvent::Event(event, time) => {
                        if attached
                            .tx
                            .send((ordered.sequence_number, event, time))
                            .await
                            .is_err()
                        {
                            warn!("Routing worker channel closed");
                            let status = Status::unavailable("conduit is shutting down");
                            let _ = ack_tx.send(Err(status)).await;
                            break true;
                        }
                    }
                    DecodedEvent::Ignored => {}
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
                    }
                }

                let response = PublishBuildToolEventStreamResponse {
                    stream_id: ordered.stream_id.clone(),
                    sequence_number: ordered.sequence_number,
                };
                if ack_tx.send(Ok(response)).await.is_err() {
                    debug!("ACK channel closed");
                    break false;
                }
            }
            None => {
                info!("gRPC stream completed ({event_count} events received)");
                break true;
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
    // Bazel retries a broken stream under the same invocation_id;
    // hold the worker open until the retry attaches or grace expires.
    if let (false, Some(mut attached)) = (completed, session) {
        tokio::select! {
            _ = tokio::time::sleep(STREAM_RESUME_GRACE) => {}
            _ = attached.resumed.changed() => {}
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
        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));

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
        (sequence, event, None)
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
            value: valid_event.encode_to_vec(),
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
            tx.send((1, started_event, None)).await.unwrap();
            tx.send((2, options_event, None)).await.unwrap();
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

    #[test]
    fn decode_bep_event_handles_extreme_event_timestamps() {
        use prost::Message;

        let (_, valid_event, _) = started(1, "uuid-ts", "build");
        let bazel_event = BesEvent::BazelEvent(crate::proto_types::Any {
            type_url: "type.googleapis.com/build_event_stream.BuildEvent".into(),
            value: valid_event.encode_to_vec(),
        });
        let make_req = |seconds: i64, nanos: i32| {
            use publish_build_event_proto::build_events_proto::timestamp_proto::google::protobuf::Timestamp;
            PublishBuildToolEventStreamRequest {
                ordered_build_event: Some(crate::bes_proto::OrderedBuildEvent {
                    sequence_number: 1,
                    event: Some(crate::bes_events::BuildEvent {
                        event_time: Some(Timestamp { seconds, nanos }),
                        event: Some(bazel_event.clone()),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };

        match decode_bep_event_from_request(&make_req(10, 500)) {
            DecodedEvent::Event(_, ts) => assert_eq!(ts, Some(10_000_000_500)),
            _ => panic!("expected decoded event"),
        }

        for (seconds, nanos) in [
            (i64::MAX, 0),
            (i64::MIN, 0),
            (9_223_372_036, 854_775_808),
            (0, i32::MAX),
            (0, i32::MIN),
            (10, -1),
            (10, 1_000_000_000),
        ] {
            match decode_bep_event_from_request(&make_req(seconds, nanos)) {
                DecodedEvent::Event(_, ts) => assert_eq!(
                    ts, None,
                    "expected None for out-of-range BES timestamp ({seconds}, {nanos})"
                ),
                _ => panic!("expected decoded event for ({seconds}, {nanos})"),
            }
        }
    }
}
