// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! OTel Mapper – converts BEP events into OpenTelemetry spans.
//!
//! Manages the lifecycle of spans for a single Bazel build invocation.
//! Spans are created / updated / ended as BEP events flow through the router.
//!
//! Span hierarchy:
//! ```text
//! bazel.invocation (root, BuildStarted → finish)
//! ├── target {label} (TargetConfigured → TargetCompleted)
//! │   ├── action {mnemonic} {label} (lightweight: failed only / full: all)
//! │   └── test {label} (testResult spans)
//! └── skipped targets (parent span grouping all skipped/aborted targets)
//!     └── target {label} (aborted by Bazel)
//!
//! Correlated OTel log records:
//!   - BEP `Progress` console output filtered by [`LogMode`], streamed as the
//!     build runs and correlated with the root span; bodies are ANSI-stripped,
//!     redacted and capped at 64 KiB, at most 256 records per invocation.
//!
//! Trace profiles (see [`crate::state::TracePolicy`]):
//!   - full: every action / spawn / target gets a span.
//!   - lightweight: only spans that carry signal survive -- errors, cacheable
//!     cache misses, and operations at or above the duration threshold. This
//!     is enforced at every choke point (BEP actions in the router, matched
//!     spawns in [`Self::apply_spawn_to_action`], orphan synthesis, and empty
//!     targets), so the compact exec log can't resurrect the dropped tree.
//!     Aggregate `BuildMetrics` stay on the root span regardless.
//! ```

use crate::logging::safe;
use crate::otel::span::{Context, KeyValue, Logger, Span, SpanContext, SpanKind, Status, Tracer};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::PathBuf;
#[cfg(test)]
use std::time::{Duration, UNIX_EPOCH};

use spawn_proto::tools::protos::SpawnExec;
use tracing::{debug, info, warn};

use crate::exec_log::tailer::TailerHandle;

use super::attributes::*;
use super::redact::Redactor;
mod action_attrs;
mod actions;
mod finalization;
mod lifecycle;
mod metrics;
mod progress;
mod targets;
mod test_attrs;
mod test_results;
mod utils;

use self::action_attrs::{action_status, build_action_attrs, build_action_span_name};
use self::test_attrs::{build_test_attrs, build_test_span_name, test_status};
use self::utils::{
    COMMAND_LINE_CAP_BYTES, ROOT_SPAN_NAME_CAP_BYTES, WorkspaceDiscoveryResult, WorkspaceMetadata,
    nanos_to_system_time, repository_name_from_url, resolve_and_discover_workspace, resolve_under,
    spawn_time_range, strip_ansi, strip_url_credentials, wall_clock_now_nanos,
};
#[cfg(test)]
use self::utils::{detect_workspace_name, discover_workspace_metadata, read_git_info};

pub use self::progress::LogMode;
pub(crate) use self::targets::is_failure_abort;
pub use self::utils::{clamp_time_range, truncate_to_byte_limit};

/// Arguments for [`OtelMapper::on_action_completed`]. Owned, because the
/// lightweight profile holds successful actions until [`OtelMapper::finish`].
#[derive(Clone, Debug, Default)]
pub struct ActionCompletedEvent {
    pub label: Option<String>,
    pub mnemonic: Option<String>,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub exit_code_name: Option<String>,
    pub primary_output: Option<String>,
    pub configuration: Option<String>,
    pub command_line: Vec<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
    pub start_time_nanos: Option<i64>,
    pub end_time_nanos: Option<i64>,
    /// When Bazel reported the action in this build.
    pub event_time_nanos: Option<i64>,
    pub cached: Option<bool>,
    pub runner: Option<String>,
}

impl ActionCompletedEvent {
    fn key(&self) -> ActionSpanKey {
        ActionSpanKey::new(
            self.label.as_deref(),
            self.mnemonic.as_deref(),
            self.primary_output.as_deref(),
        )
    }
}

/// A successful action competing for the lightweight span budget, ordered by
/// duration (untimed actions rank lowest) and then arrival.
struct BudgetedAction {
    duration_nanos: i64,
    seq: u64,
    event: ActionCompletedEvent,
}

impl BudgetedAction {
    fn rank(&self) -> (i64, u64) {
        (self.duration_nanos, self.seq)
    }
}

impl PartialEq for BudgetedAction {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}

impl Eq for BudgetedAction {}

impl PartialOrd for BudgetedAction {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BudgetedAction {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// A `TargetCompleted` held until [`OtelMapper::finish`], so late tests and
/// budgeted actions still find the target open.
struct DeferredTarget {
    label: String,
    success: bool,
    tags: Vec<String>,
    event_time_nanos: Option<i64>,
}

/// Arguments for [`OtelMapper::on_test_result`].
pub struct TestResultEvent<'a> {
    pub label: &'a str,
    pub status: Option<&'a str>,
    pub attempt: Option<i32>,
    pub run: Option<i32>,
    pub shard: Option<i32>,
    pub cached: Option<bool>,
    pub strategy: Option<&'a str>,
    pub start_time_nanos: Option<i64>,
    pub duration_nanos: Option<i64>,
    pub hostname: Option<&'a str>,
    pub cached_remotely: Option<bool>,
}

/// Key for caching action span context for exec log enrichment.
/// Matches SpawnExec entries by target_label, mnemonic, and primary output.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct ActionSpanKey {
    pub target_label: String,
    pub mnemonic: String,
    pub primary_output: String,
}

/// Cached action span data for exec log enrichment.
/// Carries the SpanContext plus timing bounds so child spawn spans can be
/// clamped to the parent action's time range (required by Datadog's flame graph).
#[derive(Clone)]
pub struct ActionSpanInfo {
    pub span_context: SpanContext,
    pub start_nanos: Option<i64>,
    pub end_nanos: Option<i64>,
}

/// Live compact-exec-log tailer state.
///
/// Owned by [`OtelMapper`] while a compact log is being tailed. Dropping it
/// implicitly signals the tailer to shut down (via the `mpsc::Sender` drop),
/// but `finish()` does an orderly shutdown with an idle-progress drain window
/// and hard cap first so the post-`close()` tail can finish decoding.
pub(crate) struct ExecLogState {
    /// Filesystem path of the compact log, retained for diagnostic logging
    /// in case the tailer aborts mid-build and we need to point a human at
    /// the file.
    #[allow(dead_code)]
    pub(crate) path: PathBuf,
    /// Handle to the blocking-thread tailer task plus its mpsc receiver.
    pub(crate) handle: TailerHandle,
}

/// Action span kept alive (`span: Some`) when the compact exec log is enabled
/// so that arriving [`SpawnExec`] entries can backfill spawn-derived attrs
/// onto it before it ends. When the compact log is disabled, the span is
/// ended in `on_action_completed` and `span` is `None`; the cache entry then
/// only carries the `SpanContext` + bounds that the (soon-to-be-deleted)
/// post-build [`crate::exec_log::enrich_trace`] still consumes.
///
/// End triggers when `span` is `Some`:
///   1. `TargetCompleted` for `target_label` — deterministic boundary, Bazel
///      guarantees no more `ActionExecuted` events for that target after.
///   2. `OtelMapper::finish` fallback — drains the post-`close()` tail of the
///      compact log first, then force-ends everything still open.
pub struct OpenAction {
    /// SpanContext + timing bounds; cloned cheaply for child-span parent
    /// linking. Stays valid even after `span` has been ended.
    pub info: ActionSpanInfo,
    /// Live span handle, `None` once ended. The OTel SDK seals attribute
    /// mutations on end so we drop the handle to make that misuse obvious
    /// (subsequent `set_attribute` calls would silently no-op).
    pub span: Option<Span>,
    /// Parent target label, used by `end_open_actions_for_target` to flush
    /// every still-open action belonging to a freshly-completed target.
    pub target_label: String,
    /// Count of [`SpawnExec`] entries seen for this action so far. The first
    /// spawn backfills curated attrs onto the action span; subsequent ones
    /// (retries, dynamic-exec races) only emit child spawn spans and bump
    /// this counter. Surfaced as `bazel.action.spawn.count` at end time.
    pub spawn_count: u32,
}

/// Extract (start_nanos, end_nanos) from a `SpawnExec` via its
/// `SpawnMetrics.start_time` + `total_time`. Returns `None` when timing
/// data is absent.
impl ActionSpanKey {
    pub fn new(
        target_label: Option<&str>,
        mnemonic: Option<&str>,
        primary_output: Option<&str>,
    ) -> Self {
        Self {
            target_label: target_label.unwrap_or("").to_string(),
            mnemonic: mnemonic.unwrap_or("").to_string(),
            primary_output: primary_output.unwrap_or("").to_string(),
        }
    }
}

/// Metadata captured at `TargetConfigured` time.
///
/// Span creation is **deferred** until `TargetCompleted` so the mapper can
/// decide whether the target belongs under the root span or the "skipped"
/// parent span.  If an action arrives before the target completes, the
/// target span is lazily created under root (see
/// [`OtelMapper::ensure_target_span`]).
#[derive(Clone)]
struct ConfiguredTarget {
    kind: Option<String>,
    tags: Vec<String>,
    event_time_nanos: Option<i64>,
    test_size: Option<String>,
}

/// Maps BEP events to OpenTelemetry spans.
pub struct OtelMapper {
    tracer: Tracer,

    /// Root span context (`bazel.invocation`).
    root_context: Option<Context>,

    /// Targets whose `TargetConfigured` arrived but whose span has **not**
    /// yet been created.  Span creation is deferred until `TargetCompleted`
    /// so we can choose the correct parent (root vs. "skipped").
    configured_targets: HashMap<String, ConfiguredTarget>,

    /// Open target spans (created either lazily by an action or at
    /// `TargetCompleted` time), keyed by target label.
    target_contexts: HashMap<String, Context>,

    /// Labels whose currently-open target context is synthetic
    /// (action/test-driven, no observed TargetConfigured lifecycle).
    synthetic_target_labels: HashSet<String>,

    /// Latest observed child end for each open target.
    target_child_end_nanos: HashMap<String, i64>,

    /// Start timestamp of each target span (real or synthetic), keyed by
    /// normalized label. Used to keep child action/spawn spans from starting
    /// before the parent target they hang under (Datadog containment).
    target_start_nanos: HashMap<String, i64>,

    /// Targets whose lifecycle has reached a terminal event
    /// (`TargetCompleted` or skipped/aborted). Used to avoid recreating
    /// long-lived target contexts from late action/test events.
    closed_targets: HashSet<String>,

    /// Single `skipped` parent span grouping all skipped/aborted targets.
    /// Created lazily on first skipped target, ended in [`finish`].
    skipped_context: Option<Context>,

    /// Timestamp shared by every skipped target and the `skipped` span.
    skipped_at: Option<i64>,

    /// Cached configurations: config hash → mnemonic (e.g. `k8-fastbuild`).
    configurations: HashMap<String, String>,

    /// Cached command name from BuildStarted (for root span name).
    cached_command: Option<String>,

    /// Cached build patterns (for root span name).
    cached_patterns: Vec<String>,

    /// Whether every action of a target with a known cache bit was a hit;
    /// absent when none was known (Bazel 9 omits `strategy_details`).
    target_cached: HashMap<String, bool>,

    /// Receives BEP `Progress` output as log records; `None` drops it.
    logger: Option<Logger>,
    log_mode: LogMode,
    error_logs: progress::ErrorLogParser,
    all_logs: progress::AllLogs,
    /// Records emitted this invocation, capped at [`progress::MAX_LOG_RECORDS`].
    log_records: u64,
    suppressed_logs: u64,

    /// Cached exit code from BuildFinished (root span ends in [`finish`]).
    exit_code: Option<i32>,

    /// Conduit stopped before BuildFinished arrived; root ends as an error.
    shut_down: bool,

    /// Cached finish timestamp (nanos since epoch) from BuildFinished.
    finish_time_nanos: Option<i64>,

    /// Root span start (nanos since epoch) used when creating the span.
    /// Used with BuildMetrics wallTimeInMs to derive correct end for cached builds.
    root_span_start_nanos: Option<i64>,

    /// Invocation start as reported by Bazel (not clamped like the root span).
    build_start_nanos: Option<i64>,

    /// Root span end derived from start + wallTimeInMs when BuildMetrics provides it.
    /// Takes precedence over finish_time_nanos so duration matches Bazel's wall time.
    root_span_end_from_wall_nanos: Option<i64>,

    /// True once a compact-log tailer has been wired in (whether via
    /// [`Self::on_exec_log_detected`] in prod or a test helper). Drives
    /// the deferred-end gate in [`Self::on_action_completed`]: when set,
    /// action spans stay open until `TargetCompleted` / `finish()` so
    /// arriving spawns can backfill attrs onto them; when clear, action
    /// spans end immediately as in the pre-streaming codepath.
    pub(super) compact_streaming_active: bool,

    /// Live compact-exec-log tailer (spawned on `on_exec_log_detected`).
    /// `None` if the compact log isn't enabled — in that case action spans
    /// end immediately in `on_action_completed` and no spawn child spans
    /// or attribute backfill happens.
    exec_log_state: Option<ExecLogState>,

    /// Workspace directory from BuildStarted (for resolving relative exec log path).
    workspace_directory: Option<PathBuf>,

    /// Bazel client's working directory from BuildStarted; Bazel resolves
    /// relative output paths against it.
    working_directory: Option<PathBuf>,

    /// Operator fence (`--workspace-root`) for all paths supplied by BES
    /// clients. Unset, each trace's own workspace directory is its boundary.
    workspace_root: Option<PathBuf>,

    /// Pending workspace canonicalization and `.git` / `MODULE.bazel`
    /// discovery running on a detached OS thread so stuck filesystems neither
    /// block Tokio workers nor hang `Runtime::drop`, and dropping the receiver
    /// prevents late tracer writes.
    workspace_metadata_pending: Option<WorkspaceMetadataPending>,
    /// Raw compact exec-log path received while workspace canonicalization is
    /// still in flight; resolved and started once discovery finishes or times out.
    pending_exec_log: Option<PathBuf>,

    #[cfg(test)]
    workspace_metadata_thread: std::sync::Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>,
    #[cfg(test)]
    workspace_metadata_hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    workspace_metadata_after_send: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    workspace_metadata_thread_limit: usize,
    #[cfg(test)]
    workspace_metadata_active_threads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    workspace_metadata_buffer_cap: usize,

    /// Action spans, keyed by (target_label, mnemonic, primary_output). Only
    /// populated while compact exec-log streaming is active, holding live
    /// spans open until `finish()` so arriving `SpawnExec` entries can
    /// backfill spawn-derived attrs onto them.
    action_span_cache: HashMap<ActionSpanKey, OpenAction>,
    /// Keys of the still-open entries above, by target label.
    open_actions_by_target: HashMap<String, Vec<ActionSpanKey>>,

    /// SpawnExecs that arrived before their parent action reached
    /// [`Self::action_span_cache`], indexed by their deterministic
    /// `(target_label, mnemonic, primary_output)` key.
    ///
    /// zstd-jni flushes ~128 KiB chunks asynchronously to BEP, so a chunk can
    /// deliver spawns whose `ActionExecuted` is still in flight on the stream.
    /// `on_action_completed` flushes only its own key; remaining entries are
    /// synthesised at [`Self::finish`].
    pending_spawns: HashMap<ActionSpanKey, Vec<SpawnExec>>,
    /// Other candidate keys of multi-output pending spawns -> the key they are
    /// filed under, so an action whose primary output isn't the first one
    /// still claims them.
    pending_spawn_aliases: HashMap<ActionSpanKey, ActionSpanKey>,

    /// Count of SpawnExec entries received from the tailer. Surfaced as
    /// `bazel.exec_log.spawns_received` on the `tailer_finished` root-span
    /// event so a trace consumer can see whether the tailer produced data
    /// without grep'ing conduit's logs.
    compact_spawns_received: u64,

    /// Trace emission policy, consulted at every span choke point (actions,
    /// spawns in [`Self::apply_spawn_to_action`], orphan synthesis, and target
    /// completion). `Full` until the router sets the CLI policy.
    trace_policy: crate::state::TracePolicy,

    /// Lightweight only: successful actions, min-heap by duration, capped at
    /// the policy's `max_action_spans`. Emitted at [`Self::finish`].
    action_budget: BinaryHeap<Reverse<BudgetedAction>>,
    action_seq: u64,
    deferred_tests: BTreeMap<String, Vec<test_results::DeferredTest>>,
    pending_test_summaries: HashMap<String, Vec<KeyValue>>,
    /// Keys of actions currently in `action_budget`, so evicting a sibling
    /// sharing an output alias does not discard a kept action's spawns.
    budget_keys: HashMap<ActionSpanKey, usize>,
    /// Keys of actions the budget dropped, so their exec-log spawns aren't
    /// resurrected as orphans.
    budget_dropped: HashSet<ActionSpanKey>,
    /// Targets completed at [`Self::finish`]. Keyed by label: completions in
    /// several configurations share one span.
    deferred_targets: HashMap<String, DeferredTarget>,

    /// Spans dropped by the lightweight profile, surfaced on the root span at
    /// [`Self::finish`] so operators can see how much volume was cut.
    suppressed_actions: u64,
    suppressed_spawns: u64,
    suppressed_targets: u64,
    fetch_count: u64,
    fetch_failed: u64,

    /// Scrubs sensitive values out of command-line attributes before they
    /// hit the exporter. See [`crate::otel::redact`].
    redactor: Redactor,

    /// Per-message cap applied when parsing the execution log. Initialised
    /// from [`crate::exec_log::DEFAULT_EXECLOG_MAX_MESSAGE_BYTES`]; the CLI
    /// can override via `--exec-log-max-message-mib`.
    exec_log_max_message_bytes: usize,

    /// Total decompressed-bytes cap applied to the compact execution log.
    /// Initialised from
    /// [`crate::exec_log::DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES`]; the CLI
    /// can override via `--exec-log-max-decompressed-mib`. Defends against
    /// a zstd zip-bomb whose payload count would OOM the in-memory
    /// `Vec<SpawnExec>` even after the per-message cap is enforced.
    exec_log_max_decompressed_bytes: usize,
}

impl OtelMapper {
    pub fn new(tracer: Tracer, logger: Option<Logger>) -> Self {
        Self {
            tracer: tracer.scoped(),
            root_context: None,
            configured_targets: HashMap::new(),
            target_contexts: HashMap::new(),
            synthetic_target_labels: HashSet::new(),
            target_child_end_nanos: HashMap::new(),
            target_start_nanos: HashMap::new(),
            closed_targets: HashSet::new(),
            skipped_context: None,
            skipped_at: None,
            configurations: HashMap::new(),
            cached_command: None,
            cached_patterns: Vec::new(),
            target_cached: HashMap::new(),
            logger,
            log_mode: LogMode::default(),
            error_logs: progress::ErrorLogParser::default(),
            all_logs: progress::AllLogs::default(),
            log_records: 0,
            suppressed_logs: 0,
            exit_code: None,
            shut_down: false,
            finish_time_nanos: None,
            root_span_start_nanos: None,
            build_start_nanos: None,
            root_span_end_from_wall_nanos: None,
            compact_streaming_active: false,
            exec_log_state: None,
            action_span_cache: HashMap::new(),
            open_actions_by_target: HashMap::new(),
            pending_spawns: HashMap::new(),
            pending_spawn_aliases: HashMap::new(),
            compact_spawns_received: 0,
            workspace_directory: None,
            working_directory: None,
            workspace_root: None,
            workspace_metadata_pending: None,
            pending_exec_log: None,
            #[cfg(test)]
            workspace_metadata_thread: std::sync::Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            workspace_metadata_hook: None,
            #[cfg(test)]
            workspace_metadata_after_send: None,
            #[cfg(test)]
            workspace_metadata_thread_limit: MAX_CONCURRENT_WORKSPACE_METADATA_THREADS,
            #[cfg(test)]
            workspace_metadata_active_threads: std::sync::Arc::new(
                std::sync::atomic::AtomicUsize::new(0),
            ),
            #[cfg(test)]
            workspace_metadata_buffer_cap: PENDING_METADATA_BUFFER_CAP,
            trace_policy: crate::state::TracePolicy::new(
                crate::state::TraceProfile::Full,
                crate::state::DEFAULT_TRACE_MIN_DURATION_MS,
                crate::state::DEFAULT_MAX_ACTION_SPANS,
            ),
            action_budget: BinaryHeap::new(),
            action_seq: 0,
            deferred_tests: BTreeMap::new(),
            pending_test_summaries: HashMap::new(),
            budget_keys: HashMap::new(),
            budget_dropped: HashSet::new(),
            deferred_targets: HashMap::new(),
            suppressed_actions: 0,
            suppressed_spawns: 0,
            suppressed_targets: 0,
            fetch_count: 0,
            fetch_failed: 0,
            redactor: Redactor::default_enabled(),
            exec_log_max_message_bytes: crate::exec_log::DEFAULT_EXECLOG_MAX_MESSAGE_BYTES,
            exec_log_max_decompressed_bytes:
                crate::exec_log::DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES,
        }
    }

    /// Override the default redactor (e.g. to disable scrubbing or to
    /// supply a custom name pattern list from the CLI).
    pub fn with_redactor(mut self, redactor: Redactor) -> Self {
        self.redactor = redactor;
        self
    }

    pub fn with_log_mode(mut self, mode: LogMode) -> Self {
        self.log_mode = mode;
        self
    }

    pub fn with_workspace_root(mut self, root: impl Into<Option<PathBuf>>) -> Self {
        self.workspace_root = root.into();
        self
    }

    /// Boundary for reads of client-supplied paths in this trace.
    fn trusted_root(&self) -> Option<&std::path::Path> {
        self.workspace_root
            .as_deref()
            .or(self.workspace_directory.as_deref())
    }

    /// Override the per-message cap used when parsing the execution log.
    /// `0` is rejected silently (kept at default) -- the parser uses
    /// `Vec::resize` against this value, so an explicit floor avoids
    /// surprising allocations for misconfigured callers.
    pub fn with_exec_log_max_message_bytes(mut self, bytes: usize) -> Self {
        if bytes > 0 {
            self.exec_log_max_message_bytes = bytes;
        }
        self
    }

    /// Override the decompressed-bytes cap used when parsing the compact
    /// execution log. `0` is rejected silently (kept at default) for the
    /// same reason as [`Self::with_exec_log_max_message_bytes`]: a
    /// zero-budget reader would error immediately on the first byte.
    pub fn with_exec_log_max_decompressed_bytes(mut self, bytes: usize) -> Self {
        if bytes > 0 {
            self.exec_log_max_decompressed_bytes = bytes;
        }
        self
    }

    // =====================================================================
    // Private helpers
    // =====================================================================

    /// Clamp a `(start, end)` pair to the current invocation's window.
    ///
    /// Bazel preserves the original execution timestamps on cached
    /// `ActionExecuted` events and propagates them up to per-target metadata,
    /// so a build that replays a cache from weeks ago can produce spans whose
    /// `start_time` predates the invocation by days. Applying this at every
    /// site that hands BEP-supplied nanos to `with_start_time` /
    /// `end_with_timestamp` keeps every span within the root's window.
    fn clamp_to_invocation(
        &self,
        start: Option<i64>,
        end: Option<i64>,
    ) -> (Option<i64>, Option<i64>) {
        clamp_time_range(
            start,
            end,
            self.root_span_start_nanos,
            // Until the build finishes we don't know the root end. Cache hits
            // can carry timestamps outside this invocation's window; fall back
            // to wall-clock now as an upper bound since nothing can end in the
            // future.
            self.root_span_end_from_wall_nanos
                .or(self.finish_time_nanos)
                .or_else(wall_clock_now_nanos),
        )
    }

    /// Remember the earliest start of the currently-open target span for
    /// `label`, so untimed children can still be anchored inside it.
    pub(super) fn record_target_start(&mut self, label: &str, start_nanos: Option<i64>) {
        if let Some(nanos) = start_nanos {
            self.target_start_nanos
                .entry(label.to_string())
                .and_modify(|current| *current = (*current).min(nanos))
                .or_insert(nanos);
        }
    }

    /// Start of the target span a child hangs under, if known.
    pub(super) fn target_start_for(&self, label: &str) -> Option<i64> {
        self.target_start_nanos.get(label).copied()
    }

    /// Anchor a child span's start against `label`'s target span.
    ///
    /// When the child has a timestamp and `label` has a live target span in
    /// `target_contexts`, expands both the live span and the recorded start
    /// backward to cover the child, never earlier than the invocation root's
    /// start. Falls back to the recorded target start when the child has no
    /// timestamp, or clamps to it when no live target span exists.
    pub(super) fn expand_target_start(
        &mut self,
        label: &str,
        child_start: Option<i64>,
    ) -> Option<i64> {
        let Some(start) = child_start else {
            return self.target_start_for(label);
        };
        let start = self
            .clamp_to_invocation(Some(start), None)
            .0
            .unwrap_or(start);
        if let Some(cx) = self.target_contexts.get(label) {
            cx.span().expand_start(nanos_to_system_time(start));
            self.record_target_start(label, Some(start));
            Some(start)
        } else {
            Some(self.target_start_for(label).map_or(start, |t| start.max(t)))
        }
    }

    /// End of the (synthetic) target span a child hangs under, if known.
    pub(super) fn target_end_for(&self, label: &str) -> Option<i64> {
        if !self.synthetic_target_labels.contains(label) {
            return None;
        }
        self.target_child_end_nanos.get(label).copied()
    }

    /// Set an attribute on the root span (no-op if root span not yet created).
    fn set_root_attr(&self, kv: KeyValue) {
        if let Some(cx) = &self.root_context {
            cx.span().set_attribute(kv);
        }
    }

    /// Add an event to the root span (no-op if root span not yet created).
    fn add_root_event(&self, name: &'static str, attrs: Vec<KeyValue>) {
        if let Some(cx) = &self.root_context {
            cx.span().add_event(name, attrs);
        }
    }

    /// Build a child span with the given attributes; does **not** end it.
    /// Callers either end it immediately (today's default for everything
    /// except deferred action spans) or hold the handle open and end it later.
    fn build_child_span(
        &self,
        parent: &Context,
        name: String,
        kind: SpanKind,
        attrs: Vec<KeyValue>,
        start_time: Option<i64>,
    ) -> Span {
        let mut builder = self
            .tracer
            .span_builder(name)
            .with_kind(kind)
            .with_attributes(attrs);
        if let Some(nanos) = start_time {
            builder = builder.with_start_time(nanos_to_system_time(nanos));
        }
        self.tracer.build_with_context(builder, parent)
    }

    /// Lazily create a group span (e.g. "skipped targets") under the root
    /// span. Returns the existing context if already created.
    fn ensure_group_span(
        slot: &mut Option<Context>,
        root_context: &Option<Context>,
        tracer: &Tracer,
        name: &'static str,
        operation: &'static str,
        start_nanos: Option<i64>,
    ) {
        if slot.is_some() {
            return;
        }
        if let Some(root_cx) = root_context {
            let mut builder = tracer
                .span_builder(name)
                .with_kind(SpanKind::Internal)
                .with_attributes(vec![KeyValue::new(OPERATION_NAME, operation)]);
            // Without an explicit start the span would begin at "now", after
            // its first child's event time when events are processed late.
            if let Some(nanos) = start_nanos {
                builder = builder.with_start_time(nanos_to_system_time(nanos));
            }
            let span = tracer.build_with_context(builder, root_cx);
            *slot = Some(Context::new().with_span(span));
            debug!("Created '{name}' parent span");
        }
    }

    // =====================================================================
    // Progress events
    // =====================================================================

    /// Progress with stderr/stdout -> log records filtered by [`LogMode`],
    /// correlated with the root span.
    pub fn on_progress(
        &mut self,
        stderr: Option<&str>,
        stdout: Option<&str>,
        event_time_nanos: Option<i64>,
    ) {
        progress::handle_progress(self, stderr, stdout, event_time_nanos);
    }

    // =====================================================================
    // Build metadata
    // =====================================================================

    /// BuildMetadata: `REPO_URL`, `COMMIT_SHA` and `BRANCH` become `vcs.*` /
    /// `git.*` on every span, other keys `bazel.metadata.<KEY>` on the root.
    /// Spans that already ended are not updated; Bazel posts this event in
    /// `beforeCommand`, ahead of any target, action or test.
    pub fn on_build_metadata(&mut self, metadata: &crate::build_event_stream::BuildMetadata) {
        for (key, value) in &metadata.metadata {
            match key.as_str() {
                "REPO_URL" => self.set_repository_url(value),
                "COMMIT_SHA" => {
                    self.set_vcs_attrs([VCS_REF_HEAD_REVISION, GIT_COMMIT_SHA], value.clone())
                }
                "BRANCH" => self.set_vcs_attrs([VCS_REF_HEAD_NAME, GIT_BRANCH], value.clone()),
                _ => {
                    let scrubbed = self.redactor.scrub_value_by_name(key, value);
                    let scrubbed = strip_url_credentials(&scrubbed);
                    self.set_root_attr(KeyValue::new(format!("bazel.metadata.{key}"), scrubbed));
                }
            }
        }
    }

    fn start_workspace_metadata_discovery(&mut self, requested: PathBuf) {
        self.clear_workspace_metadata_pending();
        let workspace_root = self.workspace_root.clone();
        #[cfg(test)]
        let thread_slot = self.workspace_metadata_thread.clone();
        #[cfg(test)]
        let hook = self.workspace_metadata_hook.clone();
        #[cfg(test)]
        let after_send = self.workspace_metadata_after_send.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            #[cfg(test)]
            let permit = WorkspaceMetadataThreadPermit::try_acquire(
                self.workspace_metadata_active_threads.clone(),
                self.workspace_metadata_thread_limit,
            );
            #[cfg(not(test))]
            let permit = WorkspaceMetadataThreadPermit::try_acquire(
                MAX_CONCURRENT_WORKSPACE_METADATA_THREADS,
            );
            let Some(permit) = permit else {
                #[cfg(test)]
                let limit = self.workspace_metadata_thread_limit;
                #[cfg(not(test))]
                let limit = MAX_CONCURRENT_WORKSPACE_METADATA_THREADS;
                warn!(
                    max = limit,
                    "Too many concurrent workspace metadata threads; skipping .git fallback"
                );
                let fallback = requested
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string);
                self.abandon_workspace_metadata(fallback);
                return;
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let requested_fallback = requested.clone();
            let spawned = std::thread::Builder::new()
                .name("conduit-workspace-meta".into())
                .spawn(move || {
                    let _permit = permit;
                    #[cfg(test)]
                    {
                        *thread_slot.lock().unwrap() = Some(std::thread::current().id());
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    let result =
                        resolve_and_discover_workspace(requested, workspace_root.as_deref());
                    let _ = tx.send(result);
                    #[cfg(test)]
                    if let Some(after_send) = after_send {
                        after_send();
                    }
                });
            match spawned {
                Ok(_) => {
                    #[cfg(test)]
                    let cap = self.workspace_metadata_buffer_cap;
                    #[cfg(not(test))]
                    let cap = PENDING_METADATA_BUFFER_CAP;
                    let fallback_repo_name = requested_fallback
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_string);
                    self.tracer.hold_telemetry(cap);
                    self.workspace_metadata_pending = Some(WorkspaceMetadataPending {
                        rx,
                        deadline: std::time::Instant::now()
                            + finalization::WORKSPACE_METADATA_WAIT_TIMEOUT,
                        fallback_repo_name,
                    });
                }
                Err(err) => {
                    warn!(
                        error = %safe(&err.to_string()),
                        "Failed to spawn workspace metadata thread; skipping .git fallback"
                    );
                    let fallback = requested_fallback
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_string);
                    self.abandon_workspace_metadata(fallback);
                }
            }
            return;
        }
        #[cfg(test)]
        {
            *self.workspace_metadata_thread.lock().unwrap() = Some(std::thread::current().id());
            if let Some(hook) = &self.workspace_metadata_hook {
                hook();
            }
        }
        let result = resolve_and_discover_workspace(requested, workspace_root.as_deref());
        self.apply_workspace_discovery(result);
    }

    fn apply_workspace_discovery(&mut self, result: WorkspaceDiscoveryResult) {
        if let Some(path) = result.workspace_dir {
            self.workspace_directory = Some(path);
        } else {
            let root = self
                .workspace_root
                .as_deref()
                .unwrap_or(std::path::Path::new(""));
            warn!(
                workspace = %safe(&result.requested_dir.display().to_string()),
                root = %safe(&root.display().to_string()),
                "Ignoring workspace that is missing or outside --workspace-root"
            );
        }
        apply_workspace_metadata(&self.tracer, result.metadata);
        self.tracer.release_held_telemetry();
        if let Some(path) = self.pending_exec_log.take() {
            self.start_exec_log_from_path(path);
        }
    }

    /// Non-blocking poll of in-flight workspace metadata discovery; applies
    /// defaults, releases buffered telemetry, and starts any deferred exec-log
    /// tailer once ready or past deadline.
    pub(crate) fn poll_workspace_metadata(&mut self) {
        let Some(pending) = self.workspace_metadata_pending.as_mut() else {
            return;
        };
        match pending.rx.try_recv() {
            Ok(result) => {
                self.workspace_metadata_pending = None;
                self.apply_workspace_discovery(result);
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                self.abandon_workspace_metadata(None);
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                if std::time::Instant::now() >= pending.deadline {
                    warn!("Timed out waiting for workspace metadata discovery");
                    self.abandon_workspace_metadata(None);
                }
            }
        }
    }

    fn abandon_workspace_metadata(&mut self, fallback_repo_name: Option<String>) {
        let taken = self.workspace_metadata_pending.take();
        let fallback = fallback_repo_name.or_else(|| taken.and_then(|p| p.fallback_repo_name));
        if let Some(name) = fallback {
            self.tracer
                .set_shared_attribute_default(KeyValue::new(VCS_REPOSITORY_NAME, name));
        }
        self.tracer.release_held_telemetry();
        // Do not run synchronous filesystem checks on the Tokio worker after a
        // workspace discovery timeout or hang; cancel deferred streaming instead.
        if let Some(path) = self.pending_exec_log.take() {
            warn!(
                path = %safe(&path.display().to_string()),
                "Skipping compact exec log tailer because workspace discovery did not complete"
            );
            self.cancel_pending_compact_streaming();
        }
    }

    fn clear_workspace_metadata_pending(&mut self) {
        self.pending_exec_log = None;
        self.workspace_metadata_pending = None;
        self.tracer.release_held_telemetry();
    }

    fn set_repository_url(&self, url: &str) {
        let url = strip_url_credentials(url);
        if let Some(name) = repository_name_from_url(&url) {
            self.tracer
                .set_shared_attribute(KeyValue::new(VCS_REPOSITORY_NAME, name));
        }
        self.set_vcs_attrs([VCS_REPOSITORY_URL, GIT_REPOSITORY_URL], url);
    }

    fn set_vcs_attrs(&self, keys: [&'static str; 2], value: String) {
        if value.is_empty() {
            return;
        }
        for key in keys {
            self.tracer
                .set_shared_attribute(KeyValue::new(key, value.clone()));
        }
    }

    // =====================================================================
    // Build finish / metrics
    // =====================================================================

    /// BuildFinished → record exit code and finish time (root span is ended in [`finish`]).
    pub fn on_build_finished(
        &mut self,
        exit_code: Option<i32>,
        finish_time_nanos: Option<i64>,
        exit_code_name: Option<&str>,
    ) {
        self.exit_code = exit_code;
        self.finish_time_nanos = finish_time_nanos;

        if let Some(code) = exit_code {
            self.set_root_attr(KeyValue::new(BAZEL_EXIT_CODE, code as i64));
        }
        if let Some(name) = exit_code_name {
            self.set_root_attr(KeyValue::new(BAZEL_EXIT_CODE_NAME, name.to_string()));
        }
    }

    /// Conduit is shutting down mid-build: mark the root so [`finish`] ends it
    /// as an error instead of a silently truncated trace.
    pub fn on_shutdown(&mut self) {
        if self.root_context.is_some() && self.exit_code.is_none() && !self.shut_down {
            self.shut_down = true;
            self.add_root_event("conduit.shutdown", Vec::new());
        }
    }

    /// BuildMetrics → add metrics attributes to root span.
    pub fn on_build_metrics(&mut self, metrics: &crate::build_event_stream::BuildMetrics) {
        metrics::apply_build_metrics(self, metrics);
    }

    // =====================================================================
    // State management
    // =====================================================================

    /// Reset all mapper state for a new build invocation.
    pub fn reset(&mut self) {
        self.clear_workspace_metadata_pending();
        if let Some(cx) = self.root_context.take() {
            cx.span().end();
        }
        if let Some(cx) = self.skipped_context.take() {
            cx.span().end();
        }
        self.skipped_at = None;
        for (_, cx) in self.target_contexts.drain() {
            cx.span().end();
        }
        self.tracer = self.tracer.scoped();
        self.configured_targets.clear();
        self.synthetic_target_labels.clear();
        self.target_child_end_nanos.clear();
        self.target_start_nanos.clear();
        self.closed_targets.clear();
        self.configurations.clear();
        self.cached_command = None;
        self.cached_patterns.clear();
        self.target_cached.clear();
        self.error_logs = progress::ErrorLogParser::default();
        self.all_logs = progress::AllLogs::default();
        self.log_records = 0;
        self.suppressed_logs = 0;
        self.exit_code = None;
        self.shut_down = false;
        self.finish_time_nanos = None;
        self.root_span_start_nanos = None;
        self.build_start_nanos = None;
        self.root_span_end_from_wall_nanos = None;
        if let Some(state) = self.exec_log_state.take() {
            state.handle.shutdown();
        }
        self.compact_streaming_active = false;
        self.action_span_cache.clear();
        self.open_actions_by_target.clear();
        self.pending_spawns.clear();
        self.pending_spawn_aliases.clear();
        self.compact_spawns_received = 0;
        #[cfg(test)]
        {
            *self.workspace_metadata_thread.lock().unwrap() = None;
        }
        self.workspace_directory = None;
        self.working_directory = None;
        self.action_budget.clear();
        self.deferred_tests.clear();
        self.pending_test_summaries.clear();
        self.action_seq = 0;
        self.budget_keys.clear();
        self.budget_dropped.clear();
        self.deferred_targets.clear();
        self.suppressed_actions = 0;
        self.suppressed_spawns = 0;
        self.suppressed_targets = 0;
        self.fetch_count = 0;
        self.fetch_failed = 0;
    }

    /// Set the trace policy and mirror the profile onto the root span.
    pub fn set_trace_policy(&mut self, policy: crate::state::TracePolicy) {
        self.trace_policy = policy;
        self.set_root_attr(KeyValue::new(
            BAZEL_TRACE_PROFILE,
            policy.profile().as_str(),
        ));
    }

    // =====================================================================
    // Finalization
    // =====================================================================

    /// Signal shutdown, then drain the compact-log tailer channel with a
    /// bounded budget so the post-`close()` final chunk can still be consumed.
    ///
    /// Why a budget and not an unbounded await: the tailer is a separate
    /// blocking thread driving zstd decode. By the time `finish()` is
    /// called Bazel has already invoked `close()` on the spawn-log stream
    /// (it happens in `SpawnLogModule.afterCommand` before
    /// `BuildCompleteEvent` is published), so the final chunk + frame
    /// terminator are guaranteed to be on disk; the only question is
    /// whether the tailer has consumed and forwarded them yet. An idle
    /// timeout reset on each arriving spawn lets long zstd decodes finish
    /// while a hard cap (tightened on SIGTERM shutdown) prevents unbounded
    /// hangs.
    fn drain_and_stop_tailer(&mut self) -> Option<Result<(), String>> {
        finalization::drain_and_stop_tailer(self)
    }

    /// Await any in-flight `.git` / `MODULE.bazel` metadata read and release
    /// buffered spans. No-op when none is pending.
    pub async fn wait_workspace_metadata(&mut self) {
        finalization::wait_workspace_metadata_async(self, None).await;
    }

    /// Asynchronously shut down and drain the compact-log tailer channel with
    /// the same bounded budget as [`Self::drain_and_stop_tailer`], yielding
    /// to Tokio instead of blocking an async worker thread.
    ///
    /// Call before [`Self::finish`] from async contexts; `finish()` then sees
    /// no active tailer and skips the synchronous fallback.
    pub async fn drain_exec_log(&mut self) -> Option<Result<(), String>> {
        let _finalizing = self.tracer.enter_finalization();
        finalization::wait_workspace_metadata_async(self, None).await;
        finalization::drain_and_stop_tailer_async(self, None).await
    }

    pub(crate) async fn drain_exec_log_until(
        &mut self,
        stop: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Option<Result<(), String>> {
        let _finalizing = self.tracer.enter_finalization();
        finalization::wait_workspace_metadata_async(self, Some(&mut *stop)).await;
        finalization::drain_and_stop_tailer_async(self, Some(stop)).await
    }

    /// Build synthetic parent action spans for spawns left in
    /// [`Self::pending_spawns`] after `drain_and_stop_tailer`. These are
    /// spawns whose `ActionExecuted` never arrived on BEP — most commonly
    /// because the user passed `--nobuild_event_publish_all_actions` and
    /// the action was a non-failure. Group by
    /// `(target_label, mnemonic, primary_output)` to mirror the on-disk
    /// shape; emit child spawn spans under each synthetic parent and
    /// backfill the same curated attrs onto it.
    fn synthesise_orphan_actions(&mut self, budget: usize) {
        finalization::synthesise_orphan_actions(self, budget);
    }

    /// Finalize and end every action span still held open in
    /// [`Self::action_span_cache`]. Called from `finish()` after the tailer
    /// drain and orphan synthesis, so spawn counts reflect the complete
    /// compact-log stream.
    fn finalize_and_end_remaining_open_actions(&mut self) {
        finalization::finalize_and_end_remaining_open_actions(self);
    }

    /// Root end used when no `BuildFinished` arrived.
    pub fn default_finish_time(&mut self, nanos: Option<i64>) {
        self.finish_time_nanos = self.finish_time_nanos.or(nanos);
    }

    /// End all remaining spans (call after last BEP event).
    pub fn finish(&mut self) {
        let _finalizing = self.tracer.enter_finalization();
        finalization::wait_workspace_metadata_sync(self);
        let effective_end = self
            .root_span_end_from_wall_nanos
            .or(self.finish_time_nanos);

        // Drain the compact-log tailer's post-`close()` final chunk before
        // sealing any spans. zstd-jni's 128 KiB input buffer means the last
        // batch of spawns only hits disk when Bazel runs `close()` on the
        // log stream — which happens before BuildCompleteEvent is emitted,
        // but the chunk + frame terminator may still be in flight through
        // the tailer's mpsc when we get here.
        self.drain_and_stop_tailer();

        // Budgeted actions, tests and orphan actions go out before the (deferred) targets
        // complete, so they find their target open and only targets left
        // empty are suppressed.
        let kept = self.emit_deferred_children();
        self.apply_pending_test_summaries();

        // Anything still buffered after the drain never matched a BEP
        // ActionExecuted (e.g. `--build_event_publish_all_actions=false`).
        // Synthesise parent action spans for them.
        self.synthesise_orphan_actions(self.trace_policy.max_action_spans().saturating_sub(kept));

        let mut deferred: Vec<_> = std::mem::take(&mut self.deferred_targets)
            .into_values()
            .collect();
        deferred
            .sort_by(|a, b| (a.event_time_nanos, &a.label).cmp(&(b.event_time_nanos, &b.label)));
        for t in deferred {
            self.complete_target(&t.label, t.success, &t.tags, t.event_time_nanos);
        }

        // Finalise action-level spawn summaries only after the tailer has
        // fully drained, so late chunk arrivals still count.
        self.finalize_and_end_remaining_open_actions();

        // End any remaining target spans (lazily created but never completed).
        let labels: Vec<String> = self.target_contexts.keys().cloned().collect();
        for label in labels {
            if let Some(cx) = self.target_contexts.remove(&label) {
                cx.span().set_status(Status::Unset);
                let is_synthetic = self.synthetic_target_labels.remove(&label);
                self.target_start_nanos.remove(&label);
                let target_end = if is_synthetic {
                    self.target_child_end_nanos.remove(&label).or(effective_end)
                } else {
                    effective_end
                };
                if let Some(nanos) = target_end {
                    cx.span().end_with_timestamp(nanos_to_system_time(nanos));
                } else {
                    cx.span().end();
                }
                if is_synthetic {
                    debug!(label = %safe(&label), "Force-ended synthetic target span");
                } else {
                    warn!(label = %safe(&label), "Force-ended orphaned target span");
                }
            }
        }

        // Warn about configured targets that never got a completed/aborted event.
        for label in self.configured_targets.keys() {
            warn!(
                label = %safe(label),
                "Target was configured but never completed or skipped"
            );
        }
        self.configured_targets.clear();

        if let Some(cx) = self.skipped_context.take() {
            cx.span().set_status(Status::Unset);
            let end = self.skipped_at.take().or(effective_end);
            if let Some(nanos) = end {
                cx.span().end_with_timestamp(nanos_to_system_time(nanos));
            } else {
                cx.span().end();
            }
            debug!("Ended 'skipped targets' span");
        }

        progress::flush_progress(self);

        // Surface how much the lightweight profile trimmed (always set, even
        // when zero, so dashboards can rely on the attribute existing).
        self.set_root_attr(KeyValue::new(
            BAZEL_TRACE_SUPPRESSED_ACTIONS,
            self.suppressed_actions as i64,
        ));
        self.set_root_attr(KeyValue::new(
            BAZEL_TRACE_SUPPRESSED_SPAWNS,
            self.suppressed_spawns as i64,
        ));
        self.set_root_attr(KeyValue::new(
            BAZEL_TRACE_SUPPRESSED_TARGETS,
            self.suppressed_targets as i64,
        ));
        self.set_root_attr(KeyValue::new(
            BAZEL_TRACE_SUPPRESSED_LOGS,
            self.suppressed_logs as i64,
        ));
        self.set_root_attr(KeyValue::new(BAZEL_FETCH_COUNT, self.fetch_count as i64));
        self.set_root_attr(KeyValue::new(BAZEL_FETCH_FAILED, self.fetch_failed as i64));

        // End root span with proper status + timestamp.
        if let Some(cx) = self.root_context.take() {
            let status = match self.exit_code {
                Some(0) => Status::Ok,
                Some(code) => Status::Error {
                    description: Cow::Owned(format!("exit code {code}")),
                },
                None if self.shut_down => {
                    Status::error("conduit shut down before the build finished")
                }
                None => Status::Unset,
            };
            cx.span().set_status(status);

            if let Some(nanos) = effective_end {
                cx.span().end_with_timestamp(nanos_to_system_time(nanos));
            } else {
                cx.span().end();
            }

            info!(
                log_records = self.log_records,
                suppressed_logs = self.suppressed_logs,
                "Root span ended (exit_code={:?})",
                self.exit_code
            );
        }
    }
}

/// Upper bound on telemetry items (spans and logs) held while waiting for
/// background workspace metadata discovery so a hung filesystem cannot grow
/// memory without bound.
const PENDING_METADATA_BUFFER_CAP: usize = 4_096;

/// Cap concurrent detached `.git` / `MODULE.bazel` reader threads so a hung
/// filesystem across many invocations cannot exhaust OS thread limits.
const MAX_CONCURRENT_WORKSPACE_METADATA_THREADS: usize = 8;
#[cfg(not(test))]
static ACTIVE_WORKSPACE_METADATA_THREADS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(not(test))]
struct WorkspaceMetadataThreadPermit;

#[cfg(not(test))]
impl WorkspaceMetadataThreadPermit {
    fn try_acquire(limit: usize) -> Option<Self> {
        ACTIVE_WORKSPACE_METADATA_THREADS
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| (cur < limit).then_some(cur + 1),
            )
            .ok()
            .map(|_| Self)
    }
}

#[cfg(not(test))]
impl Drop for WorkspaceMetadataThreadPermit {
    fn drop(&mut self) {
        ACTIVE_WORKSPACE_METADATA_THREADS.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
struct WorkspaceMetadataThreadPermit {
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl WorkspaceMetadataThreadPermit {
    fn try_acquire(
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        limit: usize,
    ) -> Option<Self> {
        counter
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| (cur < limit).then_some(cur + 1),
            )
            .ok()
            .map(|_| Self { counter })
    }
}

#[cfg(test)]
impl Drop for WorkspaceMetadataThreadPermit {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

struct WorkspaceMetadataPending {
    rx: tokio::sync::oneshot::Receiver<WorkspaceDiscoveryResult>,
    deadline: std::time::Instant,
    fallback_repo_name: Option<String>,
}

impl Drop for OtelMapper {
    fn drop(&mut self) {
        self.clear_workspace_metadata_pending();
    }
}

fn apply_workspace_metadata(tracer: &Tracer, metadata: WorkspaceMetadata) {
    if let Some(name) = metadata.repo_name {
        tracer.set_shared_attribute_default(KeyValue::new(VCS_REPOSITORY_NAME, name));
    }
    if let Some(url) = metadata.git.url {
        let url = strip_url_credentials(&url);
        if !url.is_empty() {
            for key in [VCS_REPOSITORY_URL, GIT_REPOSITORY_URL] {
                tracer.set_shared_attribute_default(KeyValue::new(key, url.clone()));
            }
        }
    }
    if let Some(sha) = metadata.git.commit
        && !sha.is_empty()
    {
        for key in [VCS_REF_HEAD_REVISION, GIT_COMMIT_SHA] {
            tracer.set_shared_attribute_default(KeyValue::new(key, sha.clone()));
        }
    }
    if let Some(branch) = metadata.git.branch
        && !branch.is_empty()
    {
        for key in [VCS_REF_HEAD_NAME, GIT_BRANCH] {
            tracer.set_shared_attribute_default(KeyValue::new(key, branch.clone()));
        }
    }
}

#[cfg(test)]
mod tests;
