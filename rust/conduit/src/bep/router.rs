// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! BEP event router
//!
//! Dispatches incoming Bazel Build Event Protocol (BEP) events to the
//! [`OtelMapper`] for span creation and keeps a per-invocation [`Summary`].
//!
//! [`EventRouter::route_build_event`] receives decoded `BuildEvent` protos,
//! from the gRPC server or from a binary BEP file replay.
//!
//! Per-invocation attributes (`bazel.invocation_id`, `bazel.command`,
//! `bazel.workspace.directory`) are set on the root span by [`OtelMapper`];
//! the [`TracerProvider`] / [`LoggerProvider`] it uses are owned by `main`
//! and live for the whole conduit process.

use crate::build_event_stream::BuildEvent;
use crate::build_event_stream::build_event::Payload as BepPayload;
use crate::build_event_stream::build_event_id::Id as BepId;
use crate::logging::safe;
use crate::otel::mapper::is_failure_abort;
use crate::otel::span::{Logger, Tracer};
use crate::otel::{ActionCompletedEvent, LogMode, OtelMapper, Redactor, TestResultEvent};
use crate::state::{
    DEFAULT_MAX_ACTION_SPANS, DEFAULT_TRACE_MIN_DURATION_MS, TracePolicy, TraceProfile,
};
use std::path::PathBuf;
use thiserror::Error;
use tracing::{debug, info, trace, warn};

const EXEC_LOG_BINARY_PREFIX: &str = "--execution_log_binary_file=";
const EXEC_LOG_COMPACT_PREFIX: &str = "--execution_log_compact_file=";
const EXEC_LOG_COMPACT_EXPERIMENTAL_PREFIX: &str = "--experimental_execution_log_compact_file=";
const EXEC_LOG_JSON_PREFIX: &str = "--execution_log_json_file=";

/// Detect the **compact** execution log path from a flat options list.
///
/// Only `--execution_log_compact_file=` and its `--experimental_*` alias are
/// supported: live tailing needs the dedup-table format. The binary and JSON
/// formats produce a warning on the root span (via the mapper) but no log is
/// consumed; users who hit this should switch to the compact flag.
fn extract_exec_log(options: &[&str], mapper: Option<&mut OtelMapper>) -> Option<PathBuf> {
    let mut compact: Option<PathBuf> = None;
    let mut unsupported: Vec<(&'static str, String)> = Vec::new();
    for opt in options {
        if let Some(p) = opt
            .strip_prefix(EXEC_LOG_COMPACT_PREFIX)
            .or_else(|| opt.strip_prefix(EXEC_LOG_COMPACT_EXPERIMENTAL_PREFIX))
        {
            // Bazel keeps repeated flags in BEP and the last value wins; an
            // empty one unsets the log.
            compact = (!p.is_empty()).then(|| PathBuf::from(p));
        } else if let Some(p) = opt.strip_prefix(EXEC_LOG_BINARY_PREFIX) {
            if !p.is_empty() {
                unsupported.push(("--execution_log_binary_file", p.to_string()));
            }
        } else if let Some(p) = opt.strip_prefix(EXEC_LOG_JSON_PREFIX)
            && !p.is_empty()
        {
            unsupported.push(("--execution_log_json_file", p.to_string()));
        }
    }

    if !unsupported.is_empty() {
        for (flag, path) in &unsupported {
            warn!(
                flag = %flag,
                path = %safe(path),
                "Unsupported execution log format; only --execution_log_compact_file enables conduit's spawn enrichment",
            );
        }
        if let Some(mapper) = mapper {
            let flags = unsupported
                .iter()
                .map(|(f, _)| f.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            mapper.on_unsupported_exec_log_flag(&flags);
        }
    }
    compact
}

/// Errors that can occur during event routing
#[derive(Error, Debug)]
pub enum RouterError {
    #[error("Missing event ID")]
    MissingEventId,

    #[error("Unknown event type: {0}")]
    UnknownEventType(String),

    #[error("Handler error: {0}")]
    HandlerError(String),
}

struct StartedEventArgs {
    uuid: String,
    command: String,
    start_time_nanos: Option<i64>,
    event_time_nanos: Option<i64>,
    workspace_dir: Option<String>,
    working_dir: Option<String>,
    build_tool_version: Option<String>,
    host: Option<String>,
    user: Option<String>,
}

struct OptionsParsedArgs {
    cmd_line: Vec<String>,
    explicit_cmd_line: Vec<String>,
    tool_tag: Option<String>,
}

/// Per-invocation counts, logged when an invocation finalizes.
#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub invocation_id: Option<String>,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub targets: usize,
    pub failed_targets: usize,
    pub actions: usize,
    pub failed_actions: usize,
    pub exec_log: Option<PathBuf>,
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invocation {} ({}): exit {}, {} targets ({} failed), {} actions ({} failed)",
            self.invocation_id.as_deref().unwrap_or("-"),
            self.command.as_deref().unwrap_or("-"),
            self.exit_code.map_or("-".to_string(), |c| c.to_string()),
            self.targets,
            self.failed_targets,
            self.actions,
            self.failed_actions,
        )
    }
}

/// Event router that processes BEP events.
///
/// Holds an [`OtelMapper`] keyed to a long-lived `Tracer`/`Logger` pair;
/// each `Started` event resets the mapper's per-invocation state without
/// rebuilding any provider.
pub struct EventRouter {
    summary: Summary,
    trace_policy: TracePolicy,
    mapper: Option<OtelMapper>,
    redactor: Redactor,
    exec_log_max_message_bytes: usize,
    exec_log_max_decompressed_bytes: usize,
    /// Tail Bazel's compact exec log when the build writes one (`--exec-log`).
    exec_log: bool,
    /// Operator fence for paths received from BES clients; unset, each
    /// trace's own workspace is its boundary.
    workspace_root: Option<PathBuf>,
    log_mode: LogMode,
    /// Latest wall time seen in BEP payloads; stands in for the BES event
    /// time when replaying a file, which carries none.
    bep_clock_nanos: Option<i64>,
    saw_bes_event_time: bool,
}

impl EventRouter {
    /// Create a new event router
    pub fn new() -> Self {
        Self {
            summary: Summary::default(),
            trace_policy: TracePolicy::new(
                TraceProfile::default(),
                DEFAULT_TRACE_MIN_DURATION_MS,
                DEFAULT_MAX_ACTION_SPANS,
            ),
            mapper: None,
            redactor: Redactor::default_enabled(),
            exec_log_max_message_bytes: crate::exec_log::DEFAULT_EXECLOG_MAX_MESSAGE_BYTES,
            exec_log_max_decompressed_bytes:
                crate::exec_log::DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES,
            exec_log: false,
            workspace_root: None,
            log_mode: LogMode::default(),
            bep_clock_nanos: None,
            saw_bes_event_time: false,
        }
    }

    /// Enable exec-log enrichment. Off by default: a build that writes an
    /// exec log for other reasons must not suddenly emit spawn spans.
    pub fn with_exec_log(mut self, enabled: bool) -> Self {
        self.exec_log = enabled;
        self
    }

    pub fn with_workspace_root(mut self, root: Option<PathBuf>) -> Self {
        self.workspace_root = root;
        if let Some(mapper) = self.mapper.take() {
            self.mapper = Some(self.configure(mapper));
        }
        self
    }

    fn configure(&self, mapper: OtelMapper) -> OtelMapper {
        mapper
            .with_redactor(self.redactor.clone())
            .with_log_mode(self.log_mode)
            .with_workspace_root(self.workspace_root.clone())
    }

    pub fn with_trace_policy(mut self, policy: TracePolicy) -> Self {
        self.trace_policy = policy;
        self
    }

    pub fn with_log_mode(mut self, mode: LogMode) -> Self {
        self.log_mode = mode;
        if let Some(mapper) = self.mapper.take() {
            self.mapper = Some(mapper.with_log_mode(mode));
        }
        self
    }

    /// Attach OTel export. Per-invocation attributes go on the root span,
    /// not on the resource, which is shared by every invocation.
    pub fn with_export(mut self, tracer: Tracer, logger: Logger) -> Self {
        let mapper = self.configure(OtelMapper::new(tracer, Some(logger)));
        self.mapper = Some(
            mapper
                .with_exec_log_max_message_bytes(self.exec_log_max_message_bytes)
                .with_exec_log_max_decompressed_bytes(self.exec_log_max_decompressed_bytes),
        );
        self
    }

    /// Override the default command-line redactor.
    pub fn with_redactor(mut self, redactor: Redactor) -> Self {
        self.redactor = redactor.clone();
        if let Some(mapper) = self.mapper.take() {
            self.mapper = Some(mapper.with_redactor(redactor));
        }
        self
    }

    /// Override the per-message cap used when parsing the execution log.
    /// Stored on the router so a later `with_export()` call can propagate
    /// it to a freshly-built [`OtelMapper`].
    pub fn with_exec_log_max_message_bytes(mut self, bytes: usize) -> Self {
        self.exec_log_max_message_bytes = bytes;
        if let Some(mapper) = self.mapper.take() {
            self.mapper = Some(mapper.with_exec_log_max_message_bytes(bytes));
        }
        self
    }

    /// Override the decompressed-bytes cap used when parsing the compact
    /// execution log. Same propagation pattern as
    /// [`Self::with_exec_log_max_message_bytes`].
    pub fn with_exec_log_max_decompressed_bytes(mut self, bytes: usize) -> Self {
        self.exec_log_max_decompressed_bytes = bytes;
        if let Some(mapper) = self.mapper.take() {
            self.mapper = Some(mapper.with_exec_log_max_decompressed_bytes(bytes));
        }
        self
    }

    /// Attach an OTel mapper directly (used by tests; production wires the
    /// mapper through [`Self::with_export`]).
    pub fn with_mapper(mut self, mapper: OtelMapper) -> Self {
        self.mapper = Some(self.configure(mapper));
        self
    }

    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Apply compact execution-log records produced since the last pump.
    pub(crate) fn pump_exec_log(&mut self) {
        if let Some(mapper) = &mut self.mapper {
            mapper.pump_compact_spawns();
        }
    }

    /// Asynchronously shut down and drain the compact execution-log tailer.
    ///
    /// Call before [`Self::finish`] from async contexts so waiting on the
    /// tailer's final burst yields to Tokio instead of blocking a worker
    /// thread. [`Self::finish`] then sees no active tailer and skips its
    /// synchronous drain.
    pub async fn drain_exec_log(&mut self) {
        if let Some(mapper) = &mut self.mapper {
            mapper.drain_exec_log().await;
        }
    }

    pub(crate) async fn drain_exec_log_until(
        &mut self,
        stop: &mut tokio::sync::watch::Receiver<bool>,
    ) {
        if let Some(mapper) = &mut self.mapper {
            mapper.drain_exec_log_until(stop).await;
        }
    }

    /// Finalize: end all open spans on the current invocation.
    pub fn finish(&mut self) {
        if let Some(mapper) = &mut self.mapper {
            // A replayed file cut short has no BuildFinished: end the root on
            // the build's clock rather than at replay time, hours later.
            if !self.saw_bes_event_time {
                mapper.default_finish_time(self.bep_clock_nanos);
            }
            mapper.finish();
        }
    }

    /// Mark an unfinished invocation as cut short by conduit shutdown.
    /// Call before [`Self::finish`].
    pub fn shutdown(&mut self) {
        if let Some(mapper) = &mut self.mapper {
            mapper.on_shutdown();
        }
    }
}

impl EventRouter {
    fn apply_started_event(&mut self, args: StartedEventArgs) {
        if let Some(mapper) = &mut self.mapper {
            mapper.reset();
        }
        self.summary = Summary {
            invocation_id: Some(args.uuid.clone()),
            command: Some(args.command.clone()),
            ..Summary::default()
        };

        if let Some(mapper) = &mut self.mapper {
            mapper.on_build_started(
                &args.uuid,
                &args.command,
                args.start_time_nanos,
                args.event_time_nanos,
            );
            mapper.on_build_started_extended(
                args.workspace_dir.as_deref(),
                args.working_dir.as_deref(),
                args.build_tool_version.as_deref(),
                args.host.as_deref(),
                args.user.as_deref(),
            );
            mapper.set_trace_policy(self.trace_policy);
        }
    }

    fn apply_options_parsed_event(&mut self, args: OptionsParsedArgs) {
        // `cmd_line` includes `--config` expansions that `explicit_cmd_line`
        // lacks, so its last value is the one Bazel uses.
        let options = if args.cmd_line.is_empty() {
            &args.explicit_cmd_line
        } else {
            &args.cmd_line
        };
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        if self.exec_log
            && let Some(path) = extract_exec_log(&options, self.mapper.as_mut())
        {
            self.summary.exec_log = Some(path.clone());
            if let Some(mapper) = &mut self.mapper {
                mapper.on_exec_log_detected(path);
            }
        }

        if let Some(mapper) = &mut self.mapper {
            mapper.on_options_parsed(&args.explicit_cmd_line);
            if let Some(tool_tag) = args.tool_tag.filter(|s| !s.is_empty()) {
                mapper.on_tool_tag(&tool_tag);
            }
        }
    }

    fn apply_action_completed_event(&mut self, ev: ActionCompletedEvent) {
        self.summary.actions += 1;
        if !ev.success {
            self.summary.failed_actions += 1;
        }
        if let Some(mapper) = &mut self.mapper {
            mapper.on_action_completed(ev);
        }
    }

    /// Route a decoded BEP `BuildEvent`. `event_time_nanos` is the BES event
    /// time (gRPC); `None` on file replay.
    pub fn route_build_event(
        &mut self,
        event: &BuildEvent,
        event_time_nanos: Option<i64>,
    ) -> Result<(), RouterError> {
        let id = match event.id.as_ref().and_then(|i| i.id.as_ref()) {
            Some(id) => id,
            None => return Err(RouterError::MissingEventId),
        };
        if let Some(t) = payload_time_nanos(event) {
            self.bep_clock_nanos = match (&event.payload, self.bep_clock_nanos) {
                (Some(BepPayload::Started(_)), _) | (_, None) => Some(t),
                (_, Some(c)) => Some(c.max(t)),
            };
        }
        self.saw_bes_event_time |= event_time_nanos.is_some();
        let event_time_nanos = event_time_nanos.or(self.bep_clock_nanos);

        let event_type = bep_event_type_name(id);
        match event_type {
            "Started" | "BuildFinished" => {
                info!(event_type, "BEP event received");
            }
            "TestResult" | "TestSummary" | "TargetConfigured" | "TargetCompleted" => {
                debug!(event_type, "BEP event received");
            }
            _ => {
                trace!(event_type, "BEP event received");
            }
        }

        match id {
            BepId::Started(_) => {
                if let Some(BepPayload::Started(s)) = &event.payload {
                    let start_time_nanos = s
                        .start_time
                        .as_ref()
                        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));
                    self.apply_started_event(StartedEventArgs {
                        uuid: if s.uuid.is_empty() {
                            "unknown".to_string()
                        } else {
                            s.uuid.clone()
                        },
                        command: if s.command.is_empty() {
                            "unknown".to_string()
                        } else {
                            s.command.clone()
                        },
                        start_time_nanos,
                        event_time_nanos,
                        workspace_dir: (!s.workspace_directory.is_empty())
                            .then_some(s.workspace_directory.clone()),
                        working_dir: (!s.working_directory.is_empty())
                            .then_some(s.working_directory.clone()),
                        build_tool_version: (!s.build_tool_version.is_empty())
                            .then_some(s.build_tool_version.clone()),
                        host: (!s.host.is_empty()).then_some(s.host.clone()),
                        user: (!s.user.is_empty()).then_some(s.user.clone()),
                    });
                }
                Ok(())
            }
            BepId::OptionsParsed(_) => {
                if let Some(BepPayload::OptionsParsed(o)) = &event.payload {
                    self.apply_options_parsed_event(OptionsParsedArgs {
                        cmd_line: o.cmd_line.clone(),
                        explicit_cmd_line: o.explicit_cmd_line.clone(),
                        tool_tag: (!o.tool_tag.is_empty()).then_some(o.tool_tag.clone()),
                    });
                }
                Ok(())
            }
            BepId::WorkspaceStatus(_) => {
                if let Some(BepPayload::WorkspaceStatus(ws)) = &event.payload {
                    let mut items = std::collections::HashMap::new();
                    for i in &ws.item {
                        if !i.key.is_empty() {
                            items.insert(i.key.clone(), i.value.clone());
                        }
                    }
                    if !items.is_empty()
                        && let Some(mapper) = &mut self.mapper
                    {
                        mapper.on_workspace_status(&items);
                    }
                }
                Ok(())
            }
            BepId::Configuration(c) => {
                if let Some(BepPayload::Configuration(cfg)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_configuration(&c.id, &cfg.mnemonic);
                }
                Ok(())
            }
            BepId::BuildFinished(_) => {
                if let Some(BepPayload::Finished(f)) = &event.payload {
                    let exit_code = f.exit_code.as_ref().map(|ec| ec.code);
                    let exit_code_name = f.exit_code.as_ref().map(|ec| ec.name.as_str());
                    let finish_time_nanos = f
                        .finish_time
                        .as_ref()
                        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));
                    self.summary.exit_code = exit_code;
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_build_finished(exit_code, finish_time_nanos, exit_code_name);
                    }
                }
                Ok(())
            }
            BepId::BuildMetrics(_) => {
                if let Some(BepPayload::BuildMetrics(m)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_build_metrics(m);
                }
                Ok(())
            }
            BepId::Pattern(p) => {
                if let Some(BepPayload::Expanded(_)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_pattern(&p.pattern);
                }
                Ok(())
            }
            BepId::TargetConfigured(t) => {
                if let Some(BepPayload::Configured(c)) = &event.payload {
                    let label = t.label.clone();
                    let kind = c.target_kind.clone();
                    let tags = c.tag.clone();
                    let test_size = match c.test_size {
                        1 => Some("SMALL"),
                        2 => Some("MEDIUM"),
                        3 => Some("LARGE"),
                        4 => Some("ENORMOUS"),
                        _ => None,
                    };
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_target_configured(
                            &label,
                            Some(kind.as_str()),
                            &tags,
                            event_time_nanos,
                            test_size,
                        );
                    }
                }
                if let Some(BepPayload::Aborted(a)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_target_skipped(
                        &t.label,
                        Some(a.reason().as_str_name()),
                        Some(a.description.as_str()),
                        event_time_nanos,
                    );
                }
                Ok(())
            }
            BepId::TargetCompleted(t) => {
                let label = t.label.clone();
                if let Some(BepPayload::Aborted(a)) = &event.payload {
                    self.summary.targets += 1;
                    if is_failure_abort(Some(a.reason().as_str_name())) {
                        self.summary.failed_targets += 1;
                    }
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_target_skipped(
                            &label,
                            Some(a.reason().as_str_name()),
                            Some(a.description.as_str()),
                            event_time_nanos,
                        );
                    }
                    return Ok(());
                }
                if let Some(BepPayload::Completed(c)) = &event.payload {
                    let tags = c.tag.clone();
                    self.summary.targets += 1;
                    if !c.success {
                        self.summary.failed_targets += 1;
                    }
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_target_completed(&label, c.success, &tags, event_time_nanos);
                    }
                }
                Ok(())
            }
            BepId::ActionCompleted(a) => {
                if let Some(BepPayload::Action(act)) = &event.payload {
                    let configuration = a.configuration.as_ref().map(|c| c.id.clone());
                    let stdout_uri = act
                        .stdout
                        .as_ref()
                        .and_then(crate::grpc::server::bep_file_uri);
                    let stderr_uri = act
                        .stderr
                        .as_ref()
                        .and_then(crate::grpc::server::bep_file_uri);
                    let start_nanos = act
                        .start_time
                        .as_ref()
                        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));
                    let end_nanos = act
                        .end_time
                        .as_ref()
                        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));
                    let (cached, runner) = spawn_strategy(
                        act.strategy_details
                            .iter()
                            .map(|a| (a.type_url.as_str(), &a.value[..])),
                    );
                    self.apply_action_completed_event(ActionCompletedEvent {
                        label: Some(a.label.clone()),
                        primary_output: Some(a.primary_output.clone()),
                        configuration,
                        success: act.success,
                        mnemonic: Some(act.r#type.clone()),
                        exit_code: Some(act.exit_code),
                        exit_code_name: None,
                        command_line: act.command_line.clone(),
                        stdout_path: stdout_uri,
                        stderr_path: stderr_uri,
                        start_time_nanos: start_nanos,
                        // Internal actions (Symlink, ...) carry no times.
                        end_time_nanos: end_nanos.or(event_time_nanos),
                        event_time_nanos,
                        cached,
                        runner,
                    });
                }
                Ok(())
            }
            BepId::Fetch(_) => {
                if let Some(BepPayload::Fetch(p)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_fetch(p.success);
                }
                Ok(())
            }
            BepId::Progress(_) => {
                if let Some(BepPayload::Progress(pr)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_progress(
                        Some(pr.stderr.as_str()),
                        Some(pr.stdout.as_str()),
                        event_time_nanos,
                    );
                }
                Ok(())
            }
            BepId::BuildMetadata(_) => {
                if let Some(BepPayload::BuildMetadata(bm)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_build_metadata(bm);
                }
                Ok(())
            }
            BepId::PatternSkipped(ps) => {
                let patterns = ps.pattern.clone();
                if let Some(mapper) = &mut self.mapper {
                    mapper.on_pattern_skipped(&patterns);
                }
                Ok(())
            }
            BepId::UnconfiguredLabel(t) => {
                let label = t.label.clone();
                if let Some(BepPayload::Aborted(a)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_target_skipped(
                        &label,
                        Some(a.reason().as_str_name()),
                        Some(a.description.as_str()),
                        event_time_nanos,
                    );
                }
                Ok(())
            }
            BepId::ConfiguredLabel(t) => {
                let label = t.label.clone();
                if let Some(BepPayload::Aborted(a)) = &event.payload
                    && let Some(mapper) = &mut self.mapper
                {
                    mapper.on_target_skipped(
                        &label,
                        Some(a.reason().as_str_name()),
                        Some(a.description.as_str()),
                        event_time_nanos,
                    );
                }
                Ok(())
            }
            BepId::TestResult(tr) => {
                let label = tr.label.clone();
                if let Some(BepPayload::TestResult(pr)) = &event.payload {
                    debug!(
                        label = %safe(&label),
                        status = test_status_name(pr.status),
                        attempt = tr.attempt,
                        "Received TestResult (BEP)"
                    );
                    let ei = pr.execution_info.as_ref();
                    let strategy: Option<&str> = ei.map(|e| e.strategy.as_str());
                    let hostname: Option<&str> =
                        ei.map(|e| e.hostname.as_str()).filter(|h| !h.is_empty());
                    let cached_remotely: Option<bool> = ei.map(|e| e.cached_remotely);
                    let start_time_nanos = pr
                        .test_attempt_start
                        .as_ref()
                        .and_then(|ts| crate::time::timestamp_to_nanos(ts.seconds, ts.nanos));
                    let duration_nanos = pr
                        .test_attempt_duration
                        .as_ref()
                        .and_then(|d| crate::time::duration_to_nanos(d.seconds, d.nanos));
                    let (start_time_nanos, duration_nanos) =
                        match (start_time_nanos, duration_nanos) {
                            (Some(start), Some(duration))
                                if start.checked_add(duration).is_some() =>
                            {
                                (Some(start), Some(duration))
                            }
                            _ => (event_time_nanos, event_time_nanos.map(|_| 0)),
                        };
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_test_result(&TestResultEvent {
                            label: &label,
                            status: Some(test_status_name(pr.status)),
                            attempt: Some(tr.attempt),
                            run: Some(tr.run),
                            shard: Some(tr.shard),
                            cached: Some(pr.cached_locally),
                            strategy,
                            start_time_nanos,
                            duration_nanos,
                            hostname,
                            cached_remotely,
                        });
                    }
                } else {
                    debug!(
                        label = %safe(&label),
                        "TestResult id received but payload is not TestResult (payload variant mismatch)"
                    );
                }
                Ok(())
            }
            BepId::TestSummary(ts) => {
                if let Some(BepPayload::TestSummary(ps)) = &event.payload {
                    let label = ts.label.clone();
                    if let Some(mapper) = &mut self.mapper {
                        mapper.on_test_summary(
                            &label,
                            Some(test_status_name(ps.overall_status)),
                            Some(ps.total_run_count),
                            Some(ps.run_count),
                            Some(ps.attempt_count),
                            Some(ps.shard_count),
                            Some(ps.total_num_cached),
                        );
                    }
                }
                Ok(())
            }
            // TargetSummary duplicates target success; NamedSet output files
            // and BuildToolLogs are not exported; the unstructured command
            // line duplicates OptionsParsed's explicit one.
            BepId::TargetSummary(_)
            | BepId::NamedSet(_)
            | BepId::BuildToolLogs(_)
            | BepId::UnstructuredCommandLine(_)
            | BepId::StructuredCommandLine(_)
            | BepId::TestProgress(_)
            | BepId::ExecRequest(_)
            | BepId::Workspace(_)
            | BepId::ConvenienceSymlinksIdentified(_)
            | BepId::Unknown(_) => Ok(()),
        }
    }
}

impl Default for EventRouter {
    fn default() -> Self {
        Self::new()
    }
}

/// Action-level cache hit and runner(s) from `ActionExecuted.strategy_details`,
/// where Bazel 10+ packs one `SpawnExec` per spawn with only `runner` and
/// `cache_hit` set. `(None, None)` for older Bazel.
fn spawn_strategy<'a>(
    details: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> (Option<bool>, Option<String>) {
    use prost::Message;
    use spawn_proto::tools::protos::SpawnExec;
    let spawns: Vec<SpawnExec> = details
        .filter(|(type_url, _)| type_url.ends_with("/tools.protos.SpawnExec"))
        .filter_map(|(_, value)| SpawnExec::decode(value).ok())
        .collect();
    if spawns.is_empty() {
        return (None, None);
    }
    let mut runners: Vec<&str> = spawns
        .iter()
        .map(|s| s.runner.as_str())
        .filter(|r| !r.is_empty())
        .collect();
    runners.sort_unstable();
    runners.dedup();
    let cached = spawns.iter().all(|s| s.cache_hit);
    (
        Some(cached),
        (!runners.is_empty()).then(|| runners.join(",")),
    )
}

/// Prost's enum getters map values newer than the vendored proto to the
/// default (`NO_STATUS`); report those as `UNKNOWN` instead.
fn test_status_name(raw: i32) -> &'static str {
    crate::build_event_stream::TestStatus::try_from(raw).map_or("UNKNOWN", |s| s.as_str_name())
}

fn payload_time_nanos(event: &BuildEvent) -> Option<i64> {
    let ts = match event.payload.as_ref()? {
        BepPayload::Started(s) => s.start_time.as_ref(),
        BepPayload::Action(a) => a.end_time.as_ref(),
        BepPayload::Finished(f) => f.finish_time.as_ref(),
        BepPayload::TestResult(t) => {
            let start = t.test_attempt_start.as_ref()?;
            let duration = t.test_attempt_duration.as_ref()?;
            let start_nanos = crate::time::timestamp_to_nanos(start.seconds, start.nanos)?;
            let duration_nanos = crate::time::duration_to_nanos(duration.seconds, duration.nanos)?;
            return start_nanos.checked_add(duration_nanos);
        }
        _ => None,
    }?;
    crate::time::timestamp_to_nanos(ts.seconds, ts.nanos)
}

/// Return a short name for the BEP event type (for diagnostic logging).
fn bep_event_type_name(id: &crate::build_event_stream::build_event_id::Id) -> &'static str {
    use crate::build_event_stream::build_event_id::Id;
    match id {
        Id::Started(_) => "Started",
        Id::UnstructuredCommandLine(_) => "UnstructuredCommandLine",
        Id::StructuredCommandLine(_) => "StructuredCommandLine",
        Id::OptionsParsed(_) => "OptionsParsed",
        Id::WorkspaceStatus(_) => "WorkspaceStatus",
        Id::Configuration(_) => "Configuration",
        Id::Pattern(_) => "Pattern",
        Id::PatternSkipped(_) => "PatternSkipped",
        Id::TargetConfigured(_) => "TargetConfigured",
        Id::TargetCompleted(_) => "TargetCompleted",
        Id::ActionCompleted(_) => "ActionCompleted",
        Id::NamedSet(_) => "NamedSet",
        Id::TestResult(_) => "TestResult",
        Id::TestSummary(_) => "TestSummary",
        Id::BuildFinished(_) => "BuildFinished",
        Id::BuildMetrics(_) => "BuildMetrics",
        Id::TargetSummary(_) => "TargetSummary",
        Id::Progress(_) => "Progress",
        Id::Fetch(_) => "Fetch",
        Id::Workspace(_) => "Workspace",
        Id::BuildToolLogs(_) => "BuildToolLogs",
        Id::BuildMetadata(_) => "BuildMetadata",
        Id::ConvenienceSymlinksIdentified(_) => "ConvenienceSymlinksIdentified",
        Id::UnconfiguredLabel(_) => "UnconfiguredLabel",
        Id::ConfiguredLabel(_) => "ConfiguredLabel",
        Id::TestProgress(_) => "TestProgress",
        Id::ExecRequest(_) => "ExecRequest",
        Id::Unknown(_) => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_exec_log, spawn_strategy, test_status_name};
    use prost::Message;
    use spawn_proto::tools::protos::SpawnExec;
    use std::path::PathBuf;

    const SPAWN_URL: &str = "type.googleapis.com/tools.protos.SpawnExec";

    #[test]
    fn exec_log_last_flag_wins() {
        let options = [
            "--execution_log_compact_file=a.zst",
            "--experimental_execution_log_compact_file=b.zst",
            "--execution_log_compact_file=c.zst",
        ];
        assert_eq!(
            extract_exec_log(&options, None),
            Some(PathBuf::from("c.zst"))
        );
    }

    #[test]
    fn exec_log_empty_override_unsets() {
        let options = [
            "--execution_log_compact_file=a.zst",
            "--execution_log_compact_file=",
        ];
        assert_eq!(extract_exec_log(&options, None), None);
    }
    fn spawn(runner: &str, cache_hit: bool) -> Vec<u8> {
        SpawnExec {
            runner: runner.into(),
            cache_hit,
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn spawn_strategy_absent_before_bazel_10() {
        assert_eq!(spawn_strategy(std::iter::empty()), (None, None));
    }

    #[test]
    fn spawn_strategy_all_hits_is_cached() {
        let (a, b) = (
            spawn("remote cache hit", true),
            spawn("disk cache hit", true),
        );
        let details = [(SPAWN_URL, &a[..]), (SPAWN_URL, &b[..])];
        assert_eq!(
            spawn_strategy(details.into_iter()),
            (Some(true), Some("disk cache hit,remote cache hit".into()))
        );
    }

    #[test]
    fn spawn_strategy_any_miss_is_not_cached() {
        let (a, b) = (
            spawn("remote cache hit", true),
            spawn("linux-sandbox", false),
        );
        let other = b"ignored".to_vec();
        let details = [
            (SPAWN_URL, &a[..]),
            (SPAWN_URL, &b[..]),
            ("type.googleapis.com/other.Message", &other[..]),
        ];
        assert_eq!(
            spawn_strategy(details.into_iter()),
            (Some(false), Some("linux-sandbox,remote cache hit".into()))
        );
    }

    #[test]
    fn cli_policy_budgets_successful_actions() {
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::build_event_id::{ActionCompletedId, Id};
        use crate::build_event_stream::{ActionExecuted, BuildEvent, BuildEventId, BuildStarted};
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use crate::state::{TracePolicy, TraceProfile};

        let ts = |seconds: i64| spawn_proto::timestamp_proto::google::protobuf::Timestamp {
            seconds,
            nanos: 0,
        };
        let action = |label: &str, success: bool, secs: i64| BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::ActionCompleted(ActionCompletedId {
                    label: label.into(),
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::Action(ActionExecuted {
                success,
                r#type: "Genrule".into(),
                start_time: Some(ts(100)),
                end_time: Some(ts(100 + secs)),
                ..Default::default()
            })),
            ..Default::default()
        };
        let started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(Default::default())),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "u".into(),
                command: "build".into(),
                start_time: Some(ts(100)),
                ..Default::default()
            })),
            ..Default::default()
        };

        let (sink, spans) = Sink::memory();
        let mut router = super::EventRouter::new()
            .with_mapper(OtelMapper::new(Tracer::new(sink), None))
            .with_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 1));
        router.route_build_event(&started, None).unwrap();
        for ev in [
            action("//:fast", true, 1),
            action("//:slow", true, 5),
            action("//:broken", false, 1),
        ] {
            router.route_build_event(&ev, None).unwrap();
        }
        router.finish();

        assert_eq!(router.summary().actions, 3);
        let mut names: Vec<String> = spans
            .snapshot()
            .into_iter()
            .map(|s| s.name.to_string())
            .filter(|n| n.starts_with("action "))
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["action Genrule //:broken", "action Genrule //:slow"]
        );
    }

    #[test]
    fn replay_without_timing_uses_the_bep_clock() {
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::build_event_id::{Id, TestResultId};
        use crate::build_event_stream::{BuildEvent, BuildEventId, BuildStarted, TestResult};
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};
        use std::time::{Duration, UNIX_EPOCH};

        let started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(Default::default())),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "u".into(),
                command: "test".into(),
                start_time: Some(spawn_proto::timestamp_proto::google::protobuf::Timestamp {
                    seconds: 100,
                    nanos: 0,
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let result = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::TestResult(TestResultId {
                    label: "//:t".into(),
                    attempt: 1,
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::TestResult(TestResult {
                status: 1,
                ..Default::default()
            })),
            ..Default::default()
        };

        let mut timed = result.clone();
        if let Some(Payload::TestResult(t)) = &mut timed.payload {
            t.test_attempt_start =
                Some(spawn_proto::timestamp_proto::google::protobuf::Timestamp {
                    seconds: 101,
                    nanos: 0,
                });
            t.test_attempt_duration =
                Some(spawn_proto::duration_proto::google::protobuf::Duration {
                    seconds: 4,
                    nanos: 0,
                });
        }
        if let Some(BuildEventId {
            id: Some(Id::TestResult(id)),
        }) = &mut timed.id
        {
            id.attempt = 2;
        }

        let (sink, spans) = Sink::memory();
        let mut router =
            super::EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink), None));
        router.route_build_event(&started, None).unwrap();
        router.route_build_event(&result, None).unwrap();
        router.route_build_event(&timed, None).unwrap();
        router.finish();

        let spans = spans.snapshot();
        let test = spans
            .iter()
            .find(|s| s.name.contains("attempt=1 "))
            .expect("untimed test span");
        let build_clock = UNIX_EPOCH + Duration::from_secs(100);
        assert_eq!((test.start_time, test.end_time), (build_clock, build_clock));
        let root = spans
            .iter()
            .find(|s| s.name.starts_with("bazel "))
            .expect("root span");
        assert_eq!(
            root.end_time,
            UNIX_EPOCH + Duration::from_secs(105),
            "no BuildFinished: root ends on the build clock"
        );
    }

    #[test]
    fn unsetting_the_workspace_fence_reaches_the_mapper() {
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::{BuildEvent, BuildEventId, BuildStarted};
        use crate::otel::OtelMapper;
        use crate::otel::attributes::VCS_REPOSITORY_NAME;
        use crate::otel::span::{Sink, Tracer};

        let fence = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("MODULE.bazel"),
            "module(name = \"inside\")\n",
        )
        .unwrap();
        let started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(crate::build_event_stream::build_event_id::Id::Started(
                    Default::default(),
                )),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "u".into(),
                command: "build".into(),
                workspace_directory: ws.path().to_str().unwrap().into(),
                ..Default::default()
            })),
            ..Default::default()
        };

        let (sink, spans) = Sink::memory();
        let mut router = super::EventRouter::new()
            .with_mapper(OtelMapper::new(Tracer::new(sink), None))
            .with_workspace_root(Some(fence.path().to_path_buf()))
            .with_workspace_root(None);
        router.route_build_event(&started, None).unwrap();
        router.finish();

        let spans = spans.snapshot();
        let root = spans
            .iter()
            .find(|s| s.name.starts_with("bazel "))
            .expect("root span");
        let name = root
            .attributes
            .iter()
            .find(|kv| kv.key.as_ref() == VCS_REPOSITORY_NAME);
        assert_eq!(
            name.map(|kv| kv.value.to_string()).as_deref(),
            Some("inside")
        );
    }

    #[test]
    fn every_skipped_target_gets_one_span() {
        use crate::build_event_stream::aborted::AbortReason;
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::build_event_id::{
            ConfiguredLabelId, Id, TargetConfiguredId,
        };
        use crate::build_event_stream::{Aborted, BuildEvent, BuildEventId, BuildStarted};
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, Tracer};

        let event = |id: Id, payload: Payload| BuildEvent {
            id: Some(BuildEventId { id: Some(id) }),
            payload: Some(payload),
            ..Default::default()
        };
        let aborted = || {
            Payload::Aborted(Aborted {
                reason: AbortReason::AnalysisFailure as i32,
                ..Default::default()
            })
        };
        let configured = |label: &str| {
            event(
                Id::TargetConfigured(TargetConfiguredId {
                    label: label.into(),
                    ..Default::default()
                }),
                aborted(),
            )
        };
        let started = event(
            Id::Started(Default::default()),
            Payload::Started(BuildStarted {
                uuid: "u".into(),
                command: "build".into(),
                ..Default::default()
            }),
        );

        let (sink, spans) = Sink::memory();
        let mut router =
            super::EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(sink), None));
        // Bazel 9 order for an analysis failure and the target that depends on it.
        for ev in [
            started,
            event(
                Id::ConfiguredLabel(ConfiguredLabelId {
                    label: "//:broken".into(),
                    ..Default::default()
                }),
                aborted(),
            ),
            configured("//:broken"),
            configured("//:needs_broken"),
        ] {
            router.route_build_event(&ev, None).unwrap();
        }
        router.finish();

        let mut skipped: Vec<String> = spans
            .snapshot()
            .into_iter()
            .map(|s| s.name.to_string())
            .filter(|n| n.starts_with("target "))
            .collect();
        skipped.sort();
        assert_eq!(skipped, ["target //:broken", "target //:needs_broken"]);
    }

    #[test]
    fn only_failure_aborts_count_as_failed_targets() {
        use crate::build_event_stream::aborted::AbortReason;
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::build_event_id::{Id, TargetCompletedId};
        use crate::build_event_stream::{Aborted, BuildEvent, BuildEventId};

        let aborted = |label: &str, reason: AbortReason| BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::TargetCompleted(TargetCompletedId {
                    label: label.into(),
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::Aborted(Aborted {
                reason: reason as i32,
                ..Default::default()
            })),
            ..Default::default()
        };

        let mut router = super::EventRouter::new();
        for ev in [
            aborted("//:windows_only", AbortReason::Skipped),
            aborted("//:no_build", AbortReason::NoBuild),
            aborted("//:broken", AbortReason::AnalysisFailure),
        ] {
            router.route_build_event(&ev, None).unwrap();
        }

        assert_eq!(router.summary().targets, 3);
        assert_eq!(router.summary().failed_targets, 1);
    }

    #[test]
    fn progress_logs_use_bep_event_timestamp() {
        use crate::build_event_stream::build_event::Payload;
        use crate::build_event_stream::build_event_id::{Id, ProgressId};
        use crate::build_event_stream::{BuildEvent, BuildEventId, BuildStarted, Progress};
        use crate::otel::span::{Logger, Sink, Tracer};
        use crate::otel::{LogMode, OtelMapper};
        use std::time::{Duration, UNIX_EPOCH};

        let start_secs = 1_700_000_000i64;
        let bes_secs = 1_700_000_005i64;
        let split_start_secs = 1_700_000_007i64;
        let split_end_secs = 1_700_000_009i64;
        let test_a_secs = 1_700_000_010i64;
        let test_b_secs = 1_700_000_020i64;
        let started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(Default::default())),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "u".into(),
                command: "build".into(),
                start_time: Some(spawn_proto::timestamp_proto::google::protobuf::Timestamp {
                    seconds: start_secs,
                    nanos: 0,
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let progress = |stderr: &str, stdout: &str| BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Progress(ProgressId::default())),
            }),
            payload: Some(Payload::Progress(Progress {
                stderr: stderr.into(),
                stdout: stdout.into(),
            })),
            ..Default::default()
        };

        let (log_sink, logs) = Sink::memory_logs();
        let mapper = OtelMapper::new(Tracer::new(Sink::default()), Some(Logger::new(log_sink)));
        let mut router = super::EventRouter::new()
            .with_mapper(mapper)
            .with_log_mode(LogMode::Errors);

        router.route_build_event(&started, None).unwrap();
        router
            .route_build_event(&progress("ERROR: replay failure\nINFO: done\n", ""), None)
            .unwrap();
        router
            .route_build_event(
                &progress("ERROR: flushed failure\n", ""),
                Some(bes_secs * 1_000_000_000),
            )
            .unwrap();
        router
            .route_build_event(
                &progress("ERROR: split line ", ""),
                Some(split_start_secs * 1_000_000_000),
            )
            .unwrap();
        router
            .route_build_event(
                &progress("continued\n", ""),
                Some(split_end_secs * 1_000_000_000),
            )
            .unwrap();
        router
            .route_build_event(
                &progress(
                    "",
                    "==================== Test output for //:a:\nfailure in a\n",
                ),
                Some(test_a_secs * 1_000_000_000),
            )
            .unwrap();
        router
            .route_build_event(
                &progress(
                    "",
                    "==================== Test output for //:b:\nfailure in b\n",
                ),
                Some(test_b_secs * 1_000_000_000),
            )
            .unwrap();
        router.finish();

        let timestamps: Vec<_> = logs.lock().unwrap().iter().map(|l| l.timestamp).collect();
        assert_eq!(
            timestamps,
            vec![
                UNIX_EPOCH + Duration::from_secs(start_secs as u64),
                UNIX_EPOCH + Duration::from_secs(bes_secs as u64),
                UNIX_EPOCH + Duration::from_secs(split_start_secs as u64),
                UNIX_EPOCH + Duration::from_secs(test_a_secs as u64),
                UNIX_EPOCH + Duration::from_secs(test_b_secs as u64),
            ],
        );

        let before = std::time::SystemTime::now();
        let (all_sink, all_logs) = Sink::memory_logs();
        let all_mapper = OtelMapper::new(Tracer::new(Sink::default()), Some(Logger::new(all_sink)));
        let mut all_router = super::EventRouter::new()
            .with_mapper(all_mapper)
            .with_log_mode(LogMode::All);
        let untimed_started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(Default::default())),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "u2".into(),
                command: "build".into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        all_router
            .route_build_event(&untimed_started, None)
            .unwrap();
        all_router
            .route_build_event(&progress("untimed ", ""), None)
            .unwrap();
        all_router
            .route_build_event(
                &progress("line\n", ""),
                Some(split_start_secs * 1_000_000_000),
            )
            .unwrap();
        all_router
            .route_build_event(
                &progress("split ", ""),
                Some(split_start_secs * 1_000_000_000),
            )
            .unwrap();
        all_router
            .route_build_event(
                &progress("done\nfresh line\n", ""),
                Some(split_end_secs * 1_000_000_000),
            )
            .unwrap();
        all_router.finish();

        let all = all_logs.lock().unwrap();
        assert_eq!(all.len(), 3, "{all:?}");
        assert_eq!(all[0].body, "untimed line");
        assert!(
            all[0].timestamp >= before,
            "untimed opening line keeps wall-clock fallback"
        );
        assert_eq!(
            (all[1].body.as_str(), all[1].timestamp),
            (
                "split done",
                UNIX_EPOCH + Duration::from_secs(split_start_secs as u64)
            ),
        );
        assert_eq!(
            (all[2].body.as_str(), all[2].timestamp),
            (
                "fresh line",
                UNIX_EPOCH + Duration::from_secs(split_end_secs as u64)
            ),
        );
    }

    #[test]
    fn test_status_names() {
        assert_eq!(test_status_name(1), "PASSED");
        assert_eq!(test_status_name(0), "NO_STATUS");
        assert_eq!(test_status_name(999), "UNKNOWN");
    }

    #[test]
    fn extreme_timestamps_and_durations_do_not_panic_or_corrupt_bep_clock() {
        use crate::build_event_stream::{
            ActionExecuted, BuildEvent, BuildEventId, BuildFinished, BuildStarted, TestResult,
            build_event::Payload,
            build_event_id::{
                ActionCompletedId, BuildFinishedId, BuildStartedId, Id, TestResultId,
            },
        };
        use crate::otel::OtelMapper;
        use crate::otel::span::{Sink, SpanId, Tracer};
        use spawn_proto::duration_proto::google::protobuf::Duration as ProtoDuration;
        use spawn_proto::timestamp_proto::google::protobuf::Timestamp as ProtoTimestamp;
        use std::time::{Duration, UNIX_EPOCH};

        let ts = |seconds: i64, nanos: i32| ProtoTimestamp { seconds, nanos };
        let dur = |seconds: i64, nanos: i32| ProtoDuration { seconds, nanos };

        let (sink, collector) = Sink::memory();
        let mut router = super::EventRouter::new()
            .with_trace_policy(crate::state::TracePolicy::new(
                crate::state::TraceProfile::Full,
                0,
                200,
            ))
            .with_mapper(OtelMapper::new(Tracer::new(sink), None));

        // Valid build start establishes the clock at 100s.
        let valid_started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(BuildStartedId {})),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "uuid-extreme".into(),
                command: "test".into(),
                start_time: Some(ts(100, 0)),
                ..Default::default()
            })),
            ..Default::default()
        };
        router.route_build_event(&valid_started, None).unwrap();

        // Extreme Started / Action / TestResult / Finished payloads must all yield
        // payload_time_nanos == None and route without panicking or wrapping.
        let extreme_started = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::Started(BuildStartedId {})),
            }),
            payload: Some(Payload::Started(BuildStarted {
                uuid: "uuid-bad".into(),
                command: "test".into(),
                start_time: Some(ts(i64::MAX, 0)),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(super::payload_time_nanos(&extreme_started), None);
        let (started_sink, started_collector) = Sink::memory();
        let mut started_router =
            super::EventRouter::new().with_mapper(OtelMapper::new(Tracer::new(started_sink), None));
        started_router
            .route_build_event(&extreme_started, Some(200_000_000_000))
            .unwrap();
        started_router.finish();
        let started_spans = started_collector.snapshot();
        let started_root = started_spans
            .iter()
            .find(|s| s.parent_span_id == SpanId::INVALID)
            .expect("root span for malformed Started");
        assert_eq!(
            started_root.start_time,
            UNIX_EPOCH + Duration::from_secs(200),
            "malformed Started.start_time must fall back to the BES event time"
        );

        let extreme_action = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::ActionCompleted(ActionCompletedId {
                    label: "//pkg:a".into(),
                    primary_output: "a.o".into(),
                    ..Default::default()
                })),
            }),
            payload: Some(Payload::Action(ActionExecuted {
                success: true,
                r#type: "CppCompile".into(),
                start_time: Some(ts(i64::MIN, 0)),
                end_time: Some(ts(i64::MAX, i32::MAX)),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(super::payload_time_nanos(&extreme_action), None);
        router.route_build_event(&extreme_action, None).unwrap();

        for (attempt, start, duration) in [
            (1, ts(i64::MAX, 0), dur(1, 0)),
            (2, ts(9_223_372_036, 854_775_800), dur(1, 0)),
            (3, ts(100, -1), dur(1, 0)),
            (4, ts(100, 0), dur(0, i32::MIN)),
            (5, ts(100, 0), dur(i64::MIN, 0)),
        ] {
            let test_ev = BuildEvent {
                id: Some(BuildEventId {
                    id: Some(Id::TestResult(TestResultId {
                        label: "//pkg:t".into(),
                        attempt,
                        run: 1,
                        shard: 1,
                        ..Default::default()
                    })),
                }),
                payload: Some(Payload::TestResult(TestResult {
                    status: 1,
                    test_attempt_start: Some(start),
                    test_attempt_duration: Some(duration),
                    ..Default::default()
                })),
                ..Default::default()
            };
            assert_eq!(super::payload_time_nanos(&test_ev), None);
            router.route_build_event(&test_ev, None).unwrap();
        }

        let extreme_finished = BuildEvent {
            id: Some(BuildEventId {
                id: Some(Id::BuildFinished(BuildFinishedId {})),
            }),
            payload: Some(Payload::Finished(BuildFinished {
                finish_time: Some(ts(i64::MIN, i32::MIN)),
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(super::payload_time_nanos(&extreme_finished), None);
        router.route_build_event(&extreme_finished, None).unwrap();
        router.finish();

        let spans = collector.snapshot();
        let root = spans
            .iter()
            .find(|s| s.parent_span_id == SpanId::INVALID)
            .expect("root span");
        let t100 = UNIX_EPOCH + Duration::from_secs(100);
        assert_eq!(
            (root.start_time, root.end_time),
            (t100, t100),
            "overflowing events must not corrupt the build clock or root window"
        );
    }
}
