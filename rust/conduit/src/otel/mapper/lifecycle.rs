// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{info, warn};

use super::super::attributes::*;
use super::{ExecLogState, OtelMapper};
use crate::logging::safe;
use crate::otel::span::{self, Context, KeyValue, SpanContext, SpanId, SpanKind};

fn cap_root_value(s: &str, cap: usize, suffix: &str) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    super::truncate_to_byte_limit(s, cap.saturating_sub(suffix.len()), suffix)
}

impl OtelMapper {
    /// BuildStarted -> create root span `bazel.invocation`, starting at the
    /// command start time (falls back to the BES event time).
    pub fn on_build_started(
        &mut self,
        uuid: &str,
        command: &str,
        start_time_nanos: Option<i64>,
        event_time_nanos: Option<i64>,
    ) {
        self.cached_command = Some(command.to_string());
        self.build_start_nanos = start_time_nanos.or(event_time_nanos);

        let trace_id = span::uuid_to_trace_id(uuid);
        let parent_cx =
            Context::new().with_remote_span_context(SpanContext::new(trace_id, SpanId::INVALID));

        let span_name = cap_root_value(
            &format!("bazel {command}"),
            super::ROOT_SPAN_NAME_CAP_BYTES,
            "...",
        );
        let mut builder = self
            .tracer
            .span_builder(span_name)
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new(OPERATION_NAME, "bazel.invocation"),
                KeyValue::new(BAZEL_INVOCATION_ID, uuid.to_string()),
                KeyValue::new(BAZEL_COMMAND, command.to_string()),
            ]);

        if let Some(nanos) = start_time_nanos
            .or(event_time_nanos)
            .or_else(super::utils::wall_clock_now_nanos)
        {
            builder = builder.with_start_time(super::nanos_to_system_time(nanos));
            self.root_span_start_nanos = Some(nanos);
        }
        let span = self.tracer.build_with_context(builder, &parent_cx);
        let cx = Context::new().with_span(span);

        info!(trace_id = %trace_id, invocation = %safe(uuid), "Created root span");
        self.root_context = Some(cx);
    }

    /// Extended BuildStarted fields -> set attributes on root span.
    pub fn on_build_started_extended(
        &mut self,
        workspace_dir: Option<&str>,
        working_dir: Option<&str>,
        build_tool_version: Option<&str>,
        host: Option<&str>,
        user: Option<&str>,
    ) {
        if self.root_context.is_none() {
            return;
        }
        if let Some(v) = workspace_dir {
            self.set_root_attr(KeyValue::new(BAZEL_WORKSPACE_DIR, v.to_string()));
            if !v.is_empty() {
                let requested = PathBuf::from(v);
                let resolved = match &self.workspace_root {
                    Some(root) => super::resolve_existing_under(root, &requested),
                    None if requested.is_absolute() => {
                        requested.canonicalize().ok().filter(|p| p.is_dir())
                    }
                    None => None,
                };
                if let Some(path) = resolved {
                    let root = self.workspace_root.clone().unwrap_or_else(|| path.clone());
                    if let Some(name) = super::detect_workspace_name(&path, &root) {
                        self.tracer
                            .set_shared_attribute(KeyValue::new(VCS_REPOSITORY_NAME, name));
                    }
                    self.set_git_fallback(&path);
                    self.workspace_directory = Some(path);
                } else {
                    if let Some(name) = requested.file_name().and_then(|n| n.to_str()) {
                        self.tracer.set_shared_attribute(KeyValue::new(
                            VCS_REPOSITORY_NAME,
                            name.to_string(),
                        ));
                    }
                    let root = self
                        .workspace_root
                        .as_deref()
                        .unwrap_or(std::path::Path::new(""));
                    warn!(
                        workspace = %safe(v),
                        root = %safe(&root.display().to_string()),
                        "Ignoring workspace that is missing or outside --workspace-root"
                    );
                }
            }
        }
        if let Some(v) = working_dir {
            self.set_root_attr(KeyValue::new(BAZEL_WORKING_DIR, v.to_string()));
            self.working_directory = Some(PathBuf::from(v)).filter(|p| p.is_absolute());
        }
        if let Some(v) = build_tool_version {
            self.set_root_attr(KeyValue::new(BAZEL_BUILD_TOOL_VERSION, v.to_string()));
        }
        if let Some(v) = host {
            self.set_root_attr(KeyValue::new(BAZEL_WORKSPACE_HOST, v.to_string()));
        }
        if let Some(v) = user {
            self.set_root_attr(KeyValue::new(BAZEL_WORKSPACE_USER, v.to_string()));
        }
    }

    /// OptionsParsed -> the explicit command line on the root span.
    pub fn on_options_parsed(&mut self, explicit_cmd_line: &[String]) {
        if !explicit_cmd_line.is_empty() {
            let scrubbed = self.redactor.scrub_args(explicit_cmd_line);
            let capped = cap_root_value(
                &scrubbed.join(" "),
                super::COMMAND_LINE_CAP_BYTES,
                "...(truncated)",
            );
            self.set_root_attr(KeyValue::new(BAZEL_EXPLICIT_CMD_LINE, capped));
        }
    }

    /// OptionsParsed -> extract tool_tag if present.
    pub fn on_tool_tag(&mut self, tool_tag: &str) {
        if !tool_tag.is_empty() {
            self.set_root_attr(KeyValue::new(BAZEL_TOOL_TAG, tool_tag.to_string()));
        }
    }

    /// Compact-exec-log path detected (typically from BEP `OptionsParsed`).
    /// Spawns the tail-follow worker; arriving [`SpawnExec`] entries are
    /// drained at every BEP-event boundary via [`Self::pump_compact_spawns`].
    ///
    /// Mirrors Bazel's `SpawnLogModule`: `%workspace%` expands to the
    /// workspace and relative paths resolve against the client's working
    /// directory, so the tailer opens the same file Bazel writes.
    pub fn on_exec_log_detected(&mut self, path: PathBuf) {
        if self.compact_streaming_active {
            warn!("on_exec_log_detected called twice; ignoring second");
            return;
        }
        let raw = path.to_string_lossy();
        let path = match &self.workspace_directory {
            Some(ws) if raw.contains("%workspace%") => {
                PathBuf::from(raw.replace("%workspace%", &ws.to_string_lossy()))
            }
            _ => path,
        };
        let candidate = if path.is_absolute() {
            path
        } else {
            let Some(base) = self
                .working_directory
                .as_ref()
                .or(self.workspace_directory.as_ref())
            else {
                warn!(
                    path = %safe(&path.display().to_string()),
                    "Relative compact exec log path has no trusted workspace; skipping tailer"
                );
                return;
            };
            base.join(path)
        };
        let Some(root) = self.trusted_root().map(PathBuf::from) else {
            warn!(
                path = %safe(&candidate.display().to_string()),
                "Compact exec log has no trusted workspace or --workspace-root; skipping tailer"
            );
            return;
        };
        let Some(resolved) = super::resolve_under(&root, &candidate) else {
            warn!(
                path = %safe(&candidate.display().to_string()),
                root = %safe(&root.display().to_string()),
                "Compact exec log path is outside trusted root or does not exist; skipping tailer"
            );
            return;
        };
        self.start_compact_tailer(resolved, &root);
    }

    fn start_compact_tailer(&mut self, path: PathBuf, root: &std::path::Path) {
        let Ok(trusted_root) = crate::filesystem::TrustedRoot::new(root) else {
            warn!("Trusted workspace root became unavailable; skipping compact exec log tailer");
            return;
        };
        let handle = crate::exec_log::tailer::spawn_beneath(
            path.clone(),
            trusted_root,
            self.build_start_nanos.map(super::nanos_to_system_time),
            self.exec_log_max_message_bytes,
            self.exec_log_max_decompressed_bytes,
        );
        info!(path = %safe(&path.display().to_string()), "Started compact exec log tailer");
        self.exec_log_state = Some(ExecLogState { path, handle });
        self.compact_streaming_active = true;
    }

    /// `--execution_log_binary_file` / `--execution_log_json_file` observed
    /// in BEP `OptionsParsed`. Neither format is supported by conduit's
    /// live streaming pipeline (no dedup table, no zstd framing).
    pub fn on_unsupported_exec_log_flag(&mut self, flags: &str) {
        warn!(
            flags = %safe(flags),
            "Unsupported exec log format; only --execution_log_compact_file is tailed"
        );
    }

    /// WorkspaceStatus -> add workspace attributes to root span.
    /// BUILD_USER and BUILD_HOST are mapped to bazel.user/bazel.host directly
    /// (same semantic as the BuildStarted fields) to avoid duplication.
    ///
    /// `STABLE_*` keys produced by `--workspace_status_command` routinely
    /// carry CI-injected secrets (`STABLE_CI_JOB_TOKEN`, `STABLE_GIT_TOKEN`,
    /// etc.), so each value is run through the redactor's name-based
    /// scrubber before it lands on the root span.
    pub fn on_workspace_status(&mut self, items: &HashMap<String, String>) {
        for (key, value) in items {
            let attr_key = match key.as_str() {
                "BUILD_USER" => BAZEL_WORKSPACE_USER.to_string(),
                "BUILD_HOST" => BAZEL_WORKSPACE_HOST.to_string(),
                _ => format!("bazel.workspace.{}", key.to_lowercase()),
            };
            let scrubbed = self.redactor.scrub_value_by_name(key, value);
            let scrubbed = super::strip_url_credentials(&scrubbed);
            self.set_root_attr(KeyValue::new(attr_key, scrubbed));
        }
    }

    /// Pattern expanded -> add build patterns as attribute and enrich root span name.
    pub fn on_pattern(&mut self, patterns: &[String]) {
        if !patterns.is_empty() {
            self.cached_patterns = patterns.to_vec();
            let capped = cap_root_value(
                &patterns.join(", "),
                super::COMMAND_LINE_CAP_BYTES,
                "...(truncated)",
            );
            self.set_root_attr(KeyValue::new(BAZEL_PATTERNS, capped));
            if let (Some(cmd), Some(cx)) = (&self.cached_command, &self.root_context) {
                let name = cap_root_value(
                    &format!("bazel {} {}", cmd, patterns.join(" ")),
                    super::ROOT_SPAN_NAME_CAP_BYTES,
                    "...",
                );
                cx.span().update_name(name);
            }
        }
    }

    /// PatternSkipped -> add skipped patterns as span event on root.
    pub fn on_pattern_skipped(&mut self, patterns: &[String]) {
        if !patterns.is_empty() {
            let capped = cap_root_value(
                &patterns.join(", "),
                super::COMMAND_LINE_CAP_BYTES,
                "...(truncated)",
            );
            self.add_root_event(
                "pattern_skipped",
                vec![KeyValue::new(BAZEL_PATTERNS, capped)],
            );
        }
    }

    /// Configuration -> cache its mnemonic (e.g. `k8-fastbuild`) for actions.
    pub fn on_configuration(&mut self, config_id: &str, mnemonic: &str) {
        if !mnemonic.is_empty() {
            self.configurations
                .insert(config_id.to_string(), mnemonic.to_string());
        }
    }
}
