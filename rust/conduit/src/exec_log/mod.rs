// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Compact execution-log helpers shared by the live tailer and mapper.
//!
//! Conduit only consumes `--execution_log_compact_file` (and the experimental
//! alias). The compact format stores deduped `ExecLogEntry` records in a zstd
//! frame; the tailer decodes entries incrementally and emits reconstructed
//! [`SpawnExec`] messages to the mapper.
//!
//! The mapper matches each spawn to an action span by
//! `(target_label, mnemonic, primary_output)`, emits a child `spawn {mnemonic}`
//! span, and synthesizes orphan parent actions for unmatched spawns at
//! `finish()`.

use crate::otel::span::{Context, KeyValue, Span, SpanKind, Status, Tracer};
use std::collections::HashSet;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};


use crate::otel::attributes::*;
use crate::otel::mapper::{ActionSpanInfo, ActionSpanKey, clamp_time_range, truncate_to_byte_limit};
use crate::otel::Redactor;
use spawn_proto::tools::protos::SpawnExec;

pub mod compact;
pub mod tailer;

/// Cap for string attributes built from variable-length lists (listed_outputs,
/// command args) so a single span can't single-handedly blow the OTLP payload.
const SPAWN_ATTR_CAP_BYTES: usize = 4096;

/// Default per-message cap on length-delimited compact-log entries.
/// Without this, a malformed (or hostile)
/// varint length prefix would be fed straight to `Vec::resize`, OOM'ing the
/// process before any payload is read. 64 MiB is roughly 10x the largest
/// realistic entry observed in Bazel exec logs (a `SpawnExec` with
/// thousands of input files and a long argv); operators can override via
/// `--exec-log-max-message-mib` when they ingest truly pathological logs.
pub const DEFAULT_EXECLOG_MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Default cap on total **decompressed** bytes pulled out of a
/// `--execution_log_compact_file` zstd frame. The per-message cap above
/// only bounds one entry; without this second cap, a hostile sender could
/// pack millions of valid-but-bogus small messages into a tiny zstd frame
/// (zstd routinely hits 100:1 ratios on repetitive protobufs) and OOM us
/// via the in-memory `Vec<SpawnExec>`. 2 GiB is ~4x the largest realistic
/// decompressed compact log (kernel-monorepo-sized builds: ~500 MiB);
/// override via `--exec-log-max-decompressed-mib`.
pub const DEFAULT_EXECLOG_MAX_DECOMPRESSED_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Read a varint-encoded message length and validate it against `max_bytes`.
/// `Ok(None)` is returned on a clean EOF at a message boundary (no bytes
/// consumed yet); a length exceeding the cap or a varint that fails to
/// terminate within 10 bytes returns an `InvalidData` error before any
/// payload allocation is attempted.
pub fn read_message_len<R: Read>(r: &mut R, max_bytes: usize) -> std::io::Result<Option<usize>> {
    let Some(len) = read_varint(r)? else {
        return Ok(None);
    };
    if len > max_bytes as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("message length {len} exceeds {max_bytes} byte cap"),
        ));
    }
    Ok(Some(len as usize))
}

/// Read an unsigned LEB128 varint (protobuf wire format). `Ok(None)` on a
/// clean EOF at a message boundary; EOF mid-varint returns `UnexpectedEof`.
fn read_varint<R: Read>(r: &mut R) -> std::io::Result<Option<u64>> {
    let mut buf = [0u8; 1];
    let mut n: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if r.read(&mut buf)? == 0 {
            if shift == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated varint",
            ));
        }
        let b = buf[0];
        if shift == 63 && b > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "varint overflow",
            ));
        }
        n |= u64::from(b & 0x7F) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            return Ok(Some(n));
        }
        if shift >= 64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "varint overflow",
            ));
        }
    }
}

fn nanos_to_system_time(nanos: i64) -> SystemTime {
    if nanos >= 0 {
        UNIX_EPOCH + Duration::from_nanos(nanos as u64)
    } else {
        UNIX_EPOCH
    }
}

/// Candidate keys for cache lookup: (target_label, mnemonic, output) for each
/// output in listed_outputs and actual_outputs.
pub(crate) fn spawn_exec_candidate_keys(s: &SpawnExec) -> Vec<ActionSpanKey> {
    let label = s.target_label.as_str();
    let mnemonic = s.mnemonic.as_str();
    let cap = s.listed_outputs.len() + s.actual_outputs.len();
    let mut seen = HashSet::with_capacity(cap);
    let mut keys = Vec::with_capacity(cap);
    for out in &s.listed_outputs {
        if seen.insert(out.as_str()) {
            keys.push(ActionSpanKey::new(Some(label), Some(mnemonic), Some(out)));
        }
    }
    for f in &s.actual_outputs {
        if !f.path.is_empty() && seen.insert(f.path.as_str()) {
            keys.push(ActionSpanKey::new(
                Some(label),
                Some(mnemonic),
                Some(f.path.as_str()),
            ));
        }
    }
    if keys.is_empty() {
        keys.push(ActionSpanKey::new(Some(label), Some(mnemonic), Some("")));
    }
    keys
}

/// Build a descriptive operation name from the SpawnExec.
/// e.g. "spawn CppCompile zlib/adler32.c" instead of just "spawn CppCompile".
fn spawn_operation_name(s: &SpawnExec) -> String {
    let mnemonic = if s.mnemonic.is_empty() {
        "unknown"
    } else {
        s.mnemonic.as_str()
    };

    if let Some(id) = derive_short_identifier(s) {
        format!("spawn {} {}", mnemonic, id)
    } else {
        format!("spawn {}", mnemonic)
    }
}

/// Derive a short human-readable identifier for the spawn.
/// For compiles: the source file basename. For archives/links: the output name.
fn derive_short_identifier(s: &SpawnExec) -> Option<String> {
    if s.mnemonic.contains("Compile") || s.mnemonic.contains("compile") {
        if let Some(source) = find_source_in_command(s) {
            return Some(short_path(&source));
        }
    }

    let primary = s
        .listed_outputs
        .first()
        .map(String::as_str)
        .or_else(|| s.actual_outputs.first().map(|f| f.path.as_str()));
    primary.map(|p| short_path(p))
}

/// Find the source file being compiled from command_args (looks for `-c <file>`).
fn find_source_in_command(s: &SpawnExec) -> Option<String> {
    let args = &s.command_args;
    for (i, arg) in args.iter().enumerate() {
        if arg == "-c" {
            if let Some(next) = args.get(i + 1) {
                return Some(next.clone());
            }
        }
    }
    None
}

/// Shorten a bazel output path to its most informative tail.
/// "bazel-out/.../bin/external/+_repo_rules+zlib/_objs/zlib/adler32.o"
///  -> "zlib/adler32.o"
fn short_path(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() >= 2 {
        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        path.to_string()
    }
}

/// Backfill curated spawn-derived attributes onto the parent action span.
///
/// Only called for the **first** matching [`SpawnExec`] per action — subsequent
/// spawns (retries, dynamic-exec races) only emit child spans. The set is a
/// summary mirror of [`build_spawn_attributes`]: the fields engineers reach
/// for first when triaging a slow action (which runner ran it, was it a
/// cache hit, where did the time go).
pub(crate) fn apply_spawn_attrs_to_action(
    span: &mut Span,
    s: &SpawnExec,
) {
    if !s.runner.is_empty() {
        span.set_attribute(KeyValue::new(BAZEL_ACTION_SPAWN_RUNNER, s.runner.clone()));
    }
    span.set_attribute(KeyValue::new(BAZEL_ACTION_SPAWN_CACHE_HIT, s.cache_hit));
    span.set_attribute(KeyValue::new(
        BAZEL_ACTION_SPAWN_REMOTE_CACHEABLE,
        s.remote_cacheable,
    ));
    if let Some(d) = s.digest.as_ref() {
        if !d.hash.is_empty() {
            span.set_attribute(KeyValue::new(BAZEL_ACTION_SPAWN_DIGEST, d.hash.clone()));
        }
    }
    if let Some(m) = s.metrics.as_ref() {
        for (key, dur) in [
            (BAZEL_ACTION_SPAWN_EXEC_WALL_TIME_MS, &m.execution_wall_time),
            (BAZEL_ACTION_SPAWN_QUEUE_TIME_MS, &m.queue_time),
            (BAZEL_ACTION_SPAWN_FETCH_TIME_MS, &m.fetch_time),
            (BAZEL_ACTION_SPAWN_NETWORK_TIME_MS, &m.network_time),
            (BAZEL_ACTION_SPAWN_UPLOAD_TIME_MS, &m.upload_time),
            (BAZEL_ACTION_SPAWN_SETUP_TIME_MS, &m.setup_time),
            (
                BAZEL_ACTION_SPAWN_PROCESS_OUTPUTS_TIME_MS,
                &m.process_outputs_time,
            ),
        ] {
            if let Some(ms) = dur
                .as_ref()
                .and_then(|d| crate::time::duration_to_ms(d.seconds, d.nanos))
                .filter(|&ms| ms > 0)
            {
                span.set_attribute(KeyValue::new(key, ms));
            }
        }
    }
}

/// Create a spawn child span under the given parent action.
/// Spawn timing from the exec log is clamped to the parent action's bounds
/// so child spans don't start before or end after their parent (required by
/// Datadog's flame graph, which uses temporal containment for nesting).
pub(crate) fn emit_spawn_span(
    tracer: &Tracer,
    parent_info: &ActionSpanInfo,
    s: &SpawnExec,
    redactor: &Redactor,
) {
    let parent_ctx = Context::new().with_remote_span_context(parent_info.span_context.clone());
    let name = spawn_operation_name(s);

    let attrs = build_spawn_attributes(s, redactor);

    let (raw_start, raw_end) = extract_timing(s);
    let (start_time, end_time) = clamp_time_range(
        raw_start,
        raw_end,
        parent_info.start_nanos,
        parent_info.end_nanos,
    );

    let mut builder = tracer
        .span_builder(name)
        .with_kind(SpanKind::Internal)
        .with_attributes(attrs);
    if let Some(nanos) = start_time {
        builder = builder.with_start_time(nanos_to_system_time(nanos));
    }
    let mut span = tracer.build_with_context(builder, &parent_ctx);

    if s.exit_code != 0 {
        span.set_status(Status::Error {
            description: std::borrow::Cow::Owned(format!(
                "exit_code={} status={}",
                s.exit_code, s.status
            )),
        });
    }

    if let Some(nanos) = end_time {
        span.end_with_timestamp(nanos_to_system_time(nanos));
    } else {
        span.end();
    }
}

/// Build the full attribute set from a SpawnExec. `redactor` is applied to
/// `s.command_args` before it is joined into the `bazel.spawn.command`
/// attribute -- defence in depth for rules that smuggle a Bazel-style
/// `--client_env=NAME=VALUE` flag into the spawned process argv.
fn build_spawn_attributes(s: &SpawnExec, redactor: &Redactor) -> Vec<KeyValue> {
    let mut attrs = Vec::with_capacity(16);

    attrs.push(KeyValue::new(OPERATION_NAME, "bazel.spawn"));
    attrs.push(KeyValue::new(BAZEL_SPAWN_RUNNER, s.runner.clone()));
    attrs.push(KeyValue::new(BAZEL_SPAWN_CACHE_HIT, s.cache_hit));
    if !s.remote_cacheable {
        attrs.push(KeyValue::new(BAZEL_SPAWN_REMOTE_CACHEABLE, false));
    }
    if s.exit_code != 0 {
        attrs.push(KeyValue::new(BAZEL_SPAWN_EXIT_CODE, s.exit_code as i64));
    }

    if !s.command_args.is_empty() {
        let cmd = redactor.scrub_args(&s.command_args).join(" ");
        attrs.push(KeyValue::new(
            BAZEL_SPAWN_COMMAND,
            truncate_to_byte_limit(&cmd, SPAWN_ATTR_CAP_BYTES, "..."),
        ));
    }

    if let Some(ref m) = s.metrics {
        if m.input_bytes != 0 {
            attrs.push(KeyValue::new(BAZEL_SPAWN_INPUT_BYTES, m.input_bytes));
        }
        if m.input_files != 0 {
            attrs.push(KeyValue::new(BAZEL_SPAWN_INPUT_FILES, m.input_files as i64));
        }

        for (key, dur) in [
            (BAZEL_SPAWN_EXEC_WALL_TIME_MS, &m.execution_wall_time),
            (BAZEL_SPAWN_NETWORK_TIME_MS, &m.network_time),
            (BAZEL_SPAWN_FETCH_TIME_MS, &m.fetch_time),
            (BAZEL_SPAWN_QUEUE_TIME_MS, &m.queue_time),
            (BAZEL_SPAWN_SETUP_TIME_MS, &m.setup_time),
            (BAZEL_SPAWN_UPLOAD_TIME_MS, &m.upload_time),
            (BAZEL_SPAWN_PROCESS_OUTPUTS_TIME_MS, &m.process_outputs_time),
            (BAZEL_SPAWN_RETRY_TIME_MS, &m.retry_time),
        ] {
            if let Some(ms) = dur
                .as_ref()
                .and_then(|d| crate::time::duration_to_ms(d.seconds, d.nanos))
                .filter(|&ms| ms > 0)
            {
                attrs.push(KeyValue::new(key, ms));
            }
        }
    }

    attrs
}

/// Signals a [`TracePolicy`](crate::state::TracePolicy) needs to decide whether
/// this spawn is worth a span: `(exit_code, cache_hit, cacheable, duration_ms)`.
/// Duration comes from `SpawnMetrics.total_time` (wall + overhead).
pub(crate) fn spawn_trace_signal(s: &SpawnExec) -> (i32, bool, bool, Option<i64>) {
    let duration_ms = s
        .metrics
        .as_ref()
        .and_then(|m| m.total_time.as_ref())
        .and_then(|d| crate::time::duration_to_ms(d.seconds, d.nanos));
    (s.exit_code, s.cache_hit, s.cacheable, duration_ms)
}

/// Extract (start_nanos, end_nanos) from SpawnMetrics.
fn extract_timing(s: &SpawnExec) -> (Option<i64>, Option<i64>) {
    let Some(m) = s.metrics.as_ref() else {
        return (None, None);
    };
    let Some(start) = m
        .start_time
        .as_ref()
        .and_then(|t| crate::time::timestamp_to_nanos(t.seconds, t.nanos))
    else {
        return (None, None);
    };
    let end = m
        .total_time
        .as_ref()
        .and_then(|d| crate::time::duration_to_nanos(d.seconds, d.nanos))
        .and_then(|t| start.checked_add(t))
        .unwrap_or(start);
    (Some(start), Some(end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_varint_returns_none_on_clean_eof() {
        let mut empty: &[u8] = &[];
        assert_eq!(read_varint(&mut empty).unwrap(), None);
    }

    #[test]
    fn read_varint_rejects_truncated_mid_varint_eof() {
        for bytes in [&[0x80u8][..], &[0x80, 0x80][..], &[0x81][..]] {
            let mut cursor = bytes;
            let err = read_message_len(&mut cursor, 1024).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn read_varint_rejects_tenth_byte_overflow() {
        let bytes = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        let mut cursor = &bytes[..];
        let err = read_varint(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn exec_log_timing_helpers_handle_extreme_proto_values() {
        use spawn_proto::duration_proto::google::protobuf::Duration as ProtoDuration;
        use spawn_proto::timestamp_proto::google::protobuf::Timestamp as ProtoTimestamp;
        use spawn_proto::tools::protos::SpawnMetrics;

        let ts = |seconds: i64, nanos: i32| ProtoTimestamp { seconds, nanos };
        let dur = |seconds: i64, nanos: i32| ProtoDuration { seconds, nanos };

        // Overflowing start_time degrades to (None, None).
        for bad_start in [
            ts(i64::MAX, 0),
            ts(i64::MIN, 0),
            ts(10, -1),
            ts(10, i32::MAX),
        ] {
            let spawn = SpawnExec {
                metrics: Some(SpawnMetrics {
                    start_time: Some(bad_start),
                    total_time: Some(dur(1, 0)),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert_eq!(extract_timing(&spawn), (None, None));
        }

        // Valid start with overflowing total_time or overflowing start + total pins end to start
        // so emitted spans stay bounded inside their parent instead of falling back to wall clock.
        let parent_start = 10_000_000_000;
        let parent_end = 15_000_000_000;
        let parent_info = ActionSpanInfo {
            span_context: crate::otel::span::SpanContext::new(
                crate::otel::span::TraceId::from_bytes([1; 16]),
                crate::otel::span::SpanId::INVALID,
            ),
            start_nanos: Some(parent_start),
            end_nanos: Some(parent_end),
        };
        let redactor = Redactor::new(false, Vec::<&str>::new());
        for (start, total, expected_span_nanos) in [
            (ts(12, 0), dur(i64::MAX, 0), 12_000_000_000),
            (ts(12, 0), dur(i64::MIN, 0), 12_000_000_000),
            (ts(12, 0), dur(0, i32::MIN), 12_000_000_000),
            (ts(9_223_372_036, 854_775_800), dur(1, 0), parent_end),
        ] {
            let spawn = SpawnExec {
                metrics: Some(SpawnMetrics {
                    start_time: Some(start),
                    total_time: Some(total),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let (s, e) = extract_timing(&spawn);
            assert!(s.is_some());
            assert_eq!(e, s);

            let (sink, collector) = crate::otel::span::Sink::memory();
            let tracer = Tracer::new(sink);
            emit_spawn_span(&tracer, &parent_info, &spawn, &redactor);
            let spans = collector.snapshot();
            assert_eq!(spans.len(), 1);
            let expected = nanos_to_system_time(expected_span_nanos);
            assert_eq!(
                (spans[0].start_time, spans[0].end_time),
                (expected, expected)
            );
        }

        // Absent total_time still produces a zero-width range at start.
        let no_total = SpawnExec {
            metrics: Some(SpawnMetrics {
                start_time: Some(ts(5, 0)),
                total_time: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            extract_timing(&no_total),
            (Some(5_000_000_000), Some(5_000_000_000))
        );

        // spawn_trace_signal and build_spawn_attributes drop overflowing durations instead of wrapping.
        let extreme_durations = SpawnExec {
            metrics: Some(SpawnMetrics {
                total_time: Some(dur(i64::MAX, 0)),
                execution_wall_time: Some(dur(i64::MAX, 0)),
                queue_time: Some(dur(i64::MIN, 0)),
                network_time: Some(dur(0, i32::MAX)),
                fetch_time: Some(dur(1, -1)),
                setup_time: Some(dur(2, 500_000_000)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(spawn_trace_signal(&extreme_durations).3, None);
        let attrs = build_spawn_attributes(&extreme_durations, &redactor);
        let keys: Vec<&str> = attrs.iter().map(|kv| kv.key.as_ref()).collect();
        assert!(!keys.contains(&BAZEL_SPAWN_EXEC_WALL_TIME_MS));
        assert!(!keys.contains(&BAZEL_SPAWN_QUEUE_TIME_MS));
        assert!(!keys.contains(&BAZEL_SPAWN_NETWORK_TIME_MS));
        assert!(!keys.contains(&BAZEL_SPAWN_FETCH_TIME_MS));
        let setup_val = attrs
            .iter()
            .find(|kv| kv.key.as_ref() == BAZEL_SPAWN_SETUP_TIME_MS)
            .expect("valid setup_time attribute should still be emitted");
        assert_eq!(setup_val.value.to_string(), "2500");
    }
}
