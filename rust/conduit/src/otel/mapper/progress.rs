// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use super::{OtelMapper, nanos_to_system_time, strip_ansi, truncate_to_byte_limit};
use crate::otel::span::{LogData, Severity};
use std::collections::HashMap;
use std::fmt;
use std::time::SystemTime;

pub(super) const LOG_RECORD_CAP_BYTES: usize = 64 * 1024;
pub(super) const MAX_LOG_RECORDS: u64 = 256;
const TRUNCATED: &str = "...(truncated)";
const TRUNCATED_HEAD: &str = "\n(truncated)...";

/// Which BEP `Progress` output becomes OTLP log records (`--logs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogMode {
    /// `ERROR:`/`FAIL:`/`WARNING:` blocks and failed test output.
    #[default]
    Errors,
    /// Every progress event, one record per non-empty stream.
    All,
    None,
}

impl LogMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "errors" => Some(Self::Errors),
            "all" => Some(Self::All),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for LogMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Errors => "errors",
            Self::All => "all",
            Self::None => "none",
        })
    }
}

pub(super) struct Record {
    severity: Severity,
    body: String,
    timestamp: Option<SystemTime>,
}

pub(super) fn handle_progress(
    mapper: &mut OtelMapper,
    stderr: Option<&str>,
    stdout: Option<&str>,
    event_time_nanos: Option<i64>,
) {
    if mapper.log_mode == LogMode::None {
        return;
    }
    let clean = |s: Option<&str>| match s {
        Some(s) if !s.is_empty() => strip_ansi(s).into_owned(),
        _ => String::new(),
    };
    let (stderr, stdout) = (clean(stderr), clean(stdout));
    let timestamp = event_time_nanos.map(nanos_to_system_time);
    let records = match mapper.log_mode {
        LogMode::All => mapper.all_logs.feed(&stderr, &stdout, timestamp),
        _ => mapper.error_logs.feed(&stderr, &stdout, timestamp),
    };
    emit(mapper, records, false);
}

pub(super) fn handle_test_summary(mapper: &mut OtelMapper, label: &str, failed: bool) {
    if mapper.log_mode == LogMode::Errors {
        let records = mapper.error_logs.test_summary(label, failed);
        emit(mapper, records, false);
    }
}

/// Emit the error block or partial lines still open when the invocation ends.
pub(super) fn flush_progress(mapper: &mut OtelMapper) {
    let mut records = mapper.all_logs.flush();
    records.extend(mapper.error_logs.flush());
    mapper.suppressed_logs += std::mem::take(&mut mapper.error_logs.dropped);
    emit(mapper, records, true);
}

fn emit(mapper: &mut OtelMapper, records: Vec<Record>, overflow: bool) {
    let (Some(logger), Some(cx)) = (mapper.logger.as_ref(), mapper.root_context.as_ref()) else {
        return;
    };
    let span_context = cx.span().span_context();
    for record in records {
        if mapper.log_records >= MAX_LOG_RECORDS {
            mapper.suppressed_logs += 1;
            continue;
        }
        mapper.log_records += 1;
        let data = LogData {
            timestamp: record.timestamp.unwrap_or_else(SystemTime::now),
            span_context,
            severity: record.severity,
            body: cap(&mapper.redactor.scrub_text(&record.body)),
            attributes: Vec::new(),
        };
        if overflow {
            logger.emit_overflow(data);
        } else {
            logger.emit(data);
        }
    }
}

pub(super) fn cap(s: &str) -> String {
    truncate_to_byte_limit(s, LOG_RECORD_CAP_BYTES - TRUNCATED.len(), TRUNCATED)
}

/// `--logs=all`: one record per stream and event. An unterminated last line
/// waits for the next event so a token split across events is scrubbed whole.
#[derive(Default)]
pub(super) struct AllLogs {
    stderr_tail: String,
    stdout_tail: String,
    stderr_ts: Option<SystemTime>,
    stdout_ts: Option<SystemTime>,
}

impl AllLogs {
    fn feed(&mut self, stderr: &str, stdout: &str, ts: Option<SystemTime>) -> Vec<Record> {
        let mut out = Vec::new();
        push_info_lines(
            &mut out,
            complete_lines(&mut self.stderr_tail, &mut self.stderr_ts, stderr, ts),
        );
        push_info_lines(
            &mut out,
            complete_lines(&mut self.stdout_tail, &mut self.stdout_ts, stdout, ts),
        );
        out
    }

    fn flush(&mut self) -> Vec<Record> {
        [
            (std::mem::take(&mut self.stderr_tail), self.stderr_ts.take()),
            (std::mem::take(&mut self.stdout_tail), self.stdout_ts.take()),
        ]
        .into_iter()
        .filter(|(body, _)| !body.is_empty())
        .map(|(body, timestamp)| Record {
            severity: Severity::Info,
            body,
            timestamp,
        })
        .collect()
    }
}

fn push_info_lines(out: &mut Vec<Record>, lines: Vec<(String, Option<SystemTime>)>) {
    let mut current: Option<(String, Option<SystemTime>)> = None;
    let mut emit = |entry: Option<(String, Option<SystemTime>)>| {
        if let Some((body, timestamp)) = entry.filter(|(b, _)| !b.is_empty()) {
            out.push(Record {
                severity: Severity::Info,
                body,
                timestamp,
            });
        }
    };
    for (line, ts) in lines {
        match &mut current {
            Some((body, cur_ts)) if *cur_ts == ts => {
                body.push('\n');
                body.push_str(&line);
            }
            _ => emit(current.replace((line, ts))),
        }
    }
    emit(current);
}

/// `--logs=errors` classifier. Keeps `ERROR:`/`FAIL:`/`WARNING:` blocks from
/// stderr, each with the lines that follow it up to the next Bazel UI line (a
/// failed action's own stderr is printed unindented right after its
/// `ERROR:`), plus `--test_output` blocks from either stream. Progress events
/// carry console deltas, so blocks and even lines can span events.
/// `--test_output=all` prints passing tests too, so a test output block is
/// held until its label's `TestSummary`: shards, runs and attempts finish in
/// any order, and only the summary knows whether any of them failed. A label
/// built in several configurations has several summaries; any failure wins,
/// but output arriving after a passing summary is dropped even if another
/// configuration later fails (the banner does not name the configuration).
#[derive(Default)]
pub(super) struct ErrorLogParser {
    stderr_tail: String,
    stdout_tail: String,
    stderr_ts: Option<SystemTime>,
    stdout_ts: Option<SystemTime>,
    block: Option<Record>,
    stderr_test_output: Option<(String, Option<SystemTime>)>,
    stdout_test_output: Option<(String, Option<SystemTime>)>,
    test_failed: HashMap<String, bool>,
    pending_test_output: HashMap<String, Vec<Record>>,
    /// Held blocks are capped at what could still be emitted; drops count as
    /// suppressed only once their label fails (or never gets a summary).
    pub(super) pending_blocks: usize,
    dropped_by_label: HashMap<String, u64>,
    pub(super) dropped: u64,
}

const TEST_OUTPUT_BANNER: &str = "==================== Test output for ";

impl ErrorLogParser {
    pub(super) fn feed(
        &mut self,
        stderr: &str,
        stdout: &str,
        ts: Option<SystemTime>,
    ) -> Vec<Record> {
        let mut out = Vec::new();
        let mut test_output = Vec::new();
        for (line, line_ts) in
            complete_lines(&mut self.stderr_tail, &mut self.stderr_ts, stderr, ts)
        {
            self.stderr_line(&line, line_ts, &mut out, &mut test_output);
        }
        for (line, line_ts) in
            complete_lines(&mut self.stdout_tail, &mut self.stdout_ts, stdout, ts)
        {
            test_output_line(
                &mut self.stdout_test_output,
                &line,
                line_ts,
                &mut test_output,
            );
        }
        self.route_test_output(test_output, &mut out);
        out
    }

    pub(super) fn test_summary(&mut self, label: &str, failed: bool) -> Vec<Record> {
        let failed = *self
            .test_failed
            .entry(label.to_string())
            .and_modify(|f| *f |= failed)
            .or_insert(failed);
        let pending = self.pending_test_output.remove(label).unwrap_or_default();
        self.pending_blocks -= pending.len();
        let dropped = self.dropped_by_label.remove(label).unwrap_or_default();
        if !failed {
            return Vec::new();
        }
        self.dropped += dropped;
        pending
    }

    fn route_test_output(
        &mut self,
        blocks: Vec<(String, Option<SystemTime>)>,
        out: &mut Vec<Record>,
    ) {
        for (body, ts) in blocks {
            let label = test_output_label(&body).to_string();
            match self.test_failed.get(&label) {
                Some(true) => out.push(error_record(body, ts)),
                Some(false) => {}
                None if self.pending_blocks >= MAX_LOG_RECORDS as usize => {
                    *self.dropped_by_label.entry(label).or_default() += 1;
                }
                None => {
                    self.pending_blocks += 1;
                    self.pending_test_output
                        .entry(label)
                        .or_default()
                        .push(error_record(body, ts));
                }
            }
        }
    }

    pub(super) fn flush(&mut self) -> Vec<Record> {
        let mut out = Vec::new();
        let mut test_output = Vec::new();
        let (stderr, stderr_ts) = (std::mem::take(&mut self.stderr_tail), self.stderr_ts.take());
        let (stdout, stdout_ts) = (std::mem::take(&mut self.stdout_tail), self.stdout_ts.take());
        if !stderr.is_empty() {
            self.stderr_line(&stderr, stderr_ts, &mut out, &mut test_output);
        }
        if !stdout.is_empty() {
            test_output_line(
                &mut self.stdout_test_output,
                &stdout,
                stdout_ts,
                &mut test_output,
            );
        }
        out.extend(self.block.take().map(finished));
        test_output.extend(self.stderr_test_output.take());
        test_output.extend(self.stdout_test_output.take());
        self.route_test_output(test_output, &mut out);
        // No TestSummary arrived (e.g. an interrupted build): keep the output.
        let mut pending: Vec<_> = self.pending_test_output.drain().collect();
        self.pending_blocks = 0;
        self.dropped += self.dropped_by_label.drain().map(|(_, n)| n).sum::<u64>();
        pending.sort_by(|a, b| a.0.cmp(&b.0));
        out.extend(pending.into_iter().flat_map(|(_, records)| records));
        out
    }

    fn stderr_line(
        &mut self,
        line: &str,
        ts: Option<SystemTime>,
        out: &mut Vec<Record>,
        test_output: &mut Vec<(String, Option<SystemTime>)>,
    ) {
        if line.starts_with(TEST_OUTPUT_BANNER) {
            out.extend(self.block.take().map(finished));
        }
        if test_output_line(&mut self.stderr_test_output, line, ts, test_output) {
            return;
        }
        let severity = if line.starts_with("ERROR:") || line.starts_with("FAIL:") {
            Some(Severity::Error)
        } else if line.starts_with("WARNING:") {
            Some(Severity::Warn)
        } else {
            None
        };
        if severity.is_some() || is_ui_line(line) {
            out.extend(self.block.take().map(finished));
        }
        if let Some(severity) = severity {
            self.block = Some(Record {
                severity,
                body: line.to_string(),
                timestamp: ts,
            });
        } else if let Some(block) = self.block.as_mut() {
            append_line(&mut block.body, line);
        }
    }
}

/// Feeds `line` to a `--test_output` block; returns whether it belonged to one.
fn test_output_line(
    state: &mut Option<(String, Option<SystemTime>)>,
    line: &str,
    ts: Option<SystemTime>,
    done: &mut Vec<(String, Option<SystemTime>)>,
) -> bool {
    if line.starts_with(TEST_OUTPUT_BANNER) {
        done.extend(state.take());
        *state = Some((line.to_string(), ts));
        return true;
    }
    let Some((body, _)) = state.as_mut() else {
        return false;
    };
    body.push('\n');
    body.push_str(line);
    if body.len() > 2 * LOG_RECORD_CAP_BYTES {
        keep_banner_and_tail(body);
    }
    if line.len() >= 20 && line.bytes().all(|b| b == b'=') {
        done.extend(state.take());
    }
    true
}

/// `==================== Test output for //pkg:t (shard 1 of 2):` -> `//pkg:t`.
fn test_output_label(body: &str) -> &str {
    let banner = body.lines().next().unwrap_or_default();
    let name = banner.strip_prefix(TEST_OUTPUT_BANNER).unwrap_or(banner);
    let name = name.strip_suffix(':').unwrap_or(name);
    name.split(" (").next().unwrap_or(name)
}

/// Test output record: a test reports its failure at the end of its log.
fn error_record(mut body: String, timestamp: Option<SystemTime>) -> Record {
    keep_banner_and_tail(&mut body);
    finished(Record {
        severity: Severity::Error,
        body,
        timestamp,
    })
}

/// Shrink a test output block to what [`cap`] passes unchanged, keeping the
/// end of the output and the banner line, which names the test and routes
/// the block to its `TestSummary`.
fn keep_banner_and_tail(body: &mut String) {
    let max = LOG_RECORD_CAP_BYTES - TRUNCATED.len();
    if body.len() <= max {
        return;
    }
    let mut banner = body.find('\n').unwrap_or(body.len()).min(max / 2);
    while !body.is_char_boundary(banner) {
        banner -= 1;
    }
    let mut start = body.len() - (max - banner - TRUNCATED_HEAD.len());
    while !body.is_char_boundary(start) {
        start += 1;
    }
    *body = format!("{}{TRUNCATED_HEAD}{}", &body[..banner], &body[start..]);
}

/// Appends `chunk` to `tail` and returns its complete lines with each line's
/// originating timestamp, leaving an unterminated last line and its timestamp
/// in `tail`/`tail_ts` (forced out once it exceeds the cap).
fn complete_lines(
    tail: &mut String,
    tail_ts: &mut Option<SystemTime>,
    chunk: &str,
    ts: Option<SystemTime>,
) -> Vec<(String, Option<SystemTime>)> {
    let had_tail = !tail.is_empty();
    if !had_tail && !chunk.is_empty() {
        *tail_ts = ts;
    }
    tail.push_str(chunk);
    let rest = match tail.rfind('\n') {
        Some(end) => tail.split_off(end + 1),
        None if tail.len() > LOG_RECORD_CAP_BYTES => String::new(),
        None => return Vec::new(),
    };
    let first_ts = if had_tail { tail_ts.take() } else { ts };
    *tail_ts = if rest.is_empty() { None } else { ts };
    let lines = tail
        .lines()
        .enumerate()
        .map(|(i, line)| (line.to_string(), if i == 0 { first_ts } else { ts }))
        .collect();
    *tail = rest;
    lines
}

/// Bodies stop growing past the record cap; [`cap`] marks the truncation.
fn append_line(body: &mut String, line: &str) {
    if body.len() <= LOG_RECORD_CAP_BYTES {
        body.push('\n');
        body.push_str(line);
    }
}

fn finished(mut record: Record) -> Record {
    record.body.truncate(record.body.trim_end().len());
    record
}

/// Bazel's own progress/info output, which ends an error block. `FAILED:`
/// is the final progress bar, not a message.
fn is_ui_line(line: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "INFO:",
        "DEBUG:",
        "FAILED:",
        "Loading:",
        "Analyzing:",
        "Computing main repo mapping",
        "Fetching ",
    ];
    PREFIXES.iter().any(|p| line.starts_with(p))
        || (line.starts_with('[') && line[1..].starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
pub(super) fn error_record_summaries(chunks: &[(&str, &str)]) -> Vec<(Severity, String)> {
    let mut parser = ErrorLogParser::default();
    let mut records = Vec::new();
    for (stderr, stdout) in chunks {
        records.extend(parser.feed(stderr, stdout, None));
    }
    records.extend(parser.flush());
    records.into_iter().map(|r| (r.severity, r.body)).collect()
}
