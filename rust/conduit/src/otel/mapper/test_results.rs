// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use crate::logging::safe;
use crate::otel::span::{KeyValue, SpanKind, Status};

use tracing::{debug, warn};

use super::super::attributes::*;
use super::{OtelMapper, TestResultEvent};
use super::{build_test_attrs, build_test_span_name, test_status};

impl OtelMapper {
    /// Fetch -> root counters only: BEP `Fetch` carries no timing, so a span
    /// per download would be fake.
    pub fn on_fetch(&mut self, success: bool) {
        self.fetch_count += 1;
        if !success {
            self.fetch_failed += 1;
        }
    }

    /// TestResult -> child span under target span for a single test attempt,
    /// emitted at [`OtelMapper::finish`] with the budgeted actions.
    pub fn on_test_result(&mut self, ev: &TestResultEvent<'_>) {
        let end_nanos = match (ev.start_time_nanos, ev.duration_nanos) {
            (Some(start), Some(dur)) => start.checked_add(dur),
            _ => None,
        };
        // Pin untimed ends so the deferred target can still cover them.
        let (start_nanos, end_nanos) = match end_nanos {
            Some(_) => (ev.start_time_nanos, end_nanos),
            None => {
                let now = super::utils::wall_clock_now_nanos();
                (ev.start_time_nanos.or(now), now)
            }
        };
        self.deferred_tests
            .entry(ev.label.to_string())
            .or_default()
            .push(DeferredTest {
                label: ev.label.to_string(),
                name: build_test_span_name(ev),
                attrs: build_test_attrs(ev),
                status: test_status(ev),
                start_nanos,
                end_nanos,
            });
    }

    /// Emit `label`'s deferred tests and summary while its open span can
    /// still parent them.
    pub(super) fn flush_deferred_tests_for(&mut self, label: &str) {
        for test in self.deferred_tests.remove(label).unwrap_or_default() {
            self.emit_test(test);
        }
        if let Some(attrs) = self.pending_test_summaries.remove(label) {
            self.apply_test_summary(label, attrs);
        }
    }

    pub(super) fn emit_test(&mut self, test: DeferredTest) {
        // Cached test results carry the original execution timestamps; clamp
        // so they don't escape the current invocation's window.
        let (start_nanos, end_nanos) = self.clamp_to_invocation(test.start_nanos, test.end_nanos);
        let label = test.label.as_str();
        let parent = self
            .target_parent_context(label, start_nanos)
            .or_else(|| self.root_context.clone());
        let Some(parent) = parent else {
            warn!(label = %safe(label), "TestResult has no parent context");
            return;
        };
        // Widen an open target span backward to include an earlier shard,
        // falling back to the target's start when untimed or no live span exists.
        let start_nanos = self.expand_target_start(label, start_nanos);
        let end_nanos = end_nanos.max(start_nanos);
        self.record_target_child_end(label, end_nanos);

        let mut span = self.build_child_span(
            &parent,
            test.name,
            SpanKind::Internal,
            test.attrs,
            start_nanos,
        );
        span.set_status(test.status);
        if let Some(nanos) = end_nanos {
            span.end_with_timestamp(super::nanos_to_system_time(nanos));
        } else {
            span.end();
        }

        debug!(label = %safe(label), "Created test result span");
    }

    /// TestSummary -> attributes on the target span, still open because
    /// targets complete at [`OtelMapper::finish`].
    #[allow(clippy::too_many_arguments)]
    pub fn on_test_summary(
        &mut self,
        label: &str,
        overall_status: Option<&str>,
        total_run_count: Option<i32>,
        run_count: Option<i32>,
        attempt_count: Option<i32>,
        shard_count: Option<i32>,
        total_num_cached: Option<i32>,
    ) {
        super::progress::handle_test_summary(self, label, overall_status != Some("PASSED"));
        let mut attrs = Vec::new();
        if let Some(s) = overall_status {
            attrs.push(KeyValue::new(BAZEL_TEST_OVERALL_STATUS, s.to_string()));
        }
        if let Some(c) = total_run_count {
            attrs.push(KeyValue::new(BAZEL_TEST_TOTAL_RUN_COUNT, c as i64));
        }
        if let Some(v) = run_count {
            attrs.push(KeyValue::new(BAZEL_TEST_RUN_COUNT, v as i64));
        }
        if let Some(v) = attempt_count {
            attrs.push(KeyValue::new(BAZEL_TEST_ATTEMPT_COUNT, v as i64));
        }
        if let Some(v) = shard_count {
            attrs.push(KeyValue::new(BAZEL_TEST_SHARD_COUNT, v as i64));
        }
        if let Some(v) = total_num_cached {
            attrs.push(KeyValue::new(BAZEL_TEST_TOTAL_NUM_CACHED, v as i64));
        }
        if self.target_contexts.contains_key(label) {
            self.apply_test_summary(label, attrs);
        } else {
            // Opening the target now would start it before its deferred tests.
            self.pending_test_summaries
                .entry(label.to_string())
                .or_default()
                .extend(attrs);
        }
    }

    /// Summaries held for targets that only open once deferred children are
    /// emitted at [`OtelMapper::finish`].
    pub(super) fn apply_pending_test_summaries(&mut self) {
        let mut pending: Vec<_> = std::mem::take(&mut self.pending_test_summaries)
            .into_iter()
            .collect();
        pending.sort_by(|a, b| a.0.cmp(&b.0));
        for (label, attrs) in pending {
            self.apply_test_summary(&label, attrs);
        }
    }

    fn apply_test_summary(&mut self, label: &str, attrs: Vec<KeyValue>) {
        if self.closed_targets.contains(label) && !self.target_contexts.contains_key(label) {
            debug!(label = %safe(label), "Dropping TestSummary for skipped target");
            return;
        }
        let Some(cx) = self.target_parent_context(label, None) else {
            warn!(label = %safe(label), "TestSummary has no parent context");
            return;
        };
        for kv in attrs {
            cx.span().set_attribute(kv);
        }
        debug!(label = %safe(label), "Added test summary to target span");
    }
}

/// A `TestResult` held until finish like budgeted actions, so its target
/// opens at the earliest child and cached timings are clamped to the
/// recorded invocation end.
pub(super) struct DeferredTest {
    label: String,
    name: String,
    attrs: Vec<KeyValue>,
    status: Status,
    pub(super) start_nanos: Option<i64>,
    pub(super) end_nanos: Option<i64>,
}
