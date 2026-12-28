// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use super::super::attributes::*;
use super::{
    ActionSpanInfo, ActionSpanKey, OtelMapper, nanos_to_system_time, shorten_label,
    spawn_time_range,
};
use crate::logging::safe;
use crate::otel::span::{KeyValue, SpanKind, Status};
use spawn_proto::tools::protos::SpawnExec;
use std::time::Duration;
use tokio::sync::mpsc::error::TryRecvError;
use tracing::{debug, info, warn};

const TAILER_DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const TAILER_DRAIN_MAX_TIMEOUT: Duration = Duration::from_secs(60);
// Stays inside gRPC SHUTDOWN_DRAIN_TIMEOUT (3 s) so SIGTERM leaves room for finish() and exporter flush.
const TAILER_SHUTDOWN_DRAIN_MAX_TIMEOUT: Duration = Duration::from_secs(1);
const TAILER_WORKER_EXIT_TIMEOUT: Duration = Duration::from_millis(300);
const TAILER_SYNC_POLL_INTERVAL: Duration = Duration::from_millis(20);
pub(super) const WORKSPACE_METADATA_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const WORKSPACE_METADATA_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const WORKSPACE_METADATA_SYNC_POLL_INTERVAL: Duration = Duration::from_millis(5);

pub(super) async fn wait_workspace_metadata_async(
    mapper: &mut OtelMapper,
    stop: Option<&mut tokio::sync::watch::Receiver<bool>>,
) {
    let Some(mut pending) = mapper.workspace_metadata_pending.take() else {
        mapper.tracer.release_held_telemetry();
        return;
    };
    if let Ok(result) = pending.rx.try_recv() {
        mapper.apply_workspace_discovery(result);
        return;
    }
    let shutting_down = mapper.shut_down || stop.as_ref().is_some_and(|s| *s.borrow());
    let remaining = pending
        .deadline
        .saturating_duration_since(std::time::Instant::now());
    let timeout = if shutting_down {
        remaining.min(WORKSPACE_METADATA_SHUTDOWN_WAIT_TIMEOUT)
    } else {
        remaining
    };
    let wait = tokio::time::timeout(timeout, &mut pending.rx);
    let outcome = match stop {
        Some(stop_rx) if !shutting_down => {
            let selected = tokio::select! {
                res = wait => Some(res),
                Ok(_) = stop_rx.wait_for(|stopped| *stopped) => None,
            };
            match selected {
                Some(res) => res,
                None => {
                    mapper.on_shutdown();
                    let shutdown_timeout = pending
                        .deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .min(WORKSPACE_METADATA_SHUTDOWN_WAIT_TIMEOUT);
                    tokio::time::timeout(shutdown_timeout, &mut pending.rx).await
                }
            }
        }
        _ => wait.await,
    };
    match outcome {
        Ok(Ok(result)) => {
            drop(pending);
            mapper.apply_workspace_discovery(result);
        }
        Ok(Err(_closed)) => {
            let fallback = pending.fallback_repo_name.take();
            drop(pending);
            mapper.abandon_workspace_metadata(fallback);
        }
        Err(_elapsed) => {
            warn!("Timed out waiting for workspace metadata discovery");
            // Dropping `pending.rx` disconnects the channel so late thread completion
            // cannot mutate the tracer; release any buffered telemetry now.
            let fallback = pending.fallback_repo_name.take();
            drop(pending);
            mapper.abandon_workspace_metadata(fallback);
        }
    }
}

pub(super) fn wait_workspace_metadata_sync(mapper: &mut OtelMapper) {
    let Some(mut pending) = mapper.workspace_metadata_pending.take() else {
        mapper.tracer.release_held_telemetry();
        return;
    };
    loop {
        match pending.rx.try_recv() {
            Ok(result) => {
                drop(pending);
                mapper.apply_workspace_discovery(result);
                return;
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => break,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                let now = std::time::Instant::now();
                if now >= pending.deadline {
                    warn!("Timed out waiting for workspace metadata discovery");
                    break;
                }
                let sleep_for = pending
                    .deadline
                    .saturating_duration_since(now)
                    .min(WORKSPACE_METADATA_SYNC_POLL_INTERVAL);
                std::thread::sleep(sleep_for);
            }
        }
    }
    let fallback = pending.fallback_repo_name.take();
    drop(pending);
    mapper.abandon_workspace_metadata(fallback);
}

enum DrainStop {
    Eof,
    IdleTimeout,
    HardCap,
}

fn tailer_drain_max_timeout(shut_down: bool) -> Duration {
    if shut_down {
        TAILER_SHUTDOWN_DRAIN_MAX_TIMEOUT
    } else {
        TAILER_DRAIN_MAX_TIMEOUT
    }
}

fn drain_buffered_spawns(
    mapper: &mut OtelMapper,
    rx: &mut tokio::sync::mpsc::Receiver<SpawnExec>,
    drained: &mut u64,
    stop: &mut DrainStop,
    hard_cap_reached: impl Fn() -> bool,
) {
    loop {
        if matches!(*stop, DrainStop::HardCap) || hard_cap_reached() {
            *stop = if rx.is_empty() {
                DrainStop::Eof
            } else {
                DrainStop::HardCap
            };
            break;
        }
        match rx.try_recv() {
            Ok(spawn) => {
                mapper.on_compact_spawn(spawn);
                *drained += 1;
            }
            Err(TryRecvError::Disconnected) => {
                *stop = DrainStop::Eof;
                break;
            }
            Err(TryRecvError::Empty) => break,
        }
    }
}

fn finish_tailer_drain(
    mapper: &mut OtelMapper,
    handle: &crate::exec_log::tailer::TailerHandle,
    drained: u64,
    stop: DrainStop,
    join_error: Option<String>,
) -> Result<(), String> {
    debug!(
        count = drained,
        "Drained compact exec log tailer at finish()",
    );

    let spawns_received = mapper.compact_spawns_received;
    let stop_reason = match stop {
        DrainStop::Eof => None,
        DrainStop::IdleTimeout => Some("idle_timeout"),
        DrainStop::HardCap => Some("hard_cap"),
    };
    if let Some(reason) = stop_reason {
        warn!(
            drained,
            spawns_received,
            reason,
            "Compact exec log tailer stopped before reaching EOF; trailing spawns may be truncated",
        );
    }
    match handle.take_error().or(join_error) {
        Some(error) => {
            warn!(spawns_received, error, "Compact exec log tailer failed");
            Err(error)
        }
        None => {
            info!(spawns_received, "Compact exec log tailer finished");
            Ok(())
        }
    }
}

/// `None` when no tailer ran, otherwise its outcome (`Err` carries the
/// worker error).
pub(super) fn drain_and_stop_tailer(mapper: &mut OtelMapper) -> Option<Result<(), String>> {
    if mapper.pending_exec_log.is_some() {
        wait_workspace_metadata_sync(mapper);
    }
    let mut state = mapper.exec_log_state.take()?;
    state.handle.shutdown();
    let start = std::time::Instant::now();
    let hard_deadline = start + tailer_drain_max_timeout(mapper.shut_down);
    let mut idle_deadline = start + TAILER_DRAIN_IDLE_TIMEOUT;
    let mut drained: u64 = 0;
    let mut stop = loop {
        match state.handle.rx.try_recv() {
            Ok(spawn) => {
                mapper.on_compact_spawn(spawn);
                drained += 1;
                let now = std::time::Instant::now();
                if now >= hard_deadline {
                    break DrainStop::HardCap;
                }
                idle_deadline = now + TAILER_DRAIN_IDLE_TIMEOUT;
            }
            Err(TryRecvError::Disconnected) => break DrainStop::Eof,
            Err(TryRecvError::Empty) => {
                let now = std::time::Instant::now();
                if now >= hard_deadline {
                    break DrainStop::HardCap;
                }
                if now >= idle_deadline {
                    break DrainStop::IdleTimeout;
                }
                if state.handle.is_finished() {
                    break DrainStop::Eof;
                }
                let sleep_for = hard_deadline
                    .min(idle_deadline)
                    .saturating_duration_since(now)
                    .min(TAILER_SYNC_POLL_INTERVAL);
                std::thread::sleep(sleep_for);
            }
        }
    };

    let worker_exit_deadline = std::time::Instant::now() + TAILER_WORKER_EXIT_TIMEOUT;
    while !state.handle.is_finished() && std::time::Instant::now() < worker_exit_deadline {
        std::thread::sleep(TAILER_SYNC_POLL_INTERVAL);
    }
    if state.handle.is_finished() {
        drain_buffered_spawns(
            mapper,
            &mut state.handle.rx,
            &mut drained,
            &mut stop,
            || std::time::Instant::now() >= hard_deadline,
        );
    }

    Some(finish_tailer_drain(
        mapper,
        &state.handle,
        drained,
        stop,
        None,
    ))
}

/// Async equivalent of [`drain_and_stop_tailer`] for gRPC stream finalization.
/// Yields to Tokio while awaiting the final burst and worker exit instead of
/// sleeping on an async worker thread.
pub(super) async fn drain_and_stop_tailer_async(
    mapper: &mut OtelMapper,
    mut stop: Option<&mut tokio::sync::watch::Receiver<bool>>,
) -> Option<Result<(), String>> {
    let mut state = mapper.exec_log_state.take()?;
    state.handle.shutdown();

    let start = tokio::time::Instant::now();
    let mut shutting_down = mapper.shut_down || stop.as_ref().is_some_and(|s| *s.borrow());
    let mut hard_deadline = start + tailer_drain_max_timeout(shutting_down);
    let mut idle_deadline = start + TAILER_DRAIN_IDLE_TIMEOUT;
    let mut drained: u64 = 0;
    let mut drain_stop = loop {
        let now = tokio::time::Instant::now();
        if now >= hard_deadline {
            break DrainStop::HardCap;
        }
        if now >= idle_deadline {
            break DrainStop::IdleTimeout;
        }
        let step_deadline = idle_deadline.min(hard_deadline);
        let recv_step = tokio::time::timeout_at(step_deadline, state.handle.rx.recv());
        let recv_result = match stop.as_deref_mut() {
            Some(stop_rx) if !shutting_down => {
                tokio::select! {
                    res = recv_step => res,
                    Ok(_) = stop_rx.wait_for(|stopped| *stopped) => {
                        shutting_down = true;
                        mapper.on_shutdown();
                        hard_deadline = hard_deadline
                            .min(tokio::time::Instant::now() + TAILER_SHUTDOWN_DRAIN_MAX_TIMEOUT);
                        continue;
                    }
                }
            }
            _ => recv_step.await,
        };
        match recv_result {
            Ok(Some(spawn)) => {
                mapper.on_compact_spawn(spawn);
                drained += 1;
                idle_deadline = tokio::time::Instant::now() + TAILER_DRAIN_IDLE_TIMEOUT;
            }
            Ok(None) => break DrainStop::Eof,
            Err(_) => {
                break if hard_deadline <= idle_deadline {
                    DrainStop::HardCap
                } else {
                    DrainStop::IdleTimeout
                };
            }
        }
    };

    let join_error =
        match tokio::time::timeout(TAILER_WORKER_EXIT_TIMEOUT, state.handle.wait()).await {
            Ok(Err(join_err)) => Some(format!("tailer worker failed: {join_err}")),
            Ok(Ok(())) | Err(_) => None,
        };
    if !shutting_down && stop.as_ref().is_some_and(|s| *s.borrow()) {
        mapper.on_shutdown();
        hard_deadline =
            hard_deadline.min(tokio::time::Instant::now() + TAILER_SHUTDOWN_DRAIN_MAX_TIMEOUT);
    }

    if state.handle.is_finished() {
        drain_buffered_spawns(
            mapper,
            &mut state.handle.rx,
            &mut drained,
            &mut drain_stop,
            || tokio::time::Instant::now() >= hard_deadline,
        );
    }

    Some(finish_tailer_drain(
        mapper,
        &state.handle,
        drained,
        drain_stop,
        join_error,
    ))
}

/// `budget` is how many successful actions may still get a span under the
/// lightweight profile; ignored under full.
pub(super) fn synthesise_orphan_actions(mapper: &mut OtelMapper, budget: usize) {
    if mapper.pending_spawns.is_empty() {
        return;
    }
    let mut groups: Vec<(ActionSpanKey, Vec<SpawnExec>)> = Vec::new();
    for (key, spawns) in std::mem::take(&mut mapper.pending_spawns) {
        let dropped_by_budget = !mapper.budget_dropped.is_empty()
            && spawns.iter().any(|s| {
                crate::exec_log::spawn_exec_candidate_keys(s)
                    .iter()
                    .any(|k| mapper.budget_dropped.contains(k))
            });
        let spawns = if dropped_by_budget {
            mapper.suppressed_spawns = mapper.suppressed_spawns.saturating_add(spawns.len() as u64);
            Vec::new()
        } else {
            retained_spawns(mapper, spawns)
        };
        if !spawns.is_empty() {
            groups.push((key, spawns));
        }
    }
    if !mapper.trace_policy.is_full() {
        // Groups with a failed attempt bypass the budget, like failed actions;
        // the rest compete by duration (ties broken by key for stable output).
        let (mut kept, mut successes): (Vec<_>, Vec<_>) = groups
            .into_iter()
            .partition(|(_, spawns)| spawns.iter().any(|s| s.exit_code != 0));
        successes.sort_by(|(ka, a), (kb, b)| {
            group_duration(b).cmp(&group_duration(a)).then_with(|| {
                (&ka.target_label, &ka.mnemonic, &ka.primary_output).cmp(&(
                    &kb.target_label,
                    &kb.mnemonic,
                    &kb.primary_output,
                ))
            })
        });
        for (_, spawns) in successes.drain(budget.min(successes.len())..) {
            mapper.suppressed_actions = mapper.suppressed_actions.saturating_add(1);
            mapper.suppressed_spawns = mapper.suppressed_spawns.saturating_add(spawns.len() as u64);
        }
        kept.extend(successes);
        groups = kept;
    }
    let group_count = groups.len();
    for (key, spawns) in groups {
        synthesise_one_orphan_action(mapper, key, spawns);
    }
    debug!(
        groups = group_count,
        "Synthesised orphan action spans from unmatched compact-log spawns",
    );
}

/// Drop spawns the trace policy filters out, counting them for the root span.
/// Without this the compact log would resurrect a synthetic action + spawn
/// tree for every successful cache hit whose ActionExecuted never reached BEP.
fn retained_spawns(mapper: &mut OtelMapper, spawns: Vec<SpawnExec>) -> Vec<SpawnExec> {
    let total = spawns.len();
    let spawns: Vec<SpawnExec> = spawns
        .into_iter()
        .filter(|s| {
            let (exit_code, cache_hit, cacheable, duration_ms) =
                crate::exec_log::spawn_trace_signal(s);
            mapper
                .trace_policy
                .should_emit_spawn(exit_code, cache_hit, cacheable, duration_ms)
        })
        .collect();
    let dropped = total - spawns.len();
    mapper.suppressed_spawns = mapper.suppressed_spawns.saturating_add(dropped as u64);
    spawns
}

fn spawns_time_range(spawns: &[SpawnExec]) -> (Option<i64>, Option<i64>) {
    spawns
        .iter()
        .filter_map(spawn_time_range)
        .fold((None, None), |(s, e), (ns, ne)| {
            (
                Some(s.map_or(ns, |v: i64| v.min(ns))),
                Some(e.map_or(ne, |v: i64| v.max(ne))),
            )
        })
}

fn group_duration(spawns: &[SpawnExec]) -> i64 {
    match spawns_time_range(spawns) {
        (Some(start), Some(end)) => (end - start).max(0),
        _ => 0,
    }
}

pub(super) fn finalize_and_end_remaining_open_actions(mapper: &mut OtelMapper) {
    let root_end = mapper
        .root_span_end_from_wall_nanos
        .or(mapper.finish_time_nanos);
    let keys: Vec<ActionSpanKey> = mapper
        .action_span_cache
        .iter()
        .filter(|(_, action)| action.span.is_some())
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        // Bound each still-open action by its parent target's end (an untimed
        // internal action must not fall back to the whole-build end and spill
        // past the target it hangs under). Falls back to the root end when the
        // target end is unknown.
        let bound = match (mapper.target_end_for(&key.target_label), root_end) {
            (Some(target_end), Some(re)) => Some(target_end.min(re)),
            (Some(target_end), None) => Some(target_end),
            (None, re) => re,
        };
        mapper.finalize_and_end_action_entry(&key, bound);
    }
    mapper.open_actions_by_target.clear();
}

fn synthesise_one_orphan_action(
    mapper: &mut OtelMapper,
    key: ActionSpanKey,
    spawns: Vec<SpawnExec>,
) {
    let (raw_start, raw_end) = spawns_time_range(&spawns);
    let (clamped_start, clamped_end) = mapper.clamp_to_invocation(raw_start, raw_end);

    let parent_label = spawns
        .first()
        .map(|spawn| spawn.target_label.clone())
        .unwrap_or_else(|| key.target_label.clone());
    let parent = if parent_label.is_empty() {
        mapper.root_context.clone()
    } else {
        mapper
            .target_parent_context(&parent_label, clamped_start)
            .or_else(|| mapper.root_context.clone())
    };
    let Some(parent) = parent else {
        warn!(
            label = %safe(&key.target_label),
            mnemonic = %safe(&key.mnemonic),
            "Cannot synthesise orphan action: no parent context (root span missing?)",
        );
        return;
    };
    // Keep the synth action inside its parent target: widen an open target
    // span backward to cover this orphan's start, falling back to the target's
    // start when the orphan is untimed or no live target span exists.
    let clamped_start = if parent_label.is_empty() {
        clamped_start
    } else {
        mapper.expand_target_start(&parent_label, clamped_start)
    };
    let clamped_end = match (clamped_start, clamped_end) {
        (Some(start), Some(end)) => Some(end.max(start)),
        (_, end) => end,
    };
    mapper.record_target_child_end(&parent_label, clamped_end);

    let span_name = if key.mnemonic.is_empty() {
        format!("action {} (synth)", shorten_label(&key.target_label))
    } else {
        format!(
            "action {} {} (synth)",
            key.mnemonic,
            shorten_label(&key.target_label)
        )
    };

    let success = spawns.iter().all(|s| s.exit_code == 0);
    let mut attrs = vec![
        KeyValue::new(OPERATION_NAME, "bazel.action"),
        KeyValue::new(BAZEL_ACTION_SUCCESS, success),
        KeyValue::new(BAZEL_TARGET_SYNTHETIC, true),
    ];
    if !key.mnemonic.is_empty() {
        attrs.push(KeyValue::new(BAZEL_ACTION_MNEMONIC, key.mnemonic.clone()));
    }
    if !key.target_label.is_empty() {
        attrs.push(KeyValue::new(BAZEL_TARGET_LABEL, key.target_label.clone()));
    }
    if !key.primary_output.is_empty() {
        attrs.push(KeyValue::new(
            BAZEL_ACTION_PRIMARY_OUTPUT,
            key.primary_output.clone(),
        ));
    }

    let mut span =
        mapper.build_child_span(&parent, span_name, SpanKind::Internal, attrs, clamped_start);
    let span_context = span.span_context();
    if let Some(first) = spawns.first() {
        crate::exec_log::apply_spawn_attrs_to_action(&mut span, first);
    }
    span.set_attribute(KeyValue::new(
        BAZEL_ACTION_SPAWN_COUNT,
        i64::try_from(spawns.len()).unwrap_or(i64::MAX),
    ));

    let info = ActionSpanInfo {
        span_context,
        start_nanos: clamped_start,
        end_nanos: clamped_end,
    };
    for spawn in &spawns {
        crate::exec_log::emit_spawn_span(&mapper.tracer, &info, spawn, &mapper.redactor);
    }
    if !success {
        span.set_status(Status::Error {
            description: "a spawn failed".into(),
        });
    }

    if let Some(nanos) = clamped_end {
        span.end_with_timestamp(nanos_to_system_time(nanos));
    } else {
        span.end();
    }
}
