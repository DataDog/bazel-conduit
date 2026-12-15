# Conduit Performance Benchmarks & Resource Sizing

Measured on optimized (`-c opt`) Linux builds of `//rust/conduit:conduit` under heaviest load: Bazel `--build_event_publish_all_actions`, `--exec-log`, `--trace-profile full` (top-200 action sampling disabled so every action is emitted), `--logs all`, and `--export otlp` to the local gRPC discard sink (`//bench:otlp_sink`).

## Test Environment

| Property | Value |
|---|---|
| Host | `conduit-bench` Linux workspace (AWS Graviton) |
| CPU | 16 × ARM Neoverse-N1 (`aarch64`) |
| Memory | 61 GiB RAM |
| OS / Kernel | Ubuntu 24.04.5 LTS, Linux 7.0.0-1021-aws |
| Bazel | 9.3.3 (`bazel build -c opt`) |
| Baseline revision | `cc0077d` (`origin/main` prior to C1–C4 fixes) |
| Post-fix revision | `7a3b477` (C1 span batch 3 MiB cap, C2 overflow accounting + progress drain + replay async exec-log drain, C3 varint EOF, C4 `compact::State` / `action_span_cache` / `pending_spawn_aliases` memory trims) |

## Reproducing

Run the synthetic scale sweep from a clean checkout:

```bash
./bench/run_bench.sh --synthetic-only --sizes "1000 10000 50000 100000 250000" --cmd-bytes 2048
```

Run a worst-case 4 KiB command-line / 2-spawns-per-action case:

```bash
./bench/run_bench.sh --synthetic-only --sizes "50000" --spawns-per-action 2 --cmd-bytes 4096
```

Capture and replay a real Bazel build (e.g. `DataDog/datadog-agent`):

```bash
mkdir -p /tmp/dda-captures
bazel build \
  --build_event_publish_all_actions \
  --build_event_binary_file=/tmp/dda-captures/large.bep.bin \
  --execution_log_compact_file=/tmp/dda-captures/large.exec.zst \
  //cmd/agent:agent //comp/core/...

./bench/run_bench.sh \
  --bep /tmp/dda-captures/large.bep.bin \
  --workspace-root /tmp/dda-captures \
  --label dda-large
```

Run the hermetic smoke check:

```bash
bazel test //bench:bench_smoke_test
```

## Real `DataDog/datadog-agent` Builds

Captured on `DataDog/datadog-agent` (`e32cf892a4f`, Bazel 9.3.3):

| Workload | Bazel Targets | Actions | Exec-Log Spawns | BEP / Exec-Log Size |
|---|---:|---:|---:|---|
| `dda-small` (`//pkg/util/backoff:all`) | 2 | 30 | 16 | 213 KiB / 494 KiB |
| `dda-medium` (`//pkg/util/...`) | 362 | 4,723 | 3,758 | 31 MiB / 3.1 MiB |
| `dda-large` (`//cmd/agent:agent //comp/core/...`) | 385 | 8,421 | 7,284 | 69 MiB / 6.0 MiB |

### Replay: Baseline (`cc0077d`) vs Post-Fix (`7a3b477`)

| Workload | Profile | Export | Baseline Wall | Fixed Wall | Baseline Peak RSS | Fixed Peak RSS | RSS Delta | Exported / Dropped | Spans/s (Fixed) | Sink Payload |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| `dda-small` | `full` | `otlp` | 0.050s | 0.049s | 12.4 MiB | 10.3 MiB | -16.9% | 66 / 0 | 1,347 | 0.1 MiB |
| `dda-small` | `full` | `none` | 0.006s | 0.005s | 10.3 MiB | 10.3 MiB | 0.0% | 0 / 0 | — | 0.0 MiB |
| `dda-medium` | `full` | `otlp` | 0.781s | 0.669s | 93.0 MiB | 73.5 MiB | -21.0% | 11,327 / 0 | 16,931 | 22.0 MiB |
| `dda-medium` | `full` | `none` | 0.113s | 0.112s | 10.3 MiB | 10.3 MiB | 0.0% | 0 / 0 | — | 0.0 MiB |
| `dda-medium` | `lightweight` | `otlp` | 0.377s | 0.293s | 95.0 MiB | 82.2 MiB | -13.5% | 588 / 0 | 2,007 | 1.6 MiB |
| `dda-large` | `full` | `otlp` | 1.369s | 1.616s | 178.4 MiB | 140.7 MiB | -21.1% | 19,912 / 0 | 12,322 | 43.9 MiB |
| `dda-large` | `full` | `none` | 0.237s | 0.239s | 12.6 MiB | 12.6 MiB | 0.0% | 0 / 0 | — | 0.0 MiB |
| `dda-large` | `lightweight` | `otlp` | 0.785s | 0.709s | 182.6 MiB | 163.5 MiB | -10.5% | 540 / 0 | 762 | 1.4 MiB |

### Live BES Streaming (`conduit serve`)

Measured with `conduit serve --listen-addr 127.0.0.1 --port <port> --exec-log --trace-profile full --logs all --export otlp --otlp-endpoint http://127.0.0.1:<sink_port>` and `bazel build --bes_backend=grpc://127.0.0.1:<port> --build_event_publish_all_actions --execution_log_compact_file=./exec.log.zst` (keeping the exec log inside the Bazel workspace root so `conduit` trusts it; pass `--workspace-root <dir>` if placing the exec log outside the workspace):

- `//cmd/agent:agent //comp/core/...` (330s Bazel build, 8,421 actions, 7,284 spawns): streamed 18,581 BEP events and exported **19,912 spans** (43.9 MiB OTLP) + **256 logs** with zero drops.
- `//pkg/collector/corechecks/system/...` (7.2s Bazel build, 32 targets, 156 actions, 95 spawns): `conduit serve` used **0.105s user + 0.048s sys = 0.153s CPU** (**2.13% process-lifetime CPU normalized by the 7.2s build wall time**; **1.64% avg CPU** over the 9.3s `conduit serve` process lifetime including startup/drain) and **24.9 MiB peak RSS**, exporting 290 spans + 10 logs with zero drops.

## Synthetic Scale Sweep (1k–250k Actions)

Default sweep: `--cmd-bytes 2048 --spawns-per-action 1` (each action produces 1 action span + 1 spawn span, plus target and root spans). Worst-case row: `50k` actions × `2` spawns/action × `4096`-byte command lines (152,001 spans, 654.1 MiB OTLP payload).

### Full Profile (`--exec-log --trace-profile full --logs all --export otlp`)

| Workload | Baseline Wall | Fixed Wall | Baseline Avg CPU% | Fixed Avg CPU% | Baseline Peak RSS | Fixed Peak RSS | RSS Delta | Exported (Fixed) | Dropped / Q-Drops (Fixed) | Spans/s (Fixed) | Sink Payload |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `syn-1000a` | 0.238s | 0.290s | 66.7% | 51.3% | 29.9 MiB | 27.5 MiB | -8.0% | 2,101 | 0 / 0 | 7,245 | 4.9 MiB |
| `syn-10000a` | 1.223s | 1.095s | 117.6% | 119.4% | 142.8 MiB | 119.4 MiB | -16.4% | 21,001 | 0 / 0 | 19,179 | 49.5 MiB |
| `syn-50000a` | 5.430s | 5.341s | 135.7% | 125.4% | 588.9 MiB | 486.5 MiB | -17.4% | 102,001 | 0 / 0 | 19,098 | 246.9 MiB |
| `syn-100000a` | 9.871s | 9.474s | 140.0% | 136.3% | 1,148.4 MiB | 946.4 MiB | -17.6% | 170,661 | 31,340 / 31,340 | 18,014 | 412.0 MiB |
| `syn-250000a` | 22.148s | 20.709s | 150.6% | 147.5% | 3,102.2 MiB | 2,463.9 MiB | -20.6% | 333,319 | 168,682 / 168,682 | 16,095 | 795.0 MiB |
| `syn-50000a` (2 spawns, 4 KiB cmd) | 9.751s | 9.237s | 154.4% | 152.0% | 1,403.4 MiB | 1,252.4 MiB | -10.8% | 152,001 | 0 / 0 | 16,456 | 654.1 MiB |

### Baseline Comparison: `--export none` & `--trace-profile lightweight`

| Workload | `--export none` Wall / Peak RSS | `lightweight` Baseline RSS → Fixed RSS | `lightweight` Fixed Exported |
|---|---|---|---|
| `syn-10000a` | 0.105s / 10.3 MiB | 132.3 → 111.1 MiB (-16.0%) | 354 |
| `syn-50000a` | 0.485s / 10.3 MiB | 625.0 → 520.5 MiB (-16.7%) | 345 |
| `syn-100000a` | 0.945s / 10.3 MiB | 1,231.8 → 798.0 MiB (-35.2%) | 248 |
| `syn-250000a` | 2.327s / 10.3 MiB | 1,339.2 → 895.4 MiB (-33.1%) | 211 (see tailer ceiling below) |

## Wall-Clock Phase Isolation & Memory Attribution

Kernel PMU counters (`perf_event_open`, `perf_event_paranoid=2`) and `ptrace` (`CapEff=0`) are disabled in the unprivileged workspace container, so no function-level CPU sampling profile was collected. Stage attribution below uses **wall-clock phase isolation** (comparing cumulative pipeline stages) alongside `heaptrack` heap attribution.

### Wall-Clock Phase Isolation (Post-Fix `7a3b477`)

| Pipeline Stage | `dda-large` Wall | `dda-large` Peak RSS | `syn-50000a` Wall | `syn-50000a` Peak RSS |
|---|---:|---:|---:|---:|
| 1. BEP protobuf decode + routing (`--export none --log-level warn`) | 0.242s | 12.4 MiB | 0.486s | 10.3 MiB |
| 2. + OTel mapping & OTLP export, no `--exec-log` (`--trace-profile full --log-level warn`) | 0.879s | 57.6 MiB | 1.499s | 53.0 MiB |
| 3. + `--exec-log` zstd decode + deferred action span cache (`--log-level warn`) | 1.424s | 141.9 MiB | 5.431s | 477.8 MiB |
| 4. + default `--log-level info` (selected BEP event types logged at `info`) | 1.561s | 140.5 MiB | 5.607s | 476.4 MiB |

Key findings from wall-clock phase isolation and `heaptrack`:

- **Memory is dominated by `--exec-log` deferred span retention (M3)**: Without `--exec-log`, 50k actions peak at **53.0 MiB** RSS (~1.1 KiB/action). Enabling `--exec-log` raises peak RSS to **477.8 MiB** (~9.6 KiB/action) because `OtelMapper` keeps every `ActionSpan` open in `action_span_cache` until `finish()` so out-of-order `SpawnExec` entries can attach to their parent action. C4 reduced total peak RSS by **17–21%** on `full` (and up to **35%** on `lightweight`) by stripping unused digests/env/platform from `compact::State` and clearing flushed aliases.
- **Heap allocation rate (`heaptrack` on `dda-large`, post-fix)**: 92.8 MiB peak heap (140.7 MiB RSS without `heaptrack` overhead), 5.41M allocations (~1.80M/s), 83.2 KiB residual at exit.
- **CPU scaling**: Whole-run average CPU stays at **1.0–1.5 cores** (`(user + sys) / wall`, driven by one BES routing thread, one zstd tailer thread, and one serial OTLP export task; short bursts can exceed the whole-run average). Sustained end-to-end throughput is **16,000–19,000 spans/s** (~108,000 BEP events/s decode-only). Default `--log-level info` logs selected BEP event types (`Started`, `TargetConfigured`, `TargetCompleted`, `TestResult`, `TestSummary`, `BuildFinished`) plus mapper lifecycle/test/tailer events to stderr (~3–9% wall-time overhead on replay; other BEP event types log at `trace`); use `--log-level warn` in high-throughput deployments.

## Observed Scale Ceilings

1. **Exporter queue overflow above ~65k deferred action spans**: `OtelMapper::finish()` ends every deferred action span in a tight loop into the fixed `QUEUE_SIZE = 65_536` exporter channel. Up to 50k actions (102k–152k total spans, because spawns stream earlier) export with zero drops. At 100k and 250k actions, the final burst overflows the queue (`31,340` and `168,682` `queue_full_drops`, now logged as `WARN` and counted in `Exporter stopped`).
2. **Tailer drain timeout at extreme compact log lag (M1, resolved)**: At `7a3b477`, the flat 2s `TAILER_DRAIN_TIMEOUT` started when finalization drained the tailer (after stream closure or replay completion). On `syn-250000a --trace-profile lightweight`, BEP replay finished in 3.4s while zstd decoding of 250k spawns needed ~10s, so the tailer stopped after 69,773 / 250,000 spawns (real `datadog-agent` builds up to 7,284 spawns and 50k–100k synthetic `full` runs drained 100% within 2s). This was resolved in #19 by replacing the flat 2s cutoff with a 2s idle-progress timeout reset per received spawn plus a 60s overall cap (1s on SIGTERM); a separate macOS verification run of `syn-250000a --trace-profile lightweight` drained all 250,000 spawns.

## Container Resource Sizing Recommendations

Recommendations below target `--exec-log --trace-profile full --logs all --export otlp` with ~1.5–2× headroom over measured peak RSS (single concurrent invocation; scale memory linearly with concurrent builds):

| Build Scale (Actions) | Expected Peak RSS (`--exec-log`) | Recommended Memory Limit | Recommended CPU Request / Limit | Notes |
|---|---:|---:|---:|---|
| Small (< 1,000) | ~30 MiB | 128 MiB | 0.25 / 1.0 vCPU | Negligible footprint |
| Medium (1,000 – 10,000, e.g. `datadog-agent` subsystem) | 75 – 150 MiB | 512 MiB | 0.5 / 2.0 vCPU | 0 drops; ~1.5s replay wall time |
| Large (10,000 – 50,000, e.g. full monorepo build) | 150 – 500 MiB (up to 1.25 GiB w/ 2 spawns & 4 KiB cmd) | 1.5 – 2.5 GiB | 1.0 / 2.0 vCPU | Use `--log-level warn`; 0 drops up to 50k actions |
| Very large (> 65,000 actions) | ~10 KiB/action (1.0 – 2.5 GiB) | 3 – 4 GiB | 1.5 / 2.0 vCPU | Prefer `--trace-profile lightweight` or disable `--exec-log` (~55 MiB RSS) until M3 and `QUEUE_SIZE` are addressed |
