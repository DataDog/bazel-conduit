#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

set -euo pipefail

CONDUIT_BIN=""
GEN_BIN=""
SINK_BIN=""
SIZES="1000 10000 50000 100000"
CMD_BYTES=2048
SPAWNS_PER_ACTION=1
LOG_LINES=200
SMOKE=0
BEP_FILE=""
WORKSPACE_ROOT=""
LABEL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --conduit) CONDUIT_BIN="$2"; shift 2 ;;
    --gen) GEN_BIN="$2"; shift 2 ;;
    --sink) SINK_BIN="$2"; shift 2 ;;
    --sizes) SIZES="$2"; shift 2 ;;
    --cmd-bytes) CMD_BYTES="$2"; shift 2 ;;
    --spawns-per-action) SPAWNS_PER_ACTION="$2"; shift 2 ;;
    --smoke) SMOKE=1; SIZES="50"; CMD_BYTES=512; shift ;;
    --synthetic-only) shift ;;
    --bep) BEP_FILE="$2"; shift 2 ;;
    --workspace-root) WORKSPACE_ROOT="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "${CONDUIT_BIN}" || -z "${GEN_BIN}" || -z "${SINK_BIN}" ]]; then
  bazel --max_idle_secs=600 build -c opt //rust/conduit:conduit //bench:gen_stream //bench:otlp_sink >&2
  BIN_DIR="$(bazel --max_idle_secs=600 info -c opt bazel-bin)"
  CONDUIT_BIN="${CONDUIT_BIN:-${BIN_DIR}/rust/conduit/conduit}"
  GEN_BIN="${GEN_BIN:-${BIN_DIR}/bench/gen_stream}"
  SINK_BIN="${SINK_BIN:-${BIN_DIR}/bench/otlp_sink}"
fi

WORK_DIR="$(mktemp -d "${TEST_TMPDIR:-/tmp}/conduit-bench.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

run_one() {
  local name="$1" bep="$2" ws_root="$3" profile="$4" export_mode="$5" expected_spans="${6:-0}" expected_logs="${7:-0}"
  local sink_pid="" sink_port="" sink_out="${WORK_DIR}/sink.json" sink_err="${WORK_DIR}/sink.err"
  local conduit_err="${WORK_DIR}/conduit.err"

  if [[ "${export_mode}" == "otlp" ]]; then
    "${SINK_BIN}" --port 0 >"${sink_out}" 2>"${sink_err}" &
    sink_pid=$!
    for _ in $(seq 1 100); do
      if [[ -s "${sink_err}" ]] && grep -q '^READY ' "${sink_err}"; then
        sink_port="$(awk '/^READY / {print $2; exit}' "${sink_err}")"
        break
      fi
      sleep 0.05
    done
    if [[ -z "${sink_port}" ]]; then
      kill "${sink_pid}" 2>/dev/null || true
      echo "otlp_sink failed to start" >&2
      return 1
    fi
  fi

  local cmd=("${CONDUIT_BIN}" replay "${bep}" --exec-log --trace-profile "${profile}" --logs all --export "${export_mode}")
  [[ -n "${ws_root}" ]] && cmd+=(--workspace-root "${ws_root}")
  [[ "${export_mode}" == "otlp" ]] && cmd+=(--otlp-endpoint "http://127.0.0.1:${sink_port}")

  local metrics
  metrics="$(python3 - "${conduit_err}" "${cmd[@]}" <<'PY'
import os, subprocess, sys, time
err_path, cmd = sys.argv[1], sys.argv[2:]
t0 = time.monotonic()
with open(err_path, "wb") as err:
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err)
    _, status, ru = os.wait4(p.pid, 0)
wall = time.monotonic() - t0
rc = os.waitstatus_to_exitcode(status)
rss_mib = ru.ru_maxrss / (1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0)
cpu_pct = 100.0 * (ru.ru_utime + ru.ru_stime) / wall if wall > 0 else 0.0
print(f"{rc} {wall:.3f} {ru.ru_utime:.3f} {ru.ru_stime:.3f} {cpu_pct:.1f} {rss_mib:.1f}")
PY
)"
  local rc wall user sys cpu_pct rss_mib
  read -r rc wall user sys cpu_pct rss_mib <<<"${metrics}"

  local sink_spans=0 sink_logs=0 sink_bytes=0
  if [[ -n "${sink_pid}" ]]; then
    kill -TERM "${sink_pid}" 2>/dev/null || true
    wait "${sink_pid}" 2>/dev/null || true
    if [[ -s "${sink_out}" ]]; then
      read -r sink_spans sink_logs sink_bytes <<<"$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["spans"], d["logs"], d["trace_bytes"])' "${sink_out}")"
    fi
  fi

  local exp_spans=0 drop_spans=0 q_drops=0
  if grep -q 'Exporter stopped' "${conduit_err}"; then
    read -r exp_spans drop_spans q_drops <<<"$(python3 -c '
import re, sys
txt = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1]).read())
def g(k):
    m = re.search(rf"{k}=(\d+)", txt)
    return m.group(1) if m else "0"
print(g("exported_spans"), g("dropped_spans"), g("queue_full_drops"))
' "${conduit_err}")"
  fi

  local spans_per_s
  spans_per_s="$(python3 -c "w=${wall}; s=${sink_spans} if ${sink_spans}>0 else ${exp_spans}; print(f'{s/w:.0f}' if w>0 else '0')")"

  printf "| %s | %s | %s | %ss | %ss | %ss | %s%% | %s MiB | %s | %s | %s | %s | %s | %.1f MiB |\n" \
    "${name}" "${profile}" "${export_mode}" "${wall}" "${user}" "${sys}" "${cpu_pct}" "${rss_mib}" \
    "${exp_spans}" "${drop_spans}" "${q_drops}" "${sink_spans}" "${spans_per_s}" "$(python3 -c "print(${sink_bytes}/1048576.0)")"

  if [[ "${rc}" -ne 0 ]]; then
    cat "${conduit_err}" >&2
    return "${rc}"
  fi
  if [[ "${SMOKE}" -eq 1 && "${export_mode}" == "otlp" ]]; then
    if [[ "${sink_spans}" -le 0 || "${exp_spans}" -ne "${sink_spans}" || "${drop_spans}" -ne 0 || "${sink_logs}" -le 0 || ( "${expected_spans}" -gt 0 && "${sink_spans}" -ne "${expected_spans}" ) || ( "${expected_logs}" -gt 0 && "${sink_logs}" -ne "${expected_logs}" ) ]]; then
      echo "smoke test mismatch: exported=${exp_spans} dropped=${drop_spans} sink_spans=${sink_spans} expected_spans=${expected_spans} sink_logs=${sink_logs} expected_logs=${expected_logs}" >&2
      cat "${conduit_err}" >&2
      return 1
    fi
  fi
}

echo "| Workload | Profile | Export | Wall | User | Sys | CPU% | Peak RSS | Exported | Dropped | Q-Drops | Sink Spans | Spans/s | Sink MiB |"
echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"

if [[ -n "${BEP_FILE}" ]]; then
  lbl="${LABEL:-$(basename "${BEP_FILE}")}"
  run_one "${lbl}" "${BEP_FILE}" "${WORKSPACE_ROOT}" full otlp
  run_one "${lbl}" "${BEP_FILE}" "${WORKSPACE_ROOT}" full none
  run_one "${lbl}" "${BEP_FILE}" "${WORKSPACE_ROOT}" lightweight otlp
  exit 0
fi

for n in ${SIZES}; do
  dir="${WORK_DIR}/syn_${n}"
  mkdir -p "${dir}"
  targets=$(( n / 10 ))
  (( targets < 10 )) && targets=10
  (( targets > 2000 )) && targets=2000
  "${GEN_BIN}" --bep-out "${dir}/bep.bin" --exec-log-out "${dir}/exec.log.zst" \
    --workspace-dir "${dir}" --targets "${targets}" --actions "${n}" \
    --spawns-per-action "${SPAWNS_PER_ACTION}" --cmd-bytes "${CMD_BYTES}" \
    --log-lines "${LOG_LINES}"
  expected_full_spans=$(( 1 + targets + n + n * SPAWNS_PER_ACTION ))
  run_one "syn-${n}a" "${dir}/bep.bin" "${dir}" full otlp "${expected_full_spans}" "${LOG_LINES}"
  run_one "syn-${n}a" "${dir}/bep.bin" "${dir}" full none
  if [[ "${SMOKE}" -eq 0 ]]; then
    run_one "syn-${n}a" "${dir}/bep.bin" "${dir}" lightweight otlp
  fi
done
