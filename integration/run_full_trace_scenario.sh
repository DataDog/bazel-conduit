#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

# End-to-end scenario: run a real bazel build through the LIVE gRPC BES path
# (the production path), capture the emitted trace, and assert structural
# invariants with analyze_trace.py.
#
# Live serve mode is used rather than `conduit replay` because it is the
# production path and also exercises the compact exec-log tailer.
#
# Usage: run_full_trace_scenario.sh [target] [profile] [port]
#   target  : bazel target to build   (default: //rust/conduit:conduit_lib)
#   profile : lightweight|full   (default: full)
#   port    : BES gRPC port           (default: 8130)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET="${1:-//rust/conduit:conduit_lib}"
PROFILE="${2:-full}"
PORT="${3:-8130}"
OUT_DIR="$(mktemp -d)"
EXEC_LOG="${OUT_DIR}/exec.compact"
TRACE_OUT="${OUT_DIR}/trace_stdout.txt"
CONDUIT_STDERR="${OUT_DIR}/conduit.stderr"
CONDUIT_PID=""

cleanup() {
  local rc=$?
  if [[ -n "${CONDUIT_PID}" ]]; then
    kill "${CONDUIT_PID}" 2>/dev/null || true
    wait "${CONDUIT_PID}" 2>/dev/null || true
  fi
  if (( rc != 0 )) && [[ -s "${CONDUIT_STDERR}" ]]; then
    echo "conduit stderr:" >&2
    cat "${CONDUIT_STDERR}" >&2
  fi
  rm -rf "${OUT_DIR}"
}
trap cleanup EXIT

cd "${REPO_ROOT}"

echo "Building conduit..."
bazel build //rust/conduit:conduit
CONDUIT_BIN="${REPO_ROOT}/bazel-bin/rust/conduit/conduit"

if (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then
  echo "error: port ${PORT} is already in use" >&2
  exit 1
fi

echo "Starting conduit serve on :${PORT} (profile=${PROFILE})..."
# Confine conduit's exec-log fence to OUT_DIR so it tails EXEC_LOG without trusting /.
"${CONDUIT_BIN}" serve --port "${PORT}" --export stdout --exec-log \
  --workspace-root "${OUT_DIR}" --trace-profile "${PROFILE}" --log-level error \
  > "${TRACE_OUT}" 2> "${CONDUIT_STDERR}" &
CONDUIT_PID=$!

ready=0
for _ in $(seq 1 50); do
  if ! kill -0 "${CONDUIT_PID}" 2>/dev/null; then
    echo "error: conduit exited before listening on 127.0.0.1:${PORT}" >&2
    exit 1
  fi
  if command -v lsof >/dev/null 2>&1; then
    if lsof -nP -a -p "${CONDUIT_PID}" -iTCP:"${PORT}" -sTCP:LISTEN >/dev/null 2>&1; then
      ready=1
      break
    fi
  elif (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.1
done
if (( ! ready )); then
  echo "error: conduit did not listen on 127.0.0.1:${PORT} within 5s" >&2
  exit 1
fi

echo "Running bazel build ${TARGET} against the live BES endpoint..."
bazel build "${TARGET}" \
  --bes_backend="grpc://127.0.0.1:${PORT}" \
  --build_event_publish_all_actions \
  --execution_log_compact_file="${EXEC_LOG}" \
  --bes_timeout=120s

# SIGTERM triggers conduit's graceful session drain and stdout span flush.
kill -TERM "${CONDUIT_PID}" 2>/dev/null || true
conduit_rc=0
wait "${CONDUIT_PID}" || conduit_rc=$?
CONDUIT_PID=""
if (( conduit_rc != 0 )); then
  echo "error: conduit exited with status ${conduit_rc}" >&2
  exit "${conduit_rc}"
fi

echo "Analyzing trace..."
python3 "${SCRIPT_DIR}/analyze_trace.py" "${TRACE_OUT}"

echo "Done."
