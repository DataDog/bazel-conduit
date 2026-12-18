#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

set -euo pipefail

CONDUIT_BIN="${1:?conduit Windows wrapper path required}"

version_out="$("${CONDUIT_BIN}" --version)"
echo "version: ${version_out}"
case "${version_out}" in
    "conduit "*) ;;
    *)
        echo "unexpected --version output: ${version_out}" >&2
        exit 1
        ;;
esac

help_out="$("${CONDUIT_BIN}" --help)"
grep -q "serve" <<<"${help_out}"
grep -q "replay" <<<"${help_out}"
