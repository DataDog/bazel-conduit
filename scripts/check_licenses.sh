#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-}"

python3 - "${REPO_ROOT}" "${MODE}" <<'PY'
import csv
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
errors: list[str] = []

REQUIRED_NOTICES = {
    "atomic-waker-LICENSE-THIRD-PARTY.txt",
    "matchit-LICENSE.httprouter.txt",
    "zstd-sys-LICENSE.BSD-2-Clause.txt",
    "zstd-sys-LICENSE.BSD-3-Clause.txt",
}

for required in ("LICENSE", "NOTICE", "LICENSE-3rdparty.csv"):
    p = root / required
    if not p.is_file() or p.stat().st_size == 0:
        errors.append(f"missing or empty required file: {required}")

deny_toml = (root / "rust/conduit/deny.toml").read_text(encoding="utf-8")
m = re.search(r"allow\s*=\s*\[(.*?)\]", deny_toml, re.S)
if not m:
    errors.append("could not parse [licenses].allow in rust/conduit/deny.toml")
    allowed: list[str] = []
else:
    allowed = re.findall(r'"([^"]+)"', m.group(1))

def lic_filename(spdx: str) -> str:
    return spdx.replace(" ", "-") + ".txt"

licenses_dir = root / "licenses"
expected_files = {lic_filename(s) for s in allowed}
for spdx in allowed:
    p = licenses_dir / lic_filename(spdx)
    if not p.is_file() or p.stat().st_size == 0:
        errors.append(f"missing or empty license text for deny.toml entry '{spdx}': {p.relative_to(root)}")

if licenses_dir.is_dir():
    actual_files = {p.name for p in licenses_dir.iterdir() if p.is_file()}
    for extra in sorted(actual_files - expected_files):
        errors.append(f"unexpected file in licenses/ not listed in deny.toml: licenses/{extra}")

notices_dir = licenses_dir / "notices"
for notice in sorted(REQUIRED_NOTICES):
    p = notices_dir / notice
    if not p.is_file() or p.stat().st_size == 0:
        errors.append(f"missing or empty upstream notice file: {p.relative_to(root)}")
if notices_dir.is_dir():
    actual_notices = {p.name for p in notices_dir.iterdir() if p.is_file()}
    for extra in sorted(actual_notices - REQUIRED_NOTICES):
        errors.append(f"unexpected file in licenses/notices/: licenses/notices/{extra}")

allowed_set = set(allowed)
OPERATORS = {"OR", "AND", "WITH", "(", ")"}

def tokenize(expr: str) -> list[str]:
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        if expr[i].isspace():
            i += 1
        elif expr[i] in "()":
            out.append(expr[i])
            i += 1
        else:
            j = i
            while j < n and expr[j] not in "()" and not expr[j].isspace():
                j += 1
            out.append(expr[i:j])
            i = j
    merged: list[str] = []
    k = 0
    while k < len(out):
        if out[k] == "WITH":
            raise ValueError("unexpected WITH")
        if k + 1 < len(out) and out[k + 1] == "WITH":
            if k + 2 >= len(out) or out[k] in OPERATORS or out[k + 2] in OPERATORS:
                raise ValueError("malformed WITH expression")
            merged.append(f"{out[k]} WITH {out[k + 2]}")
            k += 3
        else:
            merged.append(out[k])
            k += 1
    return merged

def is_satisfied(expr: str, allowed_ids: set[str] = allowed_set) -> bool:
    try:
        toks = tokenize(expr)
    except ValueError:
        return False
    if not toks:
        return False
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(toks):
            raise ValueError("unexpected end of expression")
        tok = toks[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos >= len(toks) or toks[pos] != ")":
                raise ValueError("unclosed '('")
            pos += 1
            return val
        if tok in OPERATORS:
            raise ValueError(f"unexpected token '{tok}'")
        pos += 1
        return tok in allowed_ids

    try:
        res = parse_or()
    except ValueError:
        return False
    return res and pos == len(toks)

def run_self_tests() -> None:
    valid = [
        "MIT",
        "MIT OR Apache-2.0",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
        "BSD-3-Clause OR GPL-2.0-only",
        "MIT AND BSD-3-Clause",
    ]
    invalid = [
        "",
        "GPL-3.0",
        "MIT OR",
        "MIT OR (BSD-3-Clause",
        "MIT AND",
        "OR MIT",
        "()",
        "MIT BSD-3-Clause",
        "(MIT))",
        "Apache-2.0 WITH",
        "WITH LLVM-exception",
        "MIT OR (Apache-2.0 AND)",
    ]
    for expr in valid:
        assert is_satisfied(expr), f"expected valid expression to pass: {expr!r}"
    for expr in invalid:
        assert not is_satisfied(expr), f"expected invalid expression to fail: {expr!r}"

run_self_tests()
if mode == "--self-test":
    print("OK: SPDX parser self-tests passed.")
    sys.exit(0)

csv_components: set[str] = set()
with (root / "LICENSE-3rdparty.csv").open(newline="", encoding="utf-8") as f:
    for lineno, row in enumerate(csv.DictReader(f), start=2):
        comp = (row.get("Component") or "").strip()
        lic = (row.get("License") or "").strip()
        if not comp or not lic:
            errors.append(f"LICENSE-3rdparty.csv:{lineno}: empty Component or License")
            continue
        csv_components.add(comp)
        if not is_satisfied(lic):
            errors.append(
                f"LICENSE-3rdparty.csv:{lineno}: component '{comp}' license '{lic}' "
                "is not satisfied by licenses/ (deny.toml allow list)"
            )

lock_packages: set[str] = set()
with (root / "rust/conduit/Cargo.lock").open(encoding="utf-8") as f:
    for line in f:
        lm = re.match(r'^name = "([^"]+)"', line)
        if lm and lm.group(1) != "conduit":
            lock_packages.add(lm.group(1))

for missing in sorted(lock_packages - csv_components):
    errors.append(f"Cargo.lock package missing from LICENSE-3rdparty.csv: {missing}")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: {len(allowed)} license texts and {len(REQUIRED_NOTICES)} upstream notices verified, "
    f"{len(csv_components)} LICENSE-3rdparty.csv entries satisfied, "
    f"{len(lock_packages)} Cargo.lock crates accounted for."
)
PY
