#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

python3 - "${REPO_ROOT}" "$@" <<'PY'
import csv
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile

root = pathlib.Path(sys.argv[1])
args = sys.argv[2:]
mode = args[0] if args else ""
mode_arg = args[1] if len(args) > 1 else ""

# Linked crates whose published crate archives contain no license/notice file;
# their license is covered by the corresponding SPDX text in licenses/.
NO_UPSTREAM_LICENSE_CRATES = {"tonic-prost"}

LIC_FILE_RE = re.compile(
    r"^(licen[cs]e|notice|copying|copyright|unlicense|patents)([._-].*)?$"
    r"|^.*[-_.]licen[cs]e([._-].*)?$",
    re.I,
)
SKIP_SUBDIRS = {"src", "tests", "benches", "examples"}
OPERATORS = {"OR", "AND", "WITH", "(", ")"}
SPDX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\+?$")
SPDX_EXC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")

deny_toml = (root / "rust/conduit/deny.toml").read_text(encoding="utf-8")
m = re.search(r"allow\s*=\s*\[(.*?)\]", deny_toml, re.S)
allowed: list[str] = re.findall(r'"([^"]+)"', m.group(1)) if m else []
allowed_set = set(allowed)


def lic_filename(spdx: str) -> str:
    return spdx.replace(" ", "-") + ".txt"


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
        tok = out[k]
        if tok == "WITH":
            raise ValueError("unexpected WITH")
        if k + 1 < len(out) and out[k + 1] == "WITH":
            if k + 2 >= len(out):
                raise ValueError("malformed WITH expression")
            lic_id, exc_id = tok, out[k + 2]
            if lic_id in OPERATORS or exc_id in OPERATORS:
                raise ValueError("operator inside WITH expression")
            if not SPDX_ID_RE.match(lic_id) or not SPDX_EXC_RE.match(exc_id):
                raise ValueError(f"invalid SPDX WITH atom: {lic_id} WITH {exc_id}")
            if k + 3 < len(out) and out[k + 3] == "WITH":
                raise ValueError("chained WITH expression")
            merged.append(f"{lic_id} WITH {exc_id}")
            k += 3
        elif tok in OPERATORS:
            merged.append(tok)
            k += 1
        else:
            if not SPDX_ID_RE.match(tok):
                raise ValueError(f"invalid SPDX identifier: {tok!r}")
            merged.append(tok)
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
        "MIT OR !!!",
        "MIT OR Apache-2.0 WITH @",
        "Apache-2.0 WITH LLVM-exception WITH Extra",
        "MIT OR -bad",
    ]
    for expr in valid:
        assert is_satisfied(expr), f"expected valid expression to pass: {expr!r}"
    for expr in invalid:
        assert not is_satisfied(expr), f"expected invalid expression to fail: {expr!r}"


def check_repo_inventory() -> tuple[list[str], set[str]]:
    errors: list[str] = []
    for required in ("LICENSE", "NOTICE", "LICENSE-3rdparty.csv"):
        p = root / required
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"missing or empty required file: {required}")

    if not m:
        errors.append("could not parse [licenses].allow in rust/conduit/deny.toml")

    licenses_dir = root / "licenses"
    expected_files = {lic_filename(s) for s in allowed}
    for spdx in allowed:
        p = licenses_dir / lic_filename(spdx)
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(
                f"missing or empty license text for deny.toml entry '{spdx}': {p.relative_to(root)}"
            )

    if licenses_dir.is_dir():
        actual_files = {p.name for p in licenses_dir.iterdir() if p.is_file()}
        for extra in sorted(actual_files - expected_files):
            errors.append(f"unexpected file in licenses/ not listed in deny.toml: licenses/{extra}")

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

    return errors, csv_components


def parse_cargo_pkg(repo_dir: pathlib.Path) -> tuple[str, str] | None:
    cargo_toml = repo_dir / "Cargo.toml"
    if not cargo_toml.is_file():
        return None
    text = cargo_toml.read_text(encoding="utf-8")
    pkg = re.search(r"(?ms)^\[package\]\s*(.*?)(?=^\[|\Z)", text)
    if not pkg:
        return None
    nm = re.search(r'(?m)^name\s*=\s*"([^"]+)"', pkg.group(1))
    vm = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pkg.group(1))
    if not nm or not vm:
        return None
    return nm.group(1), vm.group(1)


def find_upstream_license_files(repo_dir: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for p in sorted(repo_dir.iterdir()):
        if p.is_file() and LIC_FILE_RE.match(p.name):
            found.append(p)
        elif p.is_dir() and p.name not in SKIP_SUBDIRS:
            for sub in sorted(p.iterdir()):
                if sub.is_file() and LIC_FILE_RE.match(sub.name):
                    found.append(sub)
    return found


def linked_components(csv_components: set[str]) -> tuple[list[tuple[str, str, pathlib.Path, list[pathlib.Path]]], list[str], list[str]]:
    errors: list[str] = []
    outbase = pathlib.Path(
        subprocess.check_output(["bazel", "info", "output_base"], cwd=root, text=True).strip()
    )
    expr = (
        '"\\n".join('
        '[c.dep.owner.workspace_name for c in providers(target)["@@rules_rs++rules_rust+rules_rust//rust/private:providers.bzl%DepInfo"].direct_crates.to_list() if c.dep.owner and c.dep.owner.workspace_name] + '
        '[c.owner.workspace_name for c in providers(target)["@@rules_rs++rules_rust+rules_rust//rust/private:providers.bzl%DepInfo"].transitive_crates.to_list() if c.owner and c.owner.workspace_name]'
        ')'
    )
    raw = subprocess.check_output(
        ["bazel", "cquery", "-c", "opt", "--output=starlark", f"--starlark:expr={expr}", "//rust/conduit:conduit"],
        cwd=root,
        text=True,
    )
    repos = sorted({line.strip() for line in raw.splitlines() if line.strip()})
    if not repos:
        errors.append("bazel cquery returned no linked external components for //rust/conduit:conduit")
        return [], [], errors

    ext = outbase / "external"
    items: list[tuple[str, str, pathlib.Path, list[pathlib.Path]]] = []
    fallbacks: list[str] = []
    for repo in repos:
        repo_dir = ext / repo
        if not repo_dir.is_dir():
            errors.append(f"linked external repo directory missing: {repo_dir}")
            continue
        parsed = parse_cargo_pkg(repo_dir)
        if parsed:
            comp_name, ver = parsed
            dir_name = f"{comp_name}-{ver}"
        else:
            comp_name = repo.rstrip("+")
            dir_name = comp_name
        if comp_name not in csv_components:
            errors.append(f"linked component '{comp_name}' ({repo}) missing from LICENSE-3rdparty.csv")
        files = find_upstream_license_files(repo_dir)
        if not files:
            if comp_name in NO_UPSTREAM_LICENSE_CRATES:
                fallbacks.append(dir_name)
            else:
                errors.append(
                    f"linked component '{dir_name}' ({repo}) has no upstream license/notice file "
                    "and is not listed in NO_UPSTREAM_LICENSE_CRATES"
                )
        items.append((comp_name, dir_name, repo_dir, files))

    return items, sorted(fallbacks), errors


run_self_tests()
if mode == "--self-test":
    print("OK: SPDX parser self-tests passed.")
    sys.exit(0)

errors, csv_components = check_repo_inventory()

if mode == "--collect-third-party":
    if not mode_arg:
        print("ERROR: --collect-third-party requires a destination directory", file=sys.stderr)
        sys.exit(2)
    items, fallbacks, comp_errors = linked_components(csv_components)
    errors.extend(comp_errors)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)
    dest_root = pathlib.Path(mode_arg) / "third_party"
    if dest_root.exists():
        shutil.rmtree(dest_root)
    dest_root.mkdir(parents=True, exist_ok=True)
    copied = 0
    for _, dir_name, repo_dir, files in items:
        for src in files:
            rel = src.relative_to(repo_dir)
            dst = dest_root / dir_name / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            copied += 1
    print(
        f"OK: collected {copied} upstream license/notice files across {len(items)} linked components "
        f"(generic-template fallback: {', '.join(fallbacks) if fallbacks else 'none'})."
    )
    sys.exit(0)

if mode == "--verify-archive":
    if not mode_arg:
        print("ERROR: --verify-archive requires a tarball path", file=sys.stderr)
        sys.exit(2)
    archive_path = pathlib.Path(mode_arg)
    if not archive_path.is_file():
        print(f"ERROR: archive not found: {archive_path}", file=sys.stderr)
        sys.exit(1)
    items, fallbacks, comp_errors = linked_components(csv_components)
    errors.extend(comp_errors)

    pkg = archive_path.name.removesuffix(".tar.gz")
    with tarfile.open(archive_path, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers() if m.isfile()}

    def require_member(rel: str) -> None:
        full = f"{pkg}/{rel}"
        mem = members.get(full)
        if mem is None or mem.size == 0:
            errors.append(f"archive {archive_path.name} missing or empty member: {full}")

    for req in ("conduit", "LICENSE", "NOTICE", "LICENSE-3rdparty.csv"):
        require_member(req)
    for spdx in allowed:
        require_member(f"licenses/{lic_filename(spdx)}")
    for _, dir_name, repo_dir, files in items:
        for src in files:
            rel = src.relative_to(repo_dir).as_posix()
            require_member(f"licenses/third_party/{dir_name}/{rel}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)
    total_files = sum(len(f) for _, _, _, f in items)
    print(
        f"OK: verified {archive_path.name} ({len(allowed)} SPDX texts, {total_files} upstream files "
        f"across {len(items)} linked components; generic-template fallback: "
        f"{', '.join(fallbacks) if fallbacks else 'none'})."
    )
    sys.exit(0)

if mode:
    print(f"ERROR: unknown mode: {mode}", file=sys.stderr)
    sys.exit(2)

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: {len(allowed)} license texts verified, "
    f"{len(csv_components)} LICENSE-3rdparty.csv entries satisfied."
)
PY
