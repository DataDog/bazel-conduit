#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

python3 - "${REPO_ROOT}" "$@" <<'PY'
import csv
import hashlib
import io
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import warnings
import zipfile

root = pathlib.Path(sys.argv[1])
raw_args = sys.argv[2:]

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
RUST_TC_VER_RE = re.compile(r"_(\d+)_(\d+)_(\d+)$")

deny_toml = (root / "rust/conduit/deny.toml").read_text(encoding="utf-8")
m = re.search(r"allow\s*=\s*\[(.*?)\]", deny_toml, re.S)
allowed: list[str] = re.findall(r'"([^"]+)"', m.group(1)) if m else []
allowed_set = set(allowed)


def lic_filename(spdx: str) -> str:
    return spdx.replace(" ", "-") + ".txt"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(stream) -> str:
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(65536), b""):
        h.update(chunk)
    return h.hexdigest()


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


def verify_archive_against_manifest(
    archive_path: pathlib.Path, manifest: list[tuple[str, str]]
) -> list[str]:
    errors: list[str] = []
    if not manifest:
        return ["license manifest is empty"]
    if archive_path.name.endswith(".tar.gz"):
        pkg = archive_path.name.removesuffix(".tar.gz")
        with tarfile.open(archive_path, "r:gz") as tf:
            members = {mem.name: mem for mem in tf.getmembers() if mem.isfile()}
            bin_member = members.get(f"{pkg}/conduit")
            if bin_member is None or bin_member.size == 0:
                errors.append(f"archive {archive_path.name} missing or empty member: {pkg}/conduit")
            for archive_rel, expected_sha in manifest:
                full = f"{pkg}/{archive_rel}"
                mem = members.get(full)
                if mem is None or mem.size == 0:
                    errors.append(f"archive {archive_path.name} missing or empty member: {full}")
                    continue
                extracted = tf.extractfile(mem)
                if extracted is None:
                    errors.append(f"archive {archive_path.name} unreadable member: {full}")
                    continue
                actual_sha = sha256_stream(extracted)
                if actual_sha != expected_sha:
                    errors.append(
                        f"archive {archive_path.name} sha256 mismatch for {full}: "
                        f"got {actual_sha}, expected {expected_sha}"
                    )
        return errors
    if archive_path.name.endswith(".zip"):
        pkg = archive_path.name.removesuffix(".zip")
        with zipfile.ZipFile(archive_path, "r") as zf:
            zip_members: dict[str, zipfile.ZipInfo] = {}
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.filename in zip_members:
                    errors.append(f"archive {archive_path.name} contains duplicate member: {info.filename}")
                else:
                    zip_members[info.filename] = info
            bin_info = zip_members.get(f"{pkg}/conduit.exe")
            if bin_info is None or bin_info.file_size == 0:
                errors.append(f"archive {archive_path.name} missing or empty member: {pkg}/conduit.exe")
            for archive_rel, expected_sha in manifest:
                full = f"{pkg}/{archive_rel}"
                info = zip_members.get(full)
                if info is None or info.file_size == 0:
                    errors.append(f"archive {archive_path.name} missing or empty member: {full}")
                    continue
                with zf.open(info, "r") as extracted:
                    actual_sha = sha256_stream(extracted)
                if actual_sha != expected_sha:
                    errors.append(
                        f"archive {archive_path.name} sha256 mismatch for {full}: "
                        f"got {actual_sha}, expected {expected_sha}"
                    )
        return errors
    return [f"unsupported archive format for {archive_path.name}: expected .tar.gz or .zip"]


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

    def make_tar(path: pathlib.Path, files: dict[str, bytes]) -> None:
        with tarfile.open(path, "w:gz") as tf:
            for name, data in files.items():
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

    notice_rel = "licenses/third_party/matchit-0.8.4/LICENSE.httprouter"
    good_lic = b"Apache License 2.0\n"
    good_notice = b"Copyright (c) 2013 Julien Schmidt. All rights reserved.\n"
    manifest = [
        ("LICENSE", hashlib.sha256(good_lic).hexdigest()),
        (notice_rel, hashlib.sha256(good_notice).hexdigest()),
    ]
    pkg = "conduit-0.0.1-test"
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        base = {
            f"{pkg}/conduit": b"\x7fELF",
            f"{pkg}/LICENSE": good_lic,
            f"{pkg}/{notice_rel}": good_notice,
        }
        good_tar = tdir / f"{pkg}.tar.gz"
        make_tar(good_tar, base)
        assert not verify_archive_against_manifest(good_tar, manifest), (
            "expected valid archive to pass verification"
        )

        # Corrupted 1-byte stand-in notice must fail sha256 verification.
        corrupt_tar = tdir / f"{pkg}.tar.gz"
        make_tar(corrupt_tar, {**base, f"{pkg}/{notice_rel}": b"x"})
        corrupt_errs = verify_archive_against_manifest(corrupt_tar, manifest)
        assert any("sha256 mismatch" in e and notice_rel in e for e in corrupt_errs), (
            f"expected sha256 mismatch for corrupted notice, got: {corrupt_errs}"
        )

        # Missing notice must fail.
        missing = dict(base)
        del missing[f"{pkg}/{notice_rel}"]
        make_tar(corrupt_tar, missing)
        missing_errs = verify_archive_against_manifest(corrupt_tar, manifest)
        assert any("missing or empty" in e and notice_rel in e for e in missing_errs), (
            f"expected missing member error, got: {missing_errs}"
        )

        def make_zip(path: pathlib.Path, entries: list[tuple[str, bytes]]) -> None:
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for name, data in entries:
                    zf.writestr(name, data)

        zip_base = [
            (f"{pkg}/conduit.exe", b"MZ"),
            (f"{pkg}/LICENSE", good_lic),
            (f"{pkg}/{notice_rel}", good_notice),
        ]
        good_zip = tdir / f"{pkg}.zip"
        make_zip(good_zip, zip_base)
        assert not verify_archive_against_manifest(good_zip, manifest), (
            "expected valid zip archive to pass verification"
        )

        # Corrupted 1-byte stand-in notice in zip must fail sha256 verification.
        corrupt_zip = tdir / f"{pkg}.zip"
        make_zip(
            corrupt_zip,
            [(k, b"x" if k == f"{pkg}/{notice_rel}" else v) for k, v in zip_base],
        )
        zip_corrupt_errs = verify_archive_against_manifest(corrupt_zip, manifest)
        assert any("sha256 mismatch" in e and notice_rel in e for e in zip_corrupt_errs), (
            f"expected sha256 mismatch for corrupted zip notice, got: {zip_corrupt_errs}"
        )

        # Missing notice in zip must fail.
        make_zip(corrupt_zip, [(k, v) for k, v in zip_base if k != f"{pkg}/{notice_rel}"])
        zip_missing_errs = verify_archive_against_manifest(corrupt_zip, manifest)
        assert any("missing or empty" in e and notice_rel in e for e in zip_missing_errs), (
            f"expected missing zip member error, got: {zip_missing_errs}"
        )

        # Zip missing conduit.exe (e.g. conduit without .exe) must fail.
        make_zip(
            corrupt_zip,
            [(f"{pkg}/conduit" if k == f"{pkg}/conduit.exe" else k, v) for k, v in zip_base],
        )
        zip_bin_errs = verify_archive_against_manifest(corrupt_zip, manifest)
        assert any("missing or empty" in e and f"{pkg}/conduit.exe" in e for e in zip_bin_errs), (
            f"expected missing conduit.exe error, got: {zip_bin_errs}"
        )

        # Duplicate member in zip must fail.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            make_zip(corrupt_zip, zip_base + [(f"{pkg}/LICENSE", good_lic)])
        zip_dup_errs = verify_archive_against_manifest(corrupt_zip, manifest)
        assert any("duplicate member" in e and f"{pkg}/LICENSE" in e for e in zip_dup_errs), (
            f"expected duplicate zip member error, got: {zip_dup_errs}"
        )

        # Unsupported archive extension must fail cleanly.
        bad_ext = tdir / f"{pkg}.tar"
        bad_ext.write_bytes(b"")
        bad_ext_errs = verify_archive_against_manifest(bad_ext, manifest)
        assert any("unsupported archive format" in e for e in bad_ext_errs), (
            f"expected unsupported format error, got: {bad_ext_errs}"
        )

    # MinGW repo presence must fail closed for Windows platforms and reject unexpected repos otherwise.
    assert not validate_toolchain_repos({"rustc"}, {"llvm-project"}, set(), None), (
        "expected non-Windows toolchain repos without MinGW to pass"
    )
    for win_plat in ("//platforms:windows_x86_64", "@rules_rs//rs/platforms:x86_64-pc-windows-gnullvm"):
        assert not validate_toolchain_repos({"rustc"}, {"llvm-project"}, {"mingw"}, win_plat), (
            f"expected Windows toolchain repos with 1 MinGW repo to pass for {win_plat}"
        )
        missing_mingw_errs = validate_toolchain_repos({"rustc"}, {"llvm-project"}, set(), win_plat)
        assert any("expected 1 MinGW toolchain repo" in e for e in missing_mingw_errs), (
            f"expected missing MinGW repo error on {win_plat}, got: {missing_mingw_errs}"
        )
    unexpected_mingw_errs = validate_toolchain_repos({"rustc"}, {"llvm-project"}, {"mingw"}, None)
    assert any("unexpected MinGW toolchain repo" in e for e in unexpected_mingw_errs), (
        f"expected unexpected MinGW repo error on non-Windows target, got: {unexpected_mingw_errs}"
    )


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


def first_existing(base: pathlib.Path, candidates: tuple[str, ...]) -> pathlib.Path | None:
    for rel in candidates:
        p = base / rel
        if p.is_file() and p.stat().st_size > 0:
            return p
    return None


def validate_toolchain_repos(
    rust_repos: set[str],
    llvm_repos: set[str],
    mingw_repos: set[str],
    platform: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if len(rust_repos) != 1:
        errors.append(
            f"expected 1 Rust toolchain repo from bazel cquery, found {len(rust_repos)}: {sorted(rust_repos)}"
        )
    if len(llvm_repos) != 1:
        errors.append(
            f"expected 1 LLVM toolchain repo from bazel cquery, found {len(llvm_repos)}: {sorted(llvm_repos)}"
        )
    expect_mingw = "windows" in (platform or "").lower()
    if expect_mingw:
        if len(mingw_repos) != 1:
            errors.append(
                f"expected 1 MinGW toolchain repo from bazel cquery for Windows platform "
                f"'{platform}', found {len(mingw_repos)}: {sorted(mingw_repos)}"
            )
    elif mingw_repos:
        errors.append(
            f"unexpected MinGW toolchain repo from bazel cquery for non-Windows target: {sorted(mingw_repos)}"
        )
    return errors


def build_manifest(
    csv_components: set[str],
    platform: str | None = None,
) -> tuple[list[tuple[str, pathlib.Path, str]], int, list[str], list[str]]:
    """Query Bazel once and return (entries, component_count, fallbacks, errors).

    Each entry is (archive_rel, src_path, sha256) covering root license files,
    SPDX license texts, and verbatim upstream license/notice files for every
    linked crate, protobuf, and statically linked toolchain runtime.
    """
    errors: list[str] = []
    outbase = pathlib.Path(
        subprocess.check_output(["bazel", "info", "output_base"], cwd=root, text=True).strip()
    )
    dep_key = "@@rules_rs++rules_rust+rules_rust//rust/private:providers.bzl%DepInfo"
    expr = (
        f'("CRATES:" + ",".join(sorted({{c.dep.owner.workspace_name: True for c in providers(target)["{dep_key}"].direct_crates.to_list() if c.dep.owner and c.dep.owner.workspace_name}}.keys()) + '
        f'sorted({{c.owner.workspace_name: True for c in providers(target)["{dep_key}"].transitive_crates.to_list() if c.owner and c.owner.workspace_name}}.keys()))) '
        f'if str(target.label) == "@@//rust/conduit:conduit" and providers(target) and "{dep_key}" in providers(target) else '
        '("RUST_REPO:" + target.label.workspace_name if target.label.workspace_name.startswith("rules_rs++toolchains+rustc_") else '
        '("CC_REPOS:" + ",".join(sorted({f.owner.workspace_name: True for f in providers(target)["ToolchainInfo"].cc.all_files.to_list() if f.owner and ("llvm-project" in f.owner.workspace_name or "mingw" in f.owner.workspace_name)}.keys())) '
        'if providers(target) and "ToolchainInfo" in providers(target) and hasattr(providers(target)["ToolchainInfo"], "cc") else ""))'
    )
    cquery_cmd = ["bazel", "cquery", "-c", "opt"]
    if platform:
        cquery_cmd.append(f"--platforms={platform}")
    cquery_cmd.extend(
        [
            "--output=starlark",
            f"--starlark:expr={expr}",
            "deps(//rust/conduit:conduit, 2)",
        ]
    )
    raw = subprocess.check_output(cquery_cmd, cwd=root, text=True)

    crate_repos: set[str] = set()
    rust_repos: set[str] = set()
    llvm_repos: set[str] = set()
    mingw_repos: set[str] = set()
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("CRATES:"):
            crate_repos.update(r for r in line[len("CRATES:"):].split(",") if r)
        elif line.startswith("RUST_REPO:"):
            repo = line[len("RUST_REPO:"):]
            if repo:
                rust_repos.add(repo)
        elif line.startswith("CC_REPOS:"):
            for repo in (r for r in line[len("CC_REPOS:"):].split(",") if r):
                if "llvm-project" in repo:
                    llvm_repos.add(repo)
                if "mingw" in repo:
                    mingw_repos.add(repo)

    if not crate_repos:
        errors.append("bazel cquery returned no linked external components for //rust/conduit:conduit")
    errors.extend(validate_toolchain_repos(rust_repos, llvm_repos, mingw_repos, platform))
    if errors:
        return [], 0, [], errors

    ext = outbase / "external"
    by_rel: dict[str, pathlib.Path] = {}
    fallbacks: list[str] = []
    component_count = 0

    for req in ("LICENSE", "NOTICE", "LICENSE-3rdparty.csv"):
        by_rel[req] = root / req
    for spdx in allowed:
        fname = lic_filename(spdx)
        by_rel[f"licenses/{fname}"] = root / "licenses" / fname

    for repo in sorted(crate_repos):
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
        for src in files:
            rel = src.relative_to(repo_dir).as_posix()
            by_rel[f"licenses/third_party/{dir_name}/{rel}"] = src
        component_count += 1

    # Statically linked Rust standard library & compiler_builtins from the pinned rustc repo.
    rust_repo = next(iter(rust_repos))
    rust_dir = ext / rust_repo
    vm = RUST_TC_VER_RE.search(rust_repo)
    rust_dir_name = f"rust-std-{vm.group(1)}.{vm.group(2)}.{vm.group(3)}" if vm else "rust-std"
    if "rust-std" not in csv_components:
        errors.append("linked toolchain runtime 'rust-std' missing from LICENSE-3rdparty.csv")
    rust_doc = rust_dir / "share/doc/rust"
    rust_required = [
        ("COPYRIGHT", ("COPYRIGHT-library.html", "COPYRIGHT")),
        ("LICENSE-APACHE", ("licenses/Apache-2.0.txt", "LICENSE-APACHE")),
        ("LICENSE-MIT", ("licenses/MIT.txt", "LICENSE-MIT")),
    ]
    for label, candidates in rust_required:
        src = first_existing(rust_doc, candidates) or first_existing(rust_dir, candidates)
        if src is None:
            errors.append(
                f"Rust toolchain repo '{rust_repo}' missing {label} (checked {candidates})"
            )
        else:
            rel = (
                src.relative_to(rust_doc).as_posix()
                if src.is_relative_to(rust_doc)
                else src.relative_to(rust_dir).as_posix()
            )
            by_rel[f"licenses/third_party/{rust_dir_name}/{rel}"] = src
    component_count += 1

    # Statically linked LLVM runtimes (compiler-rt builtins/crt + libunwind) from llvm-project.
    llvm_repo = next(iter(llvm_repos))
    llvm_dir = ext / llvm_repo
    llvm_runtimes = [
        ("llvm-compiler-rt", ("compiler-rt/LICENSE.TXT", "compiler-rt/CREDITS.TXT")),
        ("llvm-libunwind", ("libunwind/LICENSE.TXT",)),
    ]
    for comp_name, rel_paths in llvm_runtimes:
        if comp_name not in csv_components:
            errors.append(f"linked toolchain runtime '{comp_name}' missing from LICENSE-3rdparty.csv")
        for rel in rel_paths:
            src = llvm_dir / rel
            if not src.is_file() or src.stat().st_size == 0:
                errors.append(f"LLVM toolchain repo '{llvm_repo}' missing required file: {rel}")
            else:
                by_rel[f"licenses/third_party/{comp_name}/{src.name}"] = src
        component_count += 1

    # Statically linked MinGW-w64 CRT runtime on Windows cross-compiled targets.
    if mingw_repos:
        mingw_repo = next(iter(mingw_repos))
        mingw_dir = ext / mingw_repo
        if "mingw-w64-runtime" not in csv_components:
            errors.append(
                "linked toolchain runtime 'mingw-w64-runtime' missing from LICENSE-3rdparty.csv"
            )
        mingw_rel = "COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt"
        src = mingw_dir / mingw_rel
        if not src.is_file() or src.stat().st_size == 0:
            errors.append(f"MinGW toolchain repo '{mingw_repo}' missing required file: {mingw_rel}")
        else:
            by_rel[f"licenses/third_party/mingw-w64-runtime/{src.name}"] = src
        component_count += 1

    if errors:
        return [], component_count, sorted(fallbacks), errors

    entries = [(rel, src, sha256_file(src)) for rel, src in sorted(by_rel.items())]
    return entries, component_count, sorted(fallbacks), errors


def write_manifest(path: pathlib.Path, entries: list[tuple[str, pathlib.Path, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{digest}\t{rel}\n" for rel, _, digest in entries]
    path.write_text("".join(lines), encoding="utf-8")


def read_manifest(path: pathlib.Path) -> list[tuple[str, str]]:
    manifest: list[tuple[str, str]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        parts = raw.split("\t", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]) or not parts[1]:
            raise ValueError(f"{path}:{lineno}: malformed manifest line")
        manifest.append((parts[1], parts[0]))
    return manifest


def parse_cli_args(argv: list[str]) -> tuple[list[str], str | None]:
    pos: list[str] = []
    platform: str | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--platform":
            if i + 1 >= len(argv) or not argv[i + 1]:
                print("ERROR: --platform requires a non-empty label", file=sys.stderr)
                sys.exit(2)
            if platform is not None:
                print("ERROR: --platform specified more than once", file=sys.stderr)
                sys.exit(2)
            platform = argv[i + 1]
            i += 2
        elif arg.startswith("--platform="):
            val = arg[len("--platform="):]
            if not val:
                print("ERROR: --platform requires a non-empty label", file=sys.stderr)
                sys.exit(2)
            if platform is not None:
                print("ERROR: --platform specified more than once", file=sys.stderr)
                sys.exit(2)
            platform = val
            i += 1
        else:
            pos.append(arg)
            i += 1
    return pos, platform


args, target_platform = parse_cli_args(raw_args)
mode = args[0] if args else ""

run_self_tests()
if mode == "--self-test":
    if target_platform is not None or len(args) != 1:
        print("ERROR: usage: --self-test", file=sys.stderr)
        sys.exit(2)
    print("OK: SPDX parser and archive verification self-tests passed.")
    sys.exit(0)

errors, csv_components = check_repo_inventory()

if mode == "--collect-licenses":
    if len(args) != 3:
        print(
            "ERROR: usage: --collect-licenses [--platform <label>] <stage_dir> <manifest_path>",
            file=sys.stderr,
        )
        sys.exit(2)
    stage_dir = pathlib.Path(args[1])
    manifest_path = pathlib.Path(args[2])
    entries, comp_count, fallbacks, comp_errors = build_manifest(
        csv_components, platform=target_platform
    )
    errors.extend(comp_errors)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)
    tp_root = stage_dir / "licenses" / "third_party"
    if tp_root.exists():
        shutil.rmtree(tp_root)
    for rel, src, _ in entries:
        dst = stage_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    write_manifest(manifest_path, entries)
    tp_files = sum(1 for rel, _, _ in entries if rel.startswith("licenses/third_party/"))
    print(
        f"OK: collected {len(entries)} license files ({tp_files} upstream files across "
        f"{comp_count} linked components; generic-template fallback: "
        f"{', '.join(fallbacks) if fallbacks else 'none'}) and wrote {manifest_path}."
    )
    sys.exit(0)

if mode == "--verify-archive":
    if len(args) not in (2, 3):
        print(
            "ERROR: usage: --verify-archive [--platform <label>] <archive.tar.gz|.zip> [manifest_path]",
            file=sys.stderr,
        )
        sys.exit(2)
    archive_path = pathlib.Path(args[1])
    if not archive_path.is_file():
        print(f"ERROR: archive not found: {archive_path}", file=sys.stderr)
        sys.exit(1)
    if len(args) == 3:
        manifest_path = pathlib.Path(args[2])
        if not manifest_path.is_file():
            print(f"ERROR: manifest not found: {manifest_path}", file=sys.stderr)
            sys.exit(1)
        try:
            manifest = read_manifest(manifest_path)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        entries, _, _, comp_errors = build_manifest(csv_components, platform=target_platform)
        errors.extend(comp_errors)
        manifest = [(rel, digest) for rel, _, digest in entries]

    if not errors:
        errors.extend(verify_archive_against_manifest(archive_path, manifest))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(1)
    print(f"OK: verified {archive_path.name} ({len(manifest)} manifest files matched by sha256).")
    sys.exit(0)

if mode:
    print(f"ERROR: unknown mode: {mode}", file=sys.stderr)
    sys.exit(2)
if target_platform is not None:
    print("ERROR: --platform is only supported with --collect-licenses or --verify-archive", file=sys.stderr)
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
