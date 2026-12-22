#!/usr/bin/env python3
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

import argparse
import copy
import pathlib
import re
import sys
import tempfile
from collections.abc import Callable
from typing import Any

try:
    import tomllib
except ImportError:
    sys.exit("ERROR: scripts/stamp_version.py requires Python 3.11+ (stdlib tomllib)")

# Strict SemVer 2.0 core + optional prerelease (no leading 'v', no '+build').
SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
)

MODULE_START_RE = re.compile(r"(?m)^module\s*\(")
MODULE_VER_RE = re.compile(r'version[ \t]*=[ \t]*"([^"\r\n]*)"')
TOML_VERSION_RE = re.compile(r'^([ \t]*version[ \t]*=[ \t]*")([^"\r\n]*)("[ \t]*(?:#.*)?\r?\n?)$')
BUILD_VERSION_RE = re.compile(r'^(VERSION[ \t]*=[ \t]*")([^"\r\n]*)("[ \t]*(?:#.*)?\r?\n?)$')


def validate_version(version: str) -> None:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(
            f"invalid version {version!r}: expected strict SemVer X.Y.Z or X.Y.Z-prerelease "
            "(no leading 'v', no '+build', no leading zeros)"
        )


def _load_toml(text: str, filename: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{filename}: invalid TOML: {exc}") from exc


def _replace_verified_toml_version(
    text: str,
    before: dict[str, Any],
    current: str,
    new_version: str | None,
    set_target_version: Callable[[dict[str, Any], str], None],
    filename: str,
    section_label: str,
) -> tuple[str, str]:
    # Verify candidate lines via tomllib semantic diff so decoys in strings or other tables never match.
    probe = f"{current}-__probe__"
    expected_probe = copy.deepcopy(before)
    set_target_version(expected_probe, probe)

    lines = text.splitlines(keepends=True)
    matched: list[tuple[int, re.Match[str]]] = []
    for idx, line in enumerate(lines):
        m = TOML_VERSION_RE.match(line)
        if not m or m.group(2) != current:
            continue
        candidate_lines = lines.copy()
        candidate_lines[idx] = f"{m.group(1)}{probe}{m.group(3)}"
        try:
            candidate = tomllib.loads("".join(candidate_lines))
        except tomllib.TOMLDecodeError:
            continue
        if candidate == expected_probe:
            matched.append((idx, m))

    if len(matched) != 1:
        raise ValueError(
            f"{filename}: expected exactly 1 double-quoted version assignment in {section_label}, "
            f"found {len(matched)}"
        )

    if new_version is None:
        return current, text

    line_idx, vm = matched[0]
    lines[line_idx] = f"{vm.group(1)}{new_version}{vm.group(3)}"
    updated = "".join(lines)

    after = _load_toml(updated, filename)
    expected_after = copy.deepcopy(before)
    set_target_version(expected_after, new_version)
    if after != expected_after:
        raise ValueError(f"{filename}: post-stamp TOML validation failed for {section_label}")
    return current, updated


def _update_module_bazel(text: str, new_version: str | None) -> tuple[str, str]:
    starts = list(MODULE_START_RE.finditer(text))
    if len(starts) != 1:
        raise ValueError(f"MODULE.bazel: expected exactly 1 module(...) block, found {len(starts)}")
    open_idx = starts[0].end() - 1

    # Single-pass scan over module(...) at depth 1, skipping comments and string literals.
    matches: list[tuple[int, int, str]] = []
    i = open_idx + 1
    n = len(text)
    depth = 1
    closed = False
    while i < n:
        ch = text[i]
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth == 0:
                closed = True
                break
            i += 1
            continue
        if depth == 1 and text.startswith("version", i):
            prev_ok = i == open_idx + 1 or not (text[i - 1].isalnum() or text[i - 1] == "_")
            if prev_ok:
                m = MODULE_VER_RE.match(text, i)
                if m:
                    matches.append((m.start(1), m.end(1), m.group(1)))
                    i = m.end()
                    continue
        i += 1

    if not closed:
        raise ValueError("MODULE.bazel: unclosed module(...) block")
    if len(matches) != 1:
        raise ValueError(
            f"MODULE.bazel: expected exactly 1 version attribute in module(...), found {len(matches)}"
        )
    start, end, current = matches[0]
    updated = text if new_version is None else text[:start] + new_version + text[end:]
    return current, updated


def _update_cargo_toml(text: str, new_version: str | None) -> tuple[str, str]:
    filename = "rust/conduit/Cargo.toml"
    before = _load_toml(text, filename)
    pkg = before.get("package")
    if not isinstance(pkg, dict):
        raise ValueError(f"{filename}: missing [package] table")
    if pkg.get("name") != "conduit":
        raise ValueError(f'{filename}: expected [package] name = "conduit", found {pkg.get("name")!r}')
    current = pkg.get("version")
    if not isinstance(current, str):
        raise ValueError(f"{filename}: [package].version must be a string, found {type(current).__name__}")

    def set_ver(doc: dict[str, Any], value: str) -> None:
        doc["package"]["version"] = value

    return _replace_verified_toml_version(text, before, current, new_version, set_ver, filename, "[package]")


def _update_cargo_lock(text: str, new_version: str | None) -> tuple[str, str]:
    filename = "rust/conduit/Cargo.lock"
    before = _load_toml(text, filename)
    pkgs = before.get("package")
    if not isinstance(pkgs, list):
        raise ValueError(f"{filename}: missing [[package]] array")
    conduit_indices = [
        idx for idx, entry in enumerate(pkgs) if isinstance(entry, dict) and entry.get("name") == "conduit"
    ]
    if len(conduit_indices) != 1:
        raise ValueError(
            f'{filename}: expected exactly 1 [[package]] with name = "conduit", found {len(conduit_indices)}'
        )
    target_idx = conduit_indices[0]
    current = pkgs[target_idx].get("version")
    if not isinstance(current, str):
        raise ValueError(
            f"{filename}: conduit [[package]].version must be a string, found {type(current).__name__}"
        )

    def set_ver(doc: dict[str, Any], value: str) -> None:
        doc["package"][target_idx]["version"] = value

    return _replace_verified_toml_version(
        text, before, current, new_version, set_ver, filename, "conduit [[package]]"
    )


def _update_build_bazel(text: str, new_version: str | None) -> tuple[str, str]:
    lines = text.splitlines(keepends=True)
    vers = [(idx, m) for idx, line in enumerate(lines) if (m := BUILD_VERSION_RE.match(line))]
    if len(vers) != 1:
        raise ValueError(
            f"rust/conduit/BUILD.bazel: expected exactly 1 top-level VERSION assignment, found {len(vers)}"
        )
    line_idx, vm = vers[0]
    if new_version is None:
        return vm.group(2), text
    lines[line_idx] = f"{vm.group(1)}{new_version}{vm.group(3)}"
    return vm.group(2), "".join(lines)


TARGETS: tuple[tuple[str, Callable[[str, str | None], tuple[str, str]]], ...] = (
    ("MODULE.bazel", _update_module_bazel),
    ("rust/conduit/Cargo.toml", _update_cargo_toml),
    ("rust/conduit/Cargo.lock", _update_cargo_lock),
    ("rust/conduit/BUILD.bazel", _update_build_bazel),
)


def check_versions(root: pathlib.Path, expected: str) -> list[str]:
    validate_version(expected)
    errors: list[str] = []
    for rel, handler in TARGETS:
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel}: file not found")
            continue
        try:
            current, _ = handler(path.read_bytes().decode("utf-8"), None)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if current != expected:
            errors.append(f"{rel}: version {current!r} != expected {expected!r}")
    return errors


def stamp_versions(root: pathlib.Path, version: str) -> None:
    validate_version(version)
    planned: list[tuple[pathlib.Path, bytes]] = []
    errors: list[str] = []
    for rel, handler in TARGETS:
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel}: file not found")
            continue
        try:
            _, updated = handler(path.read_bytes().decode("utf-8"), version)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        planned.append((path, updated.encode("utf-8")))

    if errors:
        raise ValueError("\n".join(errors))
    for path, content in planned:
        path.write_bytes(content)
    verify_errors = check_versions(root, version)
    if verify_errors:
        raise ValueError("\n".join(verify_errors))


def _write_fixture(root: pathlib.Path) -> None:
    files = {
        "MODULE.bazel": (
            'module(\n    name = "bazel_conduit",\n    # version = "0.0.1"\n    version = "0.0.1",\n)\n'
            'bazel_dep(name = "decoy", version = "0.0.1")\n'
        ),
        "rust/conduit/Cargo.toml": (
            '[package]\nname = "conduit"\nversion = "0.0.1"\nedition = "2024"\n'
            'description = """\nversion = "0.0.1"\n[other]\n"""\n\n'
            '[package.metadata]\nversion = "0.0.1"\n\n'
            '[dependencies]\ndecoy = { version = "0.0.1" }\n'
        ),
        "rust/conduit/Cargo.lock": (
            '[[package]]\nname = "aaa-decoy"\nversion = "0.0.1"\n\n'
            '[[package]]\nname = "conduit"\nversion = "0.0.1"\ndependencies = [\n "aaa-decoy",\n]\n\n'
            '[[package]]\nname = "zzz-decoy"\nversion = "0.0.1"\n'
        ),
        "rust/conduit/BUILD.bazel": (
            '# VERSION = "0.0.1"\nVERSION = "0.0.1"\nOTHER_VERSION = "0.0.1"\n'
        ),
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))


def run_self_test() -> None:
    for v in ("0.0.1", "0.1.0", "0.1.0-rc1", "0.1.0-rc.1", "1.2.3-0.3.7", "1.2.3-alpha-1.0a", "10.20.30-x.7.z.92"):
        validate_version(v)

    invalid = (
        "", "v0.1.0", "0.1.0+build.1", "01.0.0", "0.01.0", "0.0.01", "0.1.0-01", "0.1.0-rc.01",
        "0.1", "0.1.0.0", "0.1.0-", "0.1.0-rc..1", "0.1.0-rc.1.", "0.1.0 rc1", " 0.1.0",
        "0.1.0\n", "0.1.0;id", "0.1.0$(id)", "../0.1.0",
    )
    for v in invalid:
        try:
            validate_version(v)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected invalid version to be rejected: {v!r}")

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        _write_fixture(root)
        assert check_versions(root, "0.0.1") == []
        assert len(check_versions(root, "0.1.0-rc1")) == 4

        stamp_versions(root, "0.1.0-rc1")
        assert check_versions(root, "0.1.0-rc1") == []
        assert len(check_versions(root, "0.0.1")) == 4

        module_text = (root / "MODULE.bazel").read_text("utf-8")
        assert 'bazel_dep(name = "decoy", version = "0.0.1")' in module_text
        assert '# version = "0.0.1"' in module_text
        cargo_toml = (root / "rust/conduit/Cargo.toml").read_text("utf-8")
        assert 'description = """\nversion = "0.0.1"\n[other]\n"""' in cargo_toml
        assert '[package.metadata]\nversion = "0.0.1"' in cargo_toml
        assert 'decoy = { version = "0.0.1" }' in cargo_toml
        cargo_lock = (root / "rust/conduit/Cargo.lock").read_text("utf-8")
        assert 'name = "aaa-decoy"\nversion = "0.0.1"' in cargo_lock
        assert 'name = "zzz-decoy"\nversion = "0.0.1"' in cargo_lock
        build_bazel = (root / "rust/conduit/BUILD.bazel").read_text("utf-8")
        assert '# VERSION = "0.0.1"' in build_bazel
        assert 'OTHER_VERSION = "0.0.1"' in build_bazel

    # Fail-closed atomicity: malformed, ambiguous, escaped, or subtable targets must write zero files.
    single_quoted_with_multiline = (
        '[package]\nname = "conduit"\nversion = \'0.0.1\'\n'
        'description = """\nversion = "0.0.1"\n"""\n'
    )
    single_quoted_with_ml_literal = (
        '[package]\nname = "conduit"\nversion = \'0.0.1\'\n'
        "description = '''\nversion = \"0.0.1\"\n'''\n"
    )
    duplicate_toml_version = '[package]\nname = "conduit"\nversion = "0.0.1"\nversion = "0.0.1"\n'
    escaped_dup_toml_version = '[package]\nname = "conduit"\nversion = "0.0.1"\n"versio\\u006e" = "0.0.1"\n'
    escaped_only_toml_version = '[package]\nname = "conduit"\n"versio\\u006e" = "0.0.1"\n'
    subtable_toml_version = '[package]\nname = "conduit"\n\n[package.version]\nworkspace = true\n'
    subtable_dup_toml_version = (
        '[package]\nname = "conduit"\nversion = "0.0.1"\n\n[package.version]\nworkspace = true\n'
    )
    duplicate_lock_version = '[[package]]\nname = "conduit"\nversion = "0.0.1"\nversion = "0.0.1"\n'
    escaped_dup_lock_version = '[[package]]\nname = "conduit"\nversion = "0.0.1"\n"versio\\u006e" = "0.0.1"\n'

    mutations = (
        ("MODULE.bazel", lambda s: s + 'module(name = "dup", version = "0.0.1")\n'),
        ("rust/conduit/Cargo.toml", lambda s: s.replace('name = "conduit"', 'name = "other"')),
        ("rust/conduit/Cargo.toml", lambda _: single_quoted_with_multiline),
        ("rust/conduit/Cargo.toml", lambda _: single_quoted_with_ml_literal),
        ("rust/conduit/Cargo.toml", lambda _: duplicate_toml_version),
        ("rust/conduit/Cargo.toml", lambda _: escaped_dup_toml_version),
        ("rust/conduit/Cargo.toml", lambda _: escaped_only_toml_version),
        ("rust/conduit/Cargo.toml", lambda _: subtable_toml_version),
        ("rust/conduit/Cargo.toml", lambda _: subtable_dup_toml_version),
        ("rust/conduit/Cargo.lock", lambda s: s + '\n[[package]]\nname = "conduit"\nversion = "0.0.1"\n'),
        ("rust/conduit/Cargo.lock", lambda _: duplicate_lock_version),
        ("rust/conduit/Cargo.lock", lambda _: escaped_dup_lock_version),
        ("rust/conduit/BUILD.bazel", lambda s: s + 'VERSION = "0.0.1"\n'),
    )
    for mutated_rel, mutator in mutations:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_fixture(root)
            target = root / mutated_rel
            target.write_bytes(mutator(target.read_text("utf-8")).encode("utf-8"))
            before = {rel: (root / rel).read_bytes() for rel, _ in TARGETS}
            try:
                stamp_versions(root, "0.2.0")
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected stamp_versions to fail for mutated {mutated_rel}")
            after = {rel: (root / rel).read_bytes() for rel, _ in TARGETS}
            assert before == after, f"files modified on failure for {mutated_rel}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Stamp or verify conduit version across MODULE.bazel, Cargo.toml, Cargo.lock, and BUILD.bazel."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument("--check", action="store_true", help="Verify all four files match <version>.")
    parser.add_argument("--self-test", action="store_true", help="Run unit self-tests and exit.")
    parser.add_argument("version", nargs="?", help="Strict SemVer version (X.Y.Z or X.Y.Z-prerelease).")
    args = parser.parse_args(argv)

    if args.self_test:
        if args.check or args.version is not None:
            parser.error("--self-test cannot be combined with --check or <version>")
        run_self_test()
        print("OK: stamp_version.py self-tests passed.")
        return 0
    if not args.version:
        parser.error("missing required <version> argument")

    try:
        if args.check:
            errors = check_versions(args.root, args.version)
            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1
            print(f"OK: all 4 version files match {args.version}.")
            return 0
        stamp_versions(args.root, args.version)
        print(f"OK: stamped all 4 version files to {args.version}.")
        return 0
    except ValueError as exc:
        for line in str(exc).splitlines():
            print(f"ERROR: {line}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
