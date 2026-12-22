#!/usr/bin/env python3
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

import argparse
import pathlib
import re
import sys
import tempfile
from collections.abc import Callable

try:
    import tomllib  # Python 3.11+; ubuntu-22.04 ships 3.10 so scanner below is authoritative.
except ImportError:
    tomllib = None

# Strict SemVer 2.0 core + optional prerelease (no leading 'v', no '+build').
SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
)

MODULE_START_RE = re.compile(r"(?m)^module\s*\(")
MODULE_VER_RE = re.compile(r'version[ \t]*=[ \t]*"([^"\r\n]*)"')
BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
BUILD_VERSION_RE = re.compile(r'^(VERSION[ \t]*=[ \t]*")([^"\r\n]*)("[ \t]*(?:#.*)?\r?\n?)$')

TomlEntry = tuple[tuple[str, ...], str, str, int, int]
TomlSection = tuple[str, tuple[str, ...], list[TomlEntry]]


def validate_version(version: str) -> None:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(
            f"invalid version {version!r}: expected strict SemVer X.Y.Z or X.Y.Z-prerelease "
            "(no leading 'v', no '+build', no leading zeros)"
        )


def _skip_toml_ws(text: str, i: int, *, stop_at_newline: bool = False) -> int:
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            i += 1
        elif not stop_at_newline and ch in ("\r", "\n"):
            i += 1
        elif ch == "#":
            nl = text.find("\n", i)
            if nl == -1:
                return n
            if stop_at_newline:
                return nl
            i = nl + 1
        else:
            break
    return i


def _scan_toml_string(text: str, i: int, filename: str) -> tuple[str, str, int, int, int]:
    n = len(text)
    if text.startswith('"""', i):
        start = i + 3
        j = start
        while j < n:
            if text[j] == "\\":
                j += 2
                if j > n:
                    break
                continue
            if text.startswith('"""', j):
                q = 0
                while j + q < n and text[j + q] == '"':
                    q += 1
                if q > 5:
                    raise ValueError(f"{filename}: invalid quote run in multiline basic string")
                end = j + q - 3
                return "ml_basic", text[start:end], start, end, j + q
            j += 1
        raise ValueError(f"{filename}: unclosed multiline basic string")

    if text.startswith("'''", i):
        start = i + 3
        j = text.find("'''", start)
        if j == -1:
            raise ValueError(f"{filename}: unclosed multiline literal string")
        q = 0
        while j + q < n and text[j + q] == "'":
            q += 1
        if q > 5:
            raise ValueError(f"{filename}: invalid quote run in multiline literal string")
        end = j + q - 3
        return "ml_literal", text[start:end], start, end, j + q

    if text[i] == '"':
        start = i + 1
        j = start
        while j < n:
            ch = text[j]
            if ch in ("\r", "\n"):
                raise ValueError(f"{filename}: unclosed basic string")
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                return "basic", text[start:j], start, j, j + 1
            j += 1
        raise ValueError(f"{filename}: unclosed basic string")

    if text[i] == "'":
        start = i + 1
        j = start
        while j < n:
            ch = text[j]
            if ch in ("\r", "\n"):
                raise ValueError(f"{filename}: unclosed literal string")
            if ch == "'":
                return "literal", text[start:j], start, j, j + 1
            j += 1
        raise ValueError(f"{filename}: unclosed literal string")

    raise ValueError(f"{filename}: expected string at offset {i}")


def _scan_toml_key(text: str, i: int, filename: str) -> tuple[tuple[str, ...], int]:
    n = len(text)
    parts: list[str] = []
    while True:
        i = _skip_toml_ws(text, i, stop_at_newline=True)
        if i >= n:
            raise ValueError(f"{filename}: unexpected EOF while parsing key")
        if text[i] in ('"', "'"):
            kind, val, _, _, i = _scan_toml_string(text, i, filename)
            if kind not in ("basic", "literal"):
                raise ValueError(f"{filename}: multiline string not allowed as TOML key")
            parts.append(val)
        else:
            m = BARE_KEY_RE.match(text, i)
            if not m:
                raise ValueError(f"{filename}: invalid TOML key near offset {i}")
            parts.append(m.group(0))
            i = m.end()
        i = _skip_toml_ws(text, i, stop_at_newline=True)
        if i < n and text[i] == ".":
            i += 1
            continue
        return tuple(parts), i


def _scan_toml_value(text: str, i: int, filename: str) -> tuple[str, str, int, int, int]:
    n = len(text)
    if i >= n or text[i] in ("\r", "\n", "#"):
        raise ValueError(f"{filename}: missing TOML value at offset {i}")
    ch = text[i]
    if ch in ('"', "'"):
        return _scan_toml_string(text, i, filename)
    if ch in ("[", "{"):
        start = i
        stack = ["]" if ch == "[" else "}"]
        i += 1
        while i < n and stack:
            c = text[i]
            if c == "#":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl + 1
            elif c in ('"', "'"):
                _, _, _, _, i = _scan_toml_string(text, i, filename)
            elif c == "[":
                stack.append("]")
                i += 1
            elif c == "{":
                stack.append("}")
                i += 1
            elif c in ("]", "}"):
                if stack[-1] != c:
                    raise ValueError(f"{filename}: mismatched delimiter {c!r} at offset {i}")
                stack.pop()
                i += 1
            else:
                i += 1
        if stack:
            raise ValueError(f"{filename}: unclosed composite TOML value starting at offset {start}")
        return "composite", text[start:i], start, i, i

    start = i
    while i < n and text[i] not in ("\r", "\n", "#"):
        i += 1
    raw = text[start:i].rstrip(" \t")
    return "scalar", raw, start, start + len(raw), i


def _expect_line_end(text: str, i: int, filename: str) -> int:
    i = _skip_toml_ws(text, i, stop_at_newline=True)
    n = len(text)
    if i >= n:
        return n
    if text[i] == "\r":
        i += 1
    if i < n and text[i] == "\n":
        return i + 1
    raise ValueError(f"{filename}: unexpected trailing content near offset {i}")


def _parse_toml_sections(text: str, filename: str, *, use_tomllib: bool = True) -> list[TomlSection]:
    if use_tomllib and tomllib is not None:
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"{filename}: invalid TOML: {exc}") from exc

    sections: list[TomlSection] = [("root", (), [])]
    seen_keys: set[tuple[str, ...]] = set()
    i, n = 0, len(text)
    while True:
        i = _skip_toml_ws(text, i)
        if i >= n:
            break
        if text[i] == "[":
            is_array = text.startswith("[[", i)
            i += 2 if is_array else 1
            header_key, i = _scan_toml_key(text, i, filename)
            i = _skip_toml_ws(text, i, stop_at_newline=True)
            closing = "]]" if is_array else "]"
            if not text.startswith(closing, i):
                raise ValueError(f"{filename}: expected {closing!r} closing table header near offset {i}")
            i = _expect_line_end(text, i + len(closing), filename)
            sections.append(("array_table" if is_array else "table", header_key, []))
            seen_keys = set()
        else:
            key, i = _scan_toml_key(text, i, filename)
            i = _skip_toml_ws(text, i, stop_at_newline=True)
            if i >= n or text[i] != "=":
                raise ValueError(f"{filename}: expected '=' after key {'.'.join(key)!r}")
            i = _skip_toml_ws(text, i + 1, stop_at_newline=True)
            val_kind, val_raw, val_start, val_end, i = _scan_toml_value(text, i, filename)
            i = _expect_line_end(text, i, filename)
            if key in seen_keys:
                raise ValueError(f"{filename}: duplicate key {'.'.join(key)!r}")
            seen_keys.add(key)
            sections[-1][2].append((key, val_kind, val_raw, val_start, val_end))
    return sections


def _extract_version_entry(entries: list[TomlEntry], filename: str, section_label: str) -> tuple[str, int, int]:
    vers = [e for e in entries if e[0] == ("version",)]
    if len(vers) != 1:
        raise ValueError(f"{filename}: expected exactly 1 version in {section_label}, found {len(vers)}")
    _, val_kind, val_raw, val_start, val_end = vers[0]
    if val_kind != "basic":
        raise ValueError(
            f"{filename}: version in {section_label} must be a double-quoted string, got {val_kind}"
        )
    if "\\" in val_raw:
        raise ValueError(f"{filename}: unsupported escape sequence in {section_label} version")
    return val_raw, val_start, val_end


def _extract_names(entries: list[TomlEntry], filename: str, section_label: str) -> list[str]:
    names: list[str] = []
    for key, val_kind, val_raw, _, _ in entries:
        if key == ("name",):
            if val_kind not in ("basic", "literal") or "\\" in val_raw:
                raise ValueError(f"{filename}: unsupported name value in {section_label}")
            names.append(val_raw)
    return names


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


def _update_cargo_toml(text: str, new_version: str | None, *, use_tomllib: bool = True) -> tuple[str, str]:
    filename = "rust/conduit/Cargo.toml"
    sections = _parse_toml_sections(text, filename, use_tomllib=use_tomllib)
    if any(k and k[0] == "package" for k, _, _, _, _ in sections[0][2]):
        raise ValueError(f"{filename}: dotted root package.* keys are not supported")
    pkg_sections = [entries for kind, hdr, entries in sections if kind == "table" and hdr == ("package",)]
    if len(pkg_sections) != 1:
        raise ValueError(f"{filename}: expected exactly 1 [package] section, found {len(pkg_sections)}")
    entries = pkg_sections[0]
    names = _extract_names(entries, filename, "[package]")
    if names != ["conduit"]:
        raise ValueError(f'{filename}: expected single [package] name = "conduit", found {names!r}')
    current, start, end = _extract_version_entry(entries, filename, "[package]")
    updated = text if new_version is None else text[:start] + new_version + text[end:]
    return current, updated


def _update_cargo_lock(text: str, new_version: str | None, *, use_tomllib: bool = True) -> tuple[str, str]:
    filename = "rust/conduit/Cargo.lock"
    sections = _parse_toml_sections(text, filename, use_tomllib=use_tomllib)
    conduit_blocks: list[list[TomlEntry]] = []
    for kind, hdr, entries in sections:
        if kind != "array_table" or hdr != ("package",):
            continue
        names = _extract_names(entries, filename, "[[package]]")
        if "conduit" in names:
            if names != ["conduit"]:
                raise ValueError(f"{filename}: ambiguous name entries in conduit [[package]]: {names!r}")
            conduit_blocks.append(entries)

    if len(conduit_blocks) != 1:
        raise ValueError(
            f'{filename}: expected exactly 1 [[package]] with name = "conduit", found {len(conduit_blocks)}'
        )
    current, start, end = _extract_version_entry(conduit_blocks[0], filename, "conduit [[package]]")
    updated = text if new_version is None else text[:start] + new_version + text[end:]
    return current, updated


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

    # Regression checks on both tomllib-enabled (3.11+) and pure-scanner (3.10) paths.
    single_quoted_with_multiline = (
        '[package]\nname = "conduit"\nversion = \'0.0.1\'\n'
        'description = """\nversion = "0.0.1"\n"""\n'
    )
    single_quoted_with_ml_literal = (
        '[package]\nname = "conduit"\nversion = \'0.0.1\'\n'
        "description = '''\nversion = \"0.0.1\"\n'''\n"
    )
    duplicate_toml_version = (
        '[package]\nname = "conduit"\nversion = "0.0.1"\nversion = "0.0.1"\n'
    )
    duplicate_lock_version = (
        '[[package]]\nname = "conduit"\nversion = "0.0.1"\nversion = "0.0.1"\n'
    )
    for use_tomllib in (True, False):
        for bad_toml in (single_quoted_with_multiline, single_quoted_with_ml_literal, duplicate_toml_version):
            try:
                _update_cargo_toml(bad_toml, "0.2.0", use_tomllib=use_tomllib)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected Cargo.toml rejection (use_tomllib={use_tomllib})")
        try:
            _update_cargo_lock(duplicate_lock_version, "0.2.0", use_tomllib=use_tomllib)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected Cargo.lock duplicate version rejection (use_tomllib={use_tomllib})")

    # Fail-closed atomicity: malformed or ambiguous targets must write zero files.
    mutations = (
        ("MODULE.bazel", lambda s: s + 'module(name = "dup", version = "0.0.1")\n'),
        ("rust/conduit/Cargo.toml", lambda s: s.replace('name = "conduit"', 'name = "other"')),
        ("rust/conduit/Cargo.toml", lambda s: single_quoted_with_multiline),
        ("rust/conduit/Cargo.toml", lambda s: duplicate_toml_version),
        ("rust/conduit/Cargo.lock", lambda s: s + '\n[[package]]\nname = "conduit"\nversion = "0.0.1"\n'),
        ("rust/conduit/Cargo.lock", lambda s: duplicate_lock_version),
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
