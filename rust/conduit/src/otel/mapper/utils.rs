// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spawn_proto::tools::protos::SpawnExec;

/// Strip ANSI escape sequences (colors, cursor movement, etc.) from a string.
///
/// Handles CSI sequences (`ESC[...X`), OSC sequences (`ESC]...BEL/ST`), and
/// bare ESC + single-char sequences.
pub(super) fn strip_ansi(input: &str) -> Cow<'_, str> {
    if !input.contains('\x1b') {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // ESC - consume the sequence.
            match chars.peek() {
                Some('[') => {
                    // CSI sequence: ESC [ <params> <final byte 0x40-0x7E>
                    chars.next(); // consume '['
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii() && (0x40..=0x7E).contains(&(c as u8)) {
                            chars.next(); // consume final byte
                            break;
                        }
                        chars.next(); // consume parameter/intermediate byte
                    }
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... (terminated by BEL or ST)
                    chars.next(); // consume ']'
                    while let Some(&c) = chars.peek() {
                        chars.next();
                        if c == '\x07' {
                            break; // BEL
                        }
                        if c == '\x1b' {
                            // ST = ESC backslash
                            if chars.peek() == Some(&'\\') {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                Some(_) => {
                    // Two-character escape (e.g. ESC M, ESC 7)
                    chars.next();
                }
                None => {} // stray ESC at end
            }
        } else {
            out.push(ch);
        }
    }

    Cow::Owned(out)
}

/// Extract (start_nanos, end_nanos) from a `SpawnExec` via its
/// `SpawnMetrics.start_time` + `total_time`. Returns `None` when timing
/// data is absent.
pub(super) fn spawn_time_range(s: &SpawnExec) -> Option<(i64, i64)> {
    let m = s.metrics.as_ref()?;
    let start = m.start_time.as_ref()?;
    let total = m.total_time.as_ref()?;
    let start_nanos = start.seconds * 1_000_000_000 + i64::from(start.nanos);
    let total_nanos = total.seconds * 1_000_000_000 + i64::from(total.nanos);
    Some((start_nanos, start_nanos + total_nanos))
}

/// Clamp a (start, end) time range to fit within (bound_start, bound_end).
/// Ensures the result satisfies start <= end when both are present.
///
/// When the entire range predates `bound_start`, preserve its duration while
/// shifting it inside the parent window. Cached actions commonly replay old
/// execution timestamps; zero-width spans at the parent boundary break
/// flamegraph nesting in Datadog.
pub fn clamp_time_range(
    start: Option<i64>,
    end: Option<i64>,
    bound_start: Option<i64>,
    bound_end: Option<i64>,
) -> (Option<i64>, Option<i64>) {
    if let (Some(s), Some(e), Some(bs)) = (start, end, bound_start)
        && s < bs
        && e <= bs
    {
        let shifted_end = bs.saturating_add(e.saturating_sub(s).max(0));
        return (
            Some(bs),
            Some(
                bound_end
                    .map_or(shifted_end, |be| shifted_end.min(be))
                    .max(bs),
            ),
        );
    }
    let clamped_start = match (start, bound_start) {
        (Some(s), Some(bs)) => Some(s.max(bs)),
        (s, _) => s,
    };
    let clamped_end = match (end, bound_end) {
        (Some(e), Some(be)) => Some(e.min(be)),
        (e, _) => e,
    };
    match (clamped_start, clamped_end) {
        (Some(s), Some(e)) if s > e => (Some(e), Some(e)),
        _ => (clamped_start, clamped_end),
    }
}

pub(super) const COMMAND_LINE_CAP_BYTES: usize = 4096; // 4 KB
pub(super) const ROOT_SPAN_NAME_CAP_BYTES: usize = 256;

/// Truncate `s` to at most `max_bytes` bytes, stepping back to the nearest
/// UTF-8 boundary and appending `suffix`. Returns the original string when
/// it already fits.
pub fn truncate_to_byte_limit(s: &str, max_bytes: usize, suffix: &str) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{}", &s[..cut], suffix)
}

/// Resolve a human-readable name for the Bazel workspace producing this
/// trace. Used to populate `VCS_REPOSITORY_NAME` on the root span.
///
/// `module(name = "...")` from `MODULE.bazel`, else the basename of
/// `workspace_dir` (e.g. `/repos/bazel_conduit` -> `bazel_conduit`).
///
/// The file is read once per build at `BuildStarted`. It only exists when
/// conduit shares a filesystem with Bazel; otherwise the basename is used.
pub(super) fn detect_workspace_name(workspace_dir: &Path, trusted_root: &Path) -> Option<String> {
    if let Some(name) =
        read_starlark_name(&workspace_dir.join("MODULE.bazel"), "module", trusted_root)
    {
        return Some(name);
    }
    let basename = workspace_dir.file_name()?.to_str()?;
    if basename.is_empty() {
        None
    } else {
        Some(basename.to_string())
    }
}

/// Resolve an existing path beneath `root`, following symlinks only after
/// canonicalization proves they remain inside the trusted tree.
pub(super) fn resolve_existing_under(root: &Path, path: &Path) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let candidate = candidate.canonicalize().ok()?;
    candidate.starts_with(&root).then_some(candidate)
}

/// Like [`resolve_existing_under`], but permits missing intermediate
/// directories and final filename so a tailer can start before Bazel creates
/// its output path.
///
/// Walks up from `candidate` to its deepest existing ancestor, canonicalizes
/// that ancestor, verifies it stays within `root`, and requires every missing
/// suffix segment to be [`Component::Normal`] (rejecting `..`, `.`,
/// root/prefix components, trailing separators, and dangling symlinks).
pub(super) fn resolve_under(root: &Path, path: &Path) -> Option<PathBuf> {
    if let Some(path) = resolve_existing_under(root, path) {
        return Some(path);
    }
    let root = root.canonicalize().ok()?;
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };

    let mut cur = candidate.as_path();
    let mut missing = Vec::new();
    let ancestor = loop {
        match cur.canonicalize() {
            Ok(canonical) => break canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        // Only walk upward when the entry is genuinely absent; fail closed on
        // existing entries (e.g. dangling symlinks) or any other filesystem error.
        match cur.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
        let (parent, segment) = split_last_raw_segment(cur)?;
        // Check each raw segment on its own: `Path::components()` strips
        // non-leading `.` segments from multi-component paths, so inspecting
        // the isolated segment catches `.`, `..`, root/prefix, and empty parts.
        let mut comps = Path::new(segment).components();
        let Component::Normal(name) = comps.next()? else {
            return None;
        };
        if comps.next().is_some() {
            return None;
        }
        missing.push(name);
        cur = parent;
    };

    if !ancestor.starts_with(&root) || (!missing.is_empty() && !ancestor.is_dir()) {
        return None;
    }

    let mut resolved = ancestor;
    for component in missing.into_iter().rev() {
        resolved.push(component);
    }
    Some(resolved)
}

#[cfg(unix)]
fn split_last_raw_segment(path: &Path) -> Option<(&Path, &OsStr)> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let sep = bytes.iter().rposition(|&b| b == b'/')?;
    let segment = &bytes[sep + 1..];
    if segment.is_empty() {
        return None;
    }
    let mut parent_end = sep;
    while parent_end > 1 && bytes[parent_end - 1] == b'/' {
        parent_end -= 1;
    }
    let parent = if parent_end == 0 {
        &bytes[..1]
    } else {
        &bytes[..parent_end]
    };
    Some((
        Path::new(OsStr::from_bytes(parent)),
        OsStr::from_bytes(segment),
    ))
}

#[cfg(not(unix))]
fn split_last_raw_segment(path: &Path) -> Option<(&Path, &OsStr)> {
    let text = path.to_str()?;
    let sep = text.rfind(std::path::is_separator)?;
    let segment = &text[sep + 1..];
    if segment.is_empty() {
        return None;
    }
    let prefix = text[..sep].trim_end_matches(std::path::is_separator);
    let parent = if prefix.is_empty() {
        &text[..=sep]
    } else if prefix.ends_with(':') {
        &text[..=prefix.len()]
    } else {
        prefix
    };
    Some((Path::new(parent), OsStr::new(segment)))
}

pub(super) fn strip_url_credentials(url: &str) -> String {
    crate::otel::redact::strip_url_credentials(url).into_owned()
}

/// `https://github.com/DataDog/datadog-agent.git` and
/// `git@github.com:DataDog/datadog-agent` -> `datadog-agent`.
pub(super) fn repository_name_from_url(url: &str) -> Option<String> {
    let last = url.trim_end_matches('/').rsplit(['/', ':']).next()?;
    let name = last.strip_suffix(".git").unwrap_or(last);
    (!name.is_empty()).then(|| name.to_string())
}

/// Origin URL, HEAD commit and branch of the checkout at a workspace; the
/// fallback when Bazel sends no `--build_metadata` for them.
#[derive(Debug, Default, PartialEq)]
pub(super) struct GitInfo {
    pub url: Option<String>,
    pub commit: Option<String>,
    pub branch: Option<String>,
}

pub(super) const GIT_HEAD_LIMIT: u64 = 4 * 1024;
pub(super) const GIT_POINTER_LIMIT: u64 = 8 * 1024;
pub(super) const GIT_CONFIG_LIMIT: u64 = 256 * 1024;
pub(super) const MODULE_BAZEL_LIMIT: u64 = 256 * 1024;
// packed-refs is scanned line by line and runs to ~10 MiB in large repos.
const GIT_PACKED_REFS_LIMIT: u64 = 64 << 20;

/// Read [`GitInfo`] from `<workspace_dir>/.git` without running git. Handles
/// linked worktrees, where `.git` is a `gitdir:` file and config and branch
/// refs live in the main repository's `commondir`.
pub(super) fn read_git_info(workspace_dir: &Path, trusted_root: &Path) -> GitInfo {
    let Ok(root) = crate::filesystem::TrustedRoot::new(trusted_root) else {
        return GitInfo::default();
    };
    let Some(git_dir) = resolve_git_dir(workspace_dir, trusted_root, &root) else {
        return GitInfo::default();
    };
    let common_dir = root
        .read_to_string_limited(&git_dir.join("commondir"), GIT_POINTER_LIMIT)
        .ok()
        .and_then(|p| resolve_existing_under(trusted_root, &git_dir.join(p.trim())))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| git_dir.clone());
    let head = root
        .read_to_string_limited(&git_dir.join("HEAD"), GIT_HEAD_LIMIT)
        .unwrap_or_default();
    let head = head.trim();
    let (commit, branch) = match head.strip_prefix("ref: ") {
        Some(refname) if refname.starts_with("refs/") && !refname.split('/').any(|c| c == "..") => {
            (
                resolve_ref(&common_dir, refname, &root),
                refname.strip_prefix("refs/heads/").map(str::to_string),
            )
        }
        Some(_) => (None, None),
        None => (is_object_id(head).then(|| head.to_string()), None),
    };
    GitInfo {
        url: origin_url(&common_dir, &root),
        commit,
        branch,
    }
}

fn resolve_git_dir(
    workspace_dir: &Path,
    trusted_root: &Path,
    root: &crate::filesystem::TrustedRoot,
) -> Option<PathBuf> {
    let dot_git = workspace_dir.join(".git");
    if dot_git.is_dir() {
        return resolve_existing_under(trusted_root, &dot_git).filter(|p| p.is_dir());
    }
    let gitdir = root
        .read_to_string_limited(&dot_git, GIT_POINTER_LIMIT)
        .ok()?;
    resolve_existing_under(
        trusted_root,
        &workspace_dir.join(gitdir.trim().strip_prefix("gitdir:")?.trim()),
    )
    .filter(|p| p.is_dir())
}

fn resolve_ref(
    common_dir: &Path,
    refname: &str,
    root: &crate::filesystem::TrustedRoot,
) -> Option<String> {
    if let Ok(sha) = root.read_to_string_limited(&common_dir.join(refname), GIT_HEAD_LIMIT) {
        let sha = sha.trim();
        if is_object_id(sha) {
            return Some(sha.to_string());
        }
    }
    resolve_packed_ref(common_dir, refname, root, GIT_PACKED_REFS_LIMIT)
}

fn resolve_packed_ref(
    common_dir: &Path,
    refname: &str,
    root: &crate::filesystem::TrustedRoot,
    limit: u64,
) -> Option<String> {
    let mut reader = BufReader::new(
        root.open_read_bounded(&common_dir.join("packed-refs"), limit.saturating_add(1))
            .ok()?,
    );
    let mut bytes_read = 0u64;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            break;
        }
        bytes_read += n as u64;
        // Stop before parsing a line that crossed the byte cap so a truncated refname cannot match.
        if bytes_read > limit {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        let line = line.trim_end_matches(['\r', '\n']);
        if let Some((sha, name)) = line.split_once(' ')
            && name == refname
            && is_object_id(sha)
        {
            return Some(sha.to_string());
        }
    }
    None
}

fn origin_url(common_dir: &Path, root: &crate::filesystem::TrustedRoot) -> Option<String> {
    let mut reader = BufReader::new(
        root.open_read_bounded(&common_dir.join("config"), GIT_CONFIG_LIMIT + 1)
            .ok()?,
    );
    let mut in_origin = false;
    let mut bytes_read = 0u64;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).ok()?;
        if n == 0 {
            break;
        }
        bytes_read += n as u64;
        // Stop before parsing a line that crossed the byte cap so a truncated URL is never used.
        if bytes_read > GIT_CONFIG_LIMIT {
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            // An undecodable line may be a section header, so leave [remote "origin"].
            in_origin = false;
            continue;
        };
        let line = line.trim();
        if line.starts_with('[') {
            in_origin = line == r#"[remote "origin"]"#;
        } else if let Some((key, value)) = line.split_once('=').filter(|_| in_origin)
            && key.trim() == "url"
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// SHA-1 or SHA-256 object name.
fn is_object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn strip_starlark_comments(input: &str) -> Cow<'_, str> {
    if !input.contains('#') {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let mut quote = None;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                escaped = false;
                out.push(ch);
            } else if let Some(q) = quote {
                if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
                out.push(ch);
            } else if ch == '#' {
                break;
            } else {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                }
                out.push(ch);
            }
        }
        out.push('\n');
    }
    Cow::Owned(out)
}

/// Pull `name = "<value>"` out of the first `<func>(...)` block in a
/// MODULE.bazel file. Strips `#` comments before scanning; otherwise
/// substring-based and deliberately dumb - Starlark string escaping or unusual
/// formatting (e.g. `module (\n name="x"\n)`) trips it. That's fine for
/// the canonical idioms emitted by `bazel new`, `bazel mod tidy`, and
/// every real-world MODULE.bazel I've seen; degenerate inputs fall
/// through to the basename in `detect_workspace_name`.
pub(super) fn read_starlark_name(path: &Path, func: &str, trusted_root: &Path) -> Option<String> {
    let raw = crate::filesystem::TrustedRoot::new(trusted_root)
        .ok()?
        .read_prefix_to_string_bounded(path, MODULE_BAZEL_LIMIT)
        .ok()?;
    let content = strip_starlark_comments(&raw);
    let needle = format!("{func}(");
    let start = content.find(&needle)?;
    let after = &content[start + needle.len()..];
    // Bound the search to the matching `)` so we don't grab `name=` out
    // of a later `bazel_dep(name = "...")`.
    let mut depth = 1i32;
    let mut end = after.len();
    for (i, c) in after.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = i;
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &after[..end];
    let key_pos = body.find("name")?;
    let rest = body[key_pos + 4..].trim_start();
    let after_eq = rest.strip_prefix('=')?.trim_start();
    let after_quote = after_eq.strip_prefix('"')?;
    let close = after_quote.find('"')?;
    let name = &after_quote[..close];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

pub(super) fn nanos_to_system_time(nanos: i64) -> SystemTime {
    if nanos >= 0 {
        UNIX_EPOCH + Duration::from_nanos(nanos as u64)
    } else {
        UNIX_EPOCH
    }
}

/// Current wall-clock time as nanoseconds since the Unix epoch. Used as an
/// upper bound while clamping mid-build, since no event can end in the future.
pub(super) fn wall_clock_now_nanos() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
}

#[cfg(test)]
mod tests {
    use super::{read_starlark_name, resolve_packed_ref};

    #[test]
    fn read_starlark_name_ignores_comments() {
        let cases = [
            (
                "commented module above active",
                "module",
                "# module(name = \"wrong\")\nmodule(name = \"active\")\n",
                Some("active"),
            ),
            (
                "indented commented workspace above active",
                "workspace",
                "  # workspace(name = \"wrong\")\nworkspace(name = \"active_ws\")\n",
                Some("active_ws"),
            ),
            (
                "inline comment inside call",
                "module",
                "module( # name = \"wrong\"\n    version = \"1.0\", # name = \"also_wrong\"\n    name = \"active\",\n)\n",
                Some("active"),
            ),
            (
                "hash inside string literal",
                "module",
                "module(version = \"1.0#tag\", name = \"repo#1\") # name = \"wrong\"\n",
                Some("repo#1"),
            ),
            (
                "only commented declaration",
                "module",
                "# module(name = \"wrong\")\n",
                None,
            ),
        ];

        let dir = tempfile::tempdir().unwrap();
        for (case, func, content, expected) in cases {
            let path = dir.path().join("MODULE.bazel");
            std::fs::write(&path, content).unwrap();
            assert_eq!(
                read_starlark_name(&path, func, dir.path()).as_deref(),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn resolve_packed_ref_ignores_line_truncated_at_cap() {
        let dir = tempfile::tempdir().unwrap();
        let sha = "1111111111111111111111111111111111111111";
        let full_line = format!("{sha} refs/heads/main-feature\n");
        std::fs::write(dir.path().join("packed-refs"), &full_line).unwrap();
        let root = crate::filesystem::TrustedRoot::new(dir.path()).unwrap();

        // Cap right after `refs/heads/main` so a truncated read would match the shorter ref.
        let truncated_cap = (sha.len() + 1 + "refs/heads/main".len()) as u64;
        assert_eq!(
            resolve_packed_ref(dir.path(), "refs/heads/main", &root, truncated_cap),
            None
        );
        assert_eq!(
            resolve_packed_ref(
                dir.path(),
                "refs/heads/main-feature",
                &root,
                full_line.len() as u64
            )
            .as_deref(),
            Some(sha)
        );
    }
}
