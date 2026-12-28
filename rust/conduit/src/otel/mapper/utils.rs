// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read};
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

/// Combined workspace repository name and `.git` fallback metadata.
#[derive(Debug, Default, PartialEq)]
pub(super) struct WorkspaceMetadata {
    pub repo_name: Option<String>,
    pub git: GitInfo,
}

/// Output of off-worker workspace canonicalization and `.git` / `MODULE.bazel`
/// discovery.
#[derive(Debug, PartialEq)]
pub(super) struct WorkspaceDiscoveryResult {
    pub workspace_dir: Option<PathBuf>,
    pub requested_dir: PathBuf,
    pub metadata: WorkspaceMetadata,
}

/// Bounds streaming `packed-refs` reads (runs to ~10 MiB in datadog-agent).
const GIT_FILE_LIMIT: u64 = 64 << 20;
/// Bounds single-read workspace metadata files (`HEAD`, `commondir`, loose
/// refs, `config`, `MODULE.bazel`).
const SMALL_METADATA_FILE_LIMIT: u64 = 1 << 20;

pub(super) fn discover_workspace_metadata(
    workspace_dir: &Path,
    trusted_root: &Path,
) -> WorkspaceMetadata {
    let git = read_git_info(workspace_dir, trusted_root);
    let repo_name = git
        .url
        .as_deref()
        .map(strip_url_credentials)
        .and_then(|url| repository_name_from_url(&url))
        .or_else(|| detect_workspace_name(workspace_dir, trusted_root));
    WorkspaceMetadata { repo_name, git }
}

/// Canonicalize `requested` against `workspace_root` (or require an existing
/// absolute directory when no fence is set) and read `.git` / `MODULE.bazel`
/// fallback metadata. Runs off Tokio worker threads.
pub(super) fn resolve_and_discover_workspace(
    requested: PathBuf,
    workspace_root: Option<&Path>,
) -> WorkspaceDiscoveryResult {
    let resolved = match workspace_root {
        Some(root) => resolve_existing_under(root, &requested),
        None if requested.is_absolute() => requested.canonicalize().ok().filter(|p| p.is_dir()),
        None => None,
    };
    let metadata = match &resolved {
        Some(path) => {
            let root = workspace_root.unwrap_or(path.as_path());
            discover_workspace_metadata(path, root)
        }
        None => WorkspaceMetadata {
            repo_name: requested
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string),
            git: GitInfo::default(),
        },
    };
    WorkspaceDiscoveryResult {
        workspace_dir: resolved,
        requested_dir: requested,
        metadata,
    }
}

/// Read [`GitInfo`] from `<workspace_dir>/.git` without running git. Handles
/// linked worktrees, where `.git` is a `gitdir:` file and config and branch
/// refs live in the main repository's `commondir`.
pub(super) fn read_git_info(workspace_dir: &Path, trusted_root: &Path) -> GitInfo {
    let Some(git_dir) = resolve_git_dir(workspace_dir, trusted_root) else {
        return GitInfo::default();
    };
    let common_dir = read_bounded(&git_dir.join("commondir"), trusted_root)
        .and_then(|p| resolve_existing_under(trusted_root, &git_dir.join(p.trim())))
        .unwrap_or_else(|| git_dir.clone());
    let head = read_bounded(&git_dir.join("HEAD"), trusted_root).unwrap_or_default();
    let head = head.trim();
    let (commit, branch) = match head.strip_prefix("ref: ") {
        Some(refname) if refname.starts_with("refs/") && !refname.split('/').any(|c| c == "..") => {
            (
                resolve_ref(&common_dir, refname, trusted_root),
                refname.strip_prefix("refs/heads/").map(str::to_string),
            )
        }
        Some(_) => (None, None),
        None => (is_object_id(head).then(|| head.to_string()), None),
    };
    GitInfo {
        url: origin_url(&common_dir, trusted_root),
        commit,
        branch,
    }
}

fn resolve_git_dir(workspace_dir: &Path, trusted_root: &Path) -> Option<PathBuf> {
    let dot_git = workspace_dir.join(".git");
    if dot_git.is_dir() {
        return resolve_existing_under(trusted_root, &dot_git);
    }
    let gitdir = read_bounded(&dot_git, trusted_root)?;
    resolve_existing_under(
        trusted_root,
        &workspace_dir.join(gitdir.trim().strip_prefix("gitdir:")?.trim()),
    )
}

fn resolve_ref(common_dir: &Path, refname: &str, trusted_root: &Path) -> Option<String> {
    if let Some(sha) = read_bounded(&common_dir.join(refname), trusted_root) {
        let sha = sha.trim();
        if is_object_id(sha) {
            return Some(sha.to_string());
        }
    }
    let packed = BufReader::new(open_bounded(
        &common_dir.join("packed-refs"),
        trusted_root,
        GIT_FILE_LIMIT,
    )?);
    packed.lines().map_while(Result::ok).find_map(|line| {
        let (sha, name) = line.split_once(' ')?;
        (name == refname && is_object_id(sha)).then(|| sha.to_string())
    })
}

fn origin_url(common_dir: &Path, trusted_root: &Path) -> Option<String> {
    let config = read_bounded(&common_dir.join("config"), trusted_root)?;
    let mut in_origin = false;
    for line in config.lines().map(str::trim) {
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

/// Regular files only: the path comes from the BES client, and opening a
/// FIFO would block the stream.
fn open_bounded(
    path: &Path,
    trusted_root: &Path,
    limit: u64,
) -> Option<std::io::Take<std::fs::File>> {
    Some(
        crate::filesystem::open_read_beneath(trusted_root, path)
            .ok()?
            .take(limit),
    )
}

fn read_bounded(path: &Path, trusted_root: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    open_bounded(path, trusted_root, SMALL_METADATA_FILE_LIMIT)?
        .read_to_end(&mut bytes)
        .ok()?;
    // Lossy fallback keeps metadata intact if the byte cap slices a multi-byte UTF-8 char.
    Some(match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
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
    let raw = read_bounded(path, trusted_root)?;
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
    use super::{SMALL_METADATA_FILE_LIMIT, read_bounded, read_starlark_name};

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
    fn read_bounded_handles_truncation_mid_utf8_char() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("MODULE.bazel");
        let header = "module(name = \"utf8_repo\")\n# ";
        let limit = SMALL_METADATA_FILE_LIMIT as usize;
        let mut bytes = Vec::with_capacity(limit + 16);
        bytes.extend_from_slice(header.as_bytes());
        // Position a 4-byte UTF-8 character so the 1 MiB byte cap splits it in half.
        bytes.resize(limit - 2, b'a');
        bytes.extend_from_slice("🦀".as_bytes());
        bytes.extend_from_slice(b"\n");
        std::fs::write(&path, &bytes).unwrap();

        let text = read_bounded(&path, dir.path()).expect("mid-UTF-8 truncation must not fail");
        assert!(text.ends_with('\u{FFFD}'));
        assert_eq!(
            read_starlark_name(&path, "module", dir.path()).as_deref(),
            Some("utf8_repo")
        );
    }
}
