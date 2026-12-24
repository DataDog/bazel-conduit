// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! In-process scrubber for sensitive command-line values.
//!
//! Bazel's `--client_env=NAME=VALUE`, `--action_env=NAME=VALUE`,
//! `--test_env=NAME=VALUE`, `--repo_env=NAME=VALUE`,
//! `--host_action_env=NAME=VALUE`, and `--define=NAME=VALUE` flags can
//! carry secrets directly on the command line (e.g.
//! `--client_env=GITLAB_TOKEN=glpat-...` or `--define=db_password=...`).
//! Conduit surfaces these in `bazel.command_line`, `bazel.explicit_cmd_line`,
//! `bazel.action.command_line`, and `bazel.spawn.command` span attributes,
//! which means the raw values leak into whatever backend the OTLP
//! exporter is wired to.
//!
//! Three scrubbing surfaces are exposed:
//!
//! * [`Redactor::scrub_arg`] / [`Redactor::scrub_args`] -- replace the
//!   VALUE half of `--flag=NAME=VALUE` tokens, sensitive `--<flag>=<value>`
//!   and space-separated `--<flag> <value>` options, `-D<key>=<value>` JVM
//!   properties, `Authorization:` headers, and bare `NAME=VALUE` env
//!   assignments with `***`, strip URL credentials and sensitive query
//!   parameters, and scrub standard token prefixes. Header flags
//!   (`--remote_header=NAME=VALUE` and friends) always lose their VALUE.
//! * [`Redactor::scrub_value_by_name`] -- given a `(name, value)` pair
//!   (e.g. a `workspaceStatus` entry like `STABLE_CI_JOB_TOKEN=abc`),
//!   replaces VALUE with `***` when NAME matches, or scrubs embedded
//!   standard token prefixes in VALUE otherwise.
//! * [`Redactor::scrub_text`] -- scans free-form text (progress
//!   stdout/stderr) for embedded sensitive flags, assignments,
//!   `Authorization:` headers, URLs, and token prefixes, rewriting only
//!   the sensitive portion in place while preserving whitespace.
//!
//! Forms that do **not** carry a value (e.g. `--client_env=GITLAB_TOKEN`
//! — pass-through from the parent env) are left as-is because no value
//! is on the wire.
//!
//! Defense-in-depth: also configure the Datadog Agent's
//! `apm_config.replace_tags` to scrub the same attributes server-side, so
//! a missed call-site here cannot leak.

use std::borrow::Cow;

const REDACTED: &str = "***";

/// Bazel flags whose `=NAME=VALUE` half can carry a secret.
const SCRUBBED_FLAG_PREFIXES: &[&str] = &[
    "--client_env=",
    "--action_env=",
    "--test_env=",
    "--repo_env=",
    "--host_action_env=",
    "--define=",
    "--build_metadata=",
];

/// Bazel flags whose `=NAME=VALUE` half is an HTTP header. The value is a
/// credential (`Authorization=Bearer ...`, `x-api-key=...`) whatever NAME is.
const HEADER_FLAG_PREFIXES: &[&str] = &[
    "--remote_header=",
    "--remote_cache_header=",
    "--remote_exec_header=",
    "--remote_downloader_header=",
    "--bes_header=",
];

/// Bazel JVM-option flags that can wrap a `-D<key>=<value>` property.
const JVMOPT_FLAG_PREFIXES: &[&str] = &["--jvmopt=", "--host_jvmopt=", "--host_jvm_args="];

/// Core terms matched across compound identifier boundaries in flag, JVM
/// property, and URL query keys (e.g. `--dbpassword=...`, `keyStorePassword`).
const COMPOUND_PATTERNS: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN"];

/// HTTP auth schemes that precede the credential after a space
/// (`Authorization=Bearer <token>`).
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "negotiate", "oauth", "token"];

/// Default case-insensitive patterns that mark a key name as sensitive.
///
/// Entries prefixed with `*` (e.g. `*_KEY`, `*_PAT`) match only as key
/// suffixes after normalizing `-` and `.` to `_`, avoiding false positives
/// like `MONKEY`, `key_format`, or `MY_PATH`. Use `--redact-name-pattern`
/// to replace the list.
pub const DEFAULT_REDACT_PATTERNS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "COOKIE",
    "APIKEY",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTH",
    "DSN",
    "JWT",
    "SESSION",
    "*_KEY",
    "*_PAT",
];

/// Scrubs sensitive values out of Bazel command-line argument vectors.
#[derive(Clone, Debug)]
pub struct Redactor {
    enabled: bool,
    /// Upper-cased substrings — names are matched case-insensitively.
    name_substrings: Vec<String>,
}

impl Redactor {
    /// Enabled redactor with [`DEFAULT_REDACT_PATTERNS`].
    pub fn default_enabled() -> Self {
        Self::new(true, DEFAULT_REDACT_PATTERNS.iter().copied())
    }

    /// No-op redactor (returns inputs unchanged).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            name_substrings: Vec::new(),
        }
    }

    /// Build a redactor with the given patterns. Empty `patterns` with
    /// `enabled=true` means "match nothing" — equivalent to disabled, but
    /// kept distinct so callers can detect mis-configuration.
    pub fn new<I, S>(enabled: bool, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let name_substrings = patterns
            .into_iter()
            .map(|p| normalize_key(p.as_ref()))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            enabled,
            name_substrings,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled && !self.name_substrings.is_empty()
    }

    /// Scrub a single argument; returns the original slice when no change.
    pub fn scrub_arg<'a>(&self, arg: &'a str) -> Cow<'a, str> {
        if !self.is_enabled() {
            return Cow::Borrowed(arg);
        }
        if let Some(redacted) = self.scrub_structured_arg(arg) {
            return Cow::Owned(redacted);
        }
        self.scrub_inline_arg(arg)
    }

    fn scrub_structured_arg(&self, arg: &str) -> Option<String> {
        scrub_header_flag(arg)
            .or_else(|| scrub_auth_header_arg(arg))
            .or_else(|| self.scrub_env_flag(arg))
            .or_else(|| self.scrub_jvm_property(arg))
            .or_else(|| self.scrub_sensitive_flag(arg))
            .or_else(|| self.scrub_assignment(arg))
    }

    fn scrub_inline_arg<'a>(&self, arg: &'a str) -> Cow<'a, str> {
        match self.scrub_url(arg) {
            Cow::Borrowed(s) => scrub_token_prefixes(s),
            Cow::Owned(s) => match scrub_token_prefixes(&s) {
                Cow::Borrowed(_) => Cow::Owned(s),
                Cow::Owned(t) => Cow::Owned(t),
            },
        }
    }

    fn scrub_url<'a>(&self, text: &'a str) -> Cow<'a, str> {
        scrub_url_with(text, |norm| self.name_matches_segment(norm))
    }

    fn scrub_env_value(&self, val: &str) -> Option<String> {
        // `val` is `NAME` or `NAME=VALUE`. Without `=`, no value is on the wire.
        let (name, _) = val.split_once('=')?;
        self.name_matches(name)
            .then(|| format!("{name}={REDACTED}"))
    }

    fn scrub_env_flag(&self, arg: &str) -> Option<String> {
        let (flag_prefix, rest) = split_flag(arg, SCRUBBED_FLAG_PREFIXES)?;
        self.scrub_env_value(rest)
            .map(|v| format!("{flag_prefix}{v}"))
    }

    fn scrub_flag_value(&self, flag: PendingFlag, val: &str) -> Option<String> {
        // A leading '--' indicates another long option, not a value for the pending flag.
        if val.starts_with("--") {
            return None;
        }
        match flag {
            PendingFlag::Header => scrub_header_value(val),
            PendingFlag::Env => self.scrub_env_value(val),
            PendingFlag::SensitiveValue => {
                // Avoid eating a Bazel target label after a boolean-shaped flag.
                if val.starts_with("//") {
                    return None;
                }
                Some(REDACTED.to_string())
            }
        }
    }

    fn pending_flag(&self, arg: &str) -> Option<PendingFlag> {
        if HEADER_FLAG_PREFIXES
            .iter()
            .any(|p| p.strip_suffix('=') == Some(arg))
        {
            Some(PendingFlag::Header)
        } else if SCRUBBED_FLAG_PREFIXES
            .iter()
            .any(|p| p.strip_suffix('=') == Some(arg))
        {
            Some(PendingFlag::Env)
        } else {
            let name = arg.strip_prefix("--")?;
            if !is_flag_name(name) {
                return None;
            }
            let norm = normalize_key(name);
            self.name_matches_segment(&norm)
                .then_some(PendingFlag::SensitiveValue)
        }
    }

    /// `-D<key>=<value>` JVM system property (standalone or wrapped in
    /// `--jvmopt=` / `--host_jvmopt=` / `--host_jvm_args=`).
    fn scrub_jvm_property(&self, arg: &str) -> Option<String> {
        let (prefix, prop) = split_flag(arg, JVMOPT_FLAG_PREFIXES).unwrap_or(("", arg));
        let rest = prop.strip_prefix("-D")?;
        let (key, _) = rest.split_once('=')?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return None;
        }
        let norm = normalize_key(key);
        self.name_matches_segment(&norm)
            .then(|| format!("{prefix}-D{key}={REDACTED}"))
    }

    /// `--<name>=<value>` flag whose normalized name matches a sensitive
    /// pattern (e.g. `--password=secret`, `--dbpassword=x`, `--signing-key=y`),
    /// avoiding false positives like `--author=y`.
    fn scrub_sensitive_flag(&self, arg: &str) -> Option<String> {
        if split_flag(arg, SCRUBBED_FLAG_PREFIXES).is_some() {
            return None;
        }
        let rest = arg.strip_prefix("--")?;
        let (name, _) = rest.split_once('=')?;
        if !is_flag_name(name) {
            return None;
        }
        let norm = normalize_key(name);
        self.name_matches_segment(&norm)
            .then(|| format!("--{name}={REDACTED}"))
    }

    /// Bare `NAME=VALUE` env assignment, e.g. in `--verbose_failures` output
    /// (`exec env - API_TOKEN=...`). NAME must be an env identifier.
    fn scrub_assignment(&self, arg: &str) -> Option<String> {
        let (name, _) = arg.split_once('=')?;
        let mut chars = name.chars();
        let is_identifier = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        (is_identifier && self.name_matches(name)).then(|| format!("{name}={REDACTED}"))
    }

    /// Scrub a slice of args, including space-separated two-token sensitive
    /// flags (e.g. `--remote_header` followed by `X-Api-Key=secret`).
    pub fn scrub_args(&self, args: &[String]) -> Vec<String> {
        if !self.is_enabled() {
            return args.to_vec();
        }
        let mut pending = None;
        args.iter()
            .map(|a| {
                if let Some(redacted) = pending
                    .take()
                    .and_then(|flag| self.scrub_flag_value(flag, a))
                {
                    return redacted;
                }
                pending = self.pending_flag(a);
                self.scrub_arg(a).into_owned()
            })
            .collect()
    }

    /// Returns `***` when `name` matches the sensitive-name list, otherwise
    /// scrubs standard token prefixes from `value`. Use for `(name, value)`
    /// pairs that don't share the `--flag=NAME=VALUE` shape -- e.g.
    /// `workspaceStatus` entries or proto map fields.
    pub fn scrub_value_by_name<'a>(&self, name: &str, value: &'a str) -> Cow<'a, str> {
        if !self.is_enabled() {
            return Cow::Borrowed(value);
        }
        if self.name_matches(name) {
            Cow::Borrowed(REDACTED)
        } else {
            scrub_token_prefixes(value)
        }
    }

    /// Scrub sensitive flags, assignments, and URLs embedded in free-form text.
    /// Splits `text` on ASCII whitespace runs, preserving whitespace exactly.
    /// Returns the original slice when nothing changed so callers pay no
    /// allocation on the common case. Non-ASCII bytes are preserved verbatim --
    /// splitting is safe because every ASCII-whitespace byte is single-byte in
    /// UTF-8.
    pub fn scrub_text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if !self.is_enabled() {
            return Cow::Borrowed(text);
        }
        let bytes = text.as_bytes();
        let mut out = String::new();
        let mut any_change = false;
        let mut state = TextState::Normal;
        let mut i = 0;
        while i < bytes.len() {
            let tok_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if tok_start < i {
                let token = &text[tok_start..i];
                match state {
                    TextState::Credential => {
                        let (open_q, _, close_q) = strip_token_quotes(token);
                        if let Some(q) = open_q {
                            out.push(q);
                        }
                        out.push_str(REDACTED);
                        if let Some(q) = close_q {
                            out.push(q);
                        }
                        any_change = true;
                        state = match scan_quote_state(None, token) {
                            Some(q) => TextState::QuotedTail {
                                quote: q,
                                keep_closing: open_q == Some(q),
                            },
                            None => TextState::Normal,
                        };
                    }
                    TextState::AuthHeader { quote } => {
                        let next_quote = scan_quote_state(quote, token);
                        if let Some(q) = quote {
                            let inner = if next_quote.is_none() {
                                token.strip_suffix(q).unwrap_or(token)
                            } else {
                                token
                            };
                            if AUTH_SCHEMES.iter().any(|s| inner.eq_ignore_ascii_case(s)) {
                                out.push_str(token);
                                state = match next_quote {
                                    Some(nq) => TextState::QuotedTail {
                                        quote: nq,
                                        keep_closing: nq == q,
                                    },
                                    None => TextState::Normal,
                                };
                            } else {
                                out.push_str(REDACTED);
                                any_change = true;
                                state = match next_quote {
                                    Some(nq) => TextState::QuotedTail {
                                        quote: nq,
                                        keep_closing: nq == q,
                                    },
                                    None => {
                                        if token.ends_with(q) {
                                            out.push(q);
                                        }
                                        TextState::Normal
                                    }
                                };
                            }
                        } else {
                            let (open_q, inner, close_q) = strip_token_quotes(token);
                            if AUTH_SCHEMES.iter().any(|s| inner.eq_ignore_ascii_case(s)) {
                                out.push_str(token);
                                state = match next_quote {
                                    Some(nq) => TextState::QuotedTail {
                                        quote: nq,
                                        keep_closing: open_q == Some(nq),
                                    },
                                    None => TextState::Credential,
                                };
                            } else {
                                if let Some(q) = open_q {
                                    out.push(q);
                                }
                                out.push_str(REDACTED);
                                if let Some(q) = close_q {
                                    out.push(q);
                                }
                                any_change = true;
                                state = match next_quote {
                                    Some(nq) => TextState::QuotedTail {
                                        quote: nq,
                                        keep_closing: open_q == Some(nq),
                                    },
                                    None => TextState::Normal,
                                };
                            }
                        }
                    }
                    TextState::QuotedTail {
                        quote,
                        keep_closing,
                    } => {
                        any_change = true;
                        out.push_str(REDACTED);
                        match scan_quote_state(Some(quote), token) {
                            Some(next_quote) => {
                                state = TextState::QuotedTail {
                                    quote: next_quote,
                                    keep_closing: keep_closing && next_quote == quote,
                                };
                            }
                            None => {
                                if keep_closing && token.ends_with(quote) {
                                    out.push(quote);
                                }
                                state = TextState::Normal;
                            }
                        }
                    }
                    TextState::Normal | TextState::Pending(_) => {
                        let (open_q, inner, close_q) = strip_token_quotes(token);
                        let pending = match state {
                            TextState::Pending(flag) => Some(flag),
                            _ => None,
                        };
                        let structured = pending
                            .and_then(|flag| self.scrub_flag_value(flag, inner))
                            .or_else(|| self.scrub_structured_arg(inner));
                        if let Some(s) = structured {
                            if let Some(q) = open_q {
                                out.push(q);
                            }
                            out.push_str(&s);
                            if let Some(q) = close_q {
                                out.push(q);
                            }
                            any_change = true;
                            state = next_state_after_redaction(token, inner, &s, open_q, close_q);
                        } else if let Cow::Owned(s) = self.scrub_inline_arg(inner) {
                            if let Some(q) = open_q {
                                out.push(q);
                            }
                            out.push_str(&s);
                            if let Some(q) = close_q {
                                out.push(q);
                            }
                            any_change = true;
                            state = TextState::Normal;
                        } else {
                            out.push_str(token);
                            state = if let Some(header) = auth_header_prefix(inner) {
                                let rest = &inner[header.len()..];
                                let next_quote = scan_quote_state(None, token);
                                if rest.is_empty() {
                                    TextState::AuthHeader { quote: next_quote }
                                } else if AUTH_SCHEMES.iter().any(|s| rest.eq_ignore_ascii_case(s))
                                {
                                    match next_quote {
                                        Some(q) => TextState::QuotedTail {
                                            quote: q,
                                            keep_closing: open_q == Some(q),
                                        },
                                        None if close_q.is_none() => TextState::Credential,
                                        None => TextState::Normal,
                                    }
                                } else {
                                    TextState::Normal
                                }
                            } else {
                                self.pending_flag(inner)
                                    .map_or(TextState::Normal, TextState::Pending)
                            };
                        }
                    }
                }
            }
            let ws_start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if ws_start < i {
                let ws = &text[ws_start..i];
                if ws.contains('\n') {
                    state = TextState::Normal;
                }
                out.push_str(ws);
            }
        }
        if any_change {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(text)
        }
    }

    fn name_matches(&self, name: &str) -> bool {
        let norm = normalize_key(name);
        self.name_substrings.iter().any(|pat| {
            if let Some(suffix) = suffix_pattern(pat) {
                norm.len() > suffix.len() && norm.ends_with(suffix)
            } else {
                norm.contains(pat.as_str())
            }
        })
    }

    fn name_matches_segment(&self, norm: &str) -> bool {
        self.name_substrings
            .iter()
            .any(|pat| pattern_matches_segment(norm, pat))
    }
}

#[derive(Clone, Copy)]
enum PendingFlag {
    Header,
    Env,
    SensitiveValue,
}

#[derive(Clone, Copy)]
enum TextState {
    Normal,
    Credential,
    AuthHeader { quote: Option<char> },
    Pending(PendingFlag),
    QuotedTail { quote: char, keep_closing: bool },
}

fn normalize_key(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '-' | '.' => '_',
            _ => c.to_ascii_uppercase(),
        })
        .collect()
}

fn suffix_pattern(pat: &str) -> Option<&str> {
    pat.strip_prefix('*')
        .filter(|s| s.bytes().any(|b| b.is_ascii_alphanumeric()))
}

fn pattern_matches_segment(norm: &str, pat: &str) -> bool {
    if let Some(suffix) = suffix_pattern(pat) {
        norm.len() > suffix.len() && norm.ends_with(suffix)
    } else if COMPOUND_PATTERNS.contains(&pat) {
        norm.contains(pat)
    } else {
        matches_at_boundaries(norm, pat)
    }
}

fn auth_header_prefix(s: &str) -> Option<&str> {
    const HEADERS: &[&str] = &["authorization:", "proxy-authorization:"];
    HEADERS.iter().find_map(|h| {
        s.get(..h.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(h))
    })
}

fn scrub_auth_header_arg(arg: &str) -> Option<String> {
    let header = auth_header_prefix(arg)?;
    let rest = &arg[header.len()..];
    let ws_len = rest.len() - rest.trim_start().len();
    let val = &rest[ws_len..];
    if val.is_empty() {
        return None;
    }
    let prefix = &arg[..header.len() + ws_len];
    if let Some(sp) = val.find(char::is_whitespace) {
        let first = &val[..sp];
        let after_first = &val[sp..];
        let gap = after_first.len() - after_first.trim_start().len();
        if AUTH_SCHEMES.iter().any(|s| first.eq_ignore_ascii_case(s)) {
            if after_first[gap..].is_empty() {
                return None;
            }
            return Some(format!("{prefix}{first}{}{REDACTED}", &after_first[..gap]));
        }
        return Some(format!("{prefix}{REDACTED}"));
    }
    // Leave bare scheme tokens (e.g. `Authorization:Bearer`) so `scrub_text`
    // can transition into `TextState::Credential` for the following token.
    if AUTH_SCHEMES.iter().any(|s| val.eq_ignore_ascii_case(s)) {
        return None;
    }
    Some(format!("{prefix}{REDACTED}"))
}

fn is_flag_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn split_flag<'a>(arg: &'a str, prefixes: &[&'static str]) -> Option<(&'static str, &'a str)> {
    prefixes
        .iter()
        .find_map(|p| arg.strip_prefix(p).map(|rest| (*p, rest)))
}

fn scrub_header_value(val: &str) -> Option<String> {
    let (name, _) = val.split_once('=')?;
    Some(format!("{name}={REDACTED}"))
}

fn scrub_header_flag(arg: &str) -> Option<String> {
    let (flag_prefix, rest) = split_flag(arg, HEADER_FLAG_PREFIXES)?;
    scrub_header_value(rest).map(|v| format!("{flag_prefix}{v}"))
}

fn matches_at_boundaries(norm: &str, pat: &str) -> bool {
    let bytes = norm.as_bytes();
    let mut offset = 0;
    while let Some(rel) = norm[offset..].find(pat) {
        let start = offset + rel;
        let end = start + pat.len();
        let start_ok = start == 0 || bytes[start - 1] == b'_';
        let end_ok = end == bytes.len() || bytes[end] == b'_';
        if start_ok && end_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

/// Advance shell quote state across `s`; unquoted and double-quoted segments treat `\x` as escaped.
fn scan_quote_state(mut quote: Option<char>, s: &str) -> Option<char> {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match quote {
            None | Some('"') if c == '\\' => {
                chars.next();
            }
            None if c == '\'' || c == '"' => quote = Some(c),
            Some('\'') if c == '\'' => quote = None,
            Some('"') if c == '"' => quote = None,
            _ => {}
        }
    }
    quote
}

fn strip_token_quotes(token: &str) -> (Option<char>, &str, Option<char>) {
    let Some(q) = token.chars().next().filter(|&c| c == '\'' || c == '"') else {
        return (None, token, None);
    };
    let rest = &token[1..];
    if scan_quote_state(None, token).is_none()
        && let Some(inner) = rest.strip_suffix(q)
    {
        return (Some(q), inner, Some(q));
    }
    (Some(q), rest, None)
}

fn next_state_after_redaction(
    token: &str,
    inner: &str,
    redacted: &str,
    open_q: Option<char>,
    close_q: Option<char>,
) -> TextState {
    let Some(value) = redacted
        .strip_suffix(REDACTED)
        .and_then(|kept| inner.strip_prefix(kept))
    else {
        return TextState::Normal;
    };
    if let Some(quote) = scan_quote_state(None, token) {
        let emitted_quote = scan_quote_state(open_q, redacted);
        return TextState::QuotedTail {
            quote,
            keep_closing: emitted_quote == Some(quote),
        };
    }
    if open_q.is_none()
        && close_q.is_none()
        && AUTH_SCHEMES.iter().any(|s| value.eq_ignore_ascii_case(s))
    {
        return TextState::Credential;
    }
    TextState::Normal
}

impl Default for Redactor {
    fn default() -> Self {
        Self::default_enabled()
    }
}

/// Drop `user:token@` userinfo and scrub sensitive query-string parameters
/// from every `scheme://` URL in `text`. Only the authority is searched for
/// `@`, so `@` in a path, query, or later word is kept.
pub fn strip_url_credentials(text: &str) -> Cow<'_, str> {
    scrub_url_with(text, |norm| {
        DEFAULT_REDACT_PATTERNS
            .iter()
            .any(|pat| pattern_matches_segment(norm, pat))
    })
}

fn starts_with_url_scheme(s: &str) -> bool {
    let Some(pos) = s.find("://") else {
        return false;
    };
    let mut bytes = s[..pos].bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn find_url_end(s: &str) -> usize {
    for (idx, c) in s.char_indices() {
        if c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | '}' | '>') {
            return idx;
        }
        if c == ',' && starts_with_url_scheme(&s[idx + 1..]) {
            return idx;
        }
    }
    s.len()
}

fn scrub_url_with<'a, F>(text: &'a str, mut key_matches: F) -> Cow<'a, str>
where
    F: FnMut(&str) -> bool,
{
    if !text.contains("://") {
        return Cow::Borrowed(text);
    }
    let mut out = String::new();
    let mut rest = text;
    let mut changed = false;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let authority_end = tail
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(tail.len());
        let after_auth = match tail[..authority_end].rfind('@') {
            Some(at) if at > 0 => {
                changed = true;
                &tail[at + 1..]
            }
            _ => tail,
        };
        let url_end = find_url_end(after_auth);
        let url = &after_auth[..url_end];
        let frag_start = url.find('#').unwrap_or(url.len());
        let before_frag = &url[..frag_start];
        if let Some(q) = before_frag.find('?') {
            out.push_str(&url[..q + 1]);
            let query = &before_frag[q + 1..];
            for (idx, pair) in query.split('&').enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                if let Some((k, _)) = pair.split_once('=')
                    && !k.is_empty()
                    && key_matches(&normalize_key(k))
                {
                    changed = true;
                    out.push_str(k);
                    out.push('=');
                    out.push_str(REDACTED);
                } else {
                    out.push_str(pair);
                }
            }
            out.push_str(&url[frag_start..]);
        } else {
            out.push_str(url);
        }
        rest = &after_auth[url_end..];
    }
    if !changed {
        return Cow::Borrowed(text);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn is_token_boundary(bytes: &[u8], start: usize) -> bool {
    start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
}

fn scan_prefixed_token(
    bytes: &[u8],
    start: usize,
    prefixes: &[&[u8]],
    min_body: usize,
    body_ok: fn(u8) -> bool,
) -> Option<usize> {
    let tail = &bytes[start..];
    let prefix = prefixes.iter().find(|p| tail.starts_with(p))?;
    let body_start = start + prefix.len();
    let mut end = body_start;
    while end < bytes.len() && body_ok(bytes[end]) {
        end += 1;
    }
    (end - body_start >= min_body).then_some(end)
}

fn scan_aws_key_id(bytes: &[u8], start: usize) -> Option<usize> {
    const PREFIXES: &[&[u8]] = &[b"AKIA", b"ASIA"];
    let tail = &bytes[start..];
    if !PREFIXES.iter().any(|p| tail.starts_with(p)) || tail.len() < 20 {
        return None;
    }
    if !tail[4..20]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    let end = start + 20;
    if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        return None;
    }
    Some(end)
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_jwt(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start..].starts_with(b"eyJ") {
        return None;
    }
    let mut pos = start;
    for seg_idx in 0..3 {
        if seg_idx == 1 && !bytes[pos..].starts_with(b"eyJ") {
            return None;
        }
        let seg_start = pos;
        while pos < bytes.len() && is_jwt_char(bytes[pos]) {
            pos += 1;
        }
        if pos - seg_start < 8 {
            return None;
        }
        if seg_idx < 2 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    if bytes.get(pos).is_some_and(|&b| is_jwt_char(b) || b == b'.') {
        return None;
    }
    Some(pos)
}

fn match_token_prefix(bytes: &[u8], start: usize) -> Option<usize> {
    const GITHUB: &[&[u8]] = &[b"github_pat_", b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"];
    const GITLAB: &[&[u8]] = &[b"glpat-", b"glrt-", b"gldt-"];
    const SLACK: &[&[u8]] = &[b"xoxb-", b"xoxp-", b"xoxa-", b"xoxr-", b"xoxs-", b"xapp-"];
    match bytes[start] {
        b'g' => scan_prefixed_token(bytes, start, GITHUB, 6, |b| {
            b.is_ascii_alphanumeric() || b == b'_'
        })
        .or_else(|| {
            scan_prefixed_token(bytes, start, GITLAB, 6, |b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
            })
        }),
        b'x' => scan_prefixed_token(bytes, start, SLACK, 6, |b| {
            b.is_ascii_alphanumeric() || b == b'-'
        }),
        b'A' => scan_aws_key_id(bytes, start),
        b'e' => scan_jwt(bytes, start),
        _ => None,
    }
}

fn scrub_token_prefixes(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0;
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'g' | b'x' | b'A' | b'e')
            && is_token_boundary(bytes, i)
            && let Some(end) = match_token_prefix(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last..i]);
            buf.push_str(REDACTED);
            last = end;
            i = end;
            continue;
        }
        i += 1;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&text[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_client_env_token() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--client_env=GITLAB_TOKEN=glpat-secret");
        assert_eq!(out, "--client_env=GITLAB_TOKEN=***");
    }

    #[test]
    fn redacts_action_env_password_case_insensitive() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--action_env=db_password=hunter2");
        assert_eq!(out, "--action_env=db_password=***");
    }

    #[test]
    fn leaves_non_sensitive_env_alone() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--client_env=PATH=/usr/bin");
        assert_eq!(out, "--client_env=PATH=/usr/bin");
    }

    #[test]
    fn leaves_passthrough_form_untouched() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--client_env=GITLAB_TOKEN");
        assert_eq!(out, "--client_env=GITLAB_TOKEN");
    }

    #[test]
    fn leaves_unrelated_flags_untouched() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--define=FOO=bar");
        assert_eq!(out, "--define=FOO=bar");
        let out = r.scrub_arg("//pkg:target");
        assert_eq!(out, "//pkg:target");
    }

    #[test]
    fn redacts_sensitive_define_value() {
        let r = Redactor::default_enabled();
        assert_eq!(
            r.scrub_arg("--define=db_password=hunter2"),
            "--define=db_password=***"
        );
        assert_eq!(
            r.scrub_arg("--define=GIT_TOKEN=glpat-abc"),
            "--define=GIT_TOKEN=***"
        );
    }

    #[test]
    fn scrub_value_by_name_redacts_sensitive_key() {
        let r = Redactor::default_enabled();
        assert_eq!(
            r.scrub_value_by_name("STABLE_CI_JOB_TOKEN", "abc123"),
            "***"
        );
        assert_eq!(r.scrub_value_by_name("BUILD_USER", "alice"), "alice");
    }

    #[test]
    fn scrub_value_by_name_disabled_is_passthrough() {
        let r = Redactor::disabled();
        assert_eq!(
            r.scrub_value_by_name("STABLE_CI_JOB_TOKEN", "abc123"),
            "abc123"
        );
    }

    #[test]
    fn scrub_text_rewrites_embedded_env_flag() {
        let r = Redactor::default_enabled();
        let input = "ERROR: build failed\n  while calling --client_env=GITLAB_TOKEN=glpat-secret somewhere\n";
        let expected =
            "ERROR: build failed\n  while calling --client_env=GITLAB_TOKEN=*** somewhere\n";
        assert_eq!(r.scrub_text(input), expected);
    }

    #[test]
    fn scrub_text_preserves_whitespace_and_returns_borrow_on_no_change() {
        let r = Redactor::default_enabled();
        let input = "INFO: starting build\n\n  ok\n";
        match r.scrub_text(input) {
            Cow::Borrowed(s) => assert_eq!(s, input),
            Cow::Owned(_) => panic!("expected borrowed return when no changes"),
        }
    }

    #[test]
    fn scrub_text_handles_multiple_hits() {
        let r = Redactor::default_enabled();
        let input =
            "--client_env=TOKEN=a --action_env=PASSWORD=b --define=OTHER=c --client_env=PATH=/bin";
        let expected = "--client_env=TOKEN=*** --action_env=PASSWORD=*** --define=OTHER=c --client_env=PATH=/bin";
        assert_eq!(r.scrub_text(input), expected);
    }

    #[test]
    fn keeps_value_when_name_only_partially_matches_unrelated_word() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--client_env=MONKEY_BUSINESS=banana");
        assert_eq!(out, "--client_env=MONKEY_BUSINESS=banana");
    }

    #[test]
    fn handles_value_containing_equals() {
        let r = Redactor::default_enabled();
        let out = r.scrub_arg("--client_env=API_TOKEN=foo=bar=baz");
        assert_eq!(out, "--client_env=API_TOKEN=***");
    }

    #[test]
    fn covers_all_env_flag_variants() {
        let r = Redactor::default_enabled();
        for flag in ["--test_env", "--repo_env", "--host_action_env"] {
            let arg = format!("{flag}=MY_SECRET=abc");
            assert_eq!(r.scrub_arg(&arg), format!("{flag}=MY_SECRET=***"));
        }
    }

    #[test]
    fn disabled_redactor_is_passthrough() {
        let r = Redactor::disabled();
        let out = r.scrub_arg("--client_env=GITLAB_TOKEN=glpat-secret");
        assert_eq!(out, "--client_env=GITLAB_TOKEN=glpat-secret");
    }

    #[test]
    fn empty_patterns_acts_disabled() {
        let r = Redactor::new(true, Vec::<String>::new());
        assert!(!r.is_enabled());
        assert_eq!(
            r.scrub_arg("--client_env=GITLAB_TOKEN=secret"),
            "--client_env=GITLAB_TOKEN=secret"
        );
    }

    #[test]
    fn custom_patterns_override_default() {
        let r = Redactor::new(true, ["JIRA"]);
        assert_eq!(
            r.scrub_arg("--client_env=JIRA_USER=alice"),
            "--client_env=JIRA_USER=***"
        );
        assert_eq!(
            r.scrub_arg("--client_env=GITLAB_TOKEN=secret"),
            "--client_env=GITLAB_TOKEN=secret"
        );
    }

    #[test]
    fn scrub_args_returns_owned_vec_unchanged_when_nothing_to_redact() {
        let r = Redactor::default_enabled();
        let input = vec![
            "bazel".to_string(),
            "build".to_string(),
            "//x:y".to_string(),
        ];
        assert_eq!(r.scrub_args(&input), input);
    }

    #[test]
    fn strips_url_credentials_from_args() {
        let r = Redactor::default_enabled();
        for (arg, expected) in [
            (
                "--build_metadata=REPO_URL=https://gitlab-ci-token:s3cr3t@gitlab.example.com/g/p.git",
                "--build_metadata=REPO_URL=https://gitlab.example.com/g/p.git",
            ),
            (
                "--remote_cache=grpcs://user:pw@cache.example.com:443",
                "--remote_cache=grpcs://cache.example.com:443",
            ),
            (
                "--bes_backend=grpc://tok@a?b=c@d",
                "--bes_backend=grpc://a?b=c@d",
            ),
            (
                "--client_env=REPO=https://u:p@h/r",
                "--client_env=REPO=https://h/r",
            ),
            (
                "https://a:b@one/x,https://c:d@two/y",
                "https://one/x,https://two/y",
            ),
            (
                "https://u:p@one,https://c:d@two/y",
                "https://one,https://two/y",
            ),
        ] {
            assert_eq!(r.scrub_arg(arg), expected);
        }
        for arg in [
            "--build_metadata=REPO_URL=git@github.com:o/r.git",
            "--override_repository=r=https://github.com/o/r@v1",
            "://@",
            "curl https://host && echo dev@example.com",
            "fetch https://host\tdev@example.com",
        ] {
            assert!(matches!(r.scrub_arg(arg), Cow::Borrowed(_)), "{arg}");
        }
        assert_eq!(
            Redactor::disabled().scrub_arg("--remote_cache=https://u:p@h"),
            "--remote_cache=https://u:p@h"
        );
    }

    #[test]
    fn scrub_text_strips_url_credentials() {
        let r = Redactor::default_enabled();
        assert_eq!(
            r.scrub_text("ERROR: fetch https://u:t0ken@host/r.git failed\n"),
            "ERROR: fetch https://host/r.git failed\n"
        );
    }

    #[test]
    fn redacts_header_values_but_keeps_names() {
        let r = Redactor::default_enabled();
        for flag in [
            "--remote_header",
            "--remote_cache_header",
            "--remote_exec_header",
            "--remote_downloader_header",
            "--bes_header",
        ] {
            assert_eq!(
                r.scrub_arg(&format!("{flag}=Authorization=Bearer s3cr3t")),
                format!("{flag}=Authorization=***")
            );
            assert_eq!(
                r.scrub_arg(&format!("{flag}=x-buildbuddy-api-key=abc")),
                format!("{flag}=x-buildbuddy-api-key=***")
            );
        }
        assert_eq!(r.scrub_arg("--remote_header"), "--remote_header");
        assert_eq!(
            Redactor::disabled().scrub_arg("--bes_header=Authorization=Bearer s3cr3t"),
            "--bes_header=Authorization=Bearer s3cr3t"
        );
    }

    #[test]
    fn scrub_text_redacts_credential_after_auth_scheme() {
        let r = Redactor::default_enabled();
        assert_eq!(
            r.scrub_text("options: --remote_header=Authorization=Bearer s3cr3t --keep_going\n"),
            "options: --remote_header=Authorization=*** *** --keep_going\n"
        );
        assert_eq!(
            r.scrub_text("--bes_header=Authorization=basic\nINFO: next line"),
            "--bes_header=Authorization=***\nINFO: next line"
        );
        assert_eq!(
            r.scrub_text("AUTHORIZATION=Bearer s3cr3t --client_env=AUTH_HEADER=Token t0k3n done"),
            "AUTHORIZATION=*** *** --client_env=AUTH_HEADER=*** *** done"
        );
        assert_eq!(
            r.scrub_text("--client_env=PATH=bearer next"),
            "--client_env=PATH=bearer next"
        );
        assert_eq!(
            r.scrub_text("--client_env=MY_TOKEN=abc=Bearer next"),
            "--client_env=MY_TOKEN=*** next"
        );
    }

    #[test]
    fn redacts_bare_env_assignments() {
        let r = Redactor::default_enabled();
        assert_eq!(r.scrub_arg("API_TOKEN=s3cr3t"), "API_TOKEN=***");
        assert_eq!(r.scrub_arg("_db_password=x=y"), "_db_password=***");
        assert_eq!(r.scrub_arg("PATH=/usr/bin"), "PATH=/usr/bin");
        assert_eq!(
            r.scrub_text("  exec env - \\\n    API_TOKEN=s3cr3t \\\n    PATH=/bin \\\n"),
            "  exec env - \\\n    API_TOKEN=*** \\\n    PATH=/bin \\\n"
        );
    }

    #[test]
    fn bare_assignment_ignores_flags_and_non_identifiers() {
        let r = Redactor::default_enabled();
        for arg in [
            "--author=y",
            "-Djava.version=21",
            "1TOKEN=x",
            "MY-TOKEN=x",
            "=TOKEN",
        ] {
            assert_eq!(r.scrub_arg(arg), arg);
        }
    }

    #[test]
    fn scrub_args_redacts_mixed_input() {
        let r = Redactor::default_enabled();
        let input = vec![
            "build".to_string(),
            "--client_env=GITLAB_TOKEN=glpat".to_string(),
            "--client_env=PATH=/bin".to_string(),
            "--action_env=DD_API_KEY=abc".to_string(),
            "//x:y".to_string(),
        ];
        let expected = vec![
            "build".to_string(),
            "--client_env=GITLAB_TOKEN=***".to_string(),
            "--client_env=PATH=/bin".to_string(),
            "--action_env=DD_API_KEY=***".to_string(),
            "//x:y".to_string(),
        ];
        assert_eq!(r.scrub_args(&input), expected);
    }

    #[test]
    fn redacts_flag_forms_two_token_quoted_passthrough_and_trailing() {
        let r = Redactor::default_enabled();

        let argv_cases: &[(&[&str], &[&str])] = &[
            // '=' form: --build_metadata= and segment-boundary --<name>=<value>
            (
                &[
                    "--build_metadata=API_TOKEN=s3cr3t",
                    "--build_metadata=REPO_URL=https://u:p@host/r.git",
                    "--password=s3cr3t",
                    "--db-password=hunter2",
                    "--api-key=k123",
                    "--token=x",
                    "--author=y",
                ],
                &[
                    "--build_metadata=API_TOKEN=***",
                    "--build_metadata=REPO_URL=https://host/r.git",
                    "--password=***",
                    "--db-password=***",
                    "--api-key=***",
                    "--token=***",
                    "--author=y",
                ],
            ),
            // Two-token header flags
            (
                &[
                    "--remote_header",
                    "X-Api-Key=s3cr3t",
                    "--remote_cache_header",
                    "Authorization=Bearer tok",
                    "--remote_exec_header",
                    "x-auth=v1",
                    "--remote_downloader_header",
                    "Cookie=sid=1",
                    "--bes_header",
                    "Authorization=Bearer bes",
                ],
                &[
                    "--remote_header",
                    "X-Api-Key=***",
                    "--remote_cache_header",
                    "Authorization=***",
                    "--remote_exec_header",
                    "x-auth=***",
                    "--remote_downloader_header",
                    "Cookie=***",
                    "--bes_header",
                    "Authorization=***",
                ],
            ),
            // Two-token env / define / metadata flags, plus pass-through and URL value
            (
                &[
                    "--client_env",
                    "GITLAB_TOKEN=glpat",
                    "--action_env",
                    "API_KEY=k1",
                    "--test_env",
                    "DB_PASSWORD=pw",
                    "--repo_env",
                    "MY_SECRET=s1",
                    "--host_action_env",
                    "AUTH_TOKEN=t1",
                    "--define",
                    "db_password=pw2",
                    "--build_metadata",
                    "CI_TOKEN=tok",
                    "--action_env",
                    "REPO_URL=https://u:p@host/r",
                    "--action_env",
                    "PATH=/usr/bin",
                ],
                &[
                    "--client_env",
                    "GITLAB_TOKEN=***",
                    "--action_env",
                    "API_KEY=***",
                    "--test_env",
                    "DB_PASSWORD=***",
                    "--repo_env",
                    "MY_SECRET=***",
                    "--host_action_env",
                    "AUTH_TOKEN=***",
                    "--define",
                    "db_password=***",
                    "--build_metadata",
                    "CI_TOKEN=***",
                    "--action_env",
                    "REPO_URL=https://host/r",
                    "--action_env",
                    "PATH=/usr/bin",
                ],
            ),
            // Pass-through flag with no value followed by another sensitive flag
            (
                &[
                    "--action_env",
                    "GITLAB_TOKEN",
                    "--client_env=API_TOKEN",
                    "--remote_header",
                    "X-Api-Key=s3cr3t",
                ],
                &[
                    "--action_env",
                    "GITLAB_TOKEN",
                    "--client_env=API_TOKEN",
                    "--remote_header",
                    "X-Api-Key=***",
                ],
            ),
            // Pending flag preserves '--' long options while still redacting '-'-prefixed header names
            (
                &[
                    "--remote_header",
                    "--author=y",
                    "--remote_header",
                    "--password=s3cr3t",
                    "--remote_header",
                    "-X-Api-Key=s3cr3t",
                ],
                &[
                    "--remote_header",
                    "--author=y",
                    "--remote_header",
                    "--password=***",
                    "--remote_header",
                    "-X-Api-Key=***",
                ],
            ),
            // Sensitive flag as the last argv element
            (&["build", "--remote_header"], &["build", "--remote_header"]),
            (&["build", "--action_env"], &["build", "--action_env"]),
        ];

        for (input, expected) in argv_cases {
            let args: Vec<String> = input.iter().map(|s| (*s).to_string()).collect();
            let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.scrub_args(&args), want, "argv: {input:?}");
        }

        let text_cases: &[(&str, &str)] = &[
            (
                "'--client_env=TOKEN=x' \"--password=s3cr3t\" --author=y",
                "'--client_env=TOKEN=***' \"--password=***\" --author=y",
            ),
            ("API_TOKEN='a b' next", "API_TOKEN=*** *** next"),
            (
                "'--client_env=TOKEN=a b' next",
                "'--client_env=TOKEN=*** ***' next",
            ),
            (
                "--remote_header Authorization=Bearer s3cr3t --keep_going",
                "--remote_header Authorization=*** *** --keep_going",
            ),
            (
                "--bes_header \"Authorization=Bearer s3cr3t\" --keep_going",
                "--bes_header \"Authorization=*** ***\" --keep_going",
            ),
            (
                "'--remote_header' 'X-Api-Key=s3cr3t' --action_env GITLAB_TOKEN --build_metadata CI_SECRET=v1",
                "'--remote_header' 'X-Api-Key=***' --action_env GITLAB_TOKEN --build_metadata CI_SECRET=***",
            ),
            (
                "--remote_header='X-Api-Key=first CANARY' --client_env='TOKEN=first CANARY' next",
                "--remote_header='X-Api-Key=*** ***' --client_env='TOKEN=*** ***' next",
            ),
            (
                "API_TOKEN=\"first second\\\" CANARY\" next",
                "API_TOKEN=*** *** *** next",
            ),
            ("API_TOKEN='a b'CANARY next", "API_TOKEN=*** *** next"),
            (
                "API_TOKEN='a b'\"c CANARY\" next",
                "API_TOKEN=*** *** *** next",
            ),
            (
                "'API_TOKEN=first'\\'' CANARY' next",
                "'API_TOKEN=*** ***' next",
            ),
            (
                "--remote_header --author=y --remote_header --password=s3cr3t --remote_header -X-Api-Key=s3cr3t",
                "--remote_header --author=y --remote_header --password=*** --remote_header -X-Api-Key=***",
            ),
            ("echo 'https://u:p@host/r' ok", "echo 'https://host/r' ok"),
        ];

        for (input, expected) in text_cases {
            assert_eq!(r.scrub_text(input), *expected, "text: {input}");
        }

        assert!(matches!(
            r.scrub_text("'--client_env=PATH=/bin' --author=y"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn expanded_key_patterns_and_suffix_matching() {
        let r = Redactor::default_enabled();
        for (arg, expected) in [
            (
                "--client_env=SSH_PASSPHRASE=s3cr3t",
                "--client_env=SSH_PASSPHRASE=***",
            ),
            (
                "--client_env=SENTRY_DSN=https://host/1",
                "--client_env=SENTRY_DSN=***",
            ),
            ("--client_env=AUTH_JWT=tok123", "--client_env=AUTH_JWT=***"),
            (
                "--client_env=USER_SESSION=sid1",
                "--client_env=USER_SESSION=***",
            ),
            (
                "--client_env=SIGNING_KEY=k1",
                "--client_env=SIGNING_KEY=***",
            ),
            ("--client_env=SSH_KEY=k2", "--client_env=SSH_KEY=***"),
            ("--client_env=GITHUB_PAT=p1", "--client_env=GITHUB_PAT=***"),
            ("--define=signing-key=k3", "--define=signing-key=***"),
            (
                "--build_metadata=git.pat=p2",
                "--build_metadata=git.pat=***",
            ),
            ("--signing-key=k4", "--signing-key=***"),
            ("--github-pat=p3", "--github-pat=***"),
            ("--database-dsn=pg://host/db", "--database-dsn=***"),
            ("--jwt=j1", "--jwt=***"),
            ("--session-id=s1", "--session-id=***"),
            ("--passphrase=p4", "--passphrase=***"),
        ] {
            assert_eq!(r.scrub_arg(arg), expected, "arg: {arg}");
        }
        assert_eq!(r.scrub_value_by_name("SIGNING_KEY", "abc"), "***");
        assert_eq!(r.scrub_value_by_name("GITHUB_PAT", "abc"), "***");
        assert_eq!(r.scrub_value_by_name("KEY_FORMAT", "pem"), "pem");
        assert_eq!(r.scrub_value_by_name("MY_PATH", "/bin"), "/bin");

        // Benign keys and target labels must not be over-redacted.
        for benign in [
            "--define=key_format=pem",
            "--client_env=MONKEY_BUSINESS=banana",
            "--client_env=MY_PATH=/usr/bin",
            "--client_env=FILE_PATTERN=*.rs",
            "--key-format=pem",
            "--search-pattern=foo",
            "--author=alice",
            "//pkg:token_parser",
            "//pkg/secret:target",
            "--target=//pkg:token_parser",
        ] {
            assert_eq!(r.scrub_arg(benign), benign, "benign: {benign}");
        }
    }

    #[test]
    fn compound_identifier_flag_and_jvm_matching() {
        let r = Redactor::default_enabled();
        for (arg, expected) in [
            ("--dbpassword=hunter2", "--dbpassword=***"),
            ("--mysecret=s3cr3t", "--mysecret=***"),
            ("--authtoken=t0k", "--authtoken=***"),
            ("--keypassphrase=pp", "--keypassphrase=***"),
            ("--rootpasswd=pw", "--rootpasswd=***"),
        ] {
            assert_eq!(r.scrub_arg(arg), expected, "arg: {arg}");
        }
        // AUTH stays boundary-matched so --author is unaffected.
        assert_eq!(r.scrub_arg("--author=alice"), "--author=alice");

        // Custom patterns without PASSWORD do not match compound password flags.
        let custom = Redactor::new(true, ["JIRA"]);
        assert_eq!(
            custom.scrub_arg("--dbpassword=hunter2"),
            "--dbpassword=hunter2"
        );
        assert_eq!(custom.scrub_arg("--jira=abc"), "--jira=***");
    }

    #[test]
    fn redacts_two_token_sensitive_flags() {
        let r = Redactor::default_enabled();
        let argv_cases: &[(&[&str], &[&str])] = &[
            (
                &["--password", "s3cr3t", "--keep_going"],
                &["--password", "***", "--keep_going"],
            ),
            (
                &["--dbpassword", "hunter2", "--signing-key", "k1"],
                &["--dbpassword", "***", "--signing-key", "***"],
            ),
            (
                &["--password", "--author=alice", "--token", "t1"],
                &["--password", "--author=alice", "--token", "***"],
            ),
            (
                &["--token", "//pkg:token_parser"],
                &["--token", "//pkg:token_parser"],
            ),
            (&["build", "--password"], &["build", "--password"]),
            (
                &["--author", "alice", "--key-format", "pem"],
                &["--author", "alice", "--key-format", "pem"],
            ),
        ];
        for (input, expected) in argv_cases {
            let args: Vec<String> = input.iter().map(|s| (*s).to_string()).collect();
            let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.scrub_args(&args), want, "argv: {input:?}");
        }

        let text_cases: &[(&str, &str)] = &[
            (
                "--password s3cr3t --keep_going",
                "--password *** --keep_going",
            ),
            ("--password 'a b' next", "--password '*** ***' next"),
            ("--token Bearer s3cr3t next", "--token *** *** next"),
            (
                "--db-password \"my secret\" ok",
                "--db-password \"*** ***\" ok",
            ),
            (
                "--password //pkg:token_parser",
                "--password //pkg:token_parser",
            ),
            ("--password\nINFO: next line", "--password\nINFO: next line"),
            (
                "--author alice --key-format pem",
                "--author alice --key-format pem",
            ),
        ];
        for (input, expected) in text_cases {
            assert_eq!(r.scrub_text(input), *expected, "text: {input}");
        }
    }

    #[test]
    fn redacts_jvm_system_properties() {
        let r = Redactor::default_enabled();
        for (arg, expected) in [
            ("-Dpassword=z", "-Dpassword=***"),
            ("-Dfoo.password=hunter2", "-Dfoo.password=***"),
            (
                "-Djavax.net.ssl.keyStorePassword=changeit",
                "-Djavax.net.ssl.keyStorePassword=***",
            ),
            ("-Dgit.pat=p1", "-Dgit.pat=***"),
            ("-Dsigning.key=k1", "-Dsigning.key=***"),
            ("-Dapp.session=s1", "-Dapp.session=***"),
            (
                "--jvmopt=-Ddb.password=hunter2",
                "--jvmopt=-Ddb.password=***",
            ),
            (
                "--host_jvmopt=-Dapi.token=xyz",
                "--host_jvmopt=-Dapi.token=***",
            ),
            (
                "--host_jvm_args=-Dsentry.dsn=https://h/1",
                "--host_jvm_args=-Dsentry.dsn=***",
            ),
        ] {
            assert_eq!(r.scrub_arg(arg), expected, "arg: {arg}");
        }

        for benign in [
            "-Djava.version=21",
            "-Dauthor=alice",
            "-Dkey.format=pem",
            "-DPASSWORD",
            "-D=foo",
            "--jvmopt=-Xmx4g",
            "--host_jvmopt=-Djava.awt.headless=true",
        ] {
            assert_eq!(r.scrub_arg(benign), benign, "benign: {benign}");
        }

        // Two-token --jvmopt followed by -D property.
        let args: Vec<String> = ["--jvmopt", "-Ddb.password=hunter2", "//pkg:token_parser"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            r.scrub_args(&args),
            vec!["--jvmopt", "-Ddb.password=***", "//pkg:token_parser"]
        );
    }

    #[test]
    fn scrubs_url_query_parameters_alongside_userinfo() {
        let r = Redactor::default_enabled();
        for (input, expected) in [
            (
                "https://api.example.com/v1/items?page=2&access_token=s3cr3t&limit=10",
                "https://api.example.com/v1/items?page=2&access_token=***&limit=10",
            ),
            (
                "https://u:p@api.example.com/v1?api_key=k1&dbpassword=pw&author=alice#frag",
                "https://api.example.com/v1?api_key=***&dbpassword=***&author=alice#frag",
            ),
            (
                "https://one/a?signing_key=k1&debug,https://u:p@two/b?github_pat=p1&key_format=pem",
                "https://one/a?signing_key=***&debug,https://two/b?github_pat=***&key_format=pem",
            ),
            (
                "https://s3.amazonaws.com/bucket/obj?X-Amz-Credential=cred&X-Amz-Security-Token=tok&X-Amz-Expires=60",
                "https://s3.amazonaws.com/bucket/obj?X-Amz-Credential=***&X-Amz-Security-Token=***&X-Amz-Expires=60",
            ),
            (
                "--build_metadata=REPO_URL=https://u:p@gitlab.example.com/r.git?private_token=abc&ref=main",
                "--build_metadata=REPO_URL=https://gitlab.example.com/r.git?private_token=***&ref=main",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(strip_url_credentials(input), expected, "strip: {input}");
        }

        // Fragments, benign params, and valueless flags stay untouched.
        for benign in [
            "https://example.com/p?page=1&author=alice&key_format=pem",
            "https://example.com/p?token&debug",
            "https://example.com/p#section?token=not-a-query",
        ] {
            assert!(matches!(r.scrub_arg(benign), Cow::Borrowed(_)), "{benign}");
            assert!(
                matches!(strip_url_credentials(benign), Cow::Borrowed(_)),
                "{benign}"
            );
        }

        // Custom patterns govern Redactor::scrub_arg URL query matching.
        let custom = Redactor::new(true, ["JIRA"]);
        assert_eq!(
            custom.scrub_arg("https://example.com/p?jira=abc&token=keep"),
            "https://example.com/p?jira=***&token=keep"
        );

        // Quoted URL in free text preserves closing quote and does not eat later words.
        assert_eq!(
            r.scrub_text("ERROR: \"https://host/api?token=s3cr3t failed\" ok"),
            "ERROR: \"https://host/api?token=*** failed\" ok"
        );
    }

    #[test]
    fn scrubs_authorization_headers_in_text_and_args() {
        let r = Redactor::default_enabled();
        let text_cases: &[(&str, &str)] = &[
            (
                "Authorization: Bearer s3cr3t\nHost: example.com",
                "Authorization: Bearer ***\nHost: example.com",
            ),
            (
                "proxy-authorization: Basic dXNlcjpwYXNz ok",
                "proxy-authorization: Basic *** ok",
            ),
            (
                "curl -H \"Authorization: Bearer s3cr3t\" https://api.example.com",
                "curl -H \"Authorization: Bearer ***\" https://api.example.com",
            ),
            (
                "curl -H 'Authorization: Bearer tok1 tok2' next",
                "curl -H 'Authorization: Bearer *** ***' next",
            ),
            ("Authorization: rawtoken next", "Authorization: *** next"),
            (
                "curl -H \"Authorization: rawtoken\" next",
                "curl -H \"Authorization: ***\" next",
            ),
            (
                "Authorization:Bearer s3cr3t next",
                "Authorization:Bearer *** next",
            ),
            ("Authorization:rawtoken next", "Authorization:*** next"),
            (
                "Authorization: Bearer \"s3cr3t\" next",
                "Authorization: Bearer \"***\" next",
            ),
            (
                "curl -H \"Authorization: Bearer\" next",
                "curl -H \"Authorization: Bearer\" next",
            ),
            (
                "Authorization: Bearer\nINFO: next line",
                "Authorization: Bearer\nINFO: next line",
            ),
            (
                "Authorization:\nINFO: next line",
                "Authorization:\nINFO: next line",
            ),
        ];
        for (input, expected) in text_cases {
            assert_eq!(r.scrub_text(input), *expected, "text: {input}");
        }

        // Single-arg forms (e.g. curl -H "Authorization: Bearer s3cr3t" in argv).
        assert_eq!(
            r.scrub_arg("Authorization: Bearer s3cr3t"),
            "Authorization: Bearer ***"
        );
        assert_eq!(
            r.scrub_arg("Proxy-Authorization: Basic dXNlcjpwYXNz"),
            "Proxy-Authorization: Basic ***"
        );
        assert_eq!(r.scrub_arg("Authorization: rawtoken"), "Authorization: ***");
        assert_eq!(
            Redactor::disabled().scrub_text("Authorization: Bearer s3cr3t"),
            "Authorization: Bearer s3cr3t"
        );
    }

    #[test]
    fn scrubs_standard_token_prefixes_and_avoids_false_positives() {
        let r = Redactor::default_enabled();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        for (input, expected) in [
            ("ghp_1234567890abcdef", "***"),
            ("gho_abcdef123456", "***"),
            ("ghu_abcdef123456", "***"),
            ("ghs_abcdef123456", "***"),
            ("ghr_abcdef123456", "***"),
            ("github_pat_11ABCDEF_0123456789", "***"),
            ("glpat-abcdef123456", "***"),
            ("glrt-abcdef_123456", "***"),
            ("gldt-abcdef-123456", "***"),
            ("xoxb-1234567890-abcdef", "***"),
            ("xoxp-1234567890-abcdef", "***"),
            ("xapp-1-A0123456789", "***"),
            ("AKIAIOSFODNN7EXAMPLE", "***"),
            ("ASIAIOSFODNN7EXAMPLE", "***"),
            (jwt, "***"),
            ("--define=FOO=ghp_1234567890", "--define=FOO=***"),
            (
                "https://u:p@host/p?raw=glpat-abcdef123456",
                "https://host/p?raw=***",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
        }

        // Works in scrub_text and scrub_value_by_name without eating quoted prose.
        assert_eq!(
            r.scrub_text(&format!(
                "ERROR: \"ghp_1234567890 failed\" jwt={jwt} aws=AKIAIOSFODNN7EXAMPLE"
            )),
            "ERROR: \"*** failed\" jwt=*** aws=***"
        );
        assert_eq!(
            r.scrub_value_by_name("BUILD_NOTE", "using ghp_1234567890"),
            "using ***"
        );
        assert_eq!(
            Redactor::disabled().scrub_value_by_name("BUILD_NOTE", "ghp_1234567890"),
            "ghp_1234567890"
        );

        // False-positive guards: boundaries, short bodies, invalid AWS/JWT shapes.
        for benign in [
            "my_ghp_1234567890",
            "xghp_1234567890",
            "ghp_short",
            "glpat-12345",
            "xoxb-12345",
            "AKIA12345",
            "AKIAIOSFODNN7EXAMPLE1",
            "AKIAiosfodnn7example",
            "myAKIAIOSFODNN7EXAMPLE",
            "eyJ1234.eyJ1234.1234567",
            "eyJhbGciOi.eyJzdWIiOi",
            "eyJhbGciOi.notjwt12.12345678",
            "eyJhbGciOi.eyJzdWIiOi.12345678.extra",
            "//pkg:token_parser",
            "//npm_pkg:pypi-helper",
        ] {
            assert!(matches!(r.scrub_arg(benign), Cow::Borrowed(_)), "{benign}");
        }
    }
}
