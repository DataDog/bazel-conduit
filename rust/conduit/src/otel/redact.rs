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

/// HTTP client header flags that wrap a `Header-Name: value` string.
const CURL_HEADER_FLAG_PREFIXES: &[&str] = &["--header=", "-H="];

/// Core terms matched across compound identifier boundaries in flag, JVM
/// property, and URL query keys (e.g. `--dbpassword=...`, `keyStorePassword`).
const COMPOUND_PATTERNS: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN"];

/// HTTP auth schemes that precede the credential after a space
/// (`Authorization=Bearer <token>`).
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "negotiate", "oauth", "token"];

/// Well-known sensitive HTTP headers scrubbed even when compact (`Name:val`
/// with no post-colon whitespace) outside an explicit `-H`/`--header` flag.
const WELL_KNOWN_SENSITIVE_HEADERS: &[&str] = &[
    "x-api-key",
    "private-token",
    "x-auth-token",
    "x-gitlab-token",
    "dd-api-key",
    "dd-application-key",
    "cookie",
    "set-cookie",
];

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
        if arg.bytes().any(|b| b.is_ascii_whitespace()) {
            return self.scrub_text(arg);
        }
        self.scrub_inline_arg(arg)
    }

    fn scrub_structured_arg(&self, arg: &str) -> Option<String> {
        scrub_header_flag(arg)
            .or_else(|| self.scrub_header_arg(arg, false))
            .or_else(|| self.scrub_env_flag(arg))
            .or_else(|| self.scrub_jvm_property(arg))
            .or_else(|| self.scrub_sensitive_flag(arg))
            .or_else(|| self.scrub_assignment(arg))
    }

    fn scrub_inline_arg<'a>(&self, arg: &'a str) -> Cow<'a, str> {
        let url_scrubbed = self.scrub_url(arg);
        match scrub_token_prefixes(&url_scrubbed) {
            Cow::Borrowed(_) => url_scrubbed,
            Cow::Owned(s) => Cow::Owned(s),
        }
    }

    fn scrub_url<'a>(&self, text: &'a str) -> Cow<'a, str> {
        scrub_url_with(text, |norm| {
            self.name_matches_segment(norm) || is_url_secret_key(norm)
        })
    }

    fn sensitive_header_prefix<'a>(&self, s: &'a str) -> Option<(&'a str, HeaderKind)> {
        let colon = s.find(':')?;
        if s[colon..].starts_with("://") || s[colon..].starts_with("::") {
            return None;
        }
        let name = &s[..colon];
        if !is_http_header_name(name) {
            return None;
        }
        let prefix = &s[..=colon];
        if name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization")
        {
            return Some((prefix, HeaderKind::Auth));
        }
        // Require Cookie / Set-Cookie or a hyphenated header name so single-word
        // prose labels like `session: started` or `auth: failed` stay intact.
        if (name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie"))
            && self.name_matches_segment(&normalize_key(name))
        {
            return Some((prefix, HeaderKind::Cookie));
        }
        (name.contains('-') && self.name_matches_segment(&normalize_key(name)))
            .then_some((prefix, HeaderKind::Sensitive))
    }

    fn continues_cookie_header(&self, raw: &str) -> bool {
        let (_, _, hdr_inner, hdr_close_q) = strip_curl_header_flag(raw);
        hdr_close_q.is_none()
            && !hdr_inner.bytes().any(|b| b.is_ascii_whitespace())
            && (hdr_inner.ends_with(';') || hdr_inner.ends_with(','))
            && matches!(
                self.sensitive_header_prefix(hdr_inner),
                Some((_, HeaderKind::Cookie))
            )
    }

    fn scrub_header_arg(&self, arg: &str, explicit_header: bool) -> Option<String> {
        let (flag_prefix, open_q, inner, close_q) = strip_curl_header_flag(arg);
        let is_explicit = explicit_header || !flag_prefix.is_empty();
        let (header, kind) = self.sensitive_header_prefix(inner)?;
        let rest = &inner[header.len()..];
        let ws_len = rest.len() - rest.trim_start().len();
        let val = &rest[ws_len..];
        if val.is_empty() {
            return None;
        }
        let prefix = &inner[..header.len() + ws_len];
        let redacted = if kind == HeaderKind::Auth {
            if let Some(sp) = val.find(char::is_whitespace) {
                let first = &val[..sp];
                let after_first = &val[sp..];
                let gap = after_first.len() - after_first.trim_start().len();
                if AUTH_SCHEMES.iter().any(|s| first.eq_ignore_ascii_case(s)) {
                    if after_first[gap..].is_empty() {
                        return None;
                    }
                    format!("{prefix}{first}{}{REDACTED}", &after_first[..gap])
                } else {
                    format!("{prefix}{REDACTED}")
                }
            } else if AUTH_SCHEMES.iter().any(|s| val.eq_ignore_ascii_case(s)) {
                // Leave bare scheme tokens (e.g. `Authorization:Bearer`) so `scrub_text`
                // and `scrub_args` can transition into credential state for the next token.
                return None;
            } else {
                format!("{prefix}{REDACTED}")
            }
        } else {
            let header_name = &header[..header.len() - 1];
            let is_well_known = WELL_KNOWN_SENSITIVE_HEADERS
                .iter()
                .any(|h| header_name.eq_ignore_ascii_case(h));
            // For bare generic hyphenated tokens, require whitespace after `:` and skip
            // numeric values so image tags (`my-token-image:latest`) and `host:port` stay intact.
            if !is_explicit
                && !is_well_known
                && (ws_len == 0 || val.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            format!("{prefix}{REDACTED}")
        };
        if flag_prefix.is_empty() && open_q.is_none() && close_q.is_none() {
            return Some(redacted);
        }
        let mut out = String::with_capacity(arg.len());
        out.push_str(flag_prefix);
        push_quoted(&mut out, open_q, &redacted, close_q);
        Some(out)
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
            PendingFlag::HttpHeader => self.scrub_header_arg(val, true),
            PendingFlag::Env => self.scrub_env_value(val),
            PendingFlag::SensitiveValue => {
                // Avoid eating a flag or Bazel target label after a boolean-shaped flag.
                if is_flag_or_bazel_label(val) {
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
        } else if CURL_HEADER_FLAG_PREFIXES
            .iter()
            .any(|p| p.strip_suffix('=') == Some(arg))
        {
            Some(PendingFlag::HttpHeader)
        } else if SCRUBBED_FLAG_PREFIXES
            .iter()
            .any(|p| p.strip_suffix('=') == Some(arg))
        {
            Some(PendingFlag::Env)
        } else {
            let name = arg.strip_prefix("--")?;
            let key = extract_flag_key(name)?;
            self.name_matches_segment(&normalize_key(key))
                .then_some(PendingFlag::SensitiveValue)
        }
    }

    /// `-D<key>=<value>` JVM system property (standalone or wrapped in
    /// `--jvmopt=` / `--host_jvmopt=` / `--host_jvm_args=`).
    fn scrub_jvm_property(&self, arg: &str) -> Option<String> {
        let (prefix, prop) = split_flag(arg, JVMOPT_FLAG_PREFIXES).unwrap_or(("", arg));
        if !prefix.is_empty() && prop.bytes().any(|b| b.is_ascii_whitespace()) {
            return match self.scrub_text(prop) {
                Cow::Owned(s) => Some(format!("{prefix}{s}")),
                Cow::Borrowed(_) => None,
            };
        }
        let rest = prop.strip_prefix("-D")?;
        let (key, _) = rest.split_once('=')?;
        if !is_param_key(key) {
            return None;
        }
        let norm = normalize_key(key);
        self.name_matches_segment(&norm)
            .then(|| format!("{prefix}-D{key}={REDACTED}"))
    }

    /// `--<name>=<value>` flag (including Starlark build settings like
    /// `--//pkg:db_password=x` and `--@repo//:api_token=x`) whose key matches
    /// a sensitive pattern, avoiding false positives like `--author=y`.
    fn scrub_sensitive_flag(&self, arg: &str) -> Option<String> {
        if split_flag(arg, SCRUBBED_FLAG_PREFIXES).is_some() {
            return None;
        }
        let rest = arg.strip_prefix("--")?;
        let (name, _) = rest.split_once('=')?;
        let key = extract_flag_key(name)?;
        self.name_matches_segment(&normalize_key(key))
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
    /// flags and HTTP headers split across argv tokens.
    pub fn scrub_args(&self, args: &[String]) -> Vec<String> {
        if !self.is_enabled() {
            return args.to_vec();
        }
        let mut state = ArgState::Normal;
        args.iter()
            .map(|a| {
                match state {
                    ArgState::Credential => {
                        if !a.starts_with("--") {
                            state = if a.ends_with(',') || a.ends_with(';') {
                                ArgState::Credential
                            } else {
                                ArgState::Normal
                            };
                            return REDACTED.to_string();
                        }
                        state = ArgState::Normal;
                    }
                    ArgState::AuthHeader => {
                        if !a.starts_with("--") {
                            if AUTH_SCHEMES.iter().any(|s| a.eq_ignore_ascii_case(s)) {
                                state = ArgState::Credential;
                                return a.clone();
                            }
                            state = if a.ends_with(',') || a.ends_with(';') {
                                ArgState::Credential
                            } else {
                                ArgState::Normal
                            };
                            return REDACTED.to_string();
                        }
                        state = ArgState::Normal;
                    }
                    ArgState::Pending(flag) => {
                        state = ArgState::Normal;
                        if let Some(redacted) = self.scrub_flag_value(flag, a) {
                            if self.continues_cookie_header(a) {
                                state = ArgState::Credential;
                            }
                            return redacted;
                        }
                    }
                    ArgState::Normal => {}
                }
                let scrubbed = self.scrub_arg(a);
                if matches!(scrubbed, Cow::Borrowed(_)) {
                    let (_, _, hdr_inner, _) = strip_curl_header_flag(a);
                    state = if let Some((header, kind)) = self.sensitive_header_prefix(hdr_inner) {
                        let rest = hdr_inner[header.len()..].trim();
                        if rest.is_empty() {
                            match kind {
                                HeaderKind::Auth => ArgState::AuthHeader,
                                HeaderKind::Cookie | HeaderKind::Sensitive => ArgState::Credential,
                            }
                        } else if kind == HeaderKind::Auth
                            && AUTH_SCHEMES.iter().any(|s| rest.eq_ignore_ascii_case(s))
                        {
                            ArgState::Credential
                        } else {
                            ArgState::Normal
                        }
                    } else {
                        self.pending_flag(a)
                            .map_or(ArgState::Normal, ArgState::Pending)
                    };
                } else if self.continues_cookie_header(a) {
                    state = ArgState::Credential;
                }
                scrubbed.into_owned()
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
                if (token.starts_with("--")
                    && matches!(
                        state,
                        TextState::Credential
                            | TextState::HeaderValue
                            | TextState::HeaderContinuation
                            | TextState::AuthHeader { quote: None }
                    ))
                    || (matches!(state, TextState::HeaderContinuation)
                        && (!is_header_param(token)
                            || (!(token.ends_with(',') || token.ends_with(';'))
                                && self.scrub_structured_arg(token).is_some())))
                {
                    state = TextState::Normal;
                }
                match state {
                    TextState::Credential => {
                        let (open_q, _, close_q) = strip_token_quotes(token);
                        push_quoted(&mut out, open_q, REDACTED, close_q);
                        any_change = true;
                        state = match scan_quote_state(None, token, true) {
                            Some(q) => TextState::QuotedTail {
                                quote: q,
                                keep_closing: open_q == Some(q),
                            },
                            None => TextState::Normal,
                        };
                    }
                    TextState::HeaderValue | TextState::HeaderContinuation => {
                        let (open_q, _, close_q) = strip_token_quotes(token);
                        push_quoted(&mut out, open_q, REDACTED, close_q);
                        any_change = true;
                        state = next_header_state(token, open_q);
                    }
                    TextState::AuthHeader { quote } => {
                        let next_quote = scan_quote_state(quote, token, quote.is_none());
                        let (open_q, inner, close_q) = match quote {
                            Some(q) => {
                                let closed = next_quote.is_none() && token.ends_with(q);
                                (
                                    None,
                                    token.strip_suffix(q).filter(|_| closed).unwrap_or(token),
                                    closed.then_some(q),
                                )
                            }
                            None => strip_token_quotes(token),
                        };
                        let keep_closing = next_quote.is_some() && quote.or(open_q) == next_quote;
                        if AUTH_SCHEMES.iter().any(|s| inner.eq_ignore_ascii_case(s)) {
                            out.push_str(token);
                            state = match next_quote {
                                Some(nq) => TextState::QuotedTail {
                                    quote: nq,
                                    keep_closing,
                                },
                                None if quote.is_some() => TextState::Normal,
                                None => TextState::HeaderValue,
                            };
                        } else {
                            push_quoted(&mut out, open_q, REDACTED, close_q);
                            any_change = true;
                            state = match next_quote {
                                Some(nq) => TextState::QuotedTail {
                                    quote: nq,
                                    keep_closing,
                                },
                                None if quote.is_some() => TextState::Normal,
                                None if token.ends_with(',') || token.ends_with(';') => {
                                    TextState::HeaderValue
                                }
                                None => TextState::HeaderContinuation,
                            };
                        }
                    }
                    TextState::QuotedTail {
                        quote,
                        keep_closing,
                    } => {
                        any_change = true;
                        out.push_str(REDACTED);
                        match scan_quote_state(Some(quote), token, false) {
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
                            push_quoted(&mut out, open_q, &s, close_q);
                            any_change = true;
                            state = next_state_after_redaction(token, inner, &s, open_q, close_q);
                            if matches!(state, TextState::Normal)
                                && close_q.is_none()
                                && self.continues_cookie_header(inner)
                            {
                                state = TextState::HeaderValue;
                            }
                        } else if let Cow::Owned(s) = self.scrub_inline_arg(inner) {
                            push_quoted(&mut out, open_q, &s, close_q);
                            any_change = true;
                            state = TextState::Normal;
                        } else {
                            out.push_str(token);
                            let (_, hdr_open_q, hdr_inner, hdr_close_q) =
                                strip_curl_header_flag(inner);
                            let eff_open_q = open_q.or(hdr_open_q);
                            let eff_close_q = close_q.or(hdr_close_q);
                            state = if let Some((header, kind)) =
                                self.sensitive_header_prefix(hdr_inner)
                            {
                                let rest = &hdr_inner[header.len()..];
                                let next_quote = scan_quote_state(None, token, false);
                                if rest.is_empty() {
                                    match kind {
                                        HeaderKind::Auth => match next_quote {
                                            Some(q) => TextState::AuthHeader { quote: Some(q) },
                                            None if eff_close_q.is_none() => {
                                                TextState::AuthHeader { quote: None }
                                            }
                                            None => TextState::Normal,
                                        },
                                        HeaderKind::Cookie => match next_quote {
                                            Some(q) => TextState::QuotedTail {
                                                quote: q,
                                                keep_closing: eff_open_q == Some(q),
                                            },
                                            None if eff_close_q.is_none() => TextState::HeaderValue,
                                            None => TextState::Normal,
                                        },
                                        HeaderKind::Sensitive => match next_quote {
                                            Some(q) => TextState::QuotedTail {
                                                quote: q,
                                                keep_closing: eff_open_q == Some(q),
                                            },
                                            None if eff_close_q.is_none() => TextState::Credential,
                                            None => TextState::Normal,
                                        },
                                    }
                                } else if kind == HeaderKind::Auth
                                    && AUTH_SCHEMES.iter().any(|s| rest.eq_ignore_ascii_case(s))
                                {
                                    match next_quote {
                                        Some(q) => TextState::QuotedTail {
                                            quote: q,
                                            keep_closing: eff_open_q == Some(q),
                                        },
                                        None if eff_close_q.is_none() => TextState::HeaderValue,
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
                if ws.contains('\n')
                    && !matches!(
                        state,
                        TextState::QuotedTail { .. } | TextState::AuthHeader { quote: Some(_) }
                    )
                {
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
    HttpHeader,
    Env,
    SensitiveValue,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    Auth,
    Cookie,
    Sensitive,
}

#[derive(Clone, Copy)]
enum ArgState {
    Normal,
    Pending(PendingFlag),
    AuthHeader,
    Credential,
}

#[derive(Clone, Copy)]
enum TextState {
    Normal,
    Credential,
    HeaderValue,
    HeaderContinuation,
    AuthHeader { quote: Option<char> },
    Pending(PendingFlag),
    QuotedTail { quote: char, keep_closing: bool },
}

fn push_quoted(out: &mut String, open_q: Option<char>, s: &str, close_q: Option<char>) {
    if let Some(q) = open_q {
        out.push(q);
    }
    out.push_str(s);
    if let Some(q) = close_q {
        out.push(q);
    }
}

fn normalize_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '-' | '.' => out.push('_'),
            _ if c.is_ascii() => out.push(c.to_ascii_uppercase()),
            _ => {
                for u in c.to_uppercase() {
                    out.push(u);
                }
            }
        }
    }
    out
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

fn is_http_header_name(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn strip_curl_header_flag(arg: &str) -> (&str, Option<char>, &str, Option<char>) {
    let Some((flag_prefix, rest)) = split_flag(arg, CURL_HEADER_FLAG_PREFIXES) else {
        return ("", None, arg, None);
    };
    let (open_q, inner, close_q) = strip_token_quotes(rest);
    (flag_prefix, open_q, inner, close_q)
}

fn is_flag_or_bazel_label(val: &str) -> bool {
    let bytes = val.as_bytes();
    val.starts_with("//")
        || (val.starts_with('@') && val.contains("//"))
        || (bytes.len() == 2 && bytes[0] == b'-' && bytes[1].is_ascii_alphabetic())
}

fn is_param_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_flag_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Extract the sensitive-key portion of a `--<name>` flag: either a standard
/// flag name or the target name after `:` in a Starlark build-setting label
/// (e.g. `//pkg:db_password`, `@repo//:api_token`).
fn extract_flag_key(name: &str) -> Option<&str> {
    if is_flag_name(name) {
        return Some(name);
    }
    let after_slashes = if let Some(rest) = name.strip_prefix("//") {
        rest
    } else if let Some(rest) = name.strip_prefix('@') {
        let (repo, pkg_and_target) = rest.split_once("//")?;
        if !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'_' | b'-' | b'.' | b'+'))
        {
            return None;
        }
        pkg_and_target
    } else {
        return None;
    };
    let (pkg, target) = after_slashes.rsplit_once(':')?;
    if pkg.bytes().any(|b| b.is_ascii_whitespace() || b == b'=') || !is_param_key(target) {
        return None;
    }
    Some(target)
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
    norm.match_indices(pat).any(|(start, _)| {
        let end = start + pat.len();
        (start == 0 || bytes[start - 1] == b'_') && (end == bytes.len() || bytes[end] == b'_')
    })
}

fn is_header_param(token: &str) -> bool {
    !token.starts_with("--") && token.split_once('=').is_some_and(|(k, _)| is_param_key(k))
}

fn next_header_state(token: &str, open_q: Option<char>) -> TextState {
    if let Some(q) = scan_quote_state(None, token, true) {
        TextState::QuotedTail {
            quote: q,
            keep_closing: open_q == Some(q),
        }
    } else if token.ends_with(',') || token.ends_with(';') {
        TextState::HeaderValue
    } else {
        TextState::Normal
    }
}

/// Advance shell quote state across `s`; unquoted and double-quoted segments
/// treat `\x` as escaped. When `ignore_apostrophe` is true, mid-word
/// apostrophes (e.g. `can't` in free-text header prose) do not open a
/// single-quoted shell string.
fn scan_quote_state(mut quote: Option<char>, s: &str, ignore_apostrophe: bool) -> Option<char> {
    let mut prev: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match quote {
            None | Some('"') if c == '\\' => {
                prev = chars.next();
                continue;
            }
            None if c == '"' => quote = Some('"'),
            None if c == '\''
                && !(ignore_apostrophe && prev.is_some_and(|p| p.is_ascii_alphanumeric())) =>
            {
                quote = Some('\'')
            }
            Some('\'') if c == '\'' => quote = None,
            Some('"') if c == '"' => quote = None,
            _ => {}
        }
        prev = Some(c);
    }
    quote
}

fn strip_token_quotes(token: &str) -> (Option<char>, &str, Option<char>) {
    let Some(q) = token.chars().next().filter(|&c| c == '\'' || c == '"') else {
        return (None, token, None);
    };
    let rest = &token[1..];
    if scan_quote_state(None, token, false).is_none()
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
    if let Some(quote) = scan_quote_state(None, token, false) {
        let emitted_quote = scan_quote_state(open_q, redacted, false);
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
            || is_url_secret_key(norm)
    })
}

/// Signed-URL query/fragment parameter names (e.g. GCS/S3/Azure SAS `sig`,
/// `Signature`, `X-Amz-Signature`, Google API `?key=...`), scoped to URLs so
/// benign CLI flags like `--define=key_format=pem` are unaffected.
fn is_url_secret_key(norm: &str) -> bool {
    norm == "KEY" || matches_at_boundaries(norm, "SIG") || matches_at_boundaries(norm, "SIGNATURE")
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> Cow<'_, str> {
    if !s.contains('%') {
        return Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn starts_with_url_scheme(s: &str) -> bool {
    let bytes = s.as_bytes();
    if !bytes.first().is_some_and(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let mut pos = 1;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'+' | b'-' | b'.'))
    {
        pos += 1;
    }
    bytes[pos..].starts_with(b"://")
}

fn find_url_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut in_query_or_frag = false;
    let mut open_parens = 0usize;
    for (idx, c) in s.char_indices() {
        if c.is_whitespace() || matches!(c, '\'' | '"' | ']' | '}' | '>') {
            return idx;
        }
        if c == '(' {
            open_parens += 1;
        } else if c == ')' {
            if open_parens > 0 {
                open_parens -= 1;
            } else if bytes.get(idx + 1).is_none_or(|&n| {
                n.is_ascii_whitespace()
                    || matches!(
                        n,
                        b',' | b'.' | b';' | b':' | b'!' | b'?' | b')' | b']' | b'>' | b'"' | b'\''
                    )
            }) {
                return idx;
            }
        } else if c == '?' || c == '#' {
            in_query_or_frag = true;
        } else if !in_query_or_frag && c == ':' && bytes[idx..].starts_with(b"://") {
            // Stop before an embedded `://` in the path so the outer loop handles it in O(N).
            return idx;
        } else if c == ',' && starts_with_url_scheme(&s[idx + 1..]) {
            return idx;
        }
    }
    s.len()
}

/// Flat O(N) scan for nested `scheme://` URLs inside a single `&`-delimited
/// query or fragment parameter (avoids recursion and O(N²) rescanning).
fn scrub_nested_url_in_pair(
    pair: &str,
    out: &mut String,
    changed: &mut bool,
    key_matches: &mut dyn FnMut(&str) -> bool,
) {
    let mut rest = pair;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let authority_end = tail
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(tail.len());
        let after_auth = match tail[..authority_end].rfind('@') {
            Some(at) if at > 0 => {
                *changed = true;
                &tail[at + 1..]
            }
            _ => tail,
        };
        let seg_end = after_auth.find("://").unwrap_or(after_auth.len());
        let seg = &after_auth[..seg_end];
        if let Some(q) = seg.find('?') {
            out.push_str(&seg[..q + 1]);
            let single_param = &seg[q + 1..];
            if let Some((k, _)) = single_param.split_once('=')
                && !k.is_empty()
            {
                let decoded = percent_decode(k);
                if key_matches(&normalize_key(&decoded)) {
                    *changed = true;
                    out.push_str(k);
                    out.push('=');
                    out.push_str(REDACTED);
                    // Everything remaining in `pair` is this parameter's value.
                    return;
                }
            }
            out.push_str(single_param);
        } else {
            out.push_str(seg);
        }
        rest = &after_auth[seg_end..];
    }
    out.push_str(rest);
}

fn scrub_url_params(
    params: &str,
    require_param_key: bool,
    out: &mut String,
    changed: &mut bool,
    key_matches: &mut dyn FnMut(&str) -> bool,
) {
    let mut rest = params;
    loop {
        let (pair, sep, next) = match rest.find(['&', ';']) {
            Some(i) => (&rest[..i], Some(rest.as_bytes()[i] as char), &rest[i + 1..]),
            None => (rest, None, ""),
        };
        let mut handled = false;
        if let Some((k, _)) = pair.split_once('=')
            && !k.is_empty()
        {
            let decoded = percent_decode(k);
            let key_ok = !require_param_key || is_param_key(&decoded);
            if key_ok && key_matches(&normalize_key(&decoded)) {
                *changed = true;
                out.push_str(k);
                out.push('=');
                out.push_str(REDACTED);
                handled = true;
            }
        }
        if !handled {
            if pair.contains("://") {
                scrub_nested_url_in_pair(pair, out, changed, key_matches);
            } else {
                out.push_str(pair);
            }
        }
        match sep {
            Some(c) => {
                out.push(c);
                rest = next;
            }
            None => break,
        }
    }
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
            scrub_url_params(
                &before_frag[q + 1..],
                false,
                &mut out,
                &mut changed,
                &mut key_matches,
            );
        } else {
            out.push_str(before_frag);
        }
        if frag_start < url.len() {
            out.push('#');
            let frag = &url[frag_start + 1..];
            if (frag.starts_with('/') || frag.starts_with("!/"))
                && let Some(q) = frag.find('?')
            {
                out.push_str(&frag[..q + 1]);
                scrub_url_params(
                    &frag[q + 1..],
                    false,
                    &mut out,
                    &mut changed,
                    &mut key_matches,
                );
            } else {
                scrub_url_params(frag, true, &mut out, &mut changed, &mut key_matches);
            }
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
        let seg_len = pos - seg_start;
        // Signed JWTs carry a >= 8-char signature; unsigned `alg: none` JWTs
        // end with a trailing `.` and an empty 3rd segment.
        if seg_len < 8 && !(seg_idx == 2 && seg_len == 0) {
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

    #[test]
    fn scrubs_nested_urls_percent_encoded_signed_params_and_oauth_fragments() {
        let r = Redactor::default_enabled();
        for (input, expected) in [
            // Nested URLs inside query values and paths.
            (
                "https://proxy.example/?url=https://user:pass@host/path",
                "https://proxy.example/?url=https://host/path",
            ),
            (
                "https://proxy.example/?url=https://u:p@host/path?token=abc&page=1",
                "https://proxy.example/?url=https://host/path?token=***&page=1",
            ),
            (
                "https://proxy.example/fetch/https://u:p@host/path",
                "https://proxy.example/fetch/https://host/path",
            ),
            // Percent-encoded query parameter names preserve original spelling.
            (
                "https://api.example.com/v1?access%5Ftoken=s3cr3t&page=1",
                "https://api.example.com/v1?access%5Ftoken=***&page=1",
            ),
            (
                "https://api.example.com/v1?api%2Dkey=k1&%70assword=pw",
                "https://api.example.com/v1?api%2Dkey=***&%70assword=***",
            ),
            // Signed download URLs (GCS/S3/Azure SAS/CloudFront/Google API key).
            (
                "https://storage.googleapis.com/b/o?X-Goog-Signature=deadbeef&X-Goog-Expires=60",
                "https://storage.googleapis.com/b/o?X-Goog-Signature=***&X-Goog-Expires=60",
            ),
            (
                "https://s3.amazonaws.com/b/o?X-Amz-Signature=abc123&sig=s1&Signature=s2&key=gkey",
                "https://s3.amazonaws.com/b/o?X-Amz-Signature=***&sig=***&Signature=***&key=***",
            ),
            // OAuth redirect fragments.
            (
                "https://app.example.com/cb#access_token=s3cr3t&token_type=bearer&state=ok",
                "https://app.example.com/cb#access_token=***&token_type=***&state=ok",
            ),
            (
                "https://app.example.com/cb#access%5Ftoken=s3cr3t&id_token=j1",
                "https://app.example.com/cb#access%5Ftoken=***&id_token=***",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(strip_url_credentials(input), expected, "strip: {input}");
        }

        // Non-sensitive lookalike query params stay unredacted.
        for benign in [
            "https://example.com/p?signal=1&design=2&key_format=pem#heading",
            "https://example.com/p#section?token=not-a-query",
        ] {
            assert!(matches!(r.scrub_arg(benign), Cow::Borrowed(_)), "{benign}");
        }
        assert_eq!(
            r.scrub_arg("--define=key_format=pem"),
            "--define=key_format=pem"
        );
    }

    #[test]
    fn scrubs_multi_token_argv_headers_other_sensitive_headers_and_whitespace_args() {
        let r = Redactor::default_enabled();

        // Authorization and other sensitive headers split across separate argv tokens.
        let argv_cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "-H",
                    "Authorization:",
                    "Bearer",
                    "s3cr3t",
                    "https://example.com",
                ],
                &[
                    "-H",
                    "Authorization:",
                    "Bearer",
                    "***",
                    "https://example.com",
                ],
            ),
            (
                &["Authorization:", "rawtoken", "--verbose"],
                &["Authorization:", "***", "--verbose"],
            ),
            (
                &["Authorization:Bearer", "s3cr3t"],
                &["Authorization:Bearer", "***"],
            ),
            (
                &["-H", "Authorization: Bearer", "s3cr3t"],
                &["-H", "Authorization: Bearer", "***"],
            ),
            (
                &[
                    "-H",
                    "PRIVATE-TOKEN:",
                    "glpat-abc",
                    "-H",
                    "X-Api-Key:",
                    "k1",
                ],
                &["-H", "PRIVATE-TOKEN:", "***", "-H", "X-Api-Key:", "***"],
            ),
            (&["-H", "Cookie:", "sid=123"], &["-H", "Cookie:", "***"]),
            // Shell script / whitespace-containing argv elements.
            (
                &[
                    "/bin/bash",
                    "-c",
                    "curl -H 'Authorization: Bearer abc' -H 'X-Api-Key: k1' --token=zzz API_TOKEN=qqq",
                ],
                &[
                    "/bin/bash",
                    "-c",
                    "curl -H 'Authorization: Bearer ***' -H 'X-Api-Key: ***' --token=*** API_TOKEN=***",
                ],
            ),
            // Multi-option --jvmopt containing whitespace.
            (
                &[
                    "--jvmopt=-Xmx1g -Dpassword=hunter2",
                    "--host_jvmopt=-Dapi.token=xyz -Xms512m",
                    "--jvmopt=-Xmx1g -Xms512m",
                ],
                &[
                    "--jvmopt=-Xmx1g -Dpassword=***",
                    "--host_jvmopt=-Dapi.token=*** -Xms512m",
                    "--jvmopt=-Xmx1g -Xms512m",
                ],
            ),
        ];
        for (input, expected) in argv_cases {
            let args: Vec<String> = input.iter().map(|s| (*s).to_string()).collect();
            let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.scrub_args(&args), want, "argv: {input:?}");
        }

        // Single-arg and free-text forms of other sensitive HTTP headers.
        assert_eq!(r.scrub_arg("PRIVATE-TOKEN: s3cr3t"), "PRIVATE-TOKEN: ***");
        assert_eq!(r.scrub_arg("X-Api-Key: k123"), "X-Api-Key: ***");
        assert_eq!(r.scrub_arg("Cookie: sid=abc; a=b"), "Cookie: ***");
        assert_eq!(r.scrub_arg("Author: alice"), "Author: alice");
        assert_eq!(r.scrub_arg("Key-Format: pem"), "Key-Format: pem");
        assert_eq!(
            r.scrub_text(
                "PRIVATE-TOKEN: s3cr3t\nX-Api-Key: k1\ncurl -H \"Cookie: a=1; b=2\" https://x\nAuthor: alice"
            ),
            "PRIVATE-TOKEN: ***\nX-Api-Key: ***\ncurl -H \"Cookie: *** ***\" https://x\nAuthor: alice"
        );
    }

    #[test]
    fn scrubs_starlark_build_setting_flags_and_guards_two_token_values() {
        let r = Redactor::default_enabled();
        for (arg, expected) in [
            ("--//pkg:db_password=hunter2", "--//pkg:db_password=***"),
            ("--@repo//:api_token=t1", "--@repo//:api_token=***"),
            (
                "--@@bzlmod//a/b:signing_key=k1",
                "--@@bzlmod//a/b:signing_key=***",
            ),
        ] {
            assert_eq!(r.scrub_arg(arg), expected, "arg: {arg}");
        }
        for benign in [
            "--//pkg:key_format=pem",
            "--//pkg:author=alice",
            "--//pkg/secret:target=foo",
            "//pkg:token_parser",
            "@repo//pkg:token_parser",
        ] {
            assert_eq!(r.scrub_arg(benign), benign, "benign: {benign}");
        }

        // Two-token Starlark flags and narrowed value-eating guards.
        let argv_cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "--//pkg:db_password",
                    "hunter2",
                    "--@repo//:api_token",
                    "t1",
                ],
                &["--//pkg:db_password", "***", "--@repo//:api_token", "***"],
            ),
            (
                &["--password", "@mysecret", "--token", "-AbC123xyz"],
                &["--password", "***", "--token", "***"],
            ),
            (
                &["--token", "-c", "--password", "--other=1"],
                &["--token", "-c", "--password", "--other=1"],
            ),
            (
                &[
                    "--token",
                    "@repo//pkg:target",
                    "--password",
                    "//pkg:token_parser",
                ],
                &[
                    "--token",
                    "@repo//pkg:target",
                    "--password",
                    "//pkg:token_parser",
                ],
            ),
        ];
        for (input, expected) in argv_cases {
            let args: Vec<String> = input.iter().map(|s| (*s).to_string()).collect();
            let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.scrub_args(&args), want, "argv: {input:?}");
        }
    }

    #[test]
    fn header_false_positives_curl_flags_multiline_quotes_dos_and_unicode() {
        let r = Redactor::default_enabled();

        // Non-header colon tokens and single-word prose labels stay unredacted.
        for benign in [
            "token_parser:all",
            "auth::login",
            "token::Parser::new",
            "my-token-image:latest",
            "auth-proxy:8080",
            "INFO: session: started",
            "ERROR: auth: failed",
        ] {
            assert_eq!(r.scrub_arg(benign), benign, "arg: {benign}");
            assert_eq!(r.scrub_text(benign), benign, "text: {benign}");
        }

        // --header= and -H= curl/wget header flags in both argv and free text.
        for (input, expected) in [
            (
                "--header=Authorization: Bearer s3cr3t",
                "--header=Authorization: Bearer ***",
            ),
            (
                "--header=\"Authorization: Bearer s3cr3t\"",
                "--header=\"Authorization: Bearer ***\"",
            ),
            ("-H=X-Api-Key: k123", "-H=X-Api-Key: ***"),
            ("--header=X-Api-Key:s3cr3t", "--header=X-Api-Key:***"),
            ("-H=Cookie:sid=abc", "-H=Cookie:***"),
            ("--header='X-Api-Key:s3cr3t'", "--header='X-Api-Key:***'"),
            (
                "--header=\"PRIVATE-TOKEN: 12345\"",
                "--header=\"PRIVATE-TOKEN: ***\"",
            ),
            (
                "--header=Accept: application/json",
                "--header=Accept: application/json",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(r.scrub_text(input), expected, "text: {input}");
        }
        assert_eq!(
            r.scrub_text(
                "curl --header=\"Authorization: Bearer s3cr3t\" -H=\"X-Api-Key: k1\" -H X-Api-Key:s3cr3t https://x"
            ),
            "curl --header=\"Authorization: Bearer ***\" -H=\"X-Api-Key: ***\" -H X-Api-Key:*** https://x"
        );
        for (input, expected) in [
            (
                &["curl", "--header=Authorization:", "Bearer", "s3cr3t"][..],
                &["curl", "--header=Authorization:", "Bearer", "***"][..],
            ),
            (
                &["-H", "X-Api-Key:s3cr3t"][..],
                &["-H", "X-Api-Key:***"][..],
            ),
            (
                &["--header", "PRIVATE-TOKEN: 12345"][..],
                &["--header", "PRIVATE-TOKEN: ***"][..],
            ),
            (
                &["-H", "X-Api-Key:", "12345"][..],
                &["-H", "X-Api-Key:", "***"][..],
            ),
        ] {
            let args: Vec<String> = input.iter().map(|s| (*s).to_string()).collect();
            let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.scrub_args(&args), want, "argv: {input:?}");
        }

        // QuotedTail and quoted AuthHeader persist across newlines until the closing quote.
        assert_eq!(
            r.scrub_text("--password 'first\nsecond' next"),
            "--password '***\n***' next"
        );
        assert_eq!(
            r.scrub_text("--password \"first\nsecond\" next"),
            "--password \"***\n***\" next"
        );
        assert_eq!(
            r.scrub_text("\"Authorization:\nBearer s3cr3t\" next"),
            "\"Authorization:\nBearer ***\" next"
        );
        assert_eq!(
            r.scrub_text("Authorization:\nINFO: next"),
            "Authorization:\nINFO: next"
        );

        // Pathological repeated `://` completes in linear time without stack overflow.
        let repeated = "a://".repeat(10_000);
        assert!(matches!(strip_url_credentials(&repeated), Cow::Borrowed(_)));
        let repeated_query = format!("https://x/?u={repeated}");
        assert!(matches!(
            strip_url_credentials(&repeated_query),
            Cow::Borrowed(_)
        ));

        // Non-ASCII custom pattern matches case-insensitively and does not panic.
        let unicode = Redactor::new(true, ["CLÉ"]);
        assert_eq!(unicode.scrub_value_by_name("clé", "secret"), "***");
        assert_eq!(
            unicode.scrub_arg("--client_env=clé=secret"),
            "--client_env=clé=***"
        );
        assert_eq!(
            unicode.scrub_arg("--client_env=MA_CLÉ=s3cr3t"),
            "--client_env=MA_CLÉ=***"
        );
        let unicode_ascii_flag = Redactor::new(true, ["É"]);
        assert_eq!(unicode_ascii_flag.scrub_arg("--foo=bar"), "--foo=bar");
        assert!(matches_at_boundaries("XÉ_É", "É"));
        assert!(!matches_at_boundaries("XÉ", "É"));
    }

    #[test]
    fn empty_headers_multi_value_header_lines_hash_routes_apostrophes_and_unsigned_jwts() {
        let r = Redactor::default_enabled();

        // Empty header followed by a flag preserves the flag and scrubs its value.
        let empty_hdr: Vec<String> = ["-H", "Authorization:", "--password", "hunter2"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            r.scrub_args(&empty_hdr),
            vec!["-H", "Authorization:", "--password", "***"]
        );
        assert_eq!(
            r.scrub_text("curl -H 'Authorization:' --password hunter2"),
            "curl -H 'Authorization:' --password ***"
        );
        assert_eq!(
            r.scrub_text("curl -H Authorization: --password hunter2"),
            "curl -H Authorization: --password ***"
        );

        // Unquoted multi-value Cookie and Authorization lines scrub until newline or '--'.
        assert_eq!(
            r.scrub_text("> Cookie: _ga=1; sid=abc\n> Host: example.com"),
            "> Cookie: *** ***\n> Host: example.com"
        );
        assert_eq!(
            r.scrub_text("Authorization: Digest username=\"u\", response=\"abc\"\nok"),
            "Authorization: Digest *** ***\nok"
        );
        assert_eq!(
            r.scrub_text("Authorization: AWS4-HMAC-SHA256 Credential=a, Signature=b"),
            "Authorization: *** *** ***"
        );
        assert_eq!(
            r.scrub_text("curl -H Authorization: Bearer s3cr3t --verbose"),
            "curl -H Authorization: Bearer *** --verbose"
        );
        assert_eq!(
            r.scrub_text("curl -H Authorization: Bearer s3cr3t -o out https://example.com"),
            "curl -H Authorization: Bearer *** -o out https://example.com"
        );
        assert_eq!(
            r.scrub_text("Authorization: Bearer s3cr3t FOO=bar"),
            "Authorization: Bearer *** FOO=bar"
        );
        assert_eq!(
            r.scrub_text("Cookie: sid=abc FOO=bar"),
            "Cookie: *** FOO=bar"
        );
        assert_eq!(
            r.scrub_text("Authorization: rawtoken API_TOKEN=hunter2"),
            "Authorization: *** API_TOKEN=***"
        );
        let cookie_argv: Vec<String> = ["-H", "Cookie:", "a=1;", "session=secret", "--verbose"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            r.scrub_args(&cookie_argv),
            vec!["-H", "Cookie:", "***", "***", "--verbose"]
        );
        assert_eq!(
            r.scrub_text("Cookie:sid=abc; sessionid=secret FOO=bar"),
            "Cookie:*** *** FOO=bar"
        );
        assert_eq!(
            r.scrub_text("Set-Cookie:sid=abc; HttpOnly; Path=/\nnext"),
            "Set-Cookie:*** *** ***\nnext"
        );
        let compact_cookie_argv: Vec<String> = ["Cookie:sid=abc;", "sessionid=secret", "--verbose"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            r.scrub_args(&compact_cookie_argv),
            vec!["Cookie:***", "***", "--verbose"]
        );
        let complete_cookie_argv: Vec<String> = ["-H", "Cookie: a=b;", "https://example.com/x"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            r.scrub_args(&complete_cookie_argv),
            vec!["-H", "Cookie: ***", "https://example.com/x"]
        );

        // Parentheses inside URL query values and ';'-separated query params.
        for (input, expected) in [
            (
                "https://example.com/?token=abc)def",
                "https://example.com/?token=***",
            ),
            (
                "(https://example.com/?token=abc)",
                "(https://example.com/?token=***)",
            ),
            (
                "https://example.com/?page=1;token=secret&ok=1",
                "https://example.com/?page=1;token=***&ok=1",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(strip_url_credentials(input), expected, "strip: {input}");
        }

        // Well-known compact HTTP headers redact without post-colon whitespace,
        // while generic hyphenated image tags and host:port stay untouched.
        for (input, expected) in [
            ("X-Api-Key:s3cr3t", "X-Api-Key:***"),
            ("PRIVATE-TOKEN:s3cr3t", "PRIVATE-TOKEN:***"),
            ("Cookie:sid=abc", "Cookie:***"),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(r.scrub_text(input), expected, "text: {input}");
        }
        assert!(matches!(
            r.scrub_arg("my-token-image:latest"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(r.scrub_arg("auth-proxy:8080"), Cow::Borrowed(_)));

        // Shell-concatenated quotes after '=' stay redacted across whitespace.
        assert_eq!(
            r.scrub_text("--password=ab'cd ef' next"),
            "--password=*** *** next"
        );

        // SPA hash-route OAuth fragments scrub query params while preserving plain anchors.
        for (input, expected) in [
            (
                "https://app/#/callback?token=abc&page=1",
                "https://app/#/callback?token=***&page=1",
            ),
            (
                "https://app/#!/login?access_token=xyz",
                "https://app/#!/login?access_token=***",
            ),
        ] {
            assert_eq!(r.scrub_arg(input), expected, "arg: {input}");
            assert_eq!(strip_url_credentials(input), expected, "strip: {input}");
        }
        assert!(matches!(
            r.scrub_arg("https://example.com/p#section?token=not-a-query"),
            Cow::Borrowed(_)
        ));

        // Mid-word apostrophe does not start a multiline QuotedTail.
        assert_eq!(
            r.scrub_text("auth-service: can't connect\nINFO: next line"),
            "auth-service: *** connect\nINFO: next line"
        );

        // Unsigned (alg: none) JWTs with trailing '.' are scrubbed.
        assert_eq!(
            r.scrub_arg("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0."),
            "***"
        );
        assert_eq!(
            r.scrub_text("tok=eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0., ok"),
            "tok=***, ok"
        );
    }
}
