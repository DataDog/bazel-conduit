// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! OpenTelemetry resource and OTLP exporter configuration.

use super::span::{KeyValue, Value};
use crate::logging::safe;
use std::time::Duration;
use tracing::warn;

pub const DEFAULT_SERVICE_NAME: &str = "bazel";
pub const DEFAULT_OTLP_ENDPOINT: &str = "http://localhost:4317";
pub const DEFAULT_OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(2);

/// Default max records per OTLP export RPC. Sized below gRPC's 4 MiB default
/// receive limit so conduit works against off-the-shelf receivers.
pub const DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE: usize = 512;

// Cap at 24 h so Instant + timeout cannot overflow on any platform.
const MAX_OTLP_EXPORT_TIMEOUT_MS: u64 = 86_400_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceConfig {
    pub service_name: String,
    pub attributes: Vec<(String, String)>,
    // Track when service.name came from OTEL_RESOURCE_ATTRIBUTES so startup logs never echo attribute values.
    service_name_from_attributes: bool,
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            attributes: Vec::new(),
            service_name_from_attributes: false,
        }
    }
}

impl ResourceConfig {
    #[cfg(test)]
    pub(crate) fn new(service_name: impl Into<String>, attributes: Vec<(String, String)>) -> Self {
        Self {
            service_name: service_name.into(),
            attributes,
            service_name_from_attributes: false,
        }
    }

    /// Returns service_name when safe to print to stderr startup logs; None
    /// when it was promoted from OTEL_RESOURCE_ATTRIBUTES.
    pub fn log_service_name(&self) -> Option<&str> {
        (!self.service_name_from_attributes).then_some(self.service_name.as_str())
    }

    pub fn resolve(
        cli_service_name: Option<&str>,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let cli_name = match cli_service_name {
            Some(raw) => {
                let trimmed = raw.trim();
                anyhow::ensure!(!trimmed.is_empty(), "--service-name must not be empty");
                Some(trimmed.to_string())
            }
            None => None,
        };

        let mut attributes = env("OTEL_RESOURCE_ATTRIBUTES")
            .map(|raw| parse_resource_attributes(&raw))
            .unwrap_or_default();

        let attr_service_name = attributes
            .iter()
            .position(|(k, _)| k == "service.name")
            .map(|idx| attributes.remove(idx).1)
            .filter(|v| !v.trim().is_empty());

        let env_service_name = env("OTEL_SERVICE_NAME")
            .map(|raw| raw.trim().to_string())
            .filter(|v| !v.is_empty());

        let service_name_from_attributes =
            cli_name.is_none() && env_service_name.is_none() && attr_service_name.is_some();
        let service_name = cli_name
            .or(env_service_name)
            .or(attr_service_name)
            .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());

        Ok(Self {
            service_name,
            attributes,
            service_name_from_attributes,
        })
    }

    pub fn to_key_values(&self) -> Vec<KeyValue> {
        let mut attrs = vec![
            KeyValue::new("service.name", self.service_name.clone()),
            KeyValue::new("telemetry.sdk.name", "conduit"),
            KeyValue::new("telemetry.sdk.version", env!("CARGO_PKG_VERSION")),
        ];
        for (key, value) in &self.attributes {
            if key == "service.name" {
                continue;
            }
            if let Some(existing) = attrs.iter_mut().find(|kv| kv.key.as_ref() == key.as_str()) {
                existing.value = Value::from(value.clone());
            } else {
                attrs.push(KeyValue::new(key.clone(), value.clone()));
            }
        }
        attrs
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpConfig {
    pub endpoint: String,
    pub timeout: Duration,
    pub max_export_batch_size: usize,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_OTLP_ENDPOINT.to_string(),
            timeout: DEFAULT_OTLP_EXPORT_TIMEOUT,
            max_export_batch_size: DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
        }
    }
}

impl OtlpConfig {
    pub fn resolve(
        cli_endpoint: Option<&str>,
        max_export_batch_size: usize,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let endpoint = match cli_endpoint {
            Some(raw) => {
                let trimmed = raw.trim();
                anyhow::ensure!(!trimmed.is_empty(), "--otlp-endpoint must not be empty");
                trimmed.to_string()
            }
            None => env("OTEL_EXPORTER_OTLP_ENDPOINT")
                .map(|raw| raw.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| DEFAULT_OTLP_ENDPOINT.to_string()),
        };

        if let Some(raw_protocol) = env("OTEL_EXPORTER_OTLP_PROTOCOL") {
            let protocol = raw_protocol.trim();
            if !protocol.is_empty() && !protocol.eq_ignore_ascii_case("grpc") {
                warn!(
                    protocol = %safe(protocol),
                    "Ignoring OTEL_EXPORTER_OTLP_PROTOCOL; only OTLP/gRPC (grpc) is supported"
                );
            }
        }

        let timeout = env("OTEL_EXPORTER_OTLP_TIMEOUT")
            .as_deref()
            .map(parse_timeout_ms)
            .unwrap_or(DEFAULT_OTLP_EXPORT_TIMEOUT);

        Ok(Self {
            endpoint,
            timeout,
            max_export_batch_size: max_export_batch_size.max(1),
        })
    }

    pub fn validate_endpoint(&self) -> anyhow::Result<()> {
        if self
            .endpoint
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("unix:"))
        {
            anyhow::bail!("unsupported OTLP endpoint scheme: expected http://");
        }
        let uri: tonic::transport::Uri = self.endpoint.parse().map_err(|_| {
            anyhow::anyhow!("invalid OTLP endpoint: malformed URI (expected http://)")
        })?;
        match uri.scheme_str() {
            Some(scheme) if scheme.eq_ignore_ascii_case("http") => {
                let Some(authority) = uri.authority() else {
                    anyhow::bail!("invalid OTLP endpoint: http:// URI must include a host");
                };
                if uri.host().is_none_or(str::is_empty) {
                    anyhow::bail!("invalid OTLP endpoint: http:// URI must include a host");
                }
                let raw_authority = authority.as_str();
                let hostport = raw_authority
                    .rsplit_once('@')
                    .map_or(raw_authority, |(_, hp)| hp);
                let explicit_port = if let Some(after_ipv6) = hostport.strip_prefix('[') {
                    let Some((ipv6_literal, rest)) = after_ipv6.split_once(']') else {
                        anyhow::bail!("invalid OTLP endpoint: malformed IPv6 host");
                    };
                    anyhow::ensure!(
                        ipv6_literal.parse::<std::net::Ipv6Addr>().is_ok(),
                        "invalid OTLP endpoint: invalid IPv6 host"
                    );
                    if rest.is_empty() {
                        None
                    } else if let Some(port) = rest.strip_prefix(':') {
                        Some(port)
                    } else {
                        anyhow::bail!("invalid OTLP endpoint: malformed IPv6 authority");
                    }
                } else {
                    hostport.split_once(':').map(|(_, port)| port)
                };
                if let Some(port_str) = explicit_port {
                    let valid_port = !port_str.is_empty()
                        && port_str.bytes().all(|b| b.is_ascii_digit())
                        && uri.port_u16().is_some_and(|p| p > 0);
                    anyhow::ensure!(valid_port, "invalid OTLP endpoint: invalid port");
                }
            }
            Some(scheme) if scheme.eq_ignore_ascii_case("https") => {
                anyhow::bail!(
                    "unsupported OTLP endpoint scheme 'https': TLS is not supported; use http://"
                );
            }
            Some(_) => {
                anyhow::bail!("unsupported OTLP endpoint scheme: expected http://");
            }
            None => {
                anyhow::bail!("invalid OTLP endpoint: missing scheme (expected http://)");
            }
        }
        Ok(())
    }

    /// Returns a log-safe endpoint representation: scheme://host[:port]
    /// for http:// (stripping userinfo, path, query, and fragment), or
    /// "<invalid>" for unvalidated endpoints.
    pub fn redacted_endpoint(&self) -> String {
        if self.validate_endpoint().is_err() {
            return "<invalid>".to_string();
        }
        let Ok(uri) = self.endpoint.parse::<tonic::transport::Uri>() else {
            return "<invalid>".to_string();
        };
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let Some(host) = uri.host().filter(|h| !h.is_empty()) else {
            return "<invalid>".to_string();
        };
        match uri.port_u16() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    }

    pub fn connect_lazy(&self) -> anyhow::Result<tonic::transport::Channel> {
        self.validate_endpoint()?;
        let endpoint = tonic::transport::Endpoint::from_shared(self.endpoint.clone())
            .map_err(|_| anyhow::anyhow!("invalid OTLP endpoint: malformed URI"))?;
        Ok(endpoint.connect_timeout(self.timeout).connect_lazy())
    }
}

fn parse_timeout_ms(raw: &str) -> Duration {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_OTLP_EXPORT_TIMEOUT;
    }
    match trimmed.parse::<u64>() {
        Ok(ms) if ms > 0 && ms <= MAX_OTLP_EXPORT_TIMEOUT_MS => Duration::from_millis(ms),
        _ => {
            warn!(
                value = %safe(trimmed),
                default_ms = DEFAULT_OTLP_EXPORT_TIMEOUT.as_millis() as u64,
                "Invalid OTEL_EXPORTER_OTLP_TIMEOUT; using default"
            );
            DEFAULT_OTLP_EXPORT_TIMEOUT
        }
    }
}

fn parse_resource_attributes(raw: &str) -> Vec<(String, String)> {
    let mut attrs: Vec<(String, String)> = Vec::new();
    if raw.trim().is_empty() {
        return attrs;
    }
    for entry in raw.split(',') {
        if entry.trim().is_empty() {
            continue;
        }
        let Some((raw_key, raw_value)) = entry.split_once('=') else {
            warn!("Ignoring malformed OTEL_RESOURCE_ATTRIBUTES entry without '='");
            continue;
        };
        let raw_key = raw_key.trim_ascii();
        let key = match percent_decode(raw_key) {
            Ok(decoded) => decoded,
            Err(reason) => {
                warn!(
                    key = %safe(raw_key),
                    reason,
                    "Ignoring OTEL_RESOURCE_ATTRIBUTES entry with invalid key"
                );
                continue;
            }
        };
        if key.trim_ascii().is_empty() {
            warn!("Ignoring OTEL_RESOURCE_ATTRIBUTES entry with empty key");
            continue;
        }
        let value = match percent_decode(raw_value.trim_ascii()) {
            Ok(decoded) => decoded,
            Err(reason) => {
                warn!(
                    key = %safe(&key),
                    reason,
                    "Ignoring OTEL_RESOURCE_ATTRIBUTES entry with invalid value"
                );
                continue;
            }
        };
        if let Some((_, existing)) = attrs.iter_mut().find(|(k, _)| k == &key) {
            *existing = value;
        } else {
            attrs.push((key, value));
        }
    }
    attrs
}

fn percent_decode(input: &str) -> Result<String, &'static str> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding");
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err("invalid hex digit in percent-encoding");
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 after percent-decoding")
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::{FORGED, LogCapture};
    use std::collections::HashMap;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn service_name_precedence_and_defaults() {
        let default = ResourceConfig::resolve(None, env_map(&[])).unwrap();
        assert_eq!(default.service_name, DEFAULT_SERVICE_NAME);
        assert!(default.attributes.is_empty());

        let from_attrs = ResourceConfig::resolve(
            None,
            env_map(&[("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs,env=ci")]),
        )
        .unwrap();
        assert_eq!(from_attrs.service_name, "from-attrs");
        assert_eq!(from_attrs.attributes, vec![("env".into(), "ci".into())]);

        let from_env = ResourceConfig::resolve(
            None,
            env_map(&[
                ("OTEL_SERVICE_NAME", "from-env"),
                ("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs,env=ci"),
            ]),
        )
        .unwrap();
        assert_eq!(from_env.service_name, "from-env");
        assert_eq!(from_env.attributes, vec![("env".into(), "ci".into())]);

        let from_cli = ResourceConfig::resolve(
            Some("from-cli"),
            env_map(&[
                ("OTEL_SERVICE_NAME", "from-env"),
                ("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs"),
            ]),
        )
        .unwrap();
        assert_eq!(from_cli.service_name, "from-cli");
        assert!(from_cli.attributes.is_empty());

        let cli_explicit_default = ResourceConfig::resolve(
            Some(DEFAULT_SERVICE_NAME),
            env_map(&[("OTEL_SERVICE_NAME", "from-env")]),
        )
        .unwrap();
        assert_eq!(cli_explicit_default.service_name, DEFAULT_SERVICE_NAME);
    }

    #[test]
    fn blank_service_name_handling() {
        assert!(ResourceConfig::resolve(Some(""), env_map(&[])).is_err());
        assert!(ResourceConfig::resolve(Some("   "), env_map(&[])).is_err());

        let blank_env = ResourceConfig::resolve(
            None,
            env_map(&[
                ("OTEL_SERVICE_NAME", "  "),
                ("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs"),
            ]),
        )
        .unwrap();
        assert_eq!(blank_env.service_name, "from-attrs");

        let blank_attr = ResourceConfig::resolve(
            None,
            env_map(&[("OTEL_RESOURCE_ATTRIBUTES", "service.name=%20,env=prod")]),
        )
        .unwrap();
        assert_eq!(blank_attr.service_name, DEFAULT_SERVICE_NAME);
        assert_eq!(blank_attr.attributes, vec![("env".into(), "prod".into())]);
    }

    #[test]
    fn resource_attributes_parsing_decoding_and_dedup() {
        let cfg = ResourceConfig::resolve(
            None,
            env_map(&[(
                "OTEL_RESOURCE_ATTRIBUTES",
                " env = prod , msg=hello%20world , plus=a+b , eq=x=y , empty= , env=staging , review%3Dkey=platform%2Cci , a%2Eb=1 , a.b=2 , , ",
            )]),
        )
        .unwrap();
        assert_eq!(
            cfg.attributes,
            vec![
                ("env".into(), "staging".into()),
                ("msg".into(), "hello world".into()),
                ("plus".into(), "a+b".into()),
                ("eq".into(), "x=y".into()),
                ("empty".into(), "".into()),
                ("review=key".into(), "platform,ci".into()),
                ("a.b".into(), "2".into()),
            ]
        );

        let encoded_service = ResourceConfig::resolve(
            None,
            env_map(&[(
                "OTEL_RESOURCE_ATTRIBUTES",
                "service%2Ename=encoded-svc,team=devx",
            )]),
        )
        .unwrap();
        assert_eq!(encoded_service.service_name, "encoded-svc");
        assert_eq!(encoded_service.log_service_name(), None);
        assert_eq!(
            encoded_service.attributes,
            vec![("team".into(), "devx".into())]
        );

        let overridden = ResourceConfig::resolve(
            None,
            env_map(&[
                ("OTEL_SERVICE_NAME", "env-svc"),
                ("OTEL_RESOURCE_ATTRIBUTES", "service%2Ename=encoded-svc"),
            ]),
        )
        .unwrap();
        assert_eq!(overridden.service_name, "env-svc");
        assert!(overridden.attributes.is_empty());
    }

    #[test]
    fn malformed_resource_attributes_warn_without_leaking_values() {
        let capture = LogCapture::start();
        let cfg = ResourceConfig::resolve(
            None,
            env_map(&[(
                "OTEL_RESOURCE_ATTRIBUTES",
                "s3cr3t_no_eq,=s3cr3t_val,%20=s3cr3t_blank_key,bad%ZZ=s3cr3t_bad_key,utf8%FF=s3cr3t_utf8_key,bad=%ZZs3cr3t_hex,utf8=%FFs3cr3t_utf8,ok=good",
            )]),
        )
        .unwrap();
        assert_eq!(cfg.attributes, vec![("ok".into(), "good".into())]);
        let logs = capture.output();
        assert!(logs.contains("OTEL_RESOURCE_ATTRIBUTES"), "{logs}");
        assert!(
            !logs.contains("s3cr3t"),
            "raw value leaked to logs:\n{logs}"
        );

        let capture = LogCapture::start();
        let forged_attr = format!("{FORGED}=%2");
        let _ =
            ResourceConfig::resolve(None, env_map(&[("OTEL_RESOURCE_ATTRIBUTES", &forged_attr)]))
                .unwrap();
        capture.assert_escaped();
    }

    #[test]
    fn to_key_values_deduplicates_and_updates_sdk_attrs_in_place() {
        let cfg = ResourceConfig::new(
            "my-repo",
            vec![
                ("service.name".into(), "ignored".into()),
                ("telemetry.sdk.name".into(), "custom-sdk".into()),
                ("deployment.environment".into(), "ci".into()),
                ("deployment.environment".into(), "prod".into()),
            ],
        );
        let kvs = cfg.to_key_values();
        assert_eq!(
            kvs,
            vec![
                KeyValue::new("service.name", "my-repo"),
                KeyValue::new("telemetry.sdk.name", "custom-sdk"),
                KeyValue::new("telemetry.sdk.version", env!("CARGO_PKG_VERSION")),
                KeyValue::new("deployment.environment", "prod"),
            ]
        );
    }

    #[test]
    fn otlp_endpoint_precedence_and_blank_handling() {
        let default = OtlpConfig::resolve(None, 512, env_map(&[])).unwrap();
        assert_eq!(default.endpoint, DEFAULT_OTLP_ENDPOINT);
        assert_eq!(default.timeout, DEFAULT_OTLP_EXPORT_TIMEOUT);
        assert_eq!(default.max_export_batch_size, 512);

        let from_env = OtlpConfig::resolve(
            None,
            256,
            env_map(&[("OTEL_EXPORTER_OTLP_ENDPOINT", " http://collector:4317 ")]),
        )
        .unwrap();
        assert_eq!(from_env.endpoint, "http://collector:4317");
        assert_eq!(from_env.max_export_batch_size, 256);

        let from_cli = OtlpConfig::resolve(
            Some(DEFAULT_OTLP_ENDPOINT),
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317")]),
        )
        .unwrap();
        assert_eq!(from_cli.endpoint, DEFAULT_OTLP_ENDPOINT);

        let blank_env = OtlpConfig::resolve(
            None,
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "   ")]),
        )
        .unwrap();
        assert_eq!(blank_env.endpoint, DEFAULT_OTLP_ENDPOINT);

        assert!(OtlpConfig::resolve(Some(""), 512, env_map(&[])).is_err());
        assert!(OtlpConfig::resolve(Some("   "), 512, env_map(&[])).is_err());
    }

    #[test]
    fn otlp_timeout_parsing_bounds_and_warnings() {
        let valid = OtlpConfig::resolve(
            None,
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_TIMEOUT", " 1500 ")]),
        )
        .unwrap();
        assert_eq!(valid.timeout, Duration::from_millis(1500));

        let at_cap = OtlpConfig::resolve(
            None,
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_TIMEOUT", "86400000")]),
        )
        .unwrap();
        assert_eq!(
            at_cap.timeout,
            Duration::from_millis(MAX_OTLP_EXPORT_TIMEOUT_MS)
        );

        let capture = LogCapture::start();
        let blank =
            OtlpConfig::resolve(None, 512, env_map(&[("OTEL_EXPORTER_OTLP_TIMEOUT", "   ")]))
                .unwrap();
        assert_eq!(blank.timeout, DEFAULT_OTLP_EXPORT_TIMEOUT);
        assert!(capture.output().is_empty(), "blank timeout must not warn");

        for invalid in ["0", "-50", "abc", "86400001", "99999999999999999999999999"] {
            let capture = LogCapture::start();
            let cfg = OtlpConfig::resolve(
                None,
                512,
                env_map(&[("OTEL_EXPORTER_OTLP_TIMEOUT", invalid)]),
            )
            .unwrap();
            assert_eq!(cfg.timeout, DEFAULT_OTLP_EXPORT_TIMEOUT, "input: {invalid}");
            assert!(
                capture.output().contains("OTEL_EXPORTER_OTLP_TIMEOUT"),
                "expected warning for {invalid}"
            );
        }

        let capture = LogCapture::start();
        let cfg = OtlpConfig::resolve(
            None,
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_TIMEOUT", FORGED)]),
        )
        .unwrap();
        assert_eq!(cfg.timeout, DEFAULT_OTLP_EXPORT_TIMEOUT);
        capture.assert_escaped();
    }

    #[test]
    fn otlp_protocol_warns_only_on_non_grpc_values() {
        for silent in [None, Some(""), Some("   "), Some("grpc"), Some(" GRPC ")] {
            let capture = LogCapture::start();
            let cfg = match silent {
                Some(v) => {
                    OtlpConfig::resolve(None, 512, env_map(&[("OTEL_EXPORTER_OTLP_PROTOCOL", v)]))
                        .unwrap()
                }
                None => OtlpConfig::resolve(None, 512, env_map(&[])).unwrap(),
            };
            assert_eq!(cfg.endpoint, DEFAULT_OTLP_ENDPOINT);
            assert!(
                capture.output().is_empty(),
                "unexpected warning for {silent:?}: {}",
                capture.output()
            );
        }

        let capture = LogCapture::start();
        let cfg = OtlpConfig::resolve(
            None,
            512,
            env_map(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ]),
        )
        .unwrap();
        assert_eq!(cfg.endpoint, "http://collector:4317");
        let output = capture.output();
        assert!(output.contains("OTEL_EXPORTER_OTLP_PROTOCOL"), "{output}");
        assert!(output.contains("http/protobuf"), "{output}");

        let capture = LogCapture::start();
        let _ = OtlpConfig::resolve(
            None,
            512,
            env_map(&[("OTEL_EXPORTER_OTLP_PROTOCOL", FORGED)]),
        )
        .unwrap();
        capture.assert_escaped();
    }

    #[tokio::test]
    async fn connect_lazy_validates_uri_and_never_leaks_credentials() {
        for valid in [
            "http://localhost:4317",
            "HTTP://127.0.0.1:4317",
            "http://[::1]:4317",
            "http://otlp.example.com/v1",
            "http://otlp.example.com:4317/v1",
        ] {
            let cfg = OtlpConfig {
                endpoint: valid.into(),
                ..OtlpConfig::default()
            };
            assert!(cfg.connect_lazy().is_ok(), "expected valid URI: {valid}");
        }

        let https_cfg = OtlpConfig {
            endpoint: "https://user:s3cr3t@otlp.example.com:4317/v1".into(),
            ..OtlpConfig::default()
        };
        let err = https_cfg.connect_lazy().unwrap_err().to_string();
        assert!(err.contains("TLS is not supported"), "{err}");
        assert!(!err.contains("s3cr3t"), "{err}");
        assert!(!err.contains("user"), "{err}");

        for invalid in [
            "localhost:4317",
            "grpc://localhost:4317",
            "http:///v1",
            "http://user:pass@/",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:0",
            "http://127.0.0.1:",
            "http://127.0.0.1:non-numeric",
            "http://[::1]:65536",
            "http://[::1]:",
            "http://[::1]suffix:65536",
            "http://[::1]suffix",
            "http://[]:4317",
            "http://[not-ipv6]:4317",
            "unix:",
            "unix://",
            "unix:/tmp/otlp.sock",
            "unix:///tmp/otlp.sock",
            "unix://?api_key=secret",
            "unix:?api_key=secret",
            "unix:///tmp/conduit.sock?api_key=secret",
            "unix:///tmp/conduit.sock#frag",
            "not a uri",
        ] {
            let cfg = OtlpConfig {
                endpoint: invalid.into(),
                ..OtlpConfig::default()
            };
            assert!(
                cfg.connect_lazy().is_err(),
                "expected invalid URI: {invalid}"
            );
        }

        for secret_endpoint in [
            "ftp://myuser:s3cr3t@otlp.example.com:4317",
            "myuser:s3cr3t@otlp.example.com:4317",
            "myuser:s3cr3t@host/bad path",
            "http://myuser:s3cr3t@127.0.0.1:65536",
            "http://myuser:s3cr3t@[::1]suffix:65536",
            "http://myuser:s3cr3t@[not-ipv6]:4317",
            "unix://?myuser=s3cr3t",
            "unix:///tmp/conduit.sock?myuser=s3cr3t",
            "unix://myuser:s3cr3t@collector/conduit.sock",
        ] {
            let cfg = OtlpConfig {
                endpoint: secret_endpoint.into(),
                ..OtlpConfig::default()
            };
            let err = cfg.connect_lazy().unwrap_err().to_string();
            assert!(
                !err.contains("s3cr3t"),
                "leaked password for {secret_endpoint}: {err}"
            );
            assert!(
                !err.contains("myuser"),
                "leaked user for {secret_endpoint}: {err}"
            );
            assert!(
                !err.contains("not-ipv6"),
                "leaked host for {secret_endpoint}: {err}"
            );
        }

        let forged_cfg = OtlpConfig {
            endpoint: format!("ftp://{FORGED}"),
            ..OtlpConfig::default()
        };
        let err = forged_cfg.connect_lazy().unwrap_err().to_string();
        assert!(!err.contains('\n'), "{err}");
        assert!(!err.contains("FORGED"), "{err}");
    }
}
