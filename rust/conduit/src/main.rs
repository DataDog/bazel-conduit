// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use clap::{Args, Parser, Subcommand};
use conduit_lib::bep::{EventRouter, replay};
use conduit_lib::grpc::{DEFAULT_MAX_SESSIONS, run_server};
use conduit_lib::logging::safe;
use conduit_lib::otel::{
    DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE, DEFAULT_REDACT_PATTERNS, ExportConfig, Exporter, LogMode,
    OtlpConfig, Redactor, ResourceConfig,
};
use conduit_lib::state::{
    DEFAULT_MAX_ACTION_SPANS, DEFAULT_TRACE_MIN_DURATION_MS, TracePolicy, TraceProfile,
};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tracing::{Level, info, warn};
use tracing_subscriber::FmtSubscriber;

/// BEP to OpenTelemetry trace converter
#[derive(Parser, Debug)]
#[command(name = "conduit", version)]
#[command(about = "Convert Bazel Build Event Protocol events to OpenTelemetry traces")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the BES gRPC server; point Bazel at it with
    /// `--bes_backend=grpc://127.0.0.1:<port>`.
    Serve {
        /// gRPC server port
        #[arg(short = 'p', long, default_value = "8080")]
        port: u16,

        /// Bind address. Defaults to loopback because conduit has no auth
        /// or TLS; any other address must be paired with external access
        /// control (firewall, sidecar mTLS, network policy).
        #[arg(long, value_name = "IP", default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        listen_addr: IpAddr,

        /// Maximum concurrent BES invocations handled by the server. Excess
        /// new sessions are rejected with RESOURCE_EXHAUSTED; resuming an
        /// already-live invocation is never blocked by this cap.
        #[arg(long, value_name = "COUNT", default_value_t = const { NonZeroUsize::new(DEFAULT_MAX_SESSIONS).unwrap() })]
        max_sessions: NonZeroUsize,

        #[command(flatten)]
        common: Common,
    },
    /// Replay a binary BEP file written with `--build_event_binary_file`.
    Replay {
        file: PathBuf,

        #[command(flatten)]
        common: Common,
    },
}

#[derive(Args, Debug)]
struct Common {
    /// Export mode: none, stdout (OTLP-JSON lines), otlp (gRPC)
    #[arg(long, default_value = "none")]
    export: String,

    /// OpenTelemetry `service.name` resource attribute (overrides
    /// `OTEL_SERVICE_NAME` and `service.name` in `OTEL_RESOURCE_ATTRIBUTES`;
    /// defaults to `bazel`).
    #[arg(long, value_name = "NAME")]
    service_name: Option<String>,

    /// OTLP gRPC endpoint used when `--export=otlp` (overrides
    /// `OTEL_EXPORTER_OTLP_ENDPOINT`; defaults to `http://localhost:4317`).
    #[arg(long, value_name = "URL")]
    otlp_endpoint: Option<String>,

    /// Max spans per OTLP export RPC. Keep below the receiver's gRPC
    /// `max_recv_msg_size` (4 MiB default) to avoid RESOURCE_EXHAUSTED.
    #[arg(long, default_value_t = const { NonZeroUsize::new(DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE).unwrap() })]
    otlp_max_export_batch_size: NonZeroUsize,

    /// Log level (trace, debug, info, warn, error)
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Disable in-process scrubbing of `--client_env=NAME=VALUE` style flags
    /// in command-line span attributes. Use only when the receiving backend
    /// is fully trusted (or has its own scrubbing layer).
    #[arg(long, default_value_t = false)]
    no_redact: bool,

    /// Case-insensitive substring(s) marking an env-var name as sensitive.
    /// Repeatable. When omitted, conduit uses a built-in default list
    /// (TOKEN, SECRET, PASSWORD, …). When provided at least once, the
    /// supplied list fully replaces the default.
    #[arg(long = "redact-name-pattern", value_name = "SUBSTR")]
    redact_name_patterns: Vec<String>,

    /// Enrich actions with per-spawn detail from Bazel's compact execution
    /// log (`--execution_log_compact_file`). Off by default: conduit ignores
    /// the exec log even when the build writes one.
    #[arg(long, default_value_t = false)]
    exec_log: bool,

    /// Trusted root for local workspace metadata and compact exec-log reads.
    /// Paths supplied by BES clients must resolve beneath this directory.
    /// Unset, each build's own workspace (from BEP) is its trusted root. For
    /// linked worktrees, choose a common ancestor of the worktree and main
    /// checkout to retain Git repository metadata.
    #[arg(long, value_name = "DIR")]
    workspace_root: Option<PathBuf>,

    /// Per-message cap (in MiB) on length-delimited entries in Bazel's
    /// `--execution_log_{binary,compact}_file`. A malformed varint length
    /// prefix would otherwise be fed straight to `Vec::resize`. The default
    /// (64 MiB) is ~10x the largest realistic entry; bump it only when
    /// ingesting pathological logs.
    #[arg(long, value_name = "MIB", default_value_t = const { NonZeroU32::new(64).unwrap() })]
    exec_log_max_message_mib: NonZeroU32,

    /// Cap (in MiB) on total *decompressed* bytes pulled out of a compact
    /// execution log's zstd frame. The per-message cap above only bounds
    /// one entry; this one bounds the overall stream so a tiny malicious
    /// frame can't expand to GiB of valid-but-bogus messages. Default
    /// (2 GiB) is ~4x the largest realistic decompressed compact log.
    #[arg(long, value_name = "MIB", default_value_t = const { NonZeroU32::new(2048).unwrap() })]
    exec_log_max_decompressed_mib: NonZeroU32,

    /// Trace verbosity: `lightweight` (default) or `full`.
    ///
    /// `full` emits a span per action/spawn/target. `lightweight` keeps
    /// failed actions plus the `--max-action-spans` slowest successful ones,
    /// and only the targets they belong to; aggregate metrics stay on the
    /// root span either way.
    #[arg(long, default_value = "lightweight")]
    trace_profile: String,

    /// Lightweight only: minimum duration (ms) for a successful, cache-hit
    /// spawn to keep its span. Failed and cache-missed spawns are kept.
    #[arg(long, default_value_t = DEFAULT_TRACE_MIN_DURATION_MS)]
    trace_min_duration_ms: i64,

    /// Lightweight only: how many successful actions (the slowest) keep
    /// their span per invocation.
    #[arg(long, default_value_t = DEFAULT_MAX_ACTION_SPANS)]
    max_action_spans: usize,

    /// Which Bazel console output becomes OTLP log records: `errors`
    /// (ERROR/FAIL/WARNING blocks and failed test output), `all`, or `none`.
    /// Records are capped at 64 KiB and 256 per invocation.
    #[arg(long, default_value = "errors")]
    logs: String,
}

impl Common {
    fn resolve_export_config(
        &self,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<ExportConfig> {
        if let Some(raw) = self.service_name.as_deref() {
            anyhow::ensure!(!raw.trim().is_empty(), "--service-name must not be empty");
        }
        if let Some(raw) = self.otlp_endpoint.as_deref() {
            anyhow::ensure!(!raw.trim().is_empty(), "--otlp-endpoint must not be empty");
        }
        match self.export.as_str() {
            "none" => Ok(ExportConfig::None),
            "stdout" => Ok(ExportConfig::Stdout {
                resource: ResourceConfig::resolve(self.service_name.as_deref(), env)?,
            }),
            "otlp" => {
                let resource = ResourceConfig::resolve(self.service_name.as_deref(), &env)?;
                let otlp = OtlpConfig::resolve(
                    self.otlp_endpoint.as_deref(),
                    self.otlp_max_export_batch_size.get(),
                    &env,
                )?;
                otlp.validate_endpoint()?;
                Ok(ExportConfig::Otlp { otlp, resource })
            }
            other => anyhow::bail!("invalid --export '{other}' (expected none, stdout or otlp)"),
        }
    }

    fn build_redactor(&self) -> Redactor {
        if self.no_redact {
            return Redactor::disabled();
        }
        if self.redact_name_patterns.is_empty() {
            return Redactor::new(true, DEFAULT_REDACT_PATTERNS.iter().copied());
        }
        Redactor::new(true, self.redact_name_patterns.iter().map(String::as_str))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let args = match &cli.command {
        Command::Serve { common, .. } | Command::Replay { common, .. } => common,
    };

    let level = match args.log_level.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "info" => Level::INFO,
        "warn" => Level::WARN,
        "error" => Level::ERROR,
        other => anyhow::bail!(
            "invalid --log-level '{other}' (expected trace, debug, info, warn or error)"
        ),
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(level)
        .with_target(true)
        .with_writer(std::io::stderr)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    info!("Conduit - BEP to OpenTelemetry converter");
    info!("Log level: {}", args.log_level);

    let export_config = args.resolve_export_config(|key| std::env::var(key).ok())?;
    info!(mode = %safe(&format_export_config(&export_config)), "Export mode configured");

    let redactor = args.build_redactor();
    if redactor.is_enabled() {
        info!("Command-line redaction: enabled");
    } else {
        info!("Command-line redaction: DISABLED — secrets in --client_env may leak to traces");
    }

    let exec_log_max_message_bytes =
        (args.exec_log_max_message_mib.get() as usize).saturating_mul(1024 * 1024);
    let exec_log_max_decompressed_bytes =
        (args.exec_log_max_decompressed_mib.get() as usize).saturating_mul(1024 * 1024);
    let workspace_root = match &args.workspace_root {
        Some(dir) => {
            let root = dir.canonicalize().map_err(|err| {
                anyhow::anyhow!("invalid --workspace-root '{}': {err}", dir.display())
            })?;
            if !root.is_dir() {
                anyhow::bail!(
                    "invalid --workspace-root '{}': not a directory",
                    dir.display()
                );
            }
            Some(root)
        }
        None => None,
    };
    if args.exec_log {
        info!(
            "Execution log enrichment: enabled ({} MiB per message, {} MiB decompressed total)",
            args.exec_log_max_message_mib, args.exec_log_max_decompressed_mib
        );
    }

    let trace_profile = TraceProfile::parse(&args.trace_profile).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid --trace-profile '{}' (expected lightweight or full)",
            args.trace_profile
        )
    })?;
    let trace_policy = TracePolicy::new(
        trace_profile,
        args.trace_min_duration_ms,
        args.max_action_spans,
    );
    info!("Trace profile: {trace_policy}");
    let log_mode = LogMode::parse(&args.logs).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid --logs '{}' (expected errors, all or none)",
            args.logs
        )
    })?;
    info!("Logs: {log_mode}");

    let exporter = Exporter::start(&export_config)?;
    let export = exporter.as_ref().map(|e| (e.tracer(), e.logger()));
    let exec_log = args.exec_log;
    let make_router = move || {
        let router = EventRouter::new()
            .with_exec_log(exec_log)
            .with_workspace_root(workspace_root.clone())
            .with_redactor(redactor.clone())
            .with_exec_log_max_message_bytes(exec_log_max_message_bytes)
            .with_exec_log_max_decompressed_bytes(exec_log_max_decompressed_bytes)
            .with_trace_policy(trace_policy)
            .with_log_mode(log_mode);
        match &export {
            Some((tracer, logger)) => router.with_export(tracer.clone(), logger.clone()),
            None => router,
        }
    };

    // Spans already queued must still flush when the command fails.
    let result = match cli.command {
        Command::Replay { file, .. } => {
            let mut router = make_router();
            let replayed = File::open(&file)
                .map_err(anyhow::Error::from)
                .and_then(|f| Ok(replay(f, &mut router)?));
            router.drain_exec_log().await;
            router.finish();
            // Flush even a partial replay, preserving the original read error.
            let flushed = match exporter {
                Some(exporter) => exporter.finish_replay().await,
                None => Ok(()),
            };
            let count = replayed?;
            flushed?;
            info!(
                count,
                file = %safe(&file.display().to_string()),
                summary = %safe(&router.summary().to_string()),
                "Replay completed"
            );
            return Ok(());
        }
        Command::Serve {
            port,
            listen_addr,
            max_sessions,
            ..
        } => {
            serve(
                SocketAddr::new(listen_addr, port),
                max_sessions.get(),
                make_router,
            )
            .await
        }
    };

    if let Some(exporter) = exporter {
        exporter.shutdown().await;
    }
    result
}

async fn serve(
    addr: SocketAddr,
    max_sessions: usize,
    make_router: impl Fn() -> EventRouter + Send + Sync + 'static,
) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        warn!(
            %addr,
            "Binding gRPC server to a non-loopback address. Conduit has no auth or TLS; \
             ensure access is restricted via firewall / sidecar / network policy."
        );
    }
    #[cfg(unix)]
    let shutdown = {
        let mut sigterm = signal(SignalKind::terminate())?;
        async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => info!("SIGINT received, shutting down"),
                _ = sigterm.recv() => info!("SIGTERM received, shutting down"),
            }
        }
    };
    #[cfg(not(unix))]
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
        info!("Ctrl+C received, shutting down");
    };
    run_server(addr, max_sessions, make_router, shutdown).await
}

fn format_export_config(config: &ExportConfig) -> String {
    fn service_name(resource: &ResourceConfig) -> &str {
        resource
            .log_service_name()
            .unwrap_or("<from OTEL_RESOURCE_ATTRIBUTES>")
    }
    match config {
        ExportConfig::None => "None".to_string(),
        ExportConfig::Stdout { resource } => format!(
            "Stdout {{ service_name: {:?}, resource_attributes: {} }}",
            service_name(resource),
            resource.attributes.len(),
        ),
        ExportConfig::Otlp { otlp, resource } => format!(
            "Otlp {{ endpoint: {:?}, timeout_ms: {}, max_export_batch_size: {}, service_name: {:?}, resource_attributes: {} }}",
            otlp.redacted_endpoint(),
            otlp.timeout.as_millis(),
            otlp.max_export_batch_size,
            service_name(resource),
            resource.attributes.len(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    fn parse_common(args: &[&str]) -> Common {
        match Cli::try_parse_from(args).unwrap().command {
            Command::Serve { common, .. } | Command::Replay { common, .. } => common,
        }
    }

    #[test]
    fn startup_export_config_log_strips_otlp_endpoint_credentials() {
        let resource = ResourceConfig::resolve(
            Some("bazel-ci"),
            env_map(&[("OTEL_RESOURCE_ATTRIBUTES", "secret.tag=s3cr3t_attr")]),
        )
        .unwrap();
        let otlp = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "http://myuser:s3cr3t@otlp.example.com:4317/v1".to_string(),
                timeout: Duration::from_millis(3500),
                max_export_batch_size: 512,
            },
            resource: resource.clone(),
        };
        let rendered = format_export_config(&otlp);
        assert!(!rendered.contains("s3cr3t"), "{rendered}");
        assert!(!rendered.contains("myuser"), "{rendered}");
        assert!(!rendered.contains("secret.tag"), "{rendered}");
        assert_eq!(
            rendered,
            "Otlp { endpoint: \"http://otlp.example.com:4317\", timeout_ms: 3500, max_export_batch_size: 512, service_name: \"bazel-ci\", resource_attributes: 1 }"
        );
        assert_eq!(format_export_config(&ExportConfig::None), "None");
        assert_eq!(
            format_export_config(&ExportConfig::Stdout { resource }),
            "Stdout { service_name: \"bazel-ci\", resource_attributes: 1 }"
        );

        let with_query = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "http://127.0.0.1:4317/v1?api_key=review-marker#frag".to_string(),
                ..OtlpConfig::default()
            },
            resource: ResourceConfig::default(),
        };
        let rendered = format_export_config(&with_query);
        assert!(!rendered.contains("api_key"), "{rendered}");
        assert!(!rendered.contains("review-marker"), "{rendered}");
        assert!(!rendered.contains("frag"), "{rendered}");
        assert!(
            rendered.contains("endpoint: \"http://127.0.0.1:4317\""),
            "{rendered}"
        );

        let valid_unix = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "unix:///tmp/otlp.sock".to_string(),
                ..OtlpConfig::default()
            },
            resource: ResourceConfig::default(),
        };
        assert!(format_export_config(&valid_unix).contains("endpoint: \"unix:///tmp/otlp.sock\""));

        let unix_with_creds = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "unix://review-user:review-password@collector/conduit.sock".to_string(),
                ..OtlpConfig::default()
            },
            resource: ResourceConfig::default(),
        };
        let rendered = format_export_config(&unix_with_creds);
        assert!(!rendered.contains("review-user"), "{rendered}");
        assert!(!rendered.contains("review-password"), "{rendered}");
        assert!(
            rendered.contains("endpoint: \"unix://collector/conduit.sock\""),
            "{rendered}"
        );

        let unix_with_query = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "unix:///tmp/otlp.sock?api_key=review-marker#frag".to_string(),
                ..OtlpConfig::default()
            },
            resource: ResourceConfig::default(),
        };
        let rendered = format_export_config(&unix_with_query);
        assert!(!rendered.contains("api_key"), "{rendered}");
        assert!(!rendered.contains("review-marker"), "{rendered}");
        assert!(rendered.contains("endpoint: \"<invalid>\""), "{rendered}");

        let schemeless = ExportConfig::Otlp {
            otlp: OtlpConfig {
                endpoint: "myuser:s3cr3t@otlp.example.com:4317".to_string(),
                ..OtlpConfig::default()
            },
            resource: ResourceConfig::default(),
        };
        let rendered = format_export_config(&schemeless);
        assert!(!rendered.contains("s3cr3t"), "{rendered}");
        assert!(!rendered.contains("myuser"), "{rendered}");
        assert!(rendered.contains("endpoint: \"<invalid>\""), "{rendered}");
    }

    #[test]
    fn resource_attribute_derived_service_name_is_exported_but_omitted_from_startup_log() {
        let env = env_map(&[(
            "OTEL_RESOURCE_ATTRIBUTES",
            "service.name=s3cr3t-from-attrs,env=ci",
        )]);
        let cfg = parse_common(&["conduit", "serve", "--export=stdout"])
            .resolve_export_config(&env)
            .unwrap();
        let ExportConfig::Stdout { ref resource } = cfg else {
            panic!("expected Stdout, got {cfg:?}");
        };
        assert_eq!(resource.service_name, "s3cr3t-from-attrs");
        assert!(
            resource
                .to_key_values()
                .iter()
                .any(|kv| kv.key == "service.name" && kv.value.to_string() == "s3cr3t-from-attrs")
        );
        let rendered = format_export_config(&cfg);
        assert!(!rendered.contains("s3cr3t-from-attrs"), "{rendered}");
        assert!(
            rendered.contains("<from OTEL_RESOURCE_ATTRIBUTES>"),
            "{rendered}"
        );
    }

    #[test]
    fn cli_flags_override_otel_env_vars() {
        let env = env_map(&[
            ("OTEL_SERVICE_NAME", "env-svc"),
            ("OTEL_RESOURCE_ATTRIBUTES", "service.name=attr-svc,env=ci"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://env-host:4317"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "4500"),
        ]);

        let from_env = parse_common(&["conduit", "serve", "--export=otlp"])
            .resolve_export_config(&env)
            .unwrap();
        match from_env {
            ExportConfig::Otlp { otlp, resource } => {
                assert_eq!(otlp.endpoint, "http://env-host:4317");
                assert_eq!(otlp.timeout, Duration::from_millis(4500));
                assert_eq!(resource.service_name, "env-svc");
                assert_eq!(resource.attributes, vec![("env".into(), "ci".into())]);
            }
            other => panic!("expected Otlp, got {other:?}"),
        }

        let explicit_defaults = parse_common(&[
            "conduit",
            "replay",
            "bep.bin",
            "--export=otlp",
            "--service-name=bazel",
            "--otlp-endpoint=http://localhost:4317",
        ])
        .resolve_export_config(&env)
        .unwrap();
        match explicit_defaults {
            ExportConfig::Otlp { otlp, resource } => {
                assert_eq!(otlp.endpoint, "http://localhost:4317");
                assert_eq!(resource.service_name, "bazel");
                assert_eq!(resource.attributes, vec![("env".into(), "ci".into())]);
            }
            other => panic!("expected Otlp, got {other:?}"),
        }

        assert!(
            parse_common(&["conduit", "serve", "--service-name", "   "])
                .resolve_export_config(&env)
                .is_err()
        );
        assert!(
            parse_common(&["conduit", "serve", "--export=otlp", "--otlp-endpoint", ""])
                .resolve_export_config(&env)
                .is_err()
        );
    }

    #[test]
    fn rejects_zero_for_positive_limit_flags() {
        for flag in [
            "--max-sessions",
            "--otlp-max-export-batch-size",
            "--exec-log-max-message-mib",
            "--exec-log-max-decompressed-mib",
        ] {
            assert!(
                Cli::try_parse_from(["conduit", "serve", flag, "0"]).is_err(),
                "{flag} 0 must fail CLI parsing"
            );
            assert!(
                Cli::try_parse_from(["conduit", "serve", flag, "1"]).is_ok(),
                "{flag} 1 must succeed CLI parsing"
            );
        }
    }
}
