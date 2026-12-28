// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! OTel mapper – BEP events → OpenTelemetry spans.

pub mod config;
pub mod export;
pub mod mapper;
pub mod span;
pub mod attributes {
    pub use conduit_otel_attributes::*;
}
pub mod redact {
    pub use conduit_otel_redact::*;
}

pub use config::{
    DEFAULT_OTLP_ENDPOINT, DEFAULT_OTLP_EXPORT_TIMEOUT, DEFAULT_OTLP_MAX_EXPORT_BATCH_SIZE,
    DEFAULT_SERVICE_NAME, OtlpConfig, ResourceConfig,
};
pub use export::{ExportConfig, Exporter};
pub use mapper::{ActionCompletedEvent, LogMode, OtelMapper, TestResultEvent};
pub use redact::{DEFAULT_REDACT_PATTERNS, Redactor};
