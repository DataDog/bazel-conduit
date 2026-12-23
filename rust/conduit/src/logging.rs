// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use std::fmt::Write;

const MAX_LOG_VALUE_CHARS: usize = 4096;

/// Neutralize control characters in data received from BES clients or OTLP peers.
pub fn safe(value: &str) -> String {
    let mut output = String::with_capacity(value.len().min(MAX_LOG_VALUE_CHARS));
    let mut truncated = false;
    for (index, ch) in value.chars().enumerate() {
        if index == MAX_LOG_VALUE_CHARS {
            truncated = true;
            break;
        }
        match ch {
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(output, "\\u{{{:x}}}", ch as u32);
            }
            ch => output.push(ch),
        }
    }
    if truncated {
        output.push('…');
    }
    output
}

/// Untrusted test input that would start a log line of its own if logged raw.
#[cfg(test)]
pub(crate) const FORGED: &str = "x\nFORGED record\r\x1b[31m";

/// Captures `tracing` output on this thread until dropped.
#[cfg(test)]
pub(crate) struct LogCapture {
    buffer: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

#[cfg(test)]
impl LogCapture {
    pub(crate) fn start() -> Self {
        #[derive(Clone)]
        struct Writer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = std::sync::Arc::default();
        let writer = Writer(std::sync::Arc::clone(&buffer));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        Self {
            buffer,
            _guard: tracing::subscriber::set_default(subscriber),
        }
    }

    pub(crate) fn output(&self) -> String {
        String::from_utf8_lossy(&self.buffer.lock().unwrap()).into_owned()
    }

    /// Asserts `FORGED` was logged, escaped, without forging a record.
    pub(crate) fn assert_escaped(&self) {
        let logs = self.output();
        assert!(
            logs.contains("x\\nFORGED"),
            "expected escaped input in:\n{logs}"
        );
        assert!(
            !logs.lines().any(|l| l.starts_with("FORGED")),
            "forged log line:\n{logs}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_log_forging_characters() {
        assert_eq!(
            safe("label\nforged\r\x1b[31m"),
            "label\\nforged\\r\\u{1b}[31m"
        );
    }

    #[test]
    fn capture_detects_raw_untrusted_values() {
        let capture = LogCapture::start();
        tracing::info!(value = %FORGED, "raw");
        let logs = capture.output();
        assert!(logs.lines().any(|l| l.starts_with("FORGED")), "{logs}");
    }
}
