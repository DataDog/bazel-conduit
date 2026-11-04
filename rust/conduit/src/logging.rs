// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2026 Datadog, Inc.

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
        output.push_str("…");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_log_forging_characters() {
        assert_eq!(safe("label\nforged\r\x1b[31m"), "label\\nforged\\r\\u{1b}[31m");
    }
}
