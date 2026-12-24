// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Checked conversions from protobuf `Timestamp` and `Duration` fields.

const NANOS_PER_SEC: i64 = 1_000_000_000;
const MILLIS_PER_SEC: i64 = 1_000;
const NANOS_PER_MILLI: i64 = 1_000_000;
const MAX_NANOS: i32 = 999_999_999;
// Spec: https://github.com/protocolbuffers/protobuf/blob/v29.3/src/google/protobuf/duration.proto#L102-L113
const MAX_DURATION_SECONDS: i64 = 315_576_000_000;

/// Convert a protobuf `Timestamp` (`seconds`, `nanos`) to nanoseconds since the
/// Unix epoch. Returns `None` when `nanos` is outside `0..1_000_000_000` or the
/// result overflows `i64`.
// Spec: https://github.com/protocolbuffers/protobuf/blob/v29.3/src/google/protobuf/timestamp.proto#L130-L141
pub(crate) fn timestamp_to_nanos(seconds: i64, nanos: i32) -> Option<i64> {
    if !(0..=MAX_NANOS).contains(&nanos) {
        return None;
    }
    let total = i128::from(seconds) * i128::from(NANOS_PER_SEC) + i128::from(nanos);
    i64::try_from(total).ok()
}

/// Convert a protobuf `Duration` (`seconds`, `nanos`) to nanoseconds.
/// Returns `None` when `seconds` or `nanos` is outside protobuf `Duration`
/// bounds, `nanos` has a sign opposite `seconds`, or the result overflows `i64`.
// Spec: https://github.com/protocolbuffers/protobuf/blob/v29.3/src/google/protobuf/duration.proto#L99-L115
pub(crate) fn duration_to_nanos(seconds: i64, nanos: i32) -> Option<i64> {
    if !is_valid_duration_parts(seconds, nanos) {
        return None;
    }
    seconds
        .checked_mul(NANOS_PER_SEC)?
        .checked_add(i64::from(nanos))
}

/// Convert a protobuf `Duration` (`seconds`, `nanos`) to whole milliseconds
/// (truncated toward zero). Returns `None` when `seconds` or `nanos` is outside
/// protobuf `Duration` bounds, `nanos` has a sign opposite `seconds`, or the
/// result overflows `i64`.
pub(crate) fn duration_to_ms(seconds: i64, nanos: i32) -> Option<i64> {
    if !is_valid_duration_parts(seconds, nanos) {
        return None;
    }
    seconds
        .checked_mul(MILLIS_PER_SEC)?
        .checked_add(i64::from(nanos) / NANOS_PER_MILLI)
}

fn is_valid_duration_parts(seconds: i64, nanos: i32) -> bool {
    (-MAX_DURATION_SECONDS..=MAX_DURATION_SECONDS).contains(&seconds)
        && (-MAX_NANOS..=MAX_NANOS).contains(&nanos)
        && !((seconds > 0 && nanos < 0) || (seconds < 0 && nanos > 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_to_nanos_valid_and_boundaries() {
        assert_eq!(timestamp_to_nanos(0, 0), Some(0));
        assert_eq!(timestamp_to_nanos(1, 500_000_000), Some(1_500_000_000));
        assert_eq!(timestamp_to_nanos(-1, 500_000_000), Some(-500_000_000));
        assert_eq!(
            timestamp_to_nanos(9_223_372_036, 854_775_807),
            Some(i64::MAX)
        );
        assert_eq!(
            timestamp_to_nanos(-9_223_372_037, 145_224_192),
            Some(i64::MIN)
        );
        assert_eq!(
            timestamp_to_nanos(-9_223_372_036, 0),
            Some(-9_223_372_036_000_000_000)
        );
    }

    #[test]
    fn timestamp_to_nanos_rejects_overflow_and_out_of_range_nanos() {
        assert_eq!(timestamp_to_nanos(i64::MAX, 0), None);
        assert_eq!(timestamp_to_nanos(i64::MIN, 0), None);
        assert_eq!(timestamp_to_nanos(9_223_372_036, 854_775_808), None);
        assert_eq!(timestamp_to_nanos(-9_223_372_037, 145_224_191), None);
        assert_eq!(timestamp_to_nanos(-9_223_372_037, 0), None);
        assert_eq!(timestamp_to_nanos(0, -1), None);
        assert_eq!(timestamp_to_nanos(0, 1_000_000_000), None);
        assert_eq!(timestamp_to_nanos(0, i32::MIN), None);
        assert_eq!(timestamp_to_nanos(0, i32::MAX), None);
    }

    #[test]
    fn duration_to_nanos_valid_and_boundaries() {
        assert_eq!(duration_to_nanos(0, 0), Some(0));
        assert_eq!(duration_to_nanos(2, 250_000_000), Some(2_250_000_000));
        assert_eq!(duration_to_nanos(-2, -250_000_000), Some(-2_250_000_000));
        assert_eq!(duration_to_nanos(0, -500_000_000), Some(-500_000_000));
        assert_eq!(
            duration_to_nanos(9_223_372_036, 854_775_807),
            Some(i64::MAX)
        );
        assert_eq!(
            duration_to_nanos(-9_223_372_036, -854_775_808),
            Some(i64::MIN)
        );
    }

    #[test]
    fn duration_to_nanos_rejects_overflow_out_of_range_and_mixed_sign() {
        assert_eq!(duration_to_nanos(i64::MAX, 0), None);
        assert_eq!(duration_to_nanos(i64::MIN, 0), None);
        assert_eq!(duration_to_nanos(9_223_372_036, 854_775_808), None);
        assert_eq!(duration_to_nanos(-9_223_372_036, -854_775_809), None);
        assert_eq!(duration_to_nanos(0, 1_000_000_000), None);
        assert_eq!(duration_to_nanos(0, -1_000_000_000), None);
        assert_eq!(duration_to_nanos(0, i32::MAX), None);
        assert_eq!(duration_to_nanos(0, i32::MIN), None);
        assert_eq!(duration_to_nanos(1, -1), None);
        assert_eq!(duration_to_nanos(-1, 1), None);
    }

    #[test]
    fn duration_to_ms_valid_and_rejects_overflow_and_out_of_range() {
        assert_eq!(duration_to_ms(0, 0), Some(0));
        assert_eq!(duration_to_ms(1, 250_000_000), Some(1_250));
        assert_eq!(duration_to_ms(-1, -250_000_000), Some(-1_250));
        assert_eq!(
            duration_to_ms(315_576_000_000, 999_000_000),
            Some(315_576_000_000_999)
        );
        assert_eq!(
            duration_to_ms(-315_576_000_000, -999_000_000),
            Some(-315_576_000_000_999)
        );
        assert_eq!(duration_to_ms(315_576_000_001, 0), None);
        assert_eq!(duration_to_ms(-315_576_000_001, 0), None);
        assert_eq!(duration_to_ms(i64::MAX, 0), None);
        assert_eq!(duration_to_ms(i64::MIN, 0), None);
        assert_eq!(duration_to_ms(0, i32::MAX), None);
        assert_eq!(duration_to_ms(0, i32::MIN), None);
        assert_eq!(duration_to_ms(1, -1_000_000), None);
        assert_eq!(duration_to_ms(-1, 1_000_000), None);
    }
}
