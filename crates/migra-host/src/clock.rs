//! UTC timestamps from the actual host clock. Wall time never substitutes for
//! the independent monotonic deadlines used by execution and credential leases.
use migra_core::{ScalarSemantics, StandardScalars, Timestamp};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockFailure {
    BeforeEpoch,
    OutOfRange,
    InvalidTimestamp,
}
pub struct HostTime {
    pub utc: Timestamp,
    /// The wall-clock observation occurred within this monotonic interval.
    pub observed_before: Instant,
    pub observed_after: Instant,
}
pub fn observe() -> Result<HostTime, ClockFailure> {
    let observed_before = Instant::now();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ClockFailure::BeforeEpoch)?;
    let observed_after = Instant::now();
    Ok(HostTime {
        utc: from_unix(wall.as_secs(), wall.subsec_nanos())?,
        observed_before,
        observed_after,
    })
}
fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}
/// A bounded Gregorian conversion avoids introducing a clock/date runtime just
/// to encode UTC. Years outside the scalar contract are explicitly rejected.
pub fn from_unix(seconds: u64, nanoseconds: u32) -> Result<Timestamp, ClockFailure> {
    if seconds > 253_402_300_799 || nanoseconds >= 1_000_000_000 {
        return Err(ClockFailure::OutOfRange);
    }
    let mut days = seconds / 86_400;
    let mut year = 1970;
    loop {
        let length = if leap(year) { 366 } else { 365 };
        if days < length {
            break;
        }
        days -= length;
        year += 1;
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while days >= months[month] {
        days -= months[month];
        month += 1;
    }
    let within = seconds % 86_400;
    let mut text = format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        month + 1,
        days + 1,
        within / 3600,
        (within / 60) % 60,
        within % 60
    );
    if nanoseconds != 0 {
        text.push('.');
        text.push_str(format!("{nanoseconds:09}").trim_end_matches('0'));
    }
    text.push('Z');
    StandardScalars
        .timestamp(text)
        .map_err(|_| ClockFailure::InvalidTimestamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utc_handles_epoch_leap_days_century_rules_and_fractional_seconds() {
        for (seconds, nanos, expected) in [
            (0, 0, "1970-01-01T00:00:00Z"),
            (951_782_400, 123_400_000, "2000-02-29T00:00:00.1234Z"),
            (4_107_542_400, 1, "2100-03-01T00:00:00.000000001Z"),
            (
                253_402_300_799,
                999_999_999,
                "9999-12-31T23:59:59.999999999Z",
            ),
        ] {
            assert_eq!(from_unix(seconds, nanos).unwrap().as_str(), expected);
        }
        assert_eq!(from_unix(253_402_300_800, 0), Err(ClockFailure::OutOfRange));
        assert_eq!(from_unix(0, 1_000_000_000), Err(ClockFailure::OutOfRange));
    }
}
