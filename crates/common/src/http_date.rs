use std::time::SystemTime;

use time::OffsetDateTime;

/// `time` as an HTTP `Date` field.
pub fn http_date(time: SystemTime) -> String {
    let at = OffsetDateTime::from(time);
    let (year, month, day) = at.to_calendar_date();
    let (hour, minute, second) = at.to_hms();
    format!(
        "{:.3}, {day:02} {month:.3} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        at.weekday()
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn dates_are_written_as_rfc_9110_has_them() {
        for (secs, want) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (1_709_210_096, "Thu, 29 Feb 2024 12:34:56 GMT"),
            (1_709_251_200, "Fri, 01 Mar 2024 00:00:00 GMT"),
        ] {
            let at = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(http_date(at), want);
        }
    }
}
