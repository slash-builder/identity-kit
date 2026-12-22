//! Unix-second timestamps with RFC 3339 text on the wire.
//!
//! The identity service sends and expects RFC 3339 timestamps. The public types carry plain `u64` Unix seconds, so
//! this crate needs no date-and-time dependency; this module converts at the serde boundary only.

use serde::{de, Deserializer, Serializer};

/// Days since 1970-01-01 for a proleptic-Gregorian civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(y) => 29,
        _ => 28,
    }
}

/// Largest value [`format_rfc3339`] can render: `9999-12-31T23:59:59Z`.
pub(crate) const MAX_RFC3339_SECS: u64 = 253_402_300_799;

/// `YYYY-MM-DDTHH:MM:SSZ` for `secs`, or `None` past year 9999.
pub(crate) fn format_rfc3339(secs: u64) -> Option<String> {
    if secs > MAX_RFC3339_SECS {
        return None;
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

fn digits(b: &[u8]) -> Option<i64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    b.iter().try_fold(0i64, |a, d| {
        a.checked_mul(10)?.checked_add(i64::from(d - b'0'))
    })
}

/// Parse an RFC 3339 timestamp into Unix seconds (any fraction is truncated). Accepts `T`, `t` or a space between
/// date and time, `Z`/`z` or a `+HH:MM`/`-HH:MM` offset. Refuses a leap second (`:60`), a date that does not exist,
/// and an instant before 1970 or after year 9999.
pub(crate) fn parse_rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d) = (digits(&b[0..4])?, digits(&b[5..7])?, digits(&b[8..10])?);
    let (h, mi, sec) = (
        digits(&b[11..13])?,
        digits(&b[14..16])?,
        digits(&b[17..19])?,
    );
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || sec > 59
    {
        return None;
    }
    let mut i = 19;
    if b[i] == b'.' {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let offset_secs = match b.get(i..)? {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), rest @ ..] if rest.len() == 5 && rest[2] == b':' => {
            let (oh, om) = (digits(&rest[0..2])?, digits(&rest[3..5])?);
            if oh > 23 || om > 59 {
                return None;
            }
            let o = oh * 3600 + om * 60;
            if *sign == b'+' {
                o
            } else {
                -o
            }
        }
        _ => return None,
    };
    let local = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec;
    let utc = local - offset_secs;
    u64::try_from(utc).ok().filter(|v| *v <= MAX_RFC3339_SECS)
}

/// `#[serde(with = "crate::time::unix_secs")]`: a `u64` of Unix seconds that travels as RFC 3339 text.
pub(crate) mod unix_secs {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        let text = format_rfc3339(*v)
            .ok_or_else(|| serde::ser::Error::custom("timestamp is past the year 9999"))?;
        s.serialize_str(&text)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = u64;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an RFC 3339 timestamp string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
                parse_rfc3339(v)
                    .ok_or_else(|| E::custom(format!("not an RFC 3339 timestamp: {v:?}")))
            }
        }
        d.deserialize_str(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        for (text, secs) in [
            ("1970-01-01T00:00:00Z", 0u64),
            ("1970-01-01T00:00:01Z", 1),
            ("1999-12-31T23:59:59Z", 946_684_799),
            ("2000-01-01T00:00:00Z", 946_684_800),
            ("2000-02-29T12:00:00Z", 951_825_600),
            ("2024-02-29T00:00:00Z", 1_709_164_800),
            ("2026-12-20T10:20:30Z", 1_797_762_030),
            ("2038-01-19T03:14:08Z", 2_147_483_648),
            ("2106-02-07T06:28:16Z", 4_294_967_296),
            ("9999-12-31T23:59:59Z", MAX_RFC3339_SECS),
        ] {
            assert_eq!(parse_rfc3339(text), Some(secs), "{text}");
            assert_eq!(format_rfc3339(secs).as_deref(), Some(text), "{text}");
        }
    }

    #[test]
    fn offsets_fractions_and_separators() {
        let t = 1_797_762_030;
        for s in [
            "2026-12-20T10:20:30Z",
            "2026-12-20t10:20:30z",
            "2026-12-20 10:20:30Z",
            "2026-12-20T10:20:30.987654321Z",
            "2026-12-20T11:20:30+01:00",
            "2026-12-20T05:50:30-04:30",
        ] {
            assert_eq!(parse_rfc3339(s), Some(t), "{s}");
        }
        assert_eq!(parse_rfc3339("1970-01-01T01:00:00+01:00"), Some(0));
    }

    #[test]
    fn refuses_what_is_not_a_valid_timestamp() {
        for s in [
            "",
            "2026-12-20",
            "2026-12-20T10:20:30",
            "2026-12-20T10:20:30+0100",
            "2026-12-20T10:20:30.Z",
            "2026-12-20T10:20:30+24:00",
            "2026-12-20T10:20:30+01:60",
            "2026-13-20T10:20:30Z",
            "2026-00-20T10:20:30Z",
            "2026-12-32T10:20:30Z",
            "2026-02-29T10:20:30Z",
            "2100-02-29T10:20:30Z",
            "2026-12-20T24:00:00Z",
            "2026-12-20T10:60:00Z",
            "2026-12-20T10:20:60Z",
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00+01:00",
            "2026-12-20T10:20:30Zjunk",
            "2026-12-20T10:20:30\u{ff1a}00Z",
            "+026-12-20T10:20:30Z",
            "2026-12-2\u{0660}T10:20:30Z",
            "9999-12-31T23:59:59-00:01",
            "9999-12-31T23:59:59-23:59",
        ] {
            assert_eq!(parse_rfc3339(s), None, "{s:?}");
        }
        assert_eq!(parse_rfc3339("2000-02-29T00:00:00Z"), Some(951_782_400));
        assert_eq!(format_rfc3339(MAX_RFC3339_SECS + 1), None);
    }

    #[test]
    fn civil_conversion_round_trips_every_day_of_four_centuries() {
        let start = days_from_civil(1970, 1, 1);
        assert_eq!(start, 0);
        for z in 0..=146_097i64 {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
            assert!((1..=days_in_month(y, m)).contains(&d));
        }
    }

    #[test]
    fn serde_adapter_round_trips_and_refuses_non_strings() {
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct T(#[serde(with = "super::unix_secs")] u64);
        let j = serde_json::to_string(&T(1_797_762_030)).unwrap();
        assert_eq!(j, "\"2026-12-20T10:20:30Z\"");
        assert_eq!(serde_json::from_str::<T>(&j).unwrap(), T(1_797_762_030));
        assert!(serde_json::from_str::<T>("1797762030").is_err());
        assert!(serde_json::from_str::<T>("\"yesterday\"").is_err());
        assert!(serde_json::to_string(&T(MAX_RFC3339_SECS + 1)).is_err());
    }
}
