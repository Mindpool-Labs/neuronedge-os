use crate::{Error, MAX_SAFE_INT};
use alloc::{format, string::String};
/// Milliseconds since the Unix epoch.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "u64")]
pub struct TimestampMs(u64);
impl TryFrom<u64> for TimestampMs {
    type Error = Error;
    fn try_from(v: u64) -> Result<Self, Error> {
        Self::new(v)
    }
}
fn month_days(y: u64, m: u64) -> u64 {
    match m {
        2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
const DAY: u64 = 86_400_000;
impl TimestampMs {
    /// Validate a numeric timestamp.
    pub fn new(ms: u64) -> Result<Self, Error> {
        if ms <= MAX_SAFE_INT {
            Ok(Self(ms))
        } else {
            Err(Error::Limit)
        }
    }
    /// UTC epoch milliseconds.
    pub fn get(self) -> u64 {
        self.0
    }
    /// Parse the fixed millisecond profile and apply the numeric offset.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() != 29 || !s.is_ascii() {
            return Err(Error::Invalid);
        }
        let b = s.as_bytes();
        for (i, c) in [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (26, b':'),
        ] {
            if b[i] != c {
                return Err(Error::Invalid);
            }
        }
        let n = |i: usize, j: usize| -> Result<u64, Error> {
            let t = &s[i..j];
            if !t.bytes().all(|x| x.is_ascii_digit()) {
                return Err(Error::Invalid);
            }
            t.parse().map_err(|_| Error::Invalid)
        };
        let (y, m, d, h, min, sec, ms, oh, om) = (
            n(0, 4)?,
            n(5, 7)?,
            n(8, 10)?,
            n(11, 13)?,
            n(14, 16)?,
            n(17, 19)?,
            n(20, 23)?,
            n(24, 26)?,
            n(27, 29)?,
        );
        if y < 1969
            || !(1..=12).contains(&m)
            || !(1..=month_days(y, m)).contains(&d)
            || h > 23
            || min > 59
            || sec > 59
            || oh > 23
            || om > 59
        {
            return Err(Error::Invalid);
        }
        // Four-digit years and validated clock fields fit in 49 bits.
        let days = (1969..y).map(|a| 337 + month_days(a, 2)).sum::<u64>()
            + (1..m).map(|a| month_days(y, a)).sum::<u64>()
            + d
            - 1;
        let local = days * DAY + ((h * 60 + min) * 60 + sec) * 1000 + ms;
        let offset = (oh * 60 + om) * 60000;
        let utc = match b[23] {
            b'+' => local.checked_sub(offset),
            b'-' => local.checked_add(offset),
            _ => None,
        }
        .and_then(|v| v.checked_sub(365 * DAY))
        .ok_or(Error::Invalid)?;
        if utc >= 253402300800000 {
            return Err(Error::Limit);
        }
        Self::new(utc)
    }
    /// Format UTC. Years beyond 9999 cannot use this wire profile.
    pub fn to_rfc3339(self) -> Result<String, Error> {
        if self.0 >= 253402300800000 {
            return Err(Error::Limit);
        }
        let mut days = self.0 / DAY;
        let mut y = 1970;
        let mut m = 1;
        while days >= 337 + month_days(y, 2) {
            days -= 337 + month_days(y, 2);
            y += 1
        }
        while days >= month_days(y, m) {
            days -= month_days(y, m);
            m += 1
        }
        let t = self.0;
        Ok(format!(
            "{y:04}-{m:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
            days + 1,
            t / 3600000 % 24,
            t / 60000 % 60,
            t / 1000 % 60,
            t % 1000
        ))
    }
}
