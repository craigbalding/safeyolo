//! Parser-owned temporal provenance for one policy load.
//!
//! The JSON-shaped working document is not authoritative about timestamp types
//! or temporal mapping keys. These records preserve that information through
//! source transformations without encoding a forgeable object marker.

use std::hash::{Hash, Hasher};

use serde_json::{Map, Value};
use time::OffsetDateTime;
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemporalKind {
    Date,
    NaiveDateTime,
    AwareDateTime,
    Time,
}

#[derive(Clone)]
pub struct TemporalValue {
    kind: TemporalKind,
    value: OffsetDateTime,
}

impl TemporalValue {
    /// Source exception text names the consumed type, not its storage shape.
    pub fn python_type_name(&self) -> &'static str {
        match self.kind {
            TemporalKind::Date => "date",
            TemporalKind::Time => "time",
            TemporalKind::NaiveDateTime | TemporalKind::AwareDateTime => "datetime",
        }
    }

    #[cfg(feature = "toml")]
    pub fn from_toml(value: &toml_edit::Datetime) -> Result<Self> {
        let text = value.to_string();
        let (kind, parse_text) = if value.date.is_some() && value.time.is_none() {
            (TemporalKind::Date, text)
        } else if value.date.is_none() {
            (TemporalKind::Time, format!("2000-01-01T{text}"))
        } else if value.offset.is_some() {
            (TemporalKind::AwareDateTime, text)
        } else {
            (TemporalKind::NaiveDateTime, text)
        };
        Ok(Self {
            kind,
            value: parse_expiry(&parse_text)
                .ok_or_else(|| invalid("invalid TOML temporal scalar"))?,
        })
    }
    pub fn from_yaml(value: &Value) -> Result<Self> {
        if let Some(date) = value.get("yaml_date").and_then(Value::as_str) {
            return Ok(Self {
                kind: TemporalKind::Date,
                value: parse_expiry(date).ok_or_else(|| invalid("invalid YAML date"))?,
            });
        }
        let text = value
            .as_str()
            .ok_or_else(|| invalid("invalid resolved YAML timestamp"))?;
        Ok(Self {
            kind: if expiry_has_offset(text) {
                TemporalKind::AwareDateTime
            } else {
                TemporalKind::NaiveDateTime
            },
            value: parse_expiry(text).ok_or_else(|| invalid("invalid YAML datetime"))?,
        })
    }

    pub fn python_display(&self) -> String {
        let value = self.value;
        let date = format!(
            "{:04}-{:02}-{:02}",
            value.year(),
            u8::from(value.month()),
            value.day()
        );
        if self.kind == TemporalKind::Date {
            return date;
        }
        let mut clock = format!(
            "{:02}:{:02}:{:02}",
            value.hour(),
            value.minute(),
            value.second()
        );
        if value.microsecond() != 0 {
            clock.push_str(&format!(".{:06}", value.microsecond()));
        }
        if self.kind == TemporalKind::AwareDateTime {
            let seconds = value.offset().whole_seconds();
            clock.push_str(&format!(
                "{}{:02}:{:02}",
                if seconds < 0 { '-' } else { '+' },
                seconds.abs() / 3600,
                seconds.abs() / 60 % 60
            ));
        }
        if self.kind == TemporalKind::Time {
            clock
        } else {
            format!("{date} {clock}")
        }
    }

    /// Pydantic model JSON differs from Python str(datetime): the separator is
    /// T and a zero UTC offset is Z. Emit only this scalar into the caller's
    /// sink; do not create another canonical value or alter ordinary API JSON.
    pub fn write_model_json(&self, writer: &mut impl std::io::Write) -> std::io::Result<()> {
        let value = self.value;
        writer.write_all(b"\"")?;
        if self.kind != TemporalKind::Time {
            write!(
                writer,
                "{:04}-{:02}-{:02}",
                value.year(),
                u8::from(value.month()),
                value.day()
            )?;
        }
        if self.kind != TemporalKind::Date {
            if self.kind != TemporalKind::Time {
                writer.write_all(b"T")?;
            }
            write!(
                writer,
                "{:02}:{:02}:{:02}",
                value.hour(),
                value.minute(),
                value.second()
            )?;
            if value.microsecond() != 0 {
                write!(writer, ".{:06}", value.microsecond())?;
            }
        }
        if self.kind == TemporalKind::AwareDateTime {
            let seconds = value.offset().whole_seconds();
            if seconds == 0 {
                writer.write_all(b"Z")?;
            } else {
                write!(
                    writer,
                    "{}{:02}:{:02}",
                    if seconds < 0 { '-' } else { '+' },
                    seconds.abs() / 3600,
                    seconds.abs() / 60 % 60
                )?;
            }
        }
        writer.write_all(b"\"")
    }

    fn identity(&self) -> (TemporalKind, i128) {
        (self.kind, self.value.unix_timestamp_nanos())
    }
}

impl PartialEq for TemporalValue {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}

impl Eq for TemporalValue {}

impl Hash for TemporalValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TemporalEntry {
    pub path: Vec<String>,
    pub key: bool,
    pub value: TemporalValue,
}

impl Drop for TemporalEntry {
    fn drop(&mut self) {
        for part in &mut self.path {
            part.zeroize();
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct TimestampPaths {
    pub entries: Vec<TemporalEntry>,
}

impl TimestampPaths {
    pub fn value_at(&self, path: &[&str]) -> Option<&TemporalValue> {
        self.entries
            .iter()
            .find(|entry| !entry.key && path_eq(&entry.path, path))
            .map(|entry| &entry.value)
    }

    pub fn key_at(&self, path: &[&str]) -> Option<&TemporalValue> {
        self.entries
            .iter()
            .find(|entry| entry.key && path_eq(&entry.path, path))
            .map(|entry| &entry.value)
    }

    pub fn has_under(&self, path: &[&str]) -> bool {
        self.entries.iter().any(|entry| below_value(entry, path))
    }

    pub fn projected(&self, path: &[&str]) -> Self {
        Self {
            entries: self
                .entries
                .iter()
                .filter(|entry| below_value(entry, path))
                .map(|entry| TemporalEntry {
                    path: entry.path[path.len()..].to_vec(),
                    key: entry.key,
                    value: entry.value.clone(),
                })
                .collect(),
        }
    }

    pub fn copy_under(&self, source: &[&str], target: &[&str]) -> Self {
        let mut output = self.projected(source);
        output.prepend(target);
        output
    }

    pub fn copy_key_as_value(&self, source: &[&str], target: &[&str]) -> Self {
        let mut output = Self::default();
        if let Some(value) = self.key_at(source) {
            output.insert_value(target, value.clone());
        }
        output
    }

    pub fn insert_value(&mut self, path: &[&str], value: TemporalValue) {
        self.entries.push(TemporalEntry {
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            key: false,
            value,
        });
    }

    pub fn insert_key(&mut self, path: &[&str], value: TemporalValue) {
        self.entries.push(TemporalEntry {
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            key: true,
            value,
        });
    }

    pub fn extend(&mut self, other: Self) {
        self.entries.extend(other.entries);
    }

    pub fn remove_under(&mut self, path: &[&str]) {
        self.entries.retain(|entry| !starts_with(&entry.path, path));
    }

    pub fn move_under(&mut self, source: &[&str], target: &[&str]) {
        let moved = self.copy_under(source, target);
        self.remove_under(target);
        self.remove_under(source);
        self.extend(moved);
    }

    pub fn prepend(&mut self, prefix: &[&str]) {
        for entry in &mut self.entries {
            entry
                .path
                .splice(0..0, prefix.iter().map(|part| (*part).to_owned()));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn retain_document(&mut self, document: &Map<String, Value>) {
        self.entries.retain(|entry| {
            let Some(first) = entry.path.first() else {
                return true;
            };
            let Some(mut value) = document.get(first) else {
                return false;
            };
            for part in &entry.path[1..] {
                value = match value {
                    Value::Object(object) => match object.get(part) {
                        Some(value) => value,
                        None => return false,
                    },
                    Value::Array(array) => {
                        match part.parse::<usize>().ok().and_then(|i| array.get(i)) {
                            Some(value) => value,
                            None => return false,
                        }
                    }
                    _ => return false,
                };
            }
            true
        });
    }
}

fn starts_with(path: &[String], prefix: &[&str]) -> bool {
    path.len() >= prefix.len() && path.iter().zip(prefix).all(|(a, b)| a == b)
}

fn path_eq(path: &[String], other: &[&str]) -> bool {
    path.len() == other.len() && starts_with(path, other)
}

fn below_value(entry: &TemporalEntry, prefix: &[&str]) -> bool {
    starts_with(&entry.path, prefix) && (!entry.key || entry.path.len() > prefix.len())
}

#[derive(Debug)]
pub struct Error(String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn invalid(message: &str) -> Error {
    Error(message.into())
}
/// The calendar/week dates, basic/extended times, arbitrary date separator,
/// fractional seconds and UTC offsets accepted by datetime.fromisoformat.
/// Invalid values remain unexpired, matching the existing loader's warning path.
pub fn parse_expiry(value: &str) -> Option<time::OffsetDateTime> {
    use time::{Duration, Time, UtcOffset};
    let (date, clock) = expiry_parts(value)?;
    let Some(clock) = clock else {
        return Some(date.midnight().assume_utc());
    };
    let zone = clock
        .char_indices()
        .find(|(_, character)| matches!(character, '+' | '-' | 'Z'));
    let (clock, offset_ns) = match zone {
        Some((index, 'Z')) if index + 1 == clock.len() => (&clock[..index], 0),
        Some((index, sign @ ('+' | '-'))) => (
            &clock[..index],
            clock_nanoseconds(&clock[index + 1..], true)? * if sign == '-' { -1 } else { 1 },
        ),
        Some(_) => return None,
        None => (clock, 0),
    };
    // CPython treats an offset with zero whole seconds as UTC, ignoring its
    // fractional part. Retain that existing timestamp interpretation.
    let offset_ns = if offset_ns.abs() < 1_000_000_000 {
        0
    } else {
        offset_ns
    };
    let clock_ns = clock_nanoseconds(clock, false)?;
    let hour = (clock_ns / 3_600_000_000_000) as u8;
    let minute = (clock_ns / 60_000_000_000 % 60) as u8;
    let second = (clock_ns / 1_000_000_000 % 60) as u8;
    let micros = (clock_ns % 1_000_000_000 / 1000) as u32;
    let datetime = date.with_time(Time::from_hms_micro(hour, minute, second, micros).ok()?);
    if offset_ns % 1_000_000_000 == 0 {
        let offset = UtcOffset::from_whole_seconds((offset_ns / 1_000_000_000) as i32).ok()?;
        Some(datetime.assume_offset(offset))
    } else {
        datetime
            .assume_utc()
            .checked_sub(Duration::nanoseconds_i128(offset_ns))
    }
}

pub fn expiry_has_offset(value: &str) -> bool {
    expiry_parts(value)
        .is_some_and(|(_, clock)| clock.is_some_and(|clock| clock.contains(['+', '-', 'Z'])))
}

fn expiry_parts(value: &str) -> Option<(time::Date, Option<&str>)> {
    use time::{Date, format_description::well_known::Iso8601};
    let bytes = value.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    let (length, week_without_day) = if bytes.get(4) == Some(&b'-') && bytes.get(5) == Some(&b'W') {
        if bytes.get(8) == Some(&b'-') && bytes.get(9).is_some_and(u8::is_ascii_digit) {
            (10, false)
        } else {
            (8, true)
        }
    } else if bytes.get(4) == Some(&b'W') {
        if bytes.get(7).is_some_and(u8::is_ascii_digit) {
            (8, false)
        } else {
            (7, true)
        }
    } else if bytes.get(4) == Some(&b'-') {
        (10, false)
    } else {
        (8, false)
    };
    let date = value.get(..length)?;
    let date = if week_without_day {
        format!("{date}{}", if date.contains('-') { "-1" } else { "1" })
    } else {
        date.to_owned()
    };
    let date = Date::parse(&date, &Iso8601::DEFAULT).ok()?;
    let remaining = value.get(length..)?;
    if remaining.is_empty() {
        return Some((date, None));
    }
    let separator = remaining.chars().next()?;
    let clock = &remaining[separator.len_utf8()..];
    Some((date, Some(clock)))
}

fn clock_nanoseconds(value: &str, offset: bool) -> Option<i128> {
    let (whole, fraction) = value.find(['.', ',']).map_or((value, None), |index| {
        (&value[..index], Some(&value[index + 1..]))
    });
    let parts: Vec<&str> = if whole.contains(':') {
        whole.split(':').collect()
    } else {
        if !matches!(whole.len(), 2 | 4 | 6) || !whole.is_ascii() {
            return None;
        }
        (0..whole.len())
            .step_by(2)
            .map(|index| &whole[index..index + 2])
            .collect()
    };
    if parts.is_empty()
        || parts.len() > 3
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let hour = parts[0].parse::<i128>().ok()?;
    let minute = parts
        .get(1)
        .map_or(Some(0), |value| value.parse::<i128>().ok())?;
    let second = parts
        .get(2)
        .map_or(Some(0), |value| value.parse::<i128>().ok())?;
    let seconds = hour * 3600 + minute * 60 + second;
    if (offset && seconds >= 86400) || (!offset && (hour >= 24 || minute >= 60 || second >= 60)) {
        return None;
    }
    let micros = match fraction {
        None => 0,
        Some(value) if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
            let count = value.len().min(6);
            value[..count].parse::<i128>().ok()? * 10i128.pow((6 - count) as u32)
        }
        Some(_) => return None,
    };
    Some(seconds * 1_000_000_000 + micros * 1000)
}
