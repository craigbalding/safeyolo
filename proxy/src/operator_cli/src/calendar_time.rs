//! Calendar-smart approval lifetime presets, natural-time parsing, and human
//! duration formatting shared across `watch`, `approvals`, and `expiry`.

use time::{
    Date, Duration, Month, OffsetDateTime, Time, UtcOffset, Weekday,
    format_description::well_known::Rfc3339,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkHours {
    pub start_hour: u8,
    pub end_hour: u8,
}

impl Default for WorkHours {
    fn default() -> Self {
        Self {
            start_hour: 9,
            end_hour: 18,
        }
    }
}

impl WorkHours {
    fn normalized(self) -> (u8, u8) {
        let end = self.end_hour.clamp(2, 23);
        let start = self.start_hour.min(end - 1);
        (start, end)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetKind {
    Once,
    Until(OffsetDateTime),
    Always,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarPreset {
    pub key: &'static str,
    pub kind: PresetKind,
    pub label: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedTime {
    Never,
    At(OffsetDateTime),
}

/// Thread-safe local UTC offset at a given Unix timestamp using `localtime_r`.
pub fn local_offset_at(unix_timestamp: i64) -> UtcOffset {
    let raw = unix_timestamp as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    let ptr = unsafe { libc::localtime_r(&raw, tm.as_mut_ptr()) };
    if ptr.is_null() {
        return UtcOffset::UTC;
    }
    let tm = unsafe { tm.assume_init() };
    let seconds = i32::try_from(tm.tm_gmtoff).unwrap_or(0);
    UtcOffset::from_whole_seconds(seconds).unwrap_or(UtcOffset::UTC)
}

/// Current local wall-clock time without relying on `time/local-offset`'s
/// single-threaded Unix guard.
pub fn local_now() -> OffsetDateTime {
    let utc = OffsetDateTime::now_utc();
    utc.to_offset(local_offset_at(utc.unix_timestamp()))
}

/// Convert any timestamp to the host's local UTC offset at that instant.
pub fn to_local(dt: OffsetDateTime) -> OffsetDateTime {
    dt.to_offset(local_offset_at(dt.unix_timestamp()))
}

fn at_date_hour(date: Date, hour: u8, minute: u8, offset: UtcOffset) -> OffsetDateTime {
    let time = Time::from_hms(hour, minute, 0).expect("validated hour/minute");
    date.with_time(time).assume_offset(offset)
}

fn weekday_short(day: Weekday) -> &'static str {
    match day {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    }
}

fn next_weekday_date(from: Date, target: Weekday, include_today: bool) -> Date {
    let from_num = from.weekday().number_days_from_monday() as i64;
    let target_num = target.number_days_from_monday() as i64;
    let mut delta = (target_num - from_num).rem_euclid(7);
    if delta == 0 && !include_today {
        delta = 7;
    }
    from + Duration::days(delta)
}

fn day_and_week_slots(
    now_local: OffsetDateTime,
    hours: WorkHours,
) -> ((OffsetDateTime, String), (OffsetDateTime, String)) {
    let (start_hour, end_hour) = hours.normalized();
    let evening_cutoff = end_hour.saturating_sub(1);
    let offset = now_local.offset();
    let today = now_local.date();
    let tomorrow = today + Duration::days(1);
    let weekday = now_local.weekday();
    let is_evening = now_local.hour() >= evening_cutoff;

    let (day_target, day_label) = match weekday {
        Weekday::Monday
        | Weekday::Tuesday
        | Weekday::Wednesday
        | Weekday::Thursday
        | Weekday::Friday => {
            if !is_evening {
                (
                    at_date_hour(today, end_hour, 0, offset),
                    format!("Today ({end_hour:02}:00)"),
                )
            } else {
                (
                    at_date_hour(tomorrow, start_hour, 0, offset),
                    format!("Overnight (tomorrow {start_hour:02}:00)"),
                )
            }
        }
        Weekday::Saturday => (
            at_date_hour(tomorrow, start_hour, 0, offset),
            format!("Overnight (tomorrow {start_hour:02}:00)"),
        ),
        Weekday::Sunday => {
            if !is_evening {
                (
                    at_date_hour(today, end_hour, 0, offset),
                    format!("Today ({end_hour:02}:00)"),
                )
            } else {
                (
                    at_date_hour(tomorrow, start_hour, 0, offset),
                    format!("Overnight (Mon {start_hour:02}:00)"),
                )
            }
        }
    };

    let (week_target, week_label) = match weekday {
        Weekday::Monday | Weekday::Tuesday | Weekday::Wednesday | Weekday::Thursday => {
            let fri = next_weekday_date(today, Weekday::Friday, false);
            (
                at_date_hour(fri, end_hour, 0, offset),
                format!("This week (Fri {end_hour:02}:00)"),
            )
        }
        Weekday::Friday | Weekday::Saturday => {
            let mon = next_weekday_date(today, Weekday::Monday, false);
            (
                at_date_hour(mon, start_hour, 0, offset),
                format!("Weekend (Mon {start_hour:02}:00)"),
            )
        }
        Weekday::Sunday => {
            if !is_evening {
                let mon = next_weekday_date(today, Weekday::Monday, false);
                (
                    at_date_hour(mon, start_hour, 0, offset),
                    format!("Weekend (Mon {start_hour:02}:00)"),
                )
            } else {
                let fri = next_weekday_date(today, Weekday::Friday, false);
                (
                    at_date_hour(fri, end_hour, 0, offset),
                    format!("This week (Fri {end_hour:02}:00)"),
                )
            }
        }
    };

    ((day_target, day_label), (week_target, week_label))
}

/// Build calendar-smart 1-keypress presets for `now_local`.
///
/// Ordinary approvals: `[1] 1 hour`, `[2] Today/Overnight`, `[3] This week/Weekend`, `[a] Always`.
/// Risky single-route approvals: `[1] Once`, `[2] 1 hour`, `[3] Today/Overnight`, `[a] Always`.
pub fn presets_for(
    now_local: OffsetDateTime,
    risky_route: bool,
    hours: WorkHours,
) -> Vec<CalendarPreset> {
    let one_hour = now_local + Duration::hours(1);
    let one_hour_label = format!("1 hour ({:02}:{:02})", one_hour.hour(), one_hour.minute());
    let ((day_target, day_label), (week_target, week_label)) = day_and_week_slots(now_local, hours);

    if risky_route {
        vec![
            CalendarPreset {
                key: "1",
                kind: PresetKind::Once,
                label: "Once".into(),
            },
            CalendarPreset {
                key: "2",
                kind: PresetKind::Until(one_hour),
                label: one_hour_label,
            },
            CalendarPreset {
                key: "3",
                kind: PresetKind::Until(day_target),
                label: day_label,
            },
            CalendarPreset {
                key: "a",
                kind: PresetKind::Always,
                label: "Always".into(),
            },
        ]
    } else {
        vec![
            CalendarPreset {
                key: "1",
                kind: PresetKind::Until(one_hour),
                label: one_hour_label,
            },
            CalendarPreset {
                key: "2",
                kind: PresetKind::Until(day_target),
                label: day_label,
            },
            CalendarPreset {
                key: "3",
                kind: PresetKind::Until(week_target),
                label: week_label,
            },
            CalendarPreset {
                key: "a",
                kind: PresetKind::Always,
                label: "Always".into(),
            },
        ]
    }
}

/// Parse a compound or single relative duration such as `30m`, `2h`, `1h30m`, `3d`, `1w`.
pub fn parse_duration_seconds(input: &str) -> Option<i64> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() || !s.chars().next()?.is_ascii_digit() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    let mut parsed_any = false;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return None;
        }
        let value: i64 = s[start..i].parse().ok()?;
        if value == 0 {
            return None;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult: i64 = match unit {
            "s" | "sec" | "secs" => 1,
            "m" | "min" | "mins" => 60,
            "h" | "hr" | "hrs" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "wk" | "wks" | "week" | "weeks" => 604_800,
            _ => return None,
        };
        total = total.checked_add(value.checked_mul(mult)?)?;
        parsed_any = true;
    }
    (parsed_any && total > 0).then_some(total)
}

fn parse_weekday(token: &str) -> Option<Weekday> {
    match token {
        "mon" | "monday" => Some(Weekday::Monday),
        "tue" | "tues" | "tuesday" => Some(Weekday::Tuesday),
        "wed" | "weds" | "wednesday" => Some(Weekday::Wednesday),
        "thu" | "thur" | "thurs" | "thursday" => Some(Weekday::Thursday),
        "fri" | "friday" => Some(Weekday::Friday),
        "sat" | "saturday" => Some(Weekday::Saturday),
        "sun" | "sunday" => Some(Weekday::Sunday),
        _ => None,
    }
}

fn parse_clock_or_part(token: &str, hours: WorkHours) -> Option<(u8, u8)> {
    let (start_hour, end_hour) = hours.normalized();
    match token {
        "morning" => return Some((start_hour, 0)),
        "noon" | "midday" => return Some((12, 0)),
        "afternoon" => return Some((15, 0)),
        "evening" | "eod" | "eob" => return Some((end_hour, 0)),
        "night" | "tonight" => return Some((23, 0)),
        _ => {}
    }

    let (body, meridiem) = if let Some(b) = token.strip_suffix("am") {
        (b, Some(false))
    } else if let Some(b) = token.strip_suffix("pm") {
        (b, Some(true))
    } else {
        (token, None)
    };

    let (hour_str, min_str) = match body.split_once(':') {
        Some((h, m)) => (h, Some(m)),
        None => (body, None),
    };
    if hour_str.is_empty() || !hour_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut hour: u8 = hour_str.parse().ok()?;
    let minute: u8 = match min_str {
        Some(m) => {
            if m.len() != 2 || !m.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            m.parse().ok()?
        }
        None => 0,
    };
    if minute >= 60 {
        return None;
    }
    match meridiem {
        Some(is_pm) => {
            if !(1..=12).contains(&hour) {
                return None;
            }
            if is_pm && hour < 12 {
                hour += 12;
            } else if !is_pm && hour == 12 {
                hour = 0;
            }
        }
        None => {
            // Require explicit ':' for 24-hour bare times so plain numbers like "5" aren't ambiguous.
            min_str?;
            if hour >= 24 {
                return None;
            }
        }
    }
    Some((hour, minute))
}

fn parse_iso_datetime(input: &str, default_offset: UtcOffset) -> Option<OffsetDateTime> {
    let trimmed = input.trim();
    if trimmed.len() < 16 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let sep = *bytes.get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let year: i32 = trimmed[0..4].parse().ok()?;
    let month_num: u8 = trimmed[5..7].parse().ok()?;
    let day: u8 = trimmed[8..10].parse().ok()?;
    let month = Month::try_from(month_num).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;

    let rest = &trimmed[11..];
    // Split time part from optional timezone suffix (`Z`, `+HH:MM`, `-HH:MM`).
    let (time_part, offset) =
        if let Some(stripped) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            (stripped, UtcOffset::UTC)
        } else if let Some(pos) = rest.rfind(['+', '-']) {
            let tz = &rest[pos..];
            let sign: i8 = if tz.starts_with('-') { -1 } else { 1 };
            let tz_body = &tz[1..];
            let (th, tm) = tz_body.split_once(':')?;
            if th.len() != 2
                || tm.len() != 2
                || !th.bytes().all(|b| b.is_ascii_digit())
                || !tm.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let th: i8 = th.parse::<u8>().ok()?.try_into().ok()?;
            let tm: i8 = tm.parse::<u8>().ok()?.try_into().ok()?;
            let off = UtcOffset::from_hms(sign * th, sign * tm, 0).ok()?;
            (&rest[..pos], off)
        } else {
            (rest, default_offset)
        };

    // Strip fractional seconds if present.
    let time_core = time_part.split('.').next().unwrap_or(time_part);
    let parts: Vec<&str> = time_core.split(':').collect();
    let (hour, minute, second) = match parts.as_slice() {
        [h, m] => (h.parse::<u8>().ok()?, m.parse::<u8>().ok()?, 0u8),
        [h, m, s] => (
            h.parse::<u8>().ok()?,
            m.parse::<u8>().ok()?,
            s.parse::<u8>().ok()?,
        ),
        _ => return None,
    };
    let time = Time::from_hms(hour, minute, second).ok()?;
    Some(date.with_time(time).assume_offset(offset))
}

/// Deterministic natural-time parser for `[t] Other...` and `approvals approve --until`.
///
/// Accepts relative durations (`30m`, `2h`, `3d`, `1w`), named landmarks (`eod`,
/// `tonight`, `tomorrow`, `tomorrow 5pm`), weekday expressions (`fri 5pm`,
/// `sunday night`, `mon 9am`), clock times (`17:00`, `5pm`), RFC 3339 / ISO
/// timestamps (`2026-12-31T18:00Z`, `2026-12-31 18:00`), or `never`/`always`.
pub fn parse_natural_time(
    input: &str,
    now_local: OffsetDateTime,
    hours: WorkHours,
) -> Result<ParsedTime, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(invalid_time_hint());
    }
    let lower = raw.to_ascii_lowercase();
    if matches!(lower.as_str(), "never" | "always" | "permanent") {
        return Ok(ParsedTime::Never);
    }

    if let Some(dt) = parse_iso_datetime(raw, now_local.offset()) {
        if dt <= now_local {
            return Err("That time is already in the past. Choose a future time.".into());
        }
        return Ok(ParsedTime::At(dt));
    }

    if let Some(seconds) = parse_duration_seconds(&lower) {
        let dt = now_local
            .checked_add(Duration::seconds(seconds))
            .ok_or_else(|| "Duration is outside the supported time range.".to_owned())?;
        return Ok(ParsedTime::At(dt));
    }

    let (start_hour, end_hour) = hours.normalized();
    let offset = now_local.offset();
    let today = now_local.date();
    let tokens: Vec<&str> = lower.split_whitespace().collect();

    let resolved = match tokens.as_slice() {
        ["eod" | "eob" | "today"] => {
            let candidate = at_date_hour(today, end_hour, 0, offset);
            if candidate > now_local {
                Some(candidate)
            } else {
                Some(at_date_hour(today + Duration::days(1), end_hour, 0, offset))
            }
        }
        ["tonight"] => {
            let candidate = at_date_hour(today, 23, 0, offset);
            if candidate > now_local {
                Some(candidate)
            } else {
                Some(at_date_hour(today + Duration::days(1), 23, 0, offset))
            }
        }
        ["tomorrow"] => Some(at_date_hour(
            today + Duration::days(1),
            start_hour,
            0,
            offset,
        )),
        ["today", rest] => {
            parse_clock_or_part(rest, hours).map(|(h, m)| at_date_hour(today, h, m, offset))
        }
        ["tomorrow", rest] => parse_clock_or_part(rest, hours)
            .map(|(h, m)| at_date_hour(today + Duration::days(1), h, m, offset)),
        [single] => {
            if let Some(day) = parse_weekday(single) {
                let date = next_weekday_date(today, day, false);
                Some(at_date_hour(date, end_hour, 0, offset))
            } else if let Some((h, m)) = parse_clock_or_part(single, hours) {
                let candidate = at_date_hour(today, h, m, offset);
                if candidate > now_local {
                    Some(candidate)
                } else {
                    Some(at_date_hour(today + Duration::days(1), h, m, offset))
                }
            } else {
                None
            }
        }
        [time_tok, meridiem @ ("am" | "pm")] => {
            let joined = format!("{time_tok}{meridiem}");
            parse_clock_or_part(&joined, hours).map(|(h, m)| {
                let candidate = at_date_hour(today, h, m, offset);
                if candidate > now_local {
                    candidate
                } else {
                    at_date_hour(today + Duration::days(1), h, m, offset)
                }
            })
        }
        [day_tok, time_tok] => {
            if let (Some(day), Some((h, m))) =
                (parse_weekday(day_tok), parse_clock_or_part(time_tok, hours))
            {
                let today_candidate = next_weekday_date(today, day, true);
                let dt = at_date_hour(today_candidate, h, m, offset);
                if dt > now_local {
                    Some(dt)
                } else {
                    Some(at_date_hour(
                        today_candidate + Duration::days(7),
                        h,
                        m,
                        offset,
                    ))
                }
            } else {
                None
            }
        }
        [day_tok, time_tok, meridiem @ ("am" | "pm")] => {
            let joined = format!("{time_tok}{meridiem}");
            if let (Some(day), Some((h, m))) =
                (parse_weekday(day_tok), parse_clock_or_part(&joined, hours))
            {
                let today_candidate = next_weekday_date(today, day, true);
                let dt = at_date_hour(today_candidate, h, m, offset);
                if dt > now_local {
                    Some(dt)
                } else {
                    Some(at_date_hour(
                        today_candidate + Duration::days(7),
                        h,
                        m,
                        offset,
                    ))
                }
            } else {
                None
            }
        }
        _ => None,
    };

    let Some(target) = resolved else {
        return Err(invalid_time_hint());
    };
    if target <= now_local {
        return Err("That time is already in the past. Choose a future time.".into());
    }
    Ok(ParsedTime::At(target))
}

fn invalid_time_hint() -> String {
    "Use a duration or local time such as 30m, 2h, 3d, eod, fri 5pm, sunday night, mon 9am, or 2026-12-31T18:00Z.".into()
}

pub fn format_rfc3339_utc(dt: OffsetDateTime) -> Result<String, String> {
    dt.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|error| format!("timestamp formatting failed: {error}"))
}

/// Human-friendly remaining duration without raw 9-digit seconds.
pub fn format_human_remaining(seconds: i64) -> String {
    if seconds <= 0 {
        return "expired".into();
    }
    if seconds < 60 {
        return format!("{seconds}s left");
    }
    if seconds < 3600 {
        return format!("{}m left", (seconds / 60).max(1));
    }
    let hours = seconds / 3600;
    let rem_minutes = (seconds % 3600) / 60;
    if hours < 24 {
        if rem_minutes == 0 || hours >= 6 {
            return format!("{hours}h left");
        }
        return format!("{hours}h {rem_minutes}m left");
    }
    let days = (seconds + 43_200) / 86_400;
    if days < 365 {
        return format!("{days}d left");
    }
    let years = (days + 182) / 365;
    format!("~{years}y left")
}

/// Format a human-readable relative span (e.g. `2h`, `3d 4h`) without `left`.
pub fn format_span(seconds: i64) -> String {
    if seconds <= 0 {
        return "0s".into();
    }
    if seconds < 60 {
        return format!("{seconds}s");
    }
    if seconds < 3600 {
        return format!("{}m", (seconds / 60).max(1));
    }
    if seconds < 86_400 {
        let h = seconds / 3600;
        let m = (seconds % 3600) / 60;
        return if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        };
    }
    let d = seconds / 86_400;
    let h = (seconds % 86_400) / 3600;
    if d < 365 {
        if h == 0 || d >= 14 {
            format!("{d}d")
        } else {
            format!("{d}d {h}h")
        }
    } else {
        let y = (d + 182) / 365;
        format!("~{y}y")
    }
}

/// Echo a resolved local timestamp clearly before applying (e.g. `Fri 2026-01-02 17:00 (in 3d 2h)`).
pub fn format_local_echo(target: OffsetDateTime, now_local: OffsetDateTime) -> String {
    let display = target.to_offset(now_local.offset());
    let delta = (target.unix_timestamp() - now_local.unix_timestamp()).max(0);
    format!(
        "{} {:04}-{:02}-{:02} {:02}:{:02} (in {})",
        weekday_short(display.weekday()),
        display.year(),
        u8::from(display.month()),
        display.day(),
        display.hour(),
        display.minute(),
        format_span(delta),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(year: i32, month: u8, day: u8, hour: u8, minute: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, Month::try_from(month).unwrap(), day)
            .unwrap()
            .with_time(Time::from_hms(hour, minute, 0).unwrap())
            .assume_offset(UtcOffset::UTC)
    }

    #[test]
    fn ordinary_presets_are_strictly_increasing_across_all_days_and_hours() {
        // 2026-12-28 is Monday through 2027-01-03 Sunday.
        for day_offset in 0..7 {
            let base_date = Date::from_calendar_date(2026, Month::December, 28).unwrap()
                + Duration::days(day_offset);
            for hour in [0, 8, 9, 13, 16, 17, 18, 22, 23] {
                let now = at_date_hour(base_date, hour, 15, UtcOffset::UTC);
                let ordinary = presets_for(now, false, WorkHours::default());
                assert_eq!(ordinary.len(), 4);
                let times: Vec<OffsetDateTime> = ordinary[..3]
                    .iter()
                    .map(|p| match p.kind {
                        PresetKind::Until(t) => t,
                        other => panic!("expected Until, got {other:?}"),
                    })
                    .collect();
                assert!(
                    now < times[0] && times[0] < times[1] && times[1] < times[2],
                    "non-monotonic ordinary presets at {now}: {ordinary:?}"
                );

                let risky = presets_for(now, true, WorkHours::default());
                assert_eq!(risky.len(), 4);
                assert_eq!(risky[0].kind, PresetKind::Once);
                let (PresetKind::Until(r1), PresetKind::Until(r2)) = (risky[1].kind, risky[2].kind)
                else {
                    panic!("expected risky presets 2 & 3 to be Until");
                };
                assert!(
                    now < r1 && r1 < r2,
                    "non-monotonic risky presets at {now}: {risky:?}"
                );
            }
        }
    }

    #[test]
    fn presets_match_expected_calendar_labels() {
        // Monday 08:51
        let mon_am = dt(2026, 12, 28, 8, 51);
        let p = presets_for(mon_am, false, WorkHours::default());
        assert_eq!(p[0].label, "1 hour (09:51)");
        assert_eq!(p[1].label, "Today (18:00)");
        assert_eq!(p[2].label, "This week (Fri 18:00)");
        assert_eq!(p[3].label, "Always");

        // Tuesday 17:30 (evening -> Overnight)
        let tue_pm = dt(2026, 12, 29, 17, 30);
        let p = presets_for(tue_pm, false, WorkHours::default());
        assert_eq!(p[1].label, "Overnight (tomorrow 09:00)");
        assert_eq!(p[2].label, "This week (Fri 18:00)");

        // Saturday 11:00 -> Overnight + Weekend
        let sat = dt(2027, 1, 2, 11, 0);
        let p = presets_for(sat, false, WorkHours::default());
        assert_eq!(p[1].label, "Overnight (tomorrow 09:00)");
        assert_eq!(p[2].label, "Weekend (Mon 09:00)");

        // Risky route leads with Once
        let risky = presets_for(mon_am, true, WorkHours::default());
        assert_eq!(risky[0].label, "Once");
        assert_eq!(risky[1].label, "1 hour (09:51)");
        assert_eq!(risky[2].label, "Today (18:00)");
        assert_eq!(risky[3].label, "Always");
    }

    #[test]
    fn natural_time_parser_covers_all_documented_examples() {
        // Monday 2026-12-28 10:00 UTC
        let now = dt(2026, 12, 28, 10, 0);
        let h = WorkHours::default();

        assert_eq!(
            parse_natural_time("30m", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 28, 10, 30))
        );
        assert_eq!(
            parse_natural_time("2h", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 28, 12, 0))
        );
        assert_eq!(
            parse_natural_time("3d", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 31, 10, 0))
        );
        assert_eq!(
            parse_natural_time("eod", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 28, 18, 0))
        );
        assert_eq!(
            parse_natural_time("tonight", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 28, 23, 0))
        );
        assert_eq!(
            parse_natural_time("fri 5pm", now, h).unwrap(),
            ParsedTime::At(dt(2027, 1, 1, 17, 0))
        );
        assert_eq!(
            parse_natural_time("sunday night", now, h).unwrap(),
            ParsedTime::At(dt(2027, 1, 3, 23, 0))
        );
        assert_eq!(
            parse_natural_time("mon 9am", now, h).unwrap(),
            ParsedTime::At(dt(2027, 1, 4, 9, 0))
        );
        assert_eq!(
            parse_natural_time("never", now, h).unwrap(),
            ParsedTime::Never
        );
        assert_eq!(
            parse_natural_time("2026-12-31T18:00Z", now, h).unwrap(),
            ParsedTime::At(dt(2026, 12, 31, 18, 0))
        );
        assert!(parse_natural_time("2026-12-31T18:00--5:00", now, h).is_err());
        assert!(parse_natural_time("2026-12-31T18:00+-05:00", now, h).is_err());
        assert!(parse_natural_time("2026-12-27T18:00Z", now, h).is_err());
        assert!(parse_natural_time("gibberish", now, h).is_err());
    }

    #[test]
    fn human_remaining_eliminates_raw_seconds() {
        assert_eq!(format_human_remaining(3587), "59m left");
        assert_eq!(format_human_remaining(3600), "1h left");
        assert_eq!(format_human_remaining(8_407_389), "97d left");
        assert_eq!(format_human_remaining(215_695_696), "~7y left");
        assert_eq!(format_human_remaining(21_600), "6h left");
    }
}
