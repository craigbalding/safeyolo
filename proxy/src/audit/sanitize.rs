use std::sync::OnceLock;
#[derive(serde::Deserialize)]
struct UnicodeData {
    safe: Vec<(u32, u32)>,
}
fn unicode() -> &'static UnicodeData {
    static DATA: OnceLock<UnicodeData> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(include_str!("../../data/network_guard/unicode.json"))
            .expect("validated log Unicode tables")
    })
}
pub fn unicode_range_contains(ranges: &[(u32, u32)], character: char) -> bool {
    let point = character as u32;
    let index = ranges.partition_point(|(low, _)| *low <= point);
    index > 0 && point <= ranges[index - 1].1
}
pub fn unicode_safe(character: char) -> bool {
    unicode_range_contains(&unicode().safe, character)
}
/// Shipped audit_schema.sanitize_for_log for string inputs and max_len=200.
pub fn sanitize(value: &str) -> String {
    sanitize_with_limit(value, 200)
}

/// Reuse the source sanitizer for report fields with explicit display lengths.
pub fn sanitize_with_limit(value: &str, max_len: usize) -> String {
    static ANSI: OnceLock<regex::Regex> = OnceLock::new();
    let ansi = ANSI.get_or_init(|| regex::Regex::new(r"\x1b\[[0-9;]*[a-zA-Z]").unwrap());
    let value = ansi.replace_all(value, "?");
    let mut output = String::new();
    let mut count = 0;
    let mut previous = None;
    for character in value.chars() {
        let safe = if unicode_safe(character) {
            character
        } else {
            '?'
        };
        if safe == '?' && previous == Some('?') {
            continue;
        }
        if count == max_len {
            output.push_str("...");
            break;
        }
        output.push(safe);
        count += 1;
        previous = Some(safe);
    }
    output
}
