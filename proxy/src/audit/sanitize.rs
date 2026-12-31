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

/// Linear scanner that strips (or replaces with `replacement`) 7-bit and 8-bit
/// terminal escape sequences: CSI, OSC, DCS, SOS, PM, APC, and 2-byte ESC codes,
/// including mixed 7-bit/8-bit ST terminators and embedded ESC restarts.
fn replace_terminal_escapes(value: &str, replacement: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut output = String::with_capacity(value.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i >= chars.len() {
                output.push_str(replacement);
                break;
            }
            match chars[i] {
                '[' => {
                    i += 1;
                    while i < chars.len() && ('\x30'..='\x3f').contains(&chars[i]) {
                        i += 1;
                    }
                    while i < chars.len() && ('\x20'..='\x2f').contains(&chars[i]) {
                        i += 1;
                    }
                    if i < chars.len() && ('\x40'..='\x7e').contains(&chars[i]) {
                        i += 1;
                    }
                }
                ']' => {
                    i += 1;
                    i = consume_string_sequence(&chars, i, true);
                }
                'P' | 'X' | '^' | '_' => {
                    i += 1;
                    i = consume_string_sequence(&chars, i, false);
                }
                _ => {
                    while i < chars.len() && ('\x20'..='\x2f').contains(&chars[i]) {
                        i += 1;
                    }
                    if i < chars.len() && ('\x30'..='\x7e').contains(&chars[i]) {
                        i += 1;
                    }
                }
            }
            output.push_str(replacement);
        } else if ch == '\u{009b}' {
            i += 1;
            while i < chars.len() && ('\x30'..='\x3f').contains(&chars[i]) {
                i += 1;
            }
            while i < chars.len() && ('\x20'..='\x2f').contains(&chars[i]) {
                i += 1;
            }
            if i < chars.len() && ('\x40'..='\x7e').contains(&chars[i]) {
                i += 1;
            }
            output.push_str(replacement);
        } else if ch == '\u{009d}' {
            i += 1;
            i = consume_string_sequence(&chars, i, true);
            output.push_str(replacement);
        } else if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}') {
            i += 1;
            i = consume_string_sequence(&chars, i, false);
            output.push_str(replacement);
        } else {
            output.push(ch);
            i += 1;
        }
    }
    output
}

fn consume_string_sequence(chars: &[char], mut i: usize, allow_bel: bool) -> usize {
    while i < chars.len() {
        let ch = chars[i];
        if allow_bel && ch == '\x07' {
            return i + 1;
        }
        if ch == '\u{009c}' {
            return i + 1;
        }
        if ch == '\x1b' {
            if i + 1 < chars.len() && chars[i + 1] == '\\' {
                return i + 2;
            }
            // Embedded ESC starts a new sequence; stop before it so the outer loop strips it.
            return i;
        }
        i += 1;
    }
    i
}

/// Strip CSI, OSC, and DCS/SOS/PM/APC terminal escape sequences and unsafe control/bidi
/// code points while preserving printable lines separated by `\n` for fenced UI display.
pub fn strip_terminal_escapes(value: &str) -> String {
    let stripped = replace_terminal_escapes(value, "");
    let mut output = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch == '\n' {
            output.push('\n');
        } else if ch == '\r' || ch == '\t' {
            output.push(' ');
        } else if unicode_safe(ch) {
            output.push(ch);
        }
    }
    output
}

/// Reuse the source sanitizer for report fields with explicit display lengths.
pub fn sanitize_with_limit(value: &str, max_len: usize) -> String {
    let value = replace_terminal_escapes(value, "?");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_and_osc_sequences() {
        let payload = "hello \x1b[31mred\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07 \x1b]0;title\x1b\\world\u{202e}spoof";
        let cleaned = strip_terminal_escapes(payload);
        assert_eq!(cleaned, "hello red click worldspoof");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\u{202e}'));

        let logged = sanitize(payload);
        assert!(!logged.contains('\x1b'));
        assert!(!logged.contains("https://evil.test"));
        assert!(!logged.contains("title"));
    }

    #[test]
    fn strips_mixed_st_embedded_esc_and_8bit_dcs_sos_pm_apc() {
        assert_eq!(
            strip_terminal_escapes("a\x1b]0;evil\u{009c}b\u{009d}8;;https://x\x1b\\c"),
            "abc"
        );
        assert_eq!(
            strip_terminal_escapes("pre\x1b]8;;https://evil.test\x1b[0mClick"),
            "preClick"
        );
        assert_eq!(
            strip_terminal_escapes(
                "ok\u{0090}dcs\u{009c}1\u{0098}sos\x1b\\2\u{009e}pm\u{009c}3\u{009f}apc\x1b\\4"
            ),
            "ok1234"
        );
    }
}
