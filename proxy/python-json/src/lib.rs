//! Python's JSON response presentation for the shared policy/API values.
//!
//! Count before writing so token-bearing keys and strings are copied directly
//! into one allocation. The caller controls that allocation's lifetime.

use std::fmt::{self, Write};

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

/// A byte encoding cannot be represented as a strict Rust Unicode string.
/// Callers map this content-free error to their existing API error class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonEncodingError;

/// Decode JSON bytes using Python's UTF-8/16/32 BOM and byte-order detection.
/// This preserves the existing OAuth decoder's strict Unicode admission; JSON
/// syntax and escaped lone-surrogate handling belong to the caller's parser.
/// Invalid byte sequences and surrogate code points return [`JsonEncodingError`].
pub fn decode_json_text(body: &[u8]) -> Result<Zeroizing<String>, JsonEncodingError> {
    enum Encoding {
        Utf8,
        Utf16(bool),
        Utf32(bool),
    }
    let (body, encoding) = if let Some(body) = body.strip_prefix(&[0, 0, 0xfe, 0xff]) {
        (body, Encoding::Utf32(false))
    } else if let Some(body) = body.strip_prefix(&[0xff, 0xfe, 0, 0]) {
        (body, Encoding::Utf32(true))
    } else if let Some(body) = body.strip_prefix(&[0xfe, 0xff]) {
        (body, Encoding::Utf16(false))
    } else if let Some(body) = body.strip_prefix(&[0xff, 0xfe]) {
        (body, Encoding::Utf16(true))
    } else if let Some(body) = body.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        (body, Encoding::Utf8)
    } else if body.len() >= 4 && body[0] == 0 {
        (
            body,
            if body[1] == 0 {
                Encoding::Utf32(false)
            } else {
                Encoding::Utf16(false)
            },
        )
    } else if body.len() >= 4 && body[1] == 0 {
        (
            body,
            if body[2] == 0 && body[3] == 0 {
                Encoding::Utf32(true)
            } else {
                Encoding::Utf16(true)
            },
        )
    } else if body.len() == 2 && body[0] == 0 {
        (body, Encoding::Utf16(false))
    } else if body.len() == 2 && body[1] == 0 {
        (body, Encoding::Utf16(true))
    } else {
        (body, Encoding::Utf8)
    };
    let mut text = Zeroizing::new(String::new());
    match encoding {
        Encoding::Utf8 => text.push_str(std::str::from_utf8(body).map_err(|_| JsonEncodingError)?),
        Encoding::Utf16(little) => {
            if !body.len().is_multiple_of(2) {
                return Err(JsonEncodingError);
            }
            let words = body.chunks_exact(2).map(|bytes| {
                if little {
                    u16::from_le_bytes([bytes[0], bytes[1]])
                } else {
                    u16::from_be_bytes([bytes[0], bytes[1]])
                }
            });
            for character in char::decode_utf16(words) {
                text.push(character.map_err(|_| JsonEncodingError)?);
            }
        }
        Encoding::Utf32(little) => {
            if !body.len().is_multiple_of(4) {
                return Err(JsonEncodingError);
            }
            for bytes in body.chunks_exact(4) {
                let bytes: [u8; 4] = bytes.try_into().unwrap();
                let point = if little {
                    u32::from_le_bytes(bytes)
                } else {
                    u32::from_be_bytes(bytes)
                };
                text.push(char::from_u32(point).ok_or(JsonEncodingError)?);
            }
        }
    }
    Ok(text)
}

struct Length(usize);
impl Write for Length {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0 = self.0.checked_add(value.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

/// Count the exact bytes that [`encode`] writes, including ASCII escaping.
pub fn encoded_len(value: &Value) -> usize {
    let mut length = Length(0);
    write(value, &mut length).expect("JSON response length overflow");
    length.0
}

/// Encode compact JSON with Python's spacing and number presentation.
pub fn encode(value: &Value) -> String {
    let mut output = String::with_capacity(encoded_len(value));
    write(value, &mut output).expect("String writes cannot fail");
    output
}

/// Python json.dumps(indent=2), used by the separate operator HTTP API.
/// The caller must retain these authorized bytes in its wiping response owner.
pub fn encode_indented(value: &Value) -> String {
    let mut length = Length(0);
    write_indented(value, 0, &mut length).expect("JSON response length overflow");
    let mut output = String::with_capacity(length.0);
    write_indented(value, 0, &mut output).expect("String writes cannot fail");
    output
}

fn indent(depth: usize, output: &mut impl Write) -> fmt::Result {
    output.write_char('\n')?;
    for _ in 0..depth {
        output.write_str("  ")?;
    }
    Ok(())
}

/// Render a borrowed operator response wrapper without cloning its policy.
pub fn encode_indented_fields(fields: &[(&str, &Value)]) -> String {
    let mut length = Length(0);
    write_indented_object(fields.iter().copied(), 0, &mut length)
        .expect("JSON response length overflow");
    let mut output = String::with_capacity(length.0);
    write_indented_object(fields.iter().copied(), 0, &mut output)
        .expect("String writes cannot fail");
    output
}

fn write_indented_object<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a Value)>,
    depth: usize,
    output: &mut impl Write,
) -> fmt::Result {
    output.write_char('{')?;
    let mut any = false;
    for (key, value) in fields {
        if any {
            output.write_char(',')?;
        }
        any = true;
        indent(depth + 1, output)?;
        string(key, output)?;
        output.write_str(": ")?;
        write_indented(value, depth + 1, output)?;
    }
    if any {
        indent(depth, output)?;
    }
    output.write_char('}')
}

fn write_indented(value: &Value, depth: usize, output: &mut impl Write) -> fmt::Result {
    match value {
        Value::Object(fields) => write_indented_object(
            fields.iter().map(|(key, value)| (key.as_str(), value)),
            depth,
            output,
        ),
        Value::Array(values) if !values.is_empty() => {
            output.write_char('[')?;
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.write_char(',')?;
                }
                indent(depth + 1, output)?;
                write_indented(value, depth + 1, output)?;
            }
            indent(depth, output)?;
            output.write_char(']')
        }
        _ => write(value, output),
    }
}

fn string(value: &str, output: &mut impl Write) -> fmt::Result {
    output.write_char('"')?;
    for character in value.chars() {
        match character {
            '"' => output.write_str("\\\"")?,
            '\\' => output.write_str("\\\\")?,
            '\u{8}' => output.write_str("\\b")?,
            '\u{c}' => output.write_str("\\f")?,
            '\n' => output.write_str("\\n")?,
            '\r' => output.write_str("\\r")?,
            '\t' => output.write_str("\\t")?,
            ' '..='~' => output.write_char(character)?,
            _ => {
                for unit in character.encode_utf16(&mut [0u16; 2]) {
                    write!(output, "\\u{unit:04x}")?;
                }
            }
        }
    }
    output.write_char('"')
}

fn number(value: &serde_json::Number, output: &mut impl Write) -> fmt::Result {
    let raw = value.to_string();
    if !raw.contains(['.', 'e', 'E']) {
        return output.write_str(&raw);
    }
    // Arbitrary-precision Number also retains input float spellings. Python
    // parses those through binary64 before dumping them; integer precision is
    // independent and must not pass through this conversion.
    let float: f64 = raw.parse().expect("JSON number is numeric");
    if float.is_sign_negative() {
        output.write_char('-')?;
    }
    if float.is_infinite() {
        return output.write_str("Infinity");
    }
    if float == 0.0 {
        return output.write_str("0.0");
    }
    let shortest = serde_json::Number::from_f64(float.abs())
        .expect("JSON numeric spelling cannot be NaN")
        .to_string();
    let (mantissa, exponent) = shortest
        .split_once('e')
        .map_or((shortest.as_str(), 0), |(mantissa, exponent)| {
            (mantissa, exponent.parse::<i32>().unwrap())
        });
    let point = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let mut digits = mantissa.replace('.', "");
    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    let exponent = exponent + point - leading as i32 - 1;
    digits.drain(..leading);
    while digits.ends_with('0') {
        digits.pop();
    }
    if !(-4..16).contains(&exponent) {
        output.write_str(&digits[..1])?;
        if digits.len() > 1 {
            output.write_char('.')?;
            output.write_str(&digits[1..])?;
        }
        write!(
            output,
            "e{}{exponent:02}",
            if exponent >= 0 { "+" } else { "-" },
            exponent = exponent.abs()
        )
    } else if exponent < 0 {
        output.write_str("0.")?;
        for _ in 0..(-exponent - 1) {
            output.write_char('0')?;
        }
        output.write_str(&digits)
    } else {
        let point = exponent as usize + 1;
        if digits.len() > point {
            output.write_str(&digits[..point])?;
            output.write_char('.')?;
            output.write_str(&digits[point..])
        } else {
            output.write_str(&digits)?;
            for _ in digits.len()..point {
                output.write_char('0')?;
            }
            output.write_str(".0")
        }
    }
}

/// Write Python-compatible compact JSON into the caller's existing buffer.
pub fn write(value: &Value, output: &mut impl Write) -> fmt::Result {
    match value {
        Value::String(value) => string(value, output),
        Value::Object(fields) => {
            output.write_char('{')?;
            for (index, (key, value)) in fields.iter().enumerate() {
                if index != 0 {
                    output.write_str(", ")?;
                }
                string(key, output)?;
                output.write_str(": ")?;
                write(value, output)?;
            }
            output.write_char('}')
        }
        Value::Array(values) => {
            output.write_char('[')?;
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.write_str(", ")?;
                }
                write(value, output)?;
            }
            output.write_char(']')
        }
        Value::Number(value) => number(value, output),
        Value::Bool(value) => output.write_str(if *value { "true" } else { "false" }),
        Value::Null => output.write_str("null"),
    }
}

#[cfg(test)]
#[path = "../tests/oracles/formatting.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/oracles/byte_codec.rs"]
mod byte_tests;

pub mod circuit_value;
pub mod temporal;
pub mod text;

pub fn wipe_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe_json),
        Value::Object(values) => {
            // Gateway maps can use credentials as keys. Own each key before
            // wiping it so the map never retains a modified hash key.
            for (mut key, mut value) in std::mem::take(values) {
                key.zeroize();
                wipe_json(&mut value);
            }
        }
        _ => {}
    }
}

pub mod document;
