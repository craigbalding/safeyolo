//! Lossless security-header text adaptation.
//!
//! The HTTP parser owns ordered byte fields, while the credential and pattern
//! consumers operate on Rust text. This module is the narrow boundary between
//! those representations. It keeps ordinary valid UTF-8 unchanged, escapes
//! its bridge-private scalars, and maps every malformed source byte to a
//! private, reversible scalar. The representation has the same one-byte
//! identity as Python's `surrogateescape` subject, without putting lone
//! UTF-16 surrogates into a Rust `String`.
//!
//! The credential guard receives individual fields in parser order. The pattern
//! scanner groups repeated fields before inspection. Neither adapter consults a
//! `HeaderMap` or rewrites bytes for forwarding. Values are held by
//! `secret::Secret` and can be borrowed only for the one security decision
//! that owns this adapter.

use crate::secret::Secret;
use std::{fmt, str};
use zeroize::Zeroizing;

// Keep these scalars outside the BMP so they cannot collide with ordinary
// controls or the source's U+DCxx surrogateescape range. The escape scalar is
// emitted before a real private scalar so valid Unicode input round-trips too.
const SOURCE_BYTE_BASE: u32 = 0xF0000;
const SOURCE_ESCAPE: u32 = 0xF1000;

fn source_byte(byte: u8) -> char {
    char::from_u32(SOURCE_BYTE_BASE + u32::from(byte)).expect("source byte scalar")
}

fn encode_source_char(output: &mut String, value: char) {
    let scalar = value as u32;
    if scalar == SOURCE_ESCAPE || (SOURCE_BYTE_BASE..SOURCE_BYTE_BASE + 256).contains(&scalar) {
        output.push(char::from_u32(SOURCE_ESCAPE).expect("source escape scalar"));
    }
    output.push(value);
}

/// Convert parser bytes to source-equivalent text.
///
/// Ordinary valid UTF-8 is preserved scalar-for-scalar. The bridge-private
/// scalar range is escaped so valid private scalars cannot be confused with
/// malformed source bytes. Invalid UTF-8 bytes are mapped one-for-one to
/// private scalars, including malformed multi-byte sequences; no replacement
/// character or lossy fallback is introduced.
pub fn source_text(bytes: &[u8]) -> String {
    if bytes.is_ascii() {
        // SAFETY: ASCII is valid UTF-8 and contains no bridge-private scalars.
        return str::from_utf8(bytes)
            .expect("ASCII is valid UTF-8")
            .to_owned();
    }
    let mut output = String::with_capacity(bytes.len());
    let mut offset = 0;
    while offset < bytes.len() {
        match str::from_utf8(&bytes[offset..]) {
            Ok(valid) => {
                if valid.chars().all(|value| {
                    let scalar = value as u32;
                    scalar != SOURCE_ESCAPE
                        && !(SOURCE_BYTE_BASE..SOURCE_BYTE_BASE + 256).contains(&scalar)
                }) {
                    output.push_str(valid);
                } else {
                    valid
                        .chars()
                        .for_each(|value| encode_source_char(&mut output, value));
                }
                break;
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if valid_len != 0 {
                    let valid = str::from_utf8(&bytes[offset..offset + valid_len])
                        .expect("valid UTF-8 prefix");
                    valid
                        .chars()
                        .for_each(|value| encode_source_char(&mut output, value));
                }
                offset += valid_len;
                // `error_len == None` means the remaining suffix is an
                // incomplete sequence. Each byte still has a distinct source
                // identity under surrogateescape.
                let malformed_len = error
                    .error_len()
                    .unwrap_or(bytes.len().saturating_sub(offset));
                let malformed_len = malformed_len.min(bytes.len().saturating_sub(offset));
                for &byte in &bytes[offset..offset + malformed_len] {
                    output.push(source_byte(byte));
                }
                offset += malformed_len;
                // This is defensive for an empty malformed suffix. The
                // standard UTF-8 validator normally reports a positive length
                // or an incomplete suffix, but no malformed input may loop.
                if malformed_len == 0 && offset < bytes.len() {
                    output.push(source_byte(bytes[offset]));
                    offset += 1;
                }
            }
        }
    }
    output
}

/// Recover the source bytes represented by security text.
///
/// This supports keyed fingerprints and raw gateway token checks. The returned
/// buffer is zeroized on drop and must never be placed in evidence, a response, or a
/// diagnostic. Valid private scalars are escaped by [`source_text`] before
/// this function sees them, so they remain distinct from malformed bytes.
pub fn source_bytes(text: &str) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut chars = text.chars();
    while let Some(value) = chars.next() {
        let scalar = value as u32;
        if scalar == SOURCE_ESCAPE {
            if let Some(escaped) = chars.next() {
                let escaped_scalar = escaped as u32;
                if escaped_scalar == SOURCE_ESCAPE
                    || (SOURCE_BYTE_BASE..SOURCE_BYTE_BASE + 256).contains(&escaped_scalar)
                {
                    let mut encoded = [0; 4];
                    output.extend_from_slice(escaped.encode_utf8(&mut encoded).as_bytes());
                    continue;
                }
                let mut encoded = [0; 4];
                output.extend_from_slice(value.encode_utf8(&mut encoded).as_bytes());
                output.extend_from_slice(escaped.encode_utf8(&mut encoded).as_bytes());
            } else {
                let mut encoded = [0; 4];
                output.extend_from_slice(value.encode_utf8(&mut encoded).as_bytes());
            }
        } else if (SOURCE_BYTE_BASE..SOURCE_BYTE_BASE + 256).contains(&scalar) {
            output.push((scalar - SOURCE_BYTE_BASE) as u8);
        } else {
            let mut encoded = [0; 4];
            output.extend_from_slice(value.encode_utf8(&mut encoded).as_bytes());
        }
    }
    output
}

/// Adapt Python-style surrogateescape regex escapes to the private source-byte
/// representation. Only U+DC80..U+DCFF are source bytes; all other escapes are
/// left for the existing regex compatibility compiler to handle.
pub fn source_pattern(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut output = String::with_capacity(pattern.len());
    let mut index = 0;
    let mut backslash_run = 0;
    while index < chars.len() {
        if chars[index] == '\\' {
            backslash_run += 1;
        } else {
            backslash_run = 0;
        }
        if chars[index] == '\\'
            && backslash_run % 2 == 1
            && chars
                .get(index + 1)
                .is_some_and(|value| *value == 'u' || *value == 'U')
        {
            let width = if chars[index + 1] == 'u' { 4 } else { 8 };
            let end = index + 2 + width;
            if let Some(digits) = chars.get(index + 2..end)
                && digits.iter().all(char::is_ascii_hexdigit)
            {
                let value = digits.iter().fold(0_u32, |value, digit| {
                    value * 16 + digit.to_digit(16).expect("checked hex digit")
                });
                if (0xDC80..=0xDCFF).contains(&value) {
                    output.push(source_byte((value - 0xDC00) as u8));
                    index = end;
                    backslash_run = 0;
                    continue;
                }
            }
        }
        encode_source_char(&mut output, chars[index]);
        index += 1;
    }
    output
}

/// A parser-ordered, source-text header owner.
///
/// Header names must be ASCII, as required by HTTP field-name syntax. Values
/// may contain malformed bytes because the source detector accepts
/// surrogateescaped text. The adapter retains no parser map and exposes no
/// debug/serialization implementation that could accidentally disclose a
/// credential.
pub struct Headers {
    fields: Vec<Field>,
}

struct Field {
    name: String,
    value: Secret,
}

/// Conversion failures intentionally contain only a category, never source
/// bytes, names, parser diagnostics, or credential material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidName,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("security header name encoding is invalid")
    }
}

impl std::error::Error for Error {}

impl Headers {
    /// Take parser-owned fields in their supplied order without grouping.
    pub fn from_ordered<'a>(
        fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Self, Error> {
        let fields = fields
            .into_iter()
            .map(|(name, value)| {
                let name = str::from_utf8(name).map_err(|_| Error::InvalidName)?;
                if !name.is_ascii() {
                    return Err(Error::InvalidName);
                }
                Ok(Field {
                    name: name.to_owned(),
                    value: Secret::new(source_text(value)),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self { fields })
    }

    /// Combine raw parser fields using the source's first spelling and arrival
    /// order before converting their values to security text. The
    /// pattern scanner uses this combined view. The credential guard adapts
    /// individual fields with `from_ordered` so repeated credentials retain
    /// their own fingerprints. Both consumers share the invalid-byte encoding.
    pub fn from_parser_fields<'a>(
        fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Self, Error> {
        enum FieldValue<'a> {
            Borrowed(&'a [u8]),
            Combined(Zeroizing<Vec<u8>>),
        }
        impl FieldValue<'_> {
            fn as_slice(&self) -> &[u8] {
                match self {
                    Self::Borrowed(bytes) => bytes,
                    Self::Combined(bytes) => bytes.as_slice(),
                }
            }
        }
        let iter = fields.into_iter();
        let mut grouped: Vec<(&'a [u8], FieldValue<'a>)> = Vec::with_capacity(iter.size_hint().0);
        for (name, value) in iter {
            if let Some((_, existing)) = grouped
                .iter_mut()
                .find(|(first, _)| first.eq_ignore_ascii_case(name))
            {
                match existing {
                    FieldValue::Borrowed(first_value) => {
                        let mut combined =
                            Zeroizing::new(Vec::with_capacity(first_value.len() + 2 + value.len()));
                        combined.extend_from_slice(first_value);
                        combined.extend_from_slice(b", ");
                        combined.extend_from_slice(value);
                        *existing = FieldValue::Combined(combined);
                    }
                    FieldValue::Combined(combined) => {
                        combined.extend_from_slice(b", ");
                        combined.extend_from_slice(value);
                    }
                }
            } else {
                grouped.push((name, FieldValue::Borrowed(value)));
            }
        }
        Self::from_ordered(
            grouped
                .iter()
                .map(|(name, value)| (*name, value.as_slice())),
        )
    }

    /// Borrow source-text fields for exactly one consumer call. The returned
    /// iterator cannot outlive this owner; consumers must not retain values.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Secret)> {
        self.fields
            .iter()
            .map(|field| (field.name.as_str(), &field.value))
    }

    /// Borrow converted source text for a scanner call without exposing the
    /// secret owner or creating a second lossy string representation.
    pub fn text_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.expose_secret()))
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = (&str, &Secret)> {
        self.iter()
    }
}

#[cfg(test)]
#[path = "../../../component-tests/inspection/unit/credential_text_private.rs"]
mod tests;
