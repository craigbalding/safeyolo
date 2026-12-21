//! Lossless TOML values and editable large-integer inputs shared with policy.
use super::{Result, invalid, unsupported};
use crate::temporal::{TemporalValue, TimestampPaths};
use num_bigint::BigInt;
use serde_json::{Map, Value};
use std::collections::HashMap;
pub fn parse_toml_document(source: &str) -> Result<Value> {
    Ok(parse_toml_with_timestamps(source)?.0)
}

pub fn parse_toml_with_timestamps(source: &str) -> Result<(Value, TimestampPaths)> {
    let (syntax_source, context) = mask_large_toml_integers(source)?;
    parse_toml_with_context(&syntax_source, &context)
}

pub fn parse_toml_document_with_context(
    source: &str,
    context: &LargeIntegerContext,
) -> Result<Value> {
    Ok(parse_toml_with_context(source, context)?.0)
}

fn parse_toml_with_context(
    source: &str,
    context: &LargeIntegerContext,
) -> Result<(Value, TimestampPaths)> {
    let syntax = source
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| invalid(error.to_string()))?;
    // Build structure from syntax nodes, never serde's private marker transport.
    let mut document = Value::Object(
        syntax
            .iter()
            .map(|(key, item)| Ok((key.to_owned(), toml_item(item, context)?)))
            .collect::<Result<Map<_, _>>>()?,
    );
    let normalize = |syntax: Option<&toml_edit::Item>, hosts: Option<&mut Value>| {
        if let (Some(syntax), Some(hosts)) = (
            syntax.and_then(toml_edit::Item::as_table_like),
            hosts.and_then(Value::as_object_mut),
        ) {
            for (name, config) in syntax.iter() {
                if let Some(date) = config
                    .as_table_like()
                    .and_then(|config| config.get("expires"))
                    .and_then(toml_edit::Item::as_datetime)
                    && date.date.is_some()
                    && date.time.is_some()
                    && let Some(expiry) =
                        hosts.get_mut(name).and_then(|host| host.get_mut("expires"))
                {
                    *expiry = Value::String(date.to_string());
                }
            }
        }
    };
    normalize(syntax.get("hosts"), document.get_mut("hosts"));
    if let Some(agents) = syntax
        .get("agents")
        .and_then(toml_edit::Item::as_table_like)
    {
        for (name, agent) in agents.iter() {
            normalize(
                agent.as_table_like().and_then(|agent| agent.get("hosts")),
                document
                    .get_mut("agents")
                    .and_then(|agents| agents.get_mut(name))
                    .and_then(|agent| agent.get_mut("hosts")),
            );
        }
    }
    let mut timestamps = TimestampPaths::default();
    for (key, item) in syntax.iter() {
        collect_toml_timestamps(item, &mut vec![key.to_owned()], &mut timestamps)?;
    }
    Ok((document, timestamps))
}

/// Parse the editable syntax tree with the same lossless integer adapter used
/// by policy loading.  Callers must run `restore_large_toml_integers` before
/// persisting the rendered document.
pub fn parse_toml_for_edit(source: &str) -> Result<(toml_edit::DocumentMut, LargeIntegerContext)> {
    let (masked, context) = mask_large_toml_integers(source)?;
    let document = masked
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| invalid(error.to_string()))?;
    Ok((document, context))
}

#[derive(Debug, Clone)]
pub struct LargeIntegerContext {
    prefix: String,
    values: HashMap<String, String>,
}

impl LargeIntegerContext {
    fn new(source: &str) -> Self {
        let mut prefix;
        loop {
            prefix = format!(
                "__safeyolo_large_toml_integer__{}:",
                uuid::Uuid::new_v4().simple()
            );
            if !source.contains(&prefix) {
                break;
            }
        }
        Self {
            prefix,
            values: HashMap::new(),
        }
    }

    fn register(&mut self, literal: &str) -> String {
        let token = format!("{}{}", self.prefix, self.values.len());
        self.values.insert(token.clone(), literal.to_owned());
        token
    }

    fn literal(&self, token: &str) -> Option<&str> {
        self.values.get(token).map(String::as_str)
    }
}

pub fn large_integer_marker_value(
    context: &mut LargeIntegerContext,
    literal: &str,
) -> toml_edit::Value {
    toml_edit::Value::from(context.register(literal))
}

fn large_integer_from_marker(
    value: &str,
    context: &LargeIntegerContext,
) -> Option<serde_json::Number> {
    let literal = context.literal(value)?;
    let integer = parsed_integer_literal(literal)?;
    if !is_out_of_range(&integer) {
        return None;
    }
    integer.to_string().parse::<serde_json::Number>().ok()
}

/// Replace only out-of-range TOML integer value tokens.  Strings, comments,
/// keys, dates and floating point values remain byte-for-byte untouched.
fn mask_large_toml_integers(source: &str) -> Result<(String, LargeIntegerContext)> {
    let bytes = source.as_bytes();
    let mut output = String::with_capacity(source.len());
    let mut context = LargeIntegerContext::new(source);
    let mut index = 0;
    let mut line_has_content = false;
    let mut table_header = false;
    let mut array_depth = 0;
    while index < bytes.len() {
        if let Some(end) = skip_toml_string(bytes, index) {
            output.push_str(&source[index..end]);
            line_has_content = true;
            index = end;
            continue;
        }
        if bytes[index] == b'#' {
            let end = source[index..]
                .find('\n')
                .map_or(bytes.len(), |offset| index + offset);
            output.push_str(&source[index..end]);
            index = end;
            continue;
        }
        if bytes[index] == b'\n' {
            output.push('\n');
            line_has_content = false;
            table_header = false;
            index += 1;
            continue;
        }
        if !line_has_content && matches!(bytes[index], b' ' | b'\t' | b'\r') {
            output.push(bytes[index] as char);
            index += 1;
            continue;
        }
        if !line_has_content && bytes[index] == b'[' && array_depth == 0 {
            table_header = true;
            line_has_content = true;
            output.push('[');
            index += 1;
            continue;
        }
        if table_header {
            output.push(bytes[index] as char);
            index += 1;
            continue;
        }
        if bytes[index] == b'[' {
            array_depth += 1;
            line_has_content = true;
            output.push('[');
            index += 1;
            continue;
        }
        if bytes[index] == b']' && array_depth > 0 {
            array_depth -= 1;
            line_has_content = true;
            output.push(']');
            index += 1;
            continue;
        }
        if is_integer_start(bytes[index]) {
            let start = index;
            index += 1;
            while index < bytes.len() && is_integer_char(bytes[index]) {
                index += 1;
            }
            let literal = &source[start..index];
            let next = skip_ascii_whitespace(bytes, index);
            // A numeric-looking bare key is not a value.  TOML dates and
            // floats are also excluded by out_of_range_integer_literal.
            if !table_header && (next >= bytes.len() || bytes[next] != b'=') {
                if integer_literal_candidate(literal) && parsed_integer_literal(literal).is_none() {
                    return Err(invalid(format!("invalid TOML integer literal: {literal}")));
                }
                if out_of_range_integer_literal(literal) {
                    output.push('"');
                    output.push_str(&context.register(literal));
                    output.push('"');
                    continue;
                }
            }
            output.push_str(literal);
            line_has_content = true;
            continue;
        }
        let character = source[index..].chars().next().expect("index in source");
        output.push(character);
        if !character.is_whitespace() {
            line_has_content = true;
        }
        index += character.len_utf8();
    }
    Ok((output, context))
}

/// Undo the transient adapter strings emitted by toml_edit after a mutation.
/// Marker contents are restricted to the TOML numeric token alphabet, so this
/// scan cannot consume a quoted string or a following policy token.
pub fn restore_large_toml_integers(source: &str, context: &LargeIntegerContext) -> String {
    let bytes = source.as_bytes();
    let mut output = String::with_capacity(source.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'"' {
            let character = source[index..].chars().next().expect("index in source");
            output.push(character);
            index += character.len_utf8();
            continue;
        }
        let Some(end) = skip_toml_string(bytes, index) else {
            output.push('"');
            index += 1;
            continue;
        };
        let content_start = index + 1;
        let content_end = end.saturating_sub(1);
        let content = &source[content_start..content_end];
        if let Some(literal) = context.literal(content) {
            output.push_str(literal);
        } else {
            output.push_str(&source[index..end]);
        }
        index = end;
    }
    output
}

fn skip_toml_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') && bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let quote = bytes[start];
    let triple = bytes.get(start..start + 3) == Some(&[quote, quote, quote]);
    let mut index = start + if triple { 3 } else { 1 };
    while index < bytes.len() {
        if triple {
            if bytes.get(index..index + 3) == Some(&[quote, quote, quote])
                && (quote == b'\'' || !is_escaped(bytes, index))
            {
                return Some(index + 3);
            }
            index += 1;
        } else if bytes[index] == quote && (quote == b'\'' || !is_escaped(bytes, index)) {
            return Some(index + 1);
        } else {
            index += 1;
        }
    }
    None
}

fn is_escaped(bytes: &[u8], index: usize) -> bool {
    let mut backslashes = 0;
    let mut cursor = index;
    while cursor > 0 && bytes[cursor - 1] == b'\\' {
        backslashes += 1;
        cursor -= 1;
    }
    backslashes % 2 == 1
}

fn skip_ascii_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    index
}

fn is_integer_start(byte: u8) -> bool {
    byte.is_ascii_digit() || byte == b'+' || byte == b'-'
}

fn is_integer_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-' | b'.' | b':')
}

fn integer_literal_candidate(literal: &str) -> bool {
    if literal.starts_with('+') || literal.starts_with('-') {
        if matches!(literal, "+inf" | "-inf" | "+nan" | "-nan") {
            return false;
        }
        return !literal[1..].contains(['.', 'e', 'E', ':']);
    }
    if literal.starts_with("0x") || literal.starts_with("0o") || literal.starts_with("0b") {
        return true;
    }
    if literal.contains(['.', 'e', 'E', ':']) {
        return false;
    }
    // A local TOML date contains two hyphens but is not an integer.
    literal.matches('-').count() < 2
}

fn out_of_range_integer_literal(literal: &str) -> bool {
    parsed_integer_literal(literal).is_some_and(|value| is_out_of_range(&value))
}

fn parsed_integer_literal(literal: &str) -> Option<BigInt> {
    if literal.is_empty()
        || literal.contains(['.', 'e', 'E', ':'])
        || (literal.starts_with('+') && literal.len() == 1)
    {
        return None;
    }
    let (signed, negative, unsigned) = if let Some(value) = literal.strip_prefix('-') {
        (true, true, value)
    } else if let Some(value) = literal.strip_prefix('+') {
        (true, false, value)
    } else {
        (false, false, literal)
    };
    let (radix, digits) = if let Some(value) = unsigned.strip_prefix("0x") {
        (16, value)
    } else if let Some(value) = unsigned.strip_prefix("0o") {
        (8, value)
    } else if let Some(value) = unsigned.strip_prefix("0b") {
        (2, value)
    } else {
        (10, unsigned)
    };
    if signed && radix != 10 || !valid_integer_digits(digits, radix) {
        return None;
    }
    let normalized = digits.replace('_', "");
    let mut value = BigInt::parse_bytes(normalized.as_bytes(), radix)?;
    if negative {
        value = -value;
    }
    Some(value)
}

fn valid_integer_digits(digits: &str, radix: u32) -> bool {
    let mut previous_was_digit = false;
    let mut saw_digit = false;
    for byte in digits.bytes() {
        if byte == b'_' {
            if !previous_was_digit {
                return false;
            }
            previous_was_digit = false;
            continue;
        }
        let valid = match radix {
            2 => matches!(byte, b'0' | b'1'),
            8 => (b'0'..=b'7').contains(&byte),
            10 => byte.is_ascii_digit(),
            16 => byte.is_ascii_hexdigit(),
            _ => false,
        };
        if !valid {
            return false;
        }
        saw_digit = true;
        previous_was_digit = true;
    }
    if !saw_digit || !previous_was_digit {
        return false;
    }
    if radix == 10 {
        let plain = digits.replace('_', "");
        plain == "0" || !plain.starts_with('0')
    } else {
        true
    }
}

fn is_out_of_range(value: &BigInt) -> bool {
    value < &BigInt::from(i64::MIN) || value > &BigInt::from(i64::MAX)
}

fn collect_toml_timestamps(
    item: &toml_edit::Item,
    path: &mut Vec<String>,
    timestamps: &mut TimestampPaths,
) -> Result<()> {
    match item {
        toml_edit::Item::None => {}
        toml_edit::Item::Value(value) => collect_toml_value_timestamps(value, path, timestamps)?,
        toml_edit::Item::Table(table) => {
            for (key, value) in table.iter() {
                path.push(key.to_owned());
                collect_toml_timestamps(value, path, timestamps)?;
                path.pop();
            }
        }
        toml_edit::Item::ArrayOfTables(tables) => {
            for (index, table) in tables.iter().enumerate() {
                path.push(index.to_string());
                for (key, value) in table.iter() {
                    path.push(key.to_owned());
                    collect_toml_timestamps(value, path, timestamps)?;
                    path.pop();
                }
                path.pop();
            }
        }
    }
    Ok(())
}

fn collect_toml_value_timestamps(
    value: &toml_edit::Value,
    path: &mut Vec<String>,
    timestamps: &mut TimestampPaths,
) -> Result<()> {
    match value {
        toml_edit::Value::Datetime(value) => timestamps.insert_value(
            &path.iter().map(String::as_str).collect::<Vec<_>>(),
            TemporalValue::from_toml(value.value())?,
        ),
        toml_edit::Value::Array(array) => {
            for (index, value) in array.iter().enumerate() {
                path.push(index.to_string());
                collect_toml_value_timestamps(value, path, timestamps)?;
                path.pop();
            }
        }
        toml_edit::Value::InlineTable(table) => {
            for (key, value) in table.iter() {
                path.push(key.to_owned());
                collect_toml_value_timestamps(value, path, timestamps)?;
                path.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

fn toml_item(item: &toml_edit::Item, context: &LargeIntegerContext) -> Result<Value> {
    match item {
        toml_edit::Item::None => Ok(Value::Null),
        toml_edit::Item::Value(value) => toml_value(value, context),
        toml_edit::Item::Table(table) => table
            .iter()
            .map(|(key, value)| Ok((key.to_owned(), toml_item(value, context)?)))
            .collect::<Result<Map<_, _>>>()
            .map(Value::Object),
        toml_edit::Item::ArrayOfTables(tables) => tables
            .iter()
            .map(|table| {
                table
                    .iter()
                    .map(|(key, value)| Ok((key.to_owned(), toml_item(value, context)?)))
                    .collect::<Result<Map<_, _>>>()
                    .map(Value::Object)
            })
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
    }
}

fn toml_value(value: &toml_edit::Value, context: &LargeIntegerContext) -> Result<Value> {
    match value {
        toml_edit::Value::String(value) => {
            if let Some(integer) = large_integer_from_marker(value.value(), context) {
                Ok(Value::Number(integer))
            } else {
                Ok(Value::String(value.value().clone()))
            }
        }
        toml_edit::Value::Integer(value) => Ok(Value::from(*value.value())),
        toml_edit::Value::Float(value) => serde_json::Number::from_f64(*value.value())
            .map(Value::Number)
            .ok_or_else(|| unsupported("non-finite TOML numbers are unsupported")),
        toml_edit::Value::Boolean(value) => Ok(Value::Bool(*value.value())),
        toml_edit::Value::Datetime(value) => Ok(Value::Object(Map::from_iter([(
            "$__toml_private_datetime".into(),
            Value::String(value.value().to_string()),
        )]))),
        toml_edit::Value::Array(values) => values
            .iter()
            .map(|value| toml_value(value, context))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        toml_edit::Value::InlineTable(table) => table
            .iter()
            .map(|(key, value)| Ok((key.to_owned(), toml_value(value, context)?)))
            .collect::<Result<Map<_, _>>>()
            .map(Value::Object),
    }
}
