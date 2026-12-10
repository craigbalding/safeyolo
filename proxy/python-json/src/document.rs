//! Shared JSON and YAML document decoding for policy and publication checks.
use crate::temporal::{TemporalEntry, TemporalValue, TimestampPaths, parse_expiry};
use serde_json::{Map, Value};
use std::{collections::HashMap, fmt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    Unsupported,
}

#[derive(Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}
impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
impl From<crate::temporal::Error> for Error {
    fn from(error: crate::temporal::Error) -> Self {
        invalid(error.to_string())
    }
}
type Result<T> = std::result::Result<T, Error>;
fn invalid(message: impl Into<String>) -> Error {
    Error {
        kind: ErrorKind::Invalid,
        message: message.into(),
    }
}
fn unsupported(message: impl Into<String>) -> Error {
    Error {
        kind: ErrorKind::Unsupported,
        message: message.into(),
    }
}
fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| invalid(format!("{field} must be a string")))
}

/// Preserve source objects and arbitrary precision numbers; optionally reject duplicates.
pub fn parse_json(source: &str, reject_duplicates: bool) -> serde_json::Result<Value> {
    json_value(source, reject_duplicates, 0)
}

fn json_value(source: &str, reject_duplicates: bool, depth: usize) -> serde_json::Result<Value> {
    use serde::de::{self, MapAccess, Visitor};
    use serde_json::value::RawValue;
    if depth > 128 {
        return Err(de::Error::custom("JSON nesting limit exceeded"));
    }
    match source.trim_start().as_bytes().first() {
        Some(b'{') => {
            struct ObjectVisitor {
                reject_duplicates: bool,
                depth: usize,
            }
            impl<'de> Visitor<'de> for ObjectVisitor {
                type Value = Value;
                fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                    formatter.write_str("JSON object")
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Value, A::Error> {
                    let mut object = Map::new();
                    while let Some((key, raw)) = map.next_entry::<String, Box<RawValue>>()? {
                        if self.reject_duplicates && object.contains_key(&key) {
                            return Err(de::Error::custom("duplicate JSON key"));
                        }
                        let value = json_value(raw.get(), self.reject_duplicates, self.depth + 1)
                            .map_err(de::Error::custom)?;
                        object.insert(key, value);
                    }
                    Ok(Value::Object(object))
                }
            }
            let mut deserializer = serde_json::Deserializer::from_str(source);
            let value = serde::Deserializer::deserialize_map(
                &mut deserializer,
                ObjectVisitor {
                    reject_duplicates,
                    depth,
                },
            )?;
            deserializer.end()?;
            Ok(value)
        }
        Some(b'[') => {
            let raw: Vec<Box<RawValue>> = serde_json::from_str(source)?;
            raw.iter()
                .map(|item| json_value(item.get(), reject_duplicates, depth + 1))
                .collect::<serde_json::Result<Vec<_>>>()
                .map(Value::Array)
        }
        _ => serde_json::from_str(source),
    }
}

/// One YAML frontend for policy consumers. Event scalar styles and tags
/// preserve the distinctions erased by a generic JSON deserializer.
pub fn parse_yaml(source: &str) -> Result<Value> {
    Ok(parse_yaml_node(source)?.value)
}

/// Timestamp provenance is parser-owned, never encoded as an authored JSON
/// object marker. Paths are relative to this node and survive alias cloning.
#[derive(Clone)]
pub struct YamlNode {
    pub value: Value,
    pub timestamps: TimestampPaths,
}

impl YamlNode {
    fn into_sequence(self) -> Result<Vec<Self>> {
        let Value::Array(values) = self.value else {
            return Err(invalid("expected YAML sequence"));
        };
        Ok(values
            .into_iter()
            .enumerate()
            .map(|(index, value)| Self {
                value,
                timestamps: self.timestamps.projected(&[&index.to_string()]),
            })
            .collect())
    }

    fn into_mapping(self) -> Result<Vec<(YamlKey, Self)>> {
        if self.timestamps.value_at(&[]).is_some() {
            return Err(invalid("YAML merge requires mappings"));
        }
        let Value::Object(values) = self.value else {
            return Err(invalid("YAML merge requires mappings"));
        };
        Ok(values
            .into_iter()
            .map(|(key, value)| {
                let typed = self.timestamps.key_at(&[&key]).cloned();
                let timestamps = self.timestamps.projected(&[&key]);
                (
                    typed.map_or_else(|| YamlKey::String(key), YamlKey::Temporal),
                    Self { value, timestamps },
                )
            })
            .collect())
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum YamlKey {
    String(String),
    Temporal(TemporalValue),
}

#[derive(Default)]
struct YamlMapping {
    entries: Vec<(YamlKey, YamlNode)>,
    index: HashMap<YamlKey, usize>,
}

impl YamlMapping {
    fn insert(&mut self, key: YamlKey, value: YamlNode) {
        if let Some(index) = self.index.get(&key) {
            self.entries[*index].1 = value;
        } else {
            self.index.insert(key.clone(), self.entries.len());
            self.entries.push((key, value));
        }
    }
}

fn finish_yaml_mapping(entries: Vec<(YamlKey, YamlNode)>) -> YamlNode {
    // Every authored string key is known before private identities are chosen.
    // This spelling is never interpreted as provenance by any consumer.
    let mut used: std::collections::HashSet<String> = entries
        .iter()
        .filter_map(|(key, _)| match key {
            YamlKey::String(key) => Some(key.clone()),
            _ => None,
        })
        .collect();
    let mut serial = 0;
    let mut values = Map::new();
    let mut timestamps = TimestampPaths::default();
    for (key, mut node) in entries {
        let (key, typed) = match key {
            YamlKey::String(key) => (key, None),
            YamlKey::Temporal(value) => {
                let key = loop {
                    let key = format!("\0temporal-key-{serial}");
                    serial += 1;
                    if used.insert(key.clone()) {
                        break key;
                    }
                };
                (key, Some(value))
            }
        };
        node.timestamps.prepend(&[&key]);
        timestamps.extend(node.timestamps);
        if let Some(value) = typed {
            timestamps.entries.push(TemporalEntry {
                path: vec![key.clone()],
                key: true,
                value,
            });
        }
        values.insert(key, node.value);
    }
    YamlNode {
        value: Value::Object(values),
        timestamps,
    }
}

fn parse_yaml_node(source: &str) -> Result<YamlNode> {
    parse_yaml_node_with_keys(source, false)
}

pub fn parse_yaml_node_with_keys(source: &str, temporal_keys: bool) -> Result<YamlNode> {
    use yaml_rust2::parser::{Event, Parser};
    let mut parser = Parser::new_from_str(source);
    let next = |parser: &mut Parser<std::str::Chars<'_>>| {
        parser
            .next_token()
            .map(|(event, _)| event)
            .map_err(|error| invalid(error.to_string()))
    };
    if next(&mut parser)? != Event::StreamStart {
        return Err(invalid("expected YAML stream"));
    }
    match next(&mut parser)? {
        Event::StreamEnd => {
            return Ok(YamlNode {
                value: Value::Null,
                timestamps: TimestampPaths::default(),
            });
        }
        Event::DocumentStart => {}
        _ => return Err(invalid("expected YAML document")),
    }
    let value = yaml_node(&mut parser, &mut HashMap::new(), temporal_keys)?.0;
    if next(&mut parser)? != Event::DocumentEnd || next(&mut parser)? != Event::StreamEnd {
        return Err(invalid("policy YAML must contain one document"));
    }
    Ok(value)
}

fn yaml_node(
    parser: &mut yaml_rust2::parser::Parser<std::str::Chars<'_>>,
    anchors: &mut HashMap<usize, (YamlNode, bool)>,
    temporal_keys: bool,
) -> Result<(YamlNode, bool)> {
    use yaml_rust2::parser::Event;
    let (event, _) = parser
        .next_token()
        .map_err(|error| invalid(error.to_string()))?;
    let (anchor, result) = match event {
        Event::Scalar(value, style, anchor, tag) => {
            let mut timestamp = false;
            let (value, is_merge) = yaml_scalar(&value, style, tag.as_ref(), &mut timestamp)?;
            let mut timestamps = TimestampPaths::default();
            if timestamp {
                timestamps.insert_value(&[], TemporalValue::from_yaml(&value)?);
            }
            (anchor, (YamlNode { value, timestamps }, is_merge))
        }

        Event::Alias(anchor) => {
            return anchors.get(&anchor).cloned().ok_or_else(|| {
                unsupported("recursive or unresolved YAML aliases are not supported")
            });
        }
        Event::SequenceStart(anchor, tag) => {
            yaml_collection_tag(tag.as_ref(), "seq")?;
            let mut values = Vec::new();
            let mut timestamps = TimestampPaths::default();
            while !matches!(
                parser.peek().map_err(|error| invalid(error.to_string()))?.0,
                Event::SequenceEnd
            ) {
                let mut node = yaml_node(parser, anchors, temporal_keys)?.0;
                let index = values.len().to_string();
                node.timestamps.prepend(&[&index]);
                timestamps.extend(node.timestamps);
                values.push(node.value);
            }
            parser
                .next_token()
                .map_err(|error| invalid(error.to_string()))?;
            (
                anchor,
                (
                    YamlNode {
                        value: Value::Array(values),
                        timestamps,
                    },
                    false,
                ),
            )
        }
        Event::MappingStart(anchor, tag) => {
            yaml_collection_tag(tag.as_ref(), "map")?;
            let (mut merged, mut local) = (YamlMapping::default(), Vec::new());
            while !matches!(
                parser.peek().map_err(|error| invalid(error.to_string()))?.0,
                Event::MappingEnd
            ) {
                let (key, is_merge) = yaml_node(parser, anchors, temporal_keys)?;
                let value = yaml_node(parser, anchors, temporal_keys)?.0;
                if is_merge {
                    let parents = match value.value {
                        Value::Object(_) => vec![value],
                        Value::Array(_) => value.into_sequence()?.into_iter().rev().collect(),
                        _ => return Err(invalid("YAML merge requires mappings")),
                    };
                    for parent in parents {
                        for (key, value) in parent.into_mapping()? {
                            merged.insert(key, value);
                        }
                    }
                } else {
                    let key = if temporal_keys {
                        key.timestamps.value_at(&[]).cloned().map(YamlKey::Temporal)
                    } else {
                        None
                    }
                    .map_or_else(
                        || {
                            string(&key.value, "YAML mapping key")
                                .map(|key| YamlKey::String(key.to_owned()))
                        },
                        Ok,
                    )?;
                    local.push((key, value));
                }
            }
            parser
                .next_token()
                .map_err(|error| invalid(error.to_string()))?;
            for (key, value) in local {
                merged.insert(key, value);
            }
            (anchor, (finish_yaml_mapping(merged.entries), false))
        }

        _ => return Err(invalid("unexpected YAML event")),
    };
    if anchor != 0 {
        anchors.insert(anchor, result.clone());
    }
    Ok(result)
}

fn yaml_collection_tag(tag: Option<&yaml_rust2::parser::Tag>, expected: &str) -> Result<()> {
    if let Some(tag) = tag
        && (tag.handle != "tag:yaml.org,2002:" || tag.suffix != expected)
    {
        return Err(unsupported("unsupported YAML collection tag"));
    }
    Ok(())
}

fn yaml_scalar(
    value: &str,
    style: yaml_rust2::scanner::TScalarStyle,
    tag: Option<&yaml_rust2::parser::Tag>,
    timestamp: &mut bool,
) -> Result<(Value, bool)> {
    use yaml_rust2::scanner::TScalarStyle;
    let explicit = tag
        .map(|tag| {
            if tag.handle != "tag:yaml.org,2002:" {
                return Err(unsupported("unsupported YAML scalar tag"));
            }
            Ok(tag.suffix.as_str())
        })
        .transpose()?;
    if explicit == Some("str") || (explicit.is_none() && style != TScalarStyle::Plain) {
        return Ok((Value::String(value.into()), false));
    }
    if explicit == Some("merge") || (explicit.is_none() && value == "<<") {
        return Ok((Value::String(value.into()), true));
    }
    let normalized_boolean = if explicit == Some("bool") {
        value.to_lowercase()
    } else {
        value.to_owned()
    };
    let boolean = match normalized_boolean.as_str() {
        "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => Some(true),
        "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => Some(false),
        _ => None,
    };
    if explicit == Some("bool") || (explicit.is_none() && boolean.is_some()) {
        return Ok((
            Value::Bool(boolean.ok_or_else(|| invalid("invalid YAML boolean"))?),
            false,
        ));
    }
    if explicit == Some("null")
        || (explicit.is_none() && matches!(value, "" | "~" | "null" | "Null" | "NULL"))
    {
        return Ok((Value::Null, false));
    }
    if explicit == Some("timestamp") || (explicit.is_none() && yaml_resolvers()[2].is_match(value))
    {
        *timestamp = true;
        return Ok((
            yaml_timestamp(value)?.ok_or_else(|| invalid("invalid YAML timestamp"))?,
            false,
        ));
    }
    if explicit == Some("int") || (explicit.is_none() && yaml_resolvers()[0].is_match(value)) {
        return Ok((yaml_integer(value)?, false));
    }
    let normalized = value.replace('_', "");
    if explicit == Some("float") || (explicit.is_none() && yaml_resolvers()[1].is_match(value)) {
        let (sign, number) = normalized
            .strip_prefix('-')
            .map_or((1., normalized.as_str()), |value| (-1., value));
        let number = number.strip_prefix('+').unwrap_or(number);
        if matches!(number.to_lowercase().as_str(), ".nan" | ".inf") {
            return Err(unsupported("non-finite YAML numbers are unsupported"));
        }
        let number = number
            .split(':')
            .try_fold(0., |total, part| {
                part.parse::<f64>().map(|part| total * 60. + part)
            })
            .map_err(|_| invalid("invalid YAML float"))?
            * sign;
        return Ok((
            serde_json::Number::from_f64(number)
                .map(Value::Number)
                .ok_or_else(|| unsupported("non-finite YAML numbers are unsupported"))?,
            false,
        ));
    }
    if explicit.is_some() {
        return Err(unsupported("unsupported YAML scalar tag"));
    }
    Ok((Value::String(value.into()), false))
}

/// PyYAML's published YAML1.1 scalar resolver grammars, applied only to decoded
/// scalar tokens from yaml-rust2; these never parse YAML document structure.
fn yaml_resolvers() -> &'static [regex::Regex; 3] {
    static RESOLVERS: std::sync::LazyLock<[regex::Regex; 3]> = std::sync::LazyLock::new(|| {
        [
        r"^[-+]?(?:0b[0-1_]+|0[0-7_]+|(?:0|[1-9][0-9_]*)|0x[0-9a-fA-F_]+|[1-9][0-9_]*(?::[0-5]?[0-9])+)$",
        r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$",
        r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$",
    ].map(|pattern|regex::Regex::new(pattern).expect("fixed scalar resolver regex"))
    });
    &RESOLVERS
}

fn yaml_integer(value: &str) -> Result<Value> {
    use num_bigint::BigInt;
    let normalized = value.replace('_', "");
    let (negative, number) = normalized
        .strip_prefix('-')
        .map_or((false, normalized.as_str()), |value| (true, value));
    let number = number.strip_prefix('+').unwrap_or(number);
    let integer = if let Some(binary) = number.strip_prefix("0b") {
        BigInt::parse_bytes(binary.as_bytes(), 2)
    } else if let Some(hex) = number.strip_prefix("0x") {
        BigInt::parse_bytes(hex.as_bytes(), 16)
    } else if number.starts_with('0') && number.len() > 1 {
        BigInt::parse_bytes(&number.as_bytes()[1..], 8)
    } else if number.contains(':') {
        number.split(':').try_fold(BigInt::from(0), |total, part| {
            BigInt::parse_bytes(part.trim().as_bytes(), 10).map(|part| total * 60 + part)
        })
    } else {
        BigInt::parse_bytes(number.trim().as_bytes(), 10)
    };
    let integer = integer.ok_or_else(|| invalid("invalid YAML integer"))?;
    let decimal = if negative { -integer } else { integer }.to_string();
    decimal
        .parse::<serde_json::Number>()
        .map(Value::Number)
        .map_err(|error| invalid(error.to_string()))
}

/// Resolve YAML timestamp scalars after structural parsing. Quoted strings never
/// enter this resolver unless explicitly tagged !!timestamp.
fn yaml_timestamp(value: &str) -> Result<Option<Value>> {
    let bytes = value.as_bytes();
    if bytes.len() < 8 || bytes.get(4) != Some(&b'-') || !bytes[..4].iter().all(u8::is_ascii_digit)
    {
        return Ok(None);
    }
    let mut index = 5;
    let digits = |index: &mut usize, min: usize, max: usize| -> Option<&str> {
        let start = *index;
        while *index < bytes.len() && bytes[*index].is_ascii_digit() && *index - start < max {
            *index += 1;
        }
        if *index - start < min {
            None
        } else {
            value.get(start..*index)
        }
    };
    let Some(month) = digits(&mut index, 1, 2) else {
        return Ok(None);
    };
    if bytes.get(index) != Some(&b'-') {
        return Ok(None);
    }
    index += 1;
    let Some(day) = digits(&mut index, 1, 2) else {
        return Ok(None);
    };
    let date = format!("{}-{:0>2}-{:0>2}", &value[..4], month, day);
    if index == bytes.len() {
        if month.len() != 2 || day.len() != 2 {
            return Ok(None);
        }
        if parse_expiry(&date).is_none() {
            return Err(invalid("invalid YAML date"));
        }
        // An actual date object is not a datetime and must stay unexpired.
        return Ok(Some(serde_json::json!({"yaml_date":date})));
    }
    match bytes.get(index) {
        Some(b'T' | b't') => index += 1,
        Some(b' ' | b'\t') => {
            while matches!(bytes.get(index), Some(b' ' | b'\t')) {
                index += 1;
            }
        }
        _ => return Ok(None),
    }
    let Some(hour) = digits(&mut index, 1, 2) else {
        return Ok(None);
    };
    if bytes.get(index) != Some(&b':') {
        return Ok(None);
    }
    index += 1;
    let Some(minute) = digits(&mut index, 2, 2) else {
        return Ok(None);
    };
    if bytes.get(index) != Some(&b':') {
        return Ok(None);
    }
    index += 1;
    let Some(second) = digits(&mut index, 2, 2) else {
        return Ok(None);
    };
    let mut rendered = format!("{date}T{hour:0>2}:{minute}:{second}");
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index > start {
            rendered.push('.');
            rendered.push_str(&value[start..index]);
        }
    }
    let before_space = index;
    while matches!(bytes.get(index), Some(b' ' | b'\t')) {
        index += 1;
    }
    match bytes.get(index) {
        Some(b'Z') => {
            rendered.push('Z');
            index += 1;
        }
        Some(sign @ (b'+' | b'-')) => {
            let sign = *sign as char;
            index += 1;
            let Some(hour) = digits(&mut index, 1, 2) else {
                return Ok(None);
            };
            let minute = if bytes.get(index) == Some(&b':') {
                index += 1;
                let Some(minute) = digits(&mut index, 2, 2) else {
                    return Ok(None);
                };
                minute
            } else {
                "00"
            };
            rendered.push_str(&format!("{sign}{hour:0>2}:{minute}"));
        }
        None if before_space == index => {}
        _ => return Ok(None),
    }
    if index != bytes.len() {
        return Ok(None);
    }
    if parse_expiry(&rendered).is_none() {
        return Err(invalid("invalid YAML datetime"));
    }
    Ok(Some(Value::String(rendered)))
}

/// Merge missing policy defaults while preserving authored addons and temporal keys.
pub fn merge_policy_defaults(authored: YamlNode, defaults: YamlNode) -> Result<YamlNode> {
    let mut merged = YamlMapping::default();
    for (key, value) in authored.into_mapping()? {
        merged.insert(key, value);
    }
    for (key, value) in defaults.into_mapping()? {
        if let Some(index) = merged.index.get(&key).copied() {
            if key == YamlKey::String("addons".into())
                && value.value.is_object()
                && value.timestamps.value_at(&[]).is_none()
                && merged.entries[index].1.value.is_object()
                && merged.entries[index].1.timestamps.value_at(&[]).is_none()
            {
                let authored = std::mem::replace(
                    &mut merged.entries[index].1,
                    YamlNode {
                        value: Value::Null,
                        timestamps: TimestampPaths::default(),
                    },
                );
                let mut addons = YamlMapping::default();
                for (key, value) in value.into_mapping()? {
                    addons.insert(key, value);
                }
                for (key, value) in authored.into_mapping()? {
                    addons.insert(key, value);
                }
                merged.entries[index].1 = finish_yaml_mapping(addons.entries);
            }
        } else {
            merged.insert(key, value);
        }
    }
    Ok(finish_yaml_mapping(merged.entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn styles_and_merge_keys_keep_constraints_and_precedence() {
        let source = "a: &a {limit: 1, inherited: yes}\nb: &b {limit: 2, other: no}\nvalue: {<<: [*a, *b], local: on}\nliteral: {'<<': {limit: 7}}\n";
        let value = parse_yaml(source).unwrap();
        assert_eq!(
            value["value"],
            serde_json::json!({"limit":1,"other":false,"inherited":true,"local":true})
        );
        assert_eq!(value["literal"]["<<"]["limit"], 7);
        assert_eq!(
            value["value"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["limit", "other", "inherited", "local"]
        );
        assert_eq!(parse_yaml("value: !!str yes").unwrap()["value"], "yes");
        assert!(parse_yaml("value: !!unknown x").is_err());
        assert!(parse_yaml("a: &recursive {x: *recursive}").is_err());
        assert!(parse_yaml("a: 1\n---\na: 2").is_err());
    }

    #[test]
    #[ignore = "historical Python scalar oracle; set SAFEYOLO_POLICY_PYTHON"]
    fn scalar_resolution_matches_pyyaml_tokens() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let tokens = [
            "yes",
            "Yes",
            "YES",
            "no",
            "No",
            "NO",
            "on",
            "off",
            "true",
            "FALSE",
            "tRuE",
            "null",
            "~",
            "",
            "0",
            "+1",
            "-1",
            "010",
            "08",
            "0_8",
            "0b10",
            "0b12",
            "0xFf",
            "0o10",
            "1_000",
            "1:02",
            "0:10",
            "1:60",
            "1.2",
            ".1",
            "-.1",
            "+1.2",
            "1.2e3",
            "1.2e+3",
            "1e3",
            "1:20.5",
            "-.Inf",
            ".NaN",
            "18446744073709551616",
            "0xFFFFFFFFFFFFFFFFFFFFFFFF",
            "0b111111111111111111111111111111111111111111111111111111111111111111111111111111",
            "777777777777777777:59",
        ];
        let mut sources = Vec::new();
        for token in tokens {
            sources.push(format!("value: {token}"));
            sources.push(format!("value: '{token}'"));
            sources.push(format!("value: !!str '{token}'"));
        }
        sources.extend(
            [
                "value: !!bool tRuE",
                "value: !!int '012'",
                "value: !!int '0xFF'",
                "value: !!float '1:20.5'",
                "value: !!null arbitrary",
            ]
            .map(str::to_owned),
        );
        let script = "import json,math,sys,yaml\nout=[]\nfor source in json.load(sys.stdin):\n value=yaml.safe_load(source)['value']\n out.append({'unsupported':'nonfinite'} if isinstance(value,float) and not math.isfinite(value) else {'value':value})\njson.dump(out,sys.stdout)";
        let mut child = Command::new(
            std::env::var_os("SAFEYOLO_POLICY_PYTHON").expect("set SAFEYOLO_POLICY_PYTHON"),
        )
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(serde_json::to_string(&sources).unwrap().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let expected: Value = serde_json::from_slice(&output.stdout).unwrap();
        for (index, source) in sources.iter().enumerate() {
            if expected[index].get("unsupported").is_some() {
                assert_eq!(parse_yaml(source).unwrap_err().kind, ErrorKind::Unsupported);
            } else {
                assert_eq!(
                    parse_yaml(source).unwrap()["value"],
                    expected[index]["value"],
                    "{source}"
                );
            }
        }
        eprintln!(
            "Compared {} YAML scalar/style cases against PyYAML",
            sources.len()
        );
    }
}

#[cfg(feature = "toml")]
mod toml;
#[cfg(feature = "toml")]
pub use toml::{
    LargeIntegerContext, large_integer_marker_value, parse_toml_document,
    parse_toml_document_with_context, parse_toml_for_edit, parse_toml_with_timestamps,
    restore_large_toml_integers,
};
