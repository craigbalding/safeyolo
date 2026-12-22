//! Resource, host and path matching shared by policy and service routes.
use crate::{Result, invalid};
use std::net::Ipv6Addr;
use unicode_normalization::UnicodeNormalization;

/// Normalize request paths and preserve path case on both sides. Host/service
/// prefixes are case-insensitive; '*' crosses '/'.
pub fn resource_matches(resource: &str, pattern: &str) -> bool {
    resource_matches_with_path(resource, pattern, true)
}

/// Gateway exceptions bind literal paths. A rule written for that literal path
/// must participate alongside the existing normalized resource comparison.
pub fn gateway_resource_matches(resource: &str, pattern: &str) -> bool {
    resource_matches(resource, pattern) || resource_matches_with_path(resource, pattern, false)
}

fn ascii_lowercase_cow(s: &str) -> std::borrow::Cow<'_, str> {
    if s.is_ascii() && !s.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(s.to_lowercase())
    }
}

fn is_already_normalized_ascii_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' || !path.is_ascii() {
        return false;
    }
    if bytes.len() == 1 {
        return true;
    }
    if bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'?' | b'#' | b'%' | b'\r' | b'\n' | b'\t') {
            return false;
        }
        if b == b'/' {
            if bytes.get(i + 1) == Some(&b'/') {
                return false;
            }
            if bytes.get(i + 1) == Some(&b'.')
                && matches!(bytes.get(i + 2), None | Some(b'/') | Some(b'.'))
                && (bytes.get(i + 2) != Some(&b'.')
                    || matches!(bytes.get(i + 3), None | Some(b'/')))
            {
                return false;
            }
        }
    }
    true
}

fn normalize_path_cow(path: &str) -> std::borrow::Cow<'_, str> {
    if is_already_normalized_ascii_path(path) {
        return std::borrow::Cow::Borrowed(path);
    }
    std::borrow::Cow::Owned(normalize_path_slow(path))
}

fn resource_matches_with_path(resource: &str, pattern: &str, normalize: bool) -> bool {
    let resource_cow: std::borrow::Cow<'_, str> = if resource.starts_with('/') {
        if normalize {
            normalize_path_cow(resource)
        } else {
            std::borrow::Cow::Borrowed(resource)
        }
    } else if let Some((prefix, suffix)) = resource.split_once('/') {
        let prefix_lower = ascii_lowercase_cow(prefix);
        let slash_suffix = &resource[prefix.len()..];
        let norm_suffix = if normalize {
            normalize_path_cow(slash_suffix)
        } else {
            std::borrow::Cow::Borrowed(slash_suffix)
        };
        if matches!(prefix_lower, std::borrow::Cow::Borrowed(_))
            && matches!(norm_suffix, std::borrow::Cow::Borrowed(_))
            && suffix.len() + 1 == slash_suffix.len()
        {
            std::borrow::Cow::Borrowed(resource)
        } else {
            std::borrow::Cow::Owned(format!("{prefix_lower}{norm_suffix}"))
        }
    } else {
        ascii_lowercase_cow(resource)
    };

    let pattern_cow: std::borrow::Cow<'_, str> = if pattern.starts_with('/') {
        std::borrow::Cow::Borrowed(pattern)
    } else if let Some((prefix, path)) = pattern.split_once('/') {
        match ascii_lowercase_cow(prefix) {
            std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(pattern),
            std::borrow::Cow::Owned(lower) => std::borrow::Cow::Owned(format!("{lower}/{path}")),
        }
    } else {
        ascii_lowercase_cow(pattern)
    };

    let has_double_star = pattern_cow.contains("**");
    if has_double_star {
        let collapsed = pattern_cow.replace("**", "*");
        glob(&resource_cow, &collapsed)
            || resource_cow.as_ref() == pattern_cow.trim_end_matches('*').trim_end_matches('/')
    } else {
        glob(&resource_cow, &pattern_cow)
    }
}

/// Normalize a request path. Invalid UTF-8 percent bytes remain escaped;
/// query/fragment text is outside the path.
pub fn normalize_path(path: &str) -> String {
    normalize_path_cow(path).into_owned()
}

fn normalize_path_slow(path: &str) -> String {
    let path: String = path.nfkc().collect();
    if !path.starts_with('/') {
        return "/".into();
    }
    let raw = path
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .replace(['\r', '\n', '\t'], "");
    // yarl resolves dot segments after decoding unreserved escapes, before %2F
    // becomes a slash. Encoded separators therefore do not create dot segments.
    let unreserved = decode_unreserved(&raw);
    let mut segments = Vec::new();
    for segment in unreserved.split('/') {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let normalized = decode_path(&segments.join("/"));
    format!(
        "/{}",
        normalized
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    )
}
fn decode_unreserved(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(decoded) = percent_byte(bytes, index)
            && (decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded))
        {
            result.push(decoded);
            index += 3;
            continue;
        }
        result.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(result).expect("ASCII percent substitutions preserve UTF-8")
}
fn percent_byte(bytes: &[u8], index: usize) -> Option<u8> {
    if bytes.get(index) != Some(&b'%') {
        return None;
    }
    let high = (*bytes.get(index + 1)? as char).to_digit(16)?;
    let low = (*bytes.get(index + 2)? as char).to_digit(16)?;
    Some((high * 16 + low) as u8)
}
fn decode_path(value: &str) -> String {
    let mut result = String::new();
    let mut index = 0;
    let bytes = value.as_bytes();
    while index < bytes.len() {
        if let Some(first) = percent_byte(bytes, index) {
            let length = if first < 128 {
                1
            } else if first & 0xe0 == 0xc0 {
                2
            } else if first & 0xf0 == 0xe0 {
                3
            } else if first & 0xf8 == 0xf0 {
                4
            } else {
                0
            };
            let encoded: Option<Vec<u8>> = (0..length)
                .map(|offset| percent_byte(bytes, index + offset * 3))
                .collect();
            if length > 0
                && let Some(encoded) = encoded
                && let Ok(decoded) = std::str::from_utf8(&encoded)
            {
                result.push_str(decoded);
                index += 3 * length;
                continue;
            }
        }
        let character = value[index..].chars().next().unwrap();
        result.push(character);
        index += character.len_utf8();
    }
    result
}

pub fn host_matches(host: &str, pattern: &str) -> bool {
    let (host, pattern) = (host.to_lowercase(), pattern.to_lowercase());
    pattern
        .strip_prefix("*.")
        .map_or(host == pattern, |suffix| {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        })
}
pub(crate) fn client_matches(client: &str, pattern: &str) -> bool {
    if pattern.starts_with("*.") {
        host_matches(client, pattern)
    } else {
        glob(&client.to_lowercase(), &pattern.to_lowercase())
    }
}
/// Python fnmatch semantics for network resource/agent globs: '*' crosses '/',
/// '?' matches one character, and bracket classes support ranges/negation.
pub fn glob(value: &str, pattern: &str) -> bool {
    let value: Vec<char> = value.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let mut previous = vec![false; value.len() + 1];
    previous[0] = true;
    let mut index = 0;
    while index < pattern.len() {
        let token = pattern[index];
        let mut next = vec![false; value.len() + 1];
        if token == '*' {
            next[0] = previous[0];
            for position in 1..=value.len() {
                next[position] = previous[position] || next[position - 1];
            }
        } else {
            let class = if token == '[' {
                character_class(&pattern, index)
            } else {
                None
            };
            for position in 1..=value.len() {
                let matches = match &class {
                    Some((end, negate, start)) => {
                        let mut found = false;
                        let mut cursor = *start;
                        while cursor < *end {
                            if cursor + 2 < *end && pattern[cursor + 1] == '-' {
                                found |= pattern[cursor] <= value[position - 1]
                                    && value[position - 1] <= pattern[cursor + 2];
                                cursor += 3;
                            } else {
                                found |= value[position - 1] == pattern[cursor];
                                cursor += 1;
                            }
                        }
                        found != *negate
                    }
                    None => token == '?' || token == value[position - 1],
                };
                next[position] = previous[position - 1] && matches;
            }
            if let Some((end, _, _)) = class {
                index = end;
            }
        }
        previous = next;
        index += 1;
    }
    previous[value.len()]
}
fn character_class(pattern: &[char], index: usize) -> Option<(usize, bool, usize)> {
    let mut start = index + 1;
    let negate = pattern.get(start) == Some(&'!');
    if negate {
        start += 1;
    }
    let mut end = start;
    if pattern.get(end) == Some(&']') {
        end += 1;
    }
    while end < pattern.len() && pattern[end] != ']' {
        end += 1;
    }
    (end < pattern.len()).then_some((end, negate, start))
}

fn canonical_ipv6(address: &str) -> Result<String> {
    // CPython's IPv6Address retains a nonempty scope verbatim, except '%' or
    // '/' within the scope. It canonicalizes only the address before '%'.
    if address.contains('/') {
        return Err(invalid("invalid IPv6 host"));
    }
    let (address, scope) = match address.split_once('%') {
        Some((address, scope)) if !scope.is_empty() && !scope.contains('%') => {
            (address, Some(scope))
        }
        Some(_) => return Err(invalid("invalid IPv6 scope")),
        None => (address, None),
    };
    let mut address = address
        .parse::<Ipv6Addr>()
        .map_err(|_| invalid("invalid IPv6 host"))?
        .to_string();
    if let Some(scope) = scope {
        address.push('%');
        address.push_str(scope);
    }
    Ok(address)
}

pub fn split_destination(pattern: &str) -> Result<(String, Option<u16>)> {
    if !pattern.contains(':') {
        return Ok((pattern.into(), None));
    }
    let (host, port) = if let Some(rest) = pattern.strip_prefix('[')
        && let Some((host, port)) = rest.split_once("]:")
    {
        (canonical_ipv6(host)?, port)
    } else if pattern.matches(':').count() == 1 {
        let (host, port) = pattern.rsplit_once(':').unwrap();
        (host.into(), port)
    } else {
        return Ok((canonical_ipv6(pattern)?, None));
    };
    if host.is_empty() || port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("destination must be host:port or [IPv6]:port"));
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| invalid("port must be from 1 to 65535"))?;
    Ok((host, Some(port)))
}
