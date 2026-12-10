//! Shared syntax for existing request and approval identifiers.
pub fn valid_request_id(value: &str) -> bool {
    // Python's ^req-[a-f0-9]{32}$ accepts one terminal LF. Preserve it for
    // the exact retained-record lookup after validation.
    let value = value.strip_suffix('\n').unwrap_or(value);
    let Some(digits) = value.strip_prefix("req-") else {
        return false;
    };
    digits.len() == 32
        && digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn valid_approval_id(id: &str) -> bool {
    valid_request_id(id)
        || id.strip_prefix("apr-").is_some_and(|suffix| {
            suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}
