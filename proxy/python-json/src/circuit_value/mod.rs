//! Python numeric kinds and lossless JSON shared by policy, circuits and audit.
use serde_json::Value;
use std::fmt;
mod json;
mod numeric;
pub use numeric::{CircuitValue, TemporalOperand};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    Type,
    Value,
    Overflow,
    ZeroDivision,
    Compatibility,
}
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}
impl Error {
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn failure_kind(kind: ErrorKind, message: &str) -> Error {
    Error {
        kind,
        message: message.into(),
    }
}
fn invalid(message: &str) -> Error {
    failure_kind(ErrorKind::Invalid, message)
}
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

use num_bigint::BigInt;
pub fn integer(value: &CircuitValue) -> Option<BigInt> {
    match value {
        CircuitValue::Integer(value) => Some(value.clone()),
        CircuitValue::Other(Value::String(value)) => {
            let value = value.trim_matches(char::is_whitespace);
            let negative = value.starts_with('-');
            let value = value.strip_prefix(['+', '-']).unwrap_or(value);
            let mut digits = String::new();
            let mut previous_digit = false;
            for character in value.chars() {
                if let Some(digit) = crate::text::decimal(character) {
                    digits.push(char::from(b'0' + digit as u8));
                    previous_digit = true;
                } else if character == '_' && previous_digit {
                    previous_digit = false;
                } else {
                    return None;
                }
            }
            if !previous_digit || digits.len() > 4300 {
                return None;
            }
            let number: BigInt = digits.parse().ok()?;
            Some(if negative { -number } else { number })
        }
        _ => None,
    }
}
