//! Scalar decoding shared by policy compilation and evaluation.
use crate::{Map, Result, Value, invalid};

pub fn object<'a>(value: &'a Value, field: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| invalid(format!("{field} must be a table")))
}
pub fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| invalid(format!("{field} must be a string")))
}
pub fn string_list(value: &Value, field: &str) -> Result<Vec<String>> {
    if let Some(value) = value.as_str() {
        return Ok(vec![value.into()]);
    }
    value
        .as_array()
        .ok_or_else(|| invalid(format!("{field} must be a string or list")))?
        .iter()
        .map(|value| string(value, field).map(str::to_owned))
        .collect()
}
pub fn string_array(value: &Value, field: &str) -> Result<Vec<String>> {
    value
        .as_array()
        .ok_or_else(|| invalid(format!("{field} must be an array")))?
        .iter()
        .map(|value| string(value, field).map(str::to_owned))
        .collect()
}
pub fn positive_integer(value: &Value, field: &str) -> Result<u64> {
    value
        .as_u64()
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid(format!("{field} must be a positive integer")))
}
pub fn boolean(value: &Value, field: &str) -> Result<bool> {
    if let Some(value) = value.as_bool() {
        return Ok(value);
    }
    if let Some(value) = value.as_f64() {
        if value == 0. {
            return Ok(false);
        }
        if value == 1. {
            return Ok(true);
        }
    }
    if let Some(value) = value.as_str() {
        match value.to_ascii_lowercase().as_str() {
            "0" | "off" | "f" | "false" | "n" | "no" => return Ok(false),
            "1" | "on" | "t" | "true" | "y" | "yes" => return Ok(true),
            _ => {}
        }
    }
    Err(invalid(format!("{field} must be boolean")))
}
