use safeyolo_python_json::temporal::{TemporalValue, TimestampPaths};
use serde_json::{Map, Value};
pub struct CircuitSettings<'a> {
    pub hash: String,
    pub values: Option<&'a Map<String, Value>>,
    pub timestamps: Option<&'a TimestampPaths>,
}

impl<'a> CircuitSettings<'a> {
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// None distinguishes an omitted addon from its explicitly configured
    /// empty form, whose canonical fields include enabled=true and settings={}.
    /// Consumers select direct fields; nested .settings is not flattened.
    pub fn values(&self) -> Option<&'a Map<String, Value>> {
        self.values
    }

    /// Paths are relative to addons.circuit_breaker; array indices use decimal
    /// strings. Return the parser-owned value without converting its type.
    pub fn temporal_value(&self, path: &[&str]) -> Option<&'a TemporalValue> {
        self.timestamps?.value_at(&absolute_path(path))
    }

    /// A temporal mapping key has a distinct identity from a quoted lookalike.
    /// Use the canonical map's key as the final relative path component.
    pub fn temporal_key(&self, path: &[&str]) -> Option<&'a TemporalValue> {
        self.timestamps?.key_at(&absolute_path(path))
    }
}

fn absolute_path<'a>(path: &[&'a str]) -> Vec<&'a str> {
    ["addons", "circuit_breaker"]
        .into_iter()
        .chain(path.iter().copied())
        .collect()
}

pub trait CircuitPolicy {
    fn circuit_settings(&self) -> CircuitSettings<'_>;
}
