//! Credential-policy adapter for the shared lossless header representation.
pub(crate) use safeyolo_inspection::credential_text::{
    Headers, source_bytes, source_pattern, source_text,
};

pub(crate) fn guard_headers(headers: &Headers) -> Vec<crate::credential_guard::Header<'_>> {
    headers
        .iter()
        .map(|(name, value)| crate::credential_guard::Header { name, value })
        .collect()
}
