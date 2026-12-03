//! Typed TLS metadata shared by live observers and retained audit validation.
use serde::{Deserialize, Serialize};
pub const LIST_LIMIT: usize = 64;
pub const ALPN_LIMIT: usize = 16;
pub const NAME_LIMIT: usize = 253;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    pub ja3: String,
    pub ja4: String,
    pub sni: Option<String>,
    pub alpn_offers: Vec<String>,
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
    pub cipher_suite_count: usize,
    pub extension_types: Vec<u16>,
    pub extension_count: usize,
    pub truncated: bool,
}

impl ClientHello {
    pub fn valid(&self) -> bool {
        hex_hash(&self.ja3, 32)
            && self.ja4.len() == 36
            && self
                .ja4
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && self.sni.as_ref().is_none_or(|s| s.len() <= NAME_LIMIT)
            && self.alpn_offers.len() <= ALPN_LIMIT
            && self.alpn_offers.iter().all(|s| s.len() <= 256)
            && self.supported_versions.len() <= LIST_LIMIT
            && self.cipher_suites.len() <= LIST_LIMIT
            && self.extension_types.len() <= LIST_LIMIT
            && self.cipher_suite_count >= self.cipher_suites.len()
            && self.extension_count >= self.extension_types.len()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSession {
    pub peer: String,
    pub sni: Option<String>,
    pub version: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub handshake_kind: Option<String>,
    pub leaf_certificate: Option<Certificate>,
}

impl TlsSession {
    pub fn valid(&self) -> bool {
        matches!(self.peer.as_str(), "parent" | "origin")
            && self.sni.as_ref().is_none_or(|s| s.len() <= NAME_LIMIT)
            && [
                &self.version,
                &self.cipher,
                &self.alpn,
                &self.handshake_kind,
            ]
            .into_iter()
            .all(|s| s.as_ref().is_none_or(|s| s.len() <= 1024))
            && self
                .leaf_certificate
                .as_ref()
                .is_none_or(Certificate::valid)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub cert_sha256: String,
    pub spki_sha256: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub serial: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub key_algorithm: Option<String>,
    pub key_bits: Option<usize>,
    pub san: Vec<String>,
    pub san_count: usize,
    pub truncated: bool,
}

impl Certificate {
    pub fn valid(&self) -> bool {
        hex_hash(&self.cert_sha256, 64)
            && self.spki_sha256.as_ref().is_none_or(|s| hex_hash(s, 64))
            && [
                &self.subject,
                &self.issuer,
                &self.serial,
                &self.not_before,
                &self.not_after,
                &self.key_algorithm,
            ]
            .into_iter()
            .all(|s| s.as_ref().is_none_or(|s| s.len() <= 512))
            && self.san.len() <= ALPN_LIMIT
            && self.san_count >= self.san.len()
            && self.san.iter().all(|s| s.len() <= NAME_LIMIT)
    }
}

fn hex_hash(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub supported_version: Option<u16>,
    pub alpn: Option<String>,
    pub cipher_suite: u16,
    pub extension_types: Vec<u16>,
    pub extension_count: usize,
    pub truncated: bool,
    pub ja3s: String,
    pub ja4s: String,
}

impl ServerHello {
    pub fn valid(&self) -> bool {
        hex_hash(&self.ja3s, 32)
            && self.alpn.as_ref().is_none_or(|s| s.len() <= 255 * 4)
            && self.ja4s.is_ascii()
            && self.ja4s.len() == 25
            && self.ja4s.starts_with(&format!(
                "t{}{:02}",
                version_code(self.supported_version.unwrap_or(self.legacy_version)),
                self.extension_count.min(99)
            ))
            && self.ja4s.as_bytes()[7] == b'_'
            && self.ja4s[8..12] == format!("{:04x}", self.cipher_suite)
            && self.ja4s.as_bytes()[12] == b'_'
            && hex_hash(&self.ja4s[13..], 12)
            && self.extension_types.len() == self.extension_count.min(LIST_LIMIT)
            && self.extension_count <= u16::MAX as usize / 4
            && self.truncated == (self.extension_count > LIST_LIMIT)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Incomplete,
    Complete,
    Invalid,
    Unavailable,
    LimitExceeded,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHelloObservation {
    pub status: Status,
    pub hello: Option<ServerHello>,
    pub hello_retry_request: Option<ServerHello>,
}

impl ServerHelloObservation {
    pub fn valid(&self) -> bool {
        (self.status == Status::Complete) == self.hello.is_some()
            && self.hello.as_ref().is_none_or(ServerHello::valid)
            && self
                .hello_retry_request
                .as_ref()
                .is_none_or(ServerHello::valid)
    }
}

pub fn version_code(version: u16) -> &'static str {
    match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}
