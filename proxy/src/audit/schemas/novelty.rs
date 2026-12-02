use super::tls::ClientHello;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
pub const CAPACITY: usize = 4096;
pub const SCOPE: &str = "runtime_fifo";
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub connection_id: String,
    pub event_id: String,
    pub cert_sha256: Option<String>,
    pub spki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiation: Option<Negotiation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_fingerprint: Option<ClientFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_ip: Option<IpAddr>,
}

#[derive(Clone, Hash, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFingerprint {
    pub ja3: String,
    pub ja4: String,
}

impl ClientFingerprint {
    pub fn valid(&self) -> bool {
        self.ja3.len() == 32
            && self
                .ja3
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && self.ja4.len() == 36
            && self
                .ja4
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Negotiation {
    pub version: String,
    // Null inside a measured negotiation means that no ALPN was negotiated.
    pub alpn: Option<String>,
}

impl Observation {
    pub fn new(connection_id: &str, event_id: String) -> Self {
        Self {
            connection_id: connection_id.into(),
            event_id,
            cert_sha256: None,
            spki_sha256: None,
            negotiation: None,
            client_fingerprint: None,
            origin_ip: None,
        }
    }

    pub fn with_client_fingerprint(mut self, hello: &ClientHello) -> Option<Self> {
        if !hello.valid() {
            return None;
        }
        self.client_fingerprint = Some(ClientFingerprint {
            ja3: hello.ja3.clone(),
            ja4: hello.ja4.clone(),
        });
        Some(self)
    }

    pub fn valid(&self) -> bool {
        let hash = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        !self.connection_id.trim().is_empty()
            && !self.event_id.trim().is_empty()
            && self.event_id.len() <= 128
            && self.cert_sha256.as_deref().is_none_or(hash)
            && self.spki_sha256.as_deref().is_none_or(hash)
            && (self.spki_sha256.is_none() || self.cert_sha256.is_some())
            && self.client_fingerprint.as_ref().is_none_or(|value| {
                value.valid()
                    && self.cert_sha256.is_none()
                    && self.spki_sha256.is_none()
                    && self.negotiation.is_none()
                    && self.origin_ip.is_none()
            })
            && self.negotiation.as_ref().is_none_or(|value| {
                !value.version.trim().is_empty()
                    && value.version.len() <= 1024
                    && value.alpn.as_ref().is_none_or(|alpn| alpn.len() <= 1024)
                    && self.cert_sha256.is_none()
                    && self.spki_sha256.is_none()
                    && self.origin_ip.is_none()
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub history_scope: String,
    pub history_capacity: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub verification_name: Option<String>,
    pub current: Observation,
    pub previous: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<Observation>,
}

impl Evidence {
    pub fn valid(&self, connection_id: Option<&str>) -> bool {
        self.history_scope == SCOPE
            && (1..=CAPACITY).contains(&self.history_capacity)
            && connection_id == Some(self.current.connection_id.as_str())
            && self.current.valid()
            && if let Some(client) = &self.client {
                client.valid()
                    && client.client_fingerprint.is_some()
                    && client.connection_id != self.current.connection_id
                    && client.event_id != self.current.event_id
                    && self.current.client_fingerprint.is_none()
                    && self.current.origin_ip.is_none()
                    && self.previous.is_none()
                    && self.valid_destination()
            } else if self.current.client_fingerprint.is_some() {
                self.valid_client_fingerprint()
            } else if self.current.origin_ip.is_some() {
                if self.current.spki_sha256.is_some() {
                    self.valid_origin_spki()
                } else {
                    self.valid_origin_ip()
                }
            } else {
                self.valid_destination()
            }
    }

    fn valid_origin_ip(&self) -> bool {
        self.destination.is_none()
            && self.route.is_none()
            && self.verification_name.is_none()
            && self.previous.is_none()
            && self.current.cert_sha256.is_none()
    }

    fn valid_client_fingerprint(&self) -> bool {
        self.destination.is_none()
            && self.route.is_none()
            && self.verification_name.is_none()
            && self.previous.as_ref().is_none_or(|previous| {
                previous.valid()
                    && previous.event_id != self.current.event_id
                    && previous.client_fingerprint.is_some()
                    && previous.client_fingerprint != self.current.client_fingerprint
            })
    }

    fn valid_destination(&self) -> bool {
        self.destination
            .as_ref()
            .is_some_and(|name| !name.trim().is_empty())
            && matches!(
                self.route.as_deref(),
                Some("direct" | "parent" | "provider")
            )
            && match &self.previous {
                None => {
                    self.verification_name.is_none()
                        && self.current.cert_sha256.is_none()
                        && self.current.spki_sha256.is_none()
                        && self.current.negotiation.is_none()
                }
                Some(previous) => {
                    previous.valid()
                        && previous.origin_ip.is_none()
                        && previous.event_id != self.current.event_id
                        && self
                            .verification_name
                            .as_ref()
                            .is_some_and(|name| !name.trim().is_empty())
                        && match (&previous.negotiation, &self.current.negotiation) {
                            (Some(a), Some(b)) => a != b,
                            (None, None) => {
                                previous.cert_sha256.is_some()
                                    && self.current.cert_sha256.is_some()
                                    && (previous.cert_sha256 != self.current.cert_sha256
                                        || matches!(
                                            (&previous.spki_sha256, &self.current.spki_sha256),
                                            (Some(a), Some(b)) if a != b
                                        ))
                            }
                            _ => false,
                        }
                }
            }
    }

    fn valid_origin_spki(&self) -> bool {
        self.destination
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty())
            && matches!(
                self.route.as_deref(),
                Some("direct" | "parent" | "provider")
            )
            && self
                .verification_name
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty())
            && self.previous.as_ref().is_some_and(|previous| {
                previous.valid()
                    && previous.event_id != self.current.event_id
                    && previous.spki_sha256 == self.current.spki_sha256
                    && previous.origin_ip.is_some()
                    && previous.origin_ip.map(|ip| ip.to_canonical())
                        != self.current.origin_ip.map(|ip| ip.to_canonical())
            })
    }
}
