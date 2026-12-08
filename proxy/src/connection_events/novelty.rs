//! Bounded metadata comparisons owned by the native connection namespace.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use crate::{
    ConnectionIdentity, audit,
    security_indicators::{self, Indicator},
    tls_identity::{ClientHello, TlsSession},
};

use super::ConnectionEvents;

pub(crate) use safeyolo_audit_log::schemas::novelty::CAPACITY;
use safeyolo_audit_log::schemas::novelty::SCOPE;

pub(super) struct Destination {
    authority: String,
    route: &'static str,
}

impl Destination {
    pub(super) fn new(host: &str, port: u16, route: &'static str) -> Self {
        let host = normalize_host(host);
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self { authority, route }
    }
}

fn normalize_host(host: &str) -> String {
    host.parse::<std::net::IpAddr>().map_or_else(
        |_| host.trim_end_matches('.').to_ascii_lowercase(),
        |ip| ip.to_string(),
    )
}

#[derive(Clone, Hash, Eq, PartialEq)]
enum Key {
    Destination {
        agent: String,
        destination: String,
        route: &'static str,
    },
    Client(String),
    ClientDestination {
        agent: String,
        fingerprint: ClientFingerprint,
        destination: String,
        route: &'static str,
    },
    OriginSpki {
        agent: String,
        spki_sha256: String,
        ip: IpAddr,
    },
    OriginIp {
        agent: String,
        ip: IpAddr,
    },
}

impl Key {
    fn destination_and_route(&self) -> (Option<String>, Option<String>) {
        match self {
            Self::Destination {
                destination, route, ..
            }
            | Self::ClientDestination {
                destination, route, ..
            } => (Some(destination.clone()), Some((*route).into())),
            Self::Client(_) | Self::OriginSpki { .. } | Self::OriginIp { .. } => (None, None),
        }
    }
}

pub(crate) use safeyolo_audit_log::schemas::novelty::{
    ClientFingerprint, Evidence, Negotiation, Observation,
};

fn full_origin_certificate(session: &TlsSession) -> Option<&crate::tls_identity::Certificate> {
    // A resumed chain may be cached by rustls. Parent TLS is a different peer.
    (session.peer == "origin"
        && matches!(
            session.handshake_kind.as_deref(),
            Some("Full" | "FullWithHelloRetryRequest")
        ))
    .then_some(session.leaf_certificate.as_ref())
    .flatten()
}

struct TlsObservation {
    verification_name: String,
    observation: Observation,
}

#[derive(Default)]
struct TlsHistory {
    certificate: Option<TlsObservation>,
    negotiation: Option<TlsObservation>,
    client_fingerprint: Option<Observation>,
    origin_spki: Option<Observation>,
}

pub(super) struct History {
    entries: HashMap<Key, TlsHistory>,
    oldest: VecDeque<Key>,
    capacity: usize,
}

impl Default for History {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            oldest: VecDeque::new(),
            capacity: CAPACITY,
        }
    }
}

impl History {
    fn insert(&mut self, key: &Key, entry: TlsHistory) {
        while self.entries.len() >= self.capacity {
            let oldest = self.oldest.pop_front().expect("bounded history entry");
            self.entries.remove(&oldest);
        }
        self.oldest.push_back(key.clone());
        self.entries.insert(key.clone(), entry);
    }

    fn destination(&mut self, key: &Key, current: Observation) -> Option<Evidence> {
        if self.entries.contains_key(key) {
            return None;
        }
        self.insert(key, TlsHistory::default());
        let (destination, route) = key.destination_and_route();
        Some(Evidence {
            history_scope: SCOPE.into(),
            history_capacity: self.capacity,
            destination,
            route,
            verification_name: None,
            current,
            previous: None,
            client: None,
        })
    }

    fn client_fingerprint(
        &mut self,
        agent: &str,
        hello: &ClientHello,
        current: Observation,
    ) -> Option<Evidence> {
        let current = current.with_client_fingerprint(hello)?;
        let key = Key::Client(agent.into());
        let previous = match self.entries.get_mut(&key) {
            Some(entry) => entry.client_fingerprint.replace(current.clone()),
            None => {
                self.insert(
                    &key,
                    TlsHistory {
                        client_fingerprint: Some(current.clone()),
                        ..TlsHistory::default()
                    },
                );
                None
            }
        };
        let evidence = Evidence {
            history_scope: SCOPE.into(),
            history_capacity: self.capacity,
            destination: None,
            route: None,
            verification_name: None,
            current,
            previous,
            client: None,
        };
        evidence
            .valid(Some(&evidence.current.connection_id))
            .then_some(evidence)
    }

    fn origin_ip(&mut self, agent: &str, ip: IpAddr, mut current: Observation) -> Option<Evidence> {
        let ip = ip.to_canonical();
        current.origin_ip = Some(ip);
        self.destination(
            &Key::OriginIp {
                agent: agent.into(),
                ip,
            },
            current,
        )
    }

    fn client_destination(
        &mut self,
        agent: &str,
        destination: &Destination,
        client: Observation,
        current: Observation,
    ) -> Option<Evidence> {
        if !client.valid() || !current.valid() {
            return None;
        }
        let key = Key::ClientDestination {
            agent: agent.into(),
            fingerprint: client.client_fingerprint.clone()?,
            destination: destination.authority.clone(),
            route: destination.route,
        };
        let mut evidence = self.destination(&key, current)?;
        evidence.client = Some(client);
        Some(evidence)
    }

    fn certificate(
        &mut self,
        key: &Key,
        name: &str,
        session: &TlsSession,
        mut current: Observation,
    ) -> Option<Evidence> {
        let cert = full_origin_certificate(session)?;
        let baseline = &mut self.entries.get_mut(key)?.certificate;
        current.cert_sha256 = Some(cert.cert_sha256.clone());
        current.spki_sha256 = cert.spki_sha256.clone();
        Self::compare(self.capacity, key, name, baseline, current)
    }

    fn origin_spki(
        &mut self,
        agent: &str,
        destination: &Destination,
        tls: (&str, &TlsSession),
        ip: Option<IpAddr>,
        mut current: Observation,
    ) -> Option<Evidence> {
        let cert = full_origin_certificate(tls.1)?;
        let spki_sha256 = cert.spki_sha256.as_ref()?;
        let ip = ip?.to_canonical();
        current.cert_sha256 = Some(cert.cert_sha256.clone());
        current.spki_sha256 = Some(spki_sha256.clone());
        current.origin_ip = Some(ip);
        if !current.valid() {
            return None;
        }
        let key = Key::OriginSpki {
            agent: agent.into(),
            spki_sha256: spki_sha256.clone(),
            ip,
        };
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.origin_spki = Some(current);
            return None;
        }
        // Select the most recently inserted retained IP for this agent/key.
        // Stable repeats update its evidence without changing FIFO age.
        let previous = self.oldest.iter().rev().find_map(|key| match key {
            Key::OriginSpki {
                agent: a,
                spki_sha256: s,
                ..
            } if a == agent && s == spki_sha256 => self.entries.get(key)?.origin_spki.clone(),
            _ => None,
        });
        self.insert(
            &key,
            TlsHistory {
                origin_spki: Some(current.clone()),
                ..TlsHistory::default()
            },
        );
        let evidence = Evidence {
            history_scope: SCOPE.into(),
            history_capacity: self.capacity,
            destination: Some(destination.authority.clone()),
            route: Some(destination.route.into()),
            verification_name: Some(normalize_host(tls.0)),
            current,
            previous,
            client: None,
        };
        evidence
            .valid(Some(&evidence.current.connection_id))
            .then_some(evidence)
    }

    fn negotiation(
        &mut self,
        key: &Key,
        name: &str,
        session: &TlsSession,
        mut current: Observation,
    ) -> Option<Evidence> {
        // Resumption still measures these negotiated values on this connection.
        // No session or missing version cannot establish even a no-ALPN result.
        if session.peer != "origin"
            || !matches!(
                session.handshake_kind.as_deref(),
                Some("Full" | "FullWithHelloRetryRequest" | "Resumed")
            )
        {
            return None;
        }
        current.negotiation = Some(Negotiation {
            version: session.version.clone()?,
            alpn: session.alpn.clone(),
        });
        if !current.valid() {
            return None;
        }
        let baseline = &mut self.entries.get_mut(key)?.negotiation;
        Self::compare(self.capacity, key, name, baseline, current)
    }

    fn compare(
        capacity: usize,
        key: &Key,
        name: &str,
        baseline: &mut Option<TlsObservation>,
        current: Observation,
    ) -> Option<Evidence> {
        let verification_name = normalize_host(name);
        let previous = baseline.replace(TlsObservation {
            verification_name: verification_name.clone(),
            observation: current.clone(),
        })?;
        if previous.verification_name != verification_name {
            return None;
        }
        let (destination, route) = key.destination_and_route();
        let evidence = Evidence {
            history_scope: SCOPE.into(),
            history_capacity: capacity,
            destination,
            route,
            verification_name: Some(verification_name),
            current,
            previous: Some(previous.observation),
            client: None,
        };
        evidence
            .valid(Some(&evidence.current.connection_id))
            .then_some(evidence)
    }
}

impl ConnectionEvents {
    pub(super) fn observe_client_destination(
        &self,
        history: &mut History,
        identity: &ConnectionIdentity,
        destination: &Destination,
        client: Observation,
        current: Observation,
    ) {
        let Some(agent) = identity.request_agent() else {
            return;
        };
        let Some(evidence) = history.client_destination(agent, destination, client, current) else {
            return;
        };
        security_indicators::emit(
            self,
            identity,
            None,
            None,
            Indicator {
                indicator_type: "tls_client_destination_novelty",
                sensor: "connection-history.v1",
                rule: "tls.client_destination_first_observation.v1",
                confidence: 1.0,
                severity: audit::Severity::Low,
                summary: "First client TLS fingerprint and destination pairing in bounded runtime history",
                connection_id: Some(&evidence.current.connection_id),
                direction: None,
                evidence_hash: None,
                content: None,
                source: None,
                novelty: Some(&evidence),
            },
        );
    }

    pub(super) fn observe_client_fingerprint(
        &self,
        history: &mut History,
        identity: &ConnectionIdentity,
        hello: &ClientHello,
        current: Observation,
    ) {
        let Some(agent) = identity.request_agent() else {
            return;
        };
        let Some(evidence) = history.client_fingerprint(agent, hello, current) else {
            return;
        };
        let change = evidence.previous.is_some();
        security_indicators::emit(
            self,
            identity,
            None,
            None,
            Indicator {
                indicator_type: if change {
                    "tls_client_fingerprint_change"
                } else {
                    "tls_client_fingerprint_novelty"
                },
                sensor: "connection-history.v1",
                rule: if change {
                    "tls.client_fingerprint_changed.v1"
                } else {
                    "tls.client_fingerprint_first_observation.v1"
                },
                confidence: 1.0,
                severity: audit::Severity::Low,
                summary: if change {
                    "Client TLS fingerprint changed in bounded runtime history"
                } else {
                    "First client TLS fingerprint observation in bounded runtime history"
                },
                connection_id: Some(&evidence.current.connection_id),
                direction: None,
                evidence_hash: None,
                content: None,
                source: None,
                novelty: Some(&evidence),
            },
        );
    }

    pub(super) fn observe_destination(
        &self,
        history: &mut History,
        identity: &ConnectionIdentity,
        destination: Option<&Destination>,
        current: Observation,
        tls: Option<(&str, &TlsSession)>,
        origin_ip: Option<IpAddr>,
    ) {
        let (Some(agent), Some(destination)) = (identity.request_agent(), destination) else {
            return;
        };
        let key = Key::Destination {
            agent: agent.into(),
            destination: destination.authority.clone(),
            route: destination.route,
        };
        let evidence = match tls {
            None => [
                history.destination(&key, current.clone()),
                origin_ip.and_then(|ip| history.origin_ip(agent, ip, current)),
                None,
            ],
            Some((name, session)) => [
                history.certificate(&key, name, session, current.clone()),
                history.negotiation(&key, name, session, current.clone()),
                history.origin_spki(agent, destination, (name, session), origin_ip, current),
            ],
        };
        for evidence in evidence.into_iter().flatten() {
            let change = evidence.previous.is_some();
            let negotiation = evidence.current.negotiation.is_some();
            let origin_ip = evidence.current.origin_ip.is_some();
            let origin_spki = origin_ip && evidence.current.spki_sha256.is_some();
            // Keep comparison and submission in one order across reconnects.
            security_indicators::emit(
                self,
                identity,
                None,
                None,
                Indicator {
                    indicator_type: if origin_spki {
                        "tls_spki_new_origin_ip"
                    } else if origin_ip {
                        "origin_ip_novelty"
                    } else if negotiation {
                        "tls_negotiation_change"
                    } else if change {
                        "tls_identity_change"
                    } else {
                        "destination_novelty"
                    },
                    sensor: "connection-history.v1",
                    rule: if origin_spki {
                        "tls.origin_spki_new_ip.v1"
                    } else if origin_ip {
                        "origin_ip.first_observation.v1"
                    } else if negotiation {
                        "tls.origin_negotiation_changed.v1"
                    } else if change {
                        "tls.origin_identity_changed.v1"
                    } else {
                        "destination.first_observation.v1"
                    },
                    confidence: 1.0,
                    severity: audit::Severity::Low,
                    summary: if origin_spki {
                        "Observed origin public key at a new IP in bounded runtime history"
                    } else if origin_ip {
                        "First measured origin IP observation in bounded runtime history"
                    } else if negotiation {
                        "Origin TLS version or negotiated ALPN changed in bounded runtime history"
                    } else if change {
                        "Upstream certificate or public key changed in bounded runtime history"
                    } else {
                        "First destination observation in bounded runtime history"
                    },
                    connection_id: Some(&evidence.current.connection_id),
                    direction: None,
                    evidence_hash: None,
                    content: None,
                    source: None,
                    novelty: Some(&evidence),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests;
