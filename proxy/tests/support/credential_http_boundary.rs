use super::*;
use base64::Engine;
use hyper::body::Body as _;

const TOKEN: &str = "v1.abcdefgh0123456789ZYXWVUTSRQPOnmlkjihg";
const OTHER: &str = "v1.ZYXWVUTSRQPOnmlkjihg9876543210abcdefgh";
pub(super) const KEY: &[u8] = b"credential-http-boundary-key";

pub(super) fn fingerprint(value: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, KEY);
    let digest = ring::hmac::sign(&key, value.as_bytes());
    format!("hmac:{}", hex_encode(&digest.as_ref()[..8]))
}

fn policy(permissions: Vec<Value>) -> Value {
    json!({
        "permissions": permissions,
        "credential_rules": [{
            "name":"catalogue-control",
            "patterns":["catalogue-[a-z]+"],
            "allowed_hosts":["127.0.0.1", "localhost"],
            "header_names":["authorization", "x-api-key"]
        }]
    })
}

fn permissions(host: &str, approved: &[&str]) -> Vec<Value> {
    vec![
        json!({"action":"network:request", "resource":"*", "effect":"allow"}),
        json!({"action":"credential:use", "resource":format!("{host}/*"), "effect":"allow",
            "condition":{"credential":approved.iter().map(|token| fingerprint(token)).collect::<Vec<_>>()}}),
        json!({"action":"credential:use", "resource":"*", "effect":"prompt"}),
    ]
}

pub(super) fn basic(password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("user:{password}"))
    )
}

fn check_redaction(directory: &TempDir) {
    for path in ["audit.jsonl"] {
        let text = std::fs::read_to_string(directory.path().join(path)).unwrap();
        for secret in [
            TOKEN.to_owned(),
            OTHER.to_owned(),
            basic(TOKEN),
            basic(OTHER),
        ] {
            assert!(!text.contains(&secret), "raw credential in {path}");
        }
    }
}
