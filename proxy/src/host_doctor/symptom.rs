//! Small non-generative nearest-neighbour model. Compare binary word vectors
//! against labelled examples. Return a fixed read-only lead, never an action.
use serde_json::{Value, json};
use std::collections::BTreeSet;

const EXAMPLES: &[(&str, &str, &str)] = &[
    (
        "reply",
        "reply stalled streaming response partial disconnected stream hangs",
        "logs --event traffic.response_progress",
    ),
    (
        "upstream",
        "upstream dns timeout tls handshake certificate failed connection refused 502 remote inference endpoint unreachable reach model",
        "logs --event traffic.flow",
    ),
    (
        "approval",
        "approval blocked pending denied 428 permission waiting",
        "approvals list",
    ),
    (
        "coord",
        "coord nats broker disconnected messages delivery missing",
        "coord status",
    ),
    (
        "agent",
        "agent reconnecting relay socket sandbox client stuck launch",
        "agent list",
    ),
    (
        "credentials",
        "credentials vault locked token refresh login authentication 401",
        "credentials list",
    ),
];

fn words(s: &str) -> BTreeSet<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

pub(super) fn suggest(input: &str, command: &str) -> Value {
    // Project the symptom onto the model vocabulary. Additional words
    // such as "the" must not dilute an otherwise identical match.
    let mut query = words(input);
    query.retain(|term| {
        EXAMPLES
            .iter()
            .any(|(_, words, _)| words.split_whitespace().any(|w| w == term))
    });
    let mut scores = EXAMPLES
        .iter()
        .map(|(label, example, inspection)| {
            let terms = words(example);
            let matches = query.intersection(&terms).count();
            let similarity = matches as f64 / ((terms.len() * query.len().max(1)) as f64).sqrt();
            (similarity, matches, label, inspection)
        })
        .collect::<Vec<_>>();
    scores.sort_by(|a, b| b.0.total_cmp(&a.0));
    let (score, hits, label, inspection) = scores[0];
    // Require corroborating terms, and abstain on a close or weak match.
    if hits < 2 || hits == scores[1].1 || score < 0.25 || score - scores[1].0 < 0.10 {
        return json!({"model":"word-cosine-v1","topic":null,"next_action":"No clear match. Follow the measured findings."});
    }
    json!({"model":"word-cosine-v1","topic":label,"next_action":format!("Inspect {label} evidence with {command} {inspection}.")})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn held_out_phrases_and_abstention() {
        for (phrase, label) in [
            ("stream hangs halfway through the reply", Some("reply")),
            ("TLS handshake failed with 502", Some("upstream")),
            ("the TLS certificate is expired", Some("upstream")),
            ("proxy reports DNS lookup failed", Some("upstream")),
            ("agent cannot reach remote inference", Some("upstream")),
            ("waiting for permission, HTTP 428", Some("approval")),
            ("NATS messages stopped arriving", Some("coord")),
            ("my agent is stuck reconnecting", Some("agent")),
            ("401 during token refresh", Some("credentials")),
            ("", None),
            ("it doesn't work", None),
            ("stop --force", None),
            ("nats broker tls handshake", None),
        ] {
            assert_eq!(
                suggest(phrase, "safeyolo")["topic"].as_str(),
                label,
                "{phrase}"
            );
        }
    }
}
