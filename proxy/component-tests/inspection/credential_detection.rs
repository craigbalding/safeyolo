use crate::{credential_detection::*, secret::Secret};
use ring::hmac;
use serde_json::{Value, json};
fn key() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, b"synthetic-key")
}
fn configured(sensor: Value) -> CredentialRules {
    compile_rules(&sensor).unwrap().0
}
fn sensor() -> Value {
    json!({"policy_hash":"one","addons":{"credential_guard":{"use_default_credential_rules":false}},"credential_rules":[{"name":"Demo","patterns":["key-[a-z]+"],"allowed_hosts":["api.example"],"header_names":["authorization","x-api-key"]}]})
}
#[test]
fn defaults_rules_extract_basic_bearer_and_preserve_fingerprints_without_secrets() {
    let guard = configured(json!({}));
    let secret = Secret::new(format!("Bearer sk-proj-{}", "a".repeat(25)));
    let rows = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &secret,
            }],
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].credential_type.as_deref(), Some("openai"));
    assert_eq!(rows[0].tier, 1);
    assert_eq!(rows[0].fingerprint.len(), 16);
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains(secret.expose_secret())
    );
    let guard = configured(sensor());
    let bearer = Secret::new("bEaReR \u{1f}key-synthetic\u{1f}");
    let basic = Secret::new("Basic dXNlcjprZXktc3ludGhldGlj");
    let a = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &bearer,
            }],
        )
        .unwrap();
    let b = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &basic,
            }],
        )
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(a[0].rule, "Demo");
    assert_eq!(a[0].credential_type.as_deref(), Some("demo"));
}
#[test]
fn default_huggingface_rule_requires_a_complete_credential() {
    let guard = configured(json!({}));
    let embedded = Secret::new(format!(
        "Bearer eyJhbGciOiJIUzI1NiJ9.payloadhf_{}.signature",
        "A".repeat(28)
    ));
    let findings = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &embedded,
            }],
        )
        .unwrap();
    assert!(
        findings
            .iter()
            .all(|finding| finding.credential_type.as_deref() != Some("huggingface"))
    );

    let token = Secret::new(format!("Bearer hf_{}", "A".repeat(28)));
    let findings = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &token,
            }],
        )
        .unwrap();
    assert_eq!(findings[0].credential_type.as_deref(), Some("huggingface"));
}

#[test]
fn bearer_detection_keeps_header_selection_exclusions_and_other_schemes() {
    let value = Secret::new("Bearer dev-placeholder");
    for level in ["standard", "paranoid", "patterns-only"] {
        let guard = configured(json!({"addons": {"credential_guard": {
            "detection_level": level,
            "use_default_credential_rules": false,
            "entropy": {"min_length": 4096, "min_charset_diversity": 1, "min_shannon_entropy": 20}
        }}}));
        let findings = guard
            .classify_headers(
                &key(),
                &[Header {
                    name: "Authorization",
                    value: &value,
                }],
            )
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "unknown_secret");
    }
    for config in [
        json!({"standard_auth_headers": []}),
        json!({"safe_headers": {"safe_patterns": ["authoriz"]}}),
    ] {
        let guard = configured(json!({"addons": {"credential_guard": config}}));
        assert!(
            guard
                .classify_headers(
                    &key(),
                    &[Header {
                        name: "Authorization",
                        value: &value
                    }]
                )
                .unwrap()
                .is_empty()
        );
    }
    let guard = configured(json!({}));
    for value in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer \t ",
        "Bearer\tplaceholder",
        "Basic dXNlcjp4",
        "Digest placeholder",
    ] {
        let value = Secret::new(value);
        assert!(
            guard
                .classify_headers(
                    &key(),
                    &[Header {
                        name: "Authorization",
                        value: &value
                    }]
                )
                .unwrap()
                .is_empty()
        );
    }
    for name in ["X-Api-Key", "X-Opaque", "Cookie"] {
        assert!(
            guard
                .classify_headers(
                    &key(),
                    &[Header {
                        name,
                        value: &value
                    }]
                )
                .unwrap()
                .is_empty()
        );
    }
    let combined =
        Secret::new("Bearer dev-placeholder, bEaReR another-placeholder, Bearer dev-placeholder");
    let findings = guard
        .classify_headers(
            &key(),
            &[Header {
                name: "Authorization",
                value: &combined,
            }],
        )
        .unwrap();
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .all(|finding| finding.rule == "unknown_secret")
    );
    assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
}
#[test]
#[ignore = "historical Python oracle; set SAFEYOLO_POLICY_PYTHON"]
fn header_detection_catalogue_entropy_and_extraction_match_python() {
    let mut values = vec![
        "ordinary".to_string(),
        "key-synthetic".into(),
        "Bearer key-synthetic".into(),
        "Bearer \u{1f}key-synthetic\u{1f}".into(),
        "Basic dXNlcjprZXktc3ludGhldGlj".into(),
        "Basic dXNlcjprZXktc3ludGhldGlj====".into(),
        "Basic dXNlcjprZXktc3ludGhldGlj==bad".into(),
        "Basic dXNlcjo=".into(),
        "Basic bm9jb2xvbg==".into(),
        "Basic /w==".into(),
        "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7".into(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "零壱弐参四伍六七八九abcdefghij12345".into(),
    ];
    for prefix in [
        "sk-admin-",
        "sk-or-v1-",
        "sk-proj-",
        "sk-svcacct-",
        "sk-future-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xai-",
        "gsk_",
        "AIza",
        "hf_",
        "hf_oauth_",
        "hf_jwt_",
        "npm_",
        "pypi-",
        "glpat-",
    ] {
        values.push(format!("{prefix}{}", "a".repeat(80)));
    }
    for family in ["api", "oat", "admin", "ort"] {
        values.push(format!("sk-ant-{family}03-{}AA", "A".repeat(93)));
    }
    let mut cases = Vec::new();
    for level in ["standard", "paranoid", "patterns-only", "unknown-mode"] {
        for header in [
            "Authorization",
            "authorization",
            "x-api-key",
            "api-key",
            "X-Random",
            "X-Safe-Marker",
        ] {
            for value in &values {
                let mut config = json!({"addons":{"credential_guard":{"detection_level":level,"safe_headers":{"safe_patterns":["safe-marker"]}}},"credential_rules":sensor()["credential_rules"]});
                if header == "authorization" {
                    config["addons"]["credential_guard"]["standard_auth_headers"] =
                        json!(["Authorization"]);
                }
                cases.push(json!({"sensor":config,"header":header,"value":value}));
            }
        }
    }
    // Basic padding permutations, control whitespace and empty first-pattern truthiness.
    for raw in [
        "dTph",
        "dTph=",
        "dTph===",
        "dTph====",
        "dTo=",
        "dTo==",
        "dTo===",
        "dTp4eA==",
        "dTp4eA===",
        "dTp4eA",
        "dTph\n",
        "dTph=YWJj",
    ] {
        cases.push(json!({"sensor":{"addons":{"credential_guard":{"detection_level":"paranoid","entropy":{"min_length":1,"min_charset_diversity":0,"min_shannon_entropy":0}}}},"header":"Authorization","value":format!("Basic {raw}")}));
    }
    for patterns in [json!(["", "key-[a-z]+"]), json!(["key-", "key-[a-z]+"])] {
        let mut config = sensor();
        config["credential_rules"][0]["patterns"] = patterns;
        cases.push(json!({"sensor":config,"header":"Authorization","value":"key-synthetic"}));
    }
    let mut config = sensor();
    config["credential_rules"] = json!([
        {"name":"first","patterns":["key-[a-z]+"],"allowed_hosts":[],"header_names":["x-ineligible"]},
        {"name":"second","patterns":["key-[a-z]+"],"allowed_hosts":[],"header_names":["authorization"]}
    ]);
    cases.push(json!({"sensor":config,"header":"Authorization","value":"key-synthetic"}));
    let expected = python(
        r#"
import json,sys,logging
from safeyolo.mitm_addons.credential_guard import CredentialGuard
from safeyolo.detection.credentials import analyze_headers,detect_credential_type
from safeyolo.detection.credential_catalog import build_default_rule_configs
from safeyolo.core.utils import hmac_fingerprint
logging.disable(logging.CRITICAL)
rows=[]
for case in json.load(sys.stdin):
 guard=CredentialGuard();guard._load_rules_from_policy(case['sensor']);guard._load_config_from_pdp(case['sensor'])
 detections=analyze_headers({case['header']:case['value']},guard.rules,guard.safe_headers_config,guard.config['entropy'],guard.config['standard_auth_headers'],guard.config['detection_level'])
 rows.append([{'rule':d['rule_name'],'credential_type':(detect_credential_type(d['credential'],guard.rules) or 'unknown').lower(),'header':d['header_name'],'fingerprint':hmac_fingerprint(d['credential'],b'synthetic-key'),'confidence':d['confidence'],'tier':d['tier']} for d in detections])
json.dump({'catalogue':build_default_rule_configs(),'rows':rows},sys.stdout)
"#,
        &json!(cases),
    );
    let catalogue: Value =
        serde_json::from_str(include_str!("../../data/credential_guard/catalogue.json")).unwrap();
    assert_eq!(catalogue, expected["catalogue"]);
    for (index, case) in cases.iter().enumerate() {
        let guard = configured(case["sensor"].clone());
        let value = Secret::new(case["value"].as_str().unwrap());
        let actual = guard
            .classify_headers(
                &key(),
                &[Header {
                    name: case["header"].as_str().unwrap(),
                    value: &value,
                }],
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            expected["rows"][index],
            "detector case {index}"
        );
    }
    eprintln!("{} actual Python header detection cases", cases.len());
}
#[test]
fn empty_regex_truthiness_and_empty_entropy_failure_remain_distinct() {
    let mut source = sensor();
    source["credential_rules"][0]["patterns"] = json!(["", "key-[a-z]+"]);
    let guard = configured(source);
    let secret = Secret::new("key-synthetic");
    assert!(
        guard
            .classify_headers(
                &key(),
                &[Header {
                    name: "Authorization",
                    value: &secret
                }]
            )
            .unwrap()
            .is_empty()
    );
    let guard = configured(json!({"addons":{"credential_guard":{"entropy":{"min_length":0}}}}));
    let empty = Secret::new("");
    assert_eq!(
        guard
            .classify_headers(
                &key(),
                &[Header {
                    name: "Authorization",
                    value: &empty
                }]
            )
            .unwrap_err(),
        Error::EntropyRuntime
    );
}

fn python(script: &str, input: &Value) -> Value {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new(
        std::env::var_os("SAFEYOLO_POLICY_PYTHON").expect("set SAFEYOLO_POLICY_PYTHON"),
    )
    .arg("-c")
    .arg(script)
    .env(
        "PYTHONPATH",
        format!(
            "{0}/cli/src:{0}",
            std::env::var("SAFEYOLO_SOURCE_ROOT").expect("set SAFEYOLO_SOURCE_ROOT")
        ),
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn configured_credential_headers_are_ineligible_subscription_companions_even_when_detection_is_disabled()
 {
    let rules = configured(json!({
        "addons": {"credential_guard": {
            "detection_level": "patterns-only",
            "standard_auth_headers": ["X-Custom"],
            "safe_headers": {"safe_patterns": ["custom", "rule"]},
            "use_default_credential_rules": false
        }},
        "credential_rules": [{"name": "demo", "patterns": ["key"],
            "header_names": ["X-Rule"], "allowed_hosts": []}]
    }));
    for name in ["x-custom", "X-CUSTOM", "x-rule", "X-RULE"] {
        assert!(rules.is_credential_header(name), "{name}");
    }
    assert!(!rules.is_credential_header("x-unrelated"));
    let secret = Secret::new("Bearer key");
    assert!(
        rules
            .classify_headers(
                &key(),
                &[Header {
                    name: "x-custom",
                    value: &secret
                }]
            )
            .unwrap()
            .is_empty()
    );
}
