//! GitHub Check Run subjects, fixed publication authority and host App requests.
//! Transport uses a host-owned proxy stream and has no access to candidate executables.

pub mod transport;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub app_id: u64,
    pub installation_id: u64,
    pub repository: String,
    pub permissions: BTreeMap<String, String>,
}

pub fn repository(value: &str) -> bool {
    let parts: Vec<_> = value.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

pub fn sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl App {
    pub fn validate(&self) -> Result<()> {
        if self.app_id == 0
            || self.installation_id == 0
            || !repository(&self.repository)
            || self.permissions.is_empty()
            || self.permissions.iter().any(|(name, level)| {
                name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    || !matches!(level.as_str(), "read" | "write")
            })
        {
            return Err(
                "GitHub App requires numeric identities, one repository and explicit permissions",
            );
        }
        Ok(())
    }

    /// The host credential owner sends this request. The key/JWT never enters a job.
    pub fn token_request(&self, pem: &str, now: i64) -> Result<TokenRequest> {
        self.validate()?;
        let pkcs8 = !pem.trim().starts_with("-----BEGIN RSA ");
        let label = if pkcs8 {
            "PRIVATE KEY"
        } else {
            "RSA PRIVATE KEY"
        };
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let encoded = Zeroizing::new(
            pem.trim()
                .strip_prefix(begin.as_str())
                .and_then(|s| s.strip_suffix(end.as_str()))
                .ok_or("invalid GitHub App private key")?
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>(),
        );
        let der = Zeroizing::new(
            STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| "invalid GitHub App private key")?,
        );
        let key = if pkcs8 {
            RsaKeyPair::from_pkcs8(&der)
        } else {
            RsaKeyPair::from_der(&der)
        }
        .map_err(|_| "invalid GitHub App RSA private key")?;
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"iat":now-60,"exp":now+540,"iss":self.app_id})).unwrap(),
        );
        let mut signed = Zeroizing::new(format!("{header}.{claims}"));
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signed.as_bytes(),
            &mut signature,
        )
        .map_err(|_| "GitHub App signing failed")?;
        signed.push('.');
        signed.push_str(&URL_SAFE_NO_PAD.encode(signature));
        Ok(TokenRequest {
            endpoint: format!("https://api.github.com/app/installations/{}/access_tokens", self.installation_id),
            authorization: Zeroizing::new(format!("Bearer {}", &*signed)),
            body: serde_json::to_string(&json!({"repositories":[self.repository.split('/').nth(1).unwrap()],"permissions":self.permissions})).unwrap(),
        })
    }

    /// Reject a broader token response rather than trusting a successful HTTP status.
    pub fn validate_token_response(&self, value: &Value) -> Result<()> {
        let repos = value["repositories"]
            .as_array()
            .ok_or("GitHub token omitted repository scope")?;
        if repos.len() != 1
            || repos[0]["full_name"].as_str() != Some(&self.repository)
            || value["permissions"].as_object().is_none_or(|perms| {
                perms.iter().any(|(k, v)| {
                    self.permissions.get(k).map(String::as_str) != v.as_str()
                        && !(k == "metadata" && v == "read")
                }) || self
                    .permissions
                    .iter()
                    .any(|(k, v)| value["permissions"][k] != *v)
            })
        {
            return Err("GitHub installation token scope differs from adopted authority");
        }
        if value["token"].as_str().is_none_or(str::is_empty)
            || value["expires_at"].as_str().is_none()
        {
            return Err("GitHub token or expiry unavailable");
        }
        Ok(())
    }
}

// Intentionally no Debug/Serialize: the Authorization header is a host secret.
pub struct TokenRequest {
    pub endpoint: String,
    pub authorization: Zeroizing<String>,
    pub body: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub repository: String,
    pub check_name: String,
    pub app_id: u64,
    pub installation_id: u64,
    pub gate_id: String,
    pub read_gate_id: String,
    pub service: String,
    pub read_capability: String,
    pub write_capability: String,
}
impl Binding {
    pub fn validate(&self) -> Result<()> {
        if !repository(&self.repository)
            || self.check_name.is_empty()
            || self.check_name.chars().any(char::is_control)
            || self.app_id == 0
            || self.installation_id == 0
            || self.gate_id.is_empty()
            || self.read_gate_id.is_empty()
            || self.service.is_empty()
            || self.read_capability.is_empty()
            || self.write_capability.is_empty()
        {
            return Err(
                "check publication requires fixed repository, name, App, installation and Gateway capabilities",
            );
        }
        Ok(())
    }

    pub fn subject(&self, target: &str) -> Result<PullRequest> {
        let prefix = format!("https://github.com/{}/pull/", self.repository);
        let (pr, head) = target
            .strip_prefix(&prefix)
            .and_then(|s| s.split_once("/commits/"))
            .ok_or("publisher needs an immutable PR commit reference in its adopted repository")?;
        let number = pr
            .parse::<u64>()
            .map_err(|_| "invalid publication PR number")?;
        let result = PullRequest {
            number,
            head_sha: head.into(),
        };
        result.validate()?;
        Ok(result)
    }

    pub fn receipt(
        &self,
        subject: &PullRequest,
        invocation: &str,
        verdict: bool,
        value: &Value,
    ) -> Result<Receipt> {
        if value["id"].as_u64().is_none_or(|id| id == 0)
            || value["app"]["id"].as_u64() != Some(self.app_id)
            || value["name"] != self.check_name
            || value["head_sha"] != subject.head_sha
            || value["external_id"] != invocation
            || value["status"] != "completed"
            || value["conclusion"] != if verdict { "success" } else { "failure" }
        {
            return Err("GitHub Check Run receipt differs from the adopted invocation");
        }
        Ok(Receipt {
            binding: self.clone(),
            subject: subject.clone(),
            invocation_id: invocation.into(),
            check_run_id: value["id"].as_u64().unwrap(),
            verifier_qualified: verdict,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    pub number: u64,
    pub head_sha: String,
}
impl PullRequest {
    pub fn validate(&self) -> Result<()> {
        if self.number == 0 || !sha(&self.head_sha) {
            return Err("publisher requires a positive PR number and full lowercase commit SHA");
        }
        Ok(())
    }
    pub fn current(&self, value: &Value, repository: &str) -> Result<()> {
        if value["number"].as_u64() != Some(self.number)
            || value["head"]["sha"] != self.head_sha
            || value["base"]["repo"]["full_name"] != repository
            || value["state"] != "open"
        {
            return Err("PR head or repository changed; evaluate the current output");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub binding: Binding,
    pub subject: PullRequest,
    pub invocation_id: String,
    pub check_run_id: u64,
    pub verifier_qualified: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn binding() -> Binding {
        Binding {
            repository: "owner/repo".into(),
            check_name: "Extra check".into(),
            app_id: 7,
            installation_id: 8,
            gate_id: "extra".into(),
            read_gate_id: "metadata".into(),
            service: "github".into(),
            read_capability: "read_work".into(),
            write_capability: "publish_checks".into(),
        }
    }
    #[test]
    fn binds_subject_and_external_receipt() {
        let b = binding();
        let head = "1".repeat(40);
        let s = b
            .subject(&format!(
                "https://github.com/owner/repo/pull/42/commits/{head}"
            ))
            .unwrap();
        let r = json!({"id":9,"app":{"id":7},"name":"Extra check","head_sha":head,"external_id":"invocation","status":"completed","conclusion":"success"});
        assert!(
            b.receipt(&s, "invocation", true, &r)
                .unwrap()
                .verifier_qualified
        );
        for field in [
            "id",
            "app",
            "name",
            "head_sha",
            "external_id",
            "status",
            "conclusion",
        ] {
            let mut changed = r.clone();
            changed[field] = Value::Null;
            assert!(
                b.receipt(&s, "invocation", true, &changed).is_err(),
                "{field}"
            );
        }
        assert!(b.receipt(&s, "invocation", false, &r).is_err());
        assert!(
            b.subject(&format!(
                "https://github.com/other/repo/pull/42/commits/{head}"
            ))
            .is_err()
        );
        assert!(
            b.subject(&format!(
                "https://github.com/owner/repo/pull/42/commits/{head}#other"
            ))
            .is_err()
        );
    }
    #[test]
    fn requires_current_pr_and_separate_failing_publication() {
        let b = binding();
        let s = PullRequest {
            number: 42,
            head_sha: "1".repeat(40),
        };
        let mut pr = json!({"number":42,"head":{"sha":s.head_sha},"base":{"repo":{"full_name":b.repository}},"state":"open"});
        s.current(&pr, &b.repository).unwrap();
        pr["head"]["sha"] = json!("2".repeat(40));
        assert!(s.current(&pr, &b.repository).is_err());
        let r = json!({"id":9,"app":{"id":7},"name":b.check_name,"head_sha":s.head_sha,"external_id":"id","status":"completed","conclusion":"failure"});
        assert!(!b.receipt(&s, "id", false, &r).unwrap().verifier_qualified);
    }
    #[test]
    fn rejects_broader_installation_tokens_and_missing_credentials() {
        let app = App {
            app_id: 7,
            installation_id: 8,
            repository: "owner/repo".into(),
            permissions: BTreeMap::from([("checks".into(), "write".into())]),
        };
        let mut r = json!({"repositories":[{"full_name":"owner/repo"}],"permissions":{"checks":"write","metadata":"read"},"token":"private","expires_at":"2026-12-07T01:00:00Z"});
        app.validate_token_response(&r).unwrap();
        r["permissions"]["contents"] = json!("write");
        assert!(app.validate_token_response(&r).is_err());
        assert!(app.token_request("not a key", 1).is_err());
    }
}
