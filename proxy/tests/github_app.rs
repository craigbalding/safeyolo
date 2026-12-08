//! Host-only installation-token renewal reuses the real vault and refresh owner.
use safeyolo_github_checks::App;
use safeyolo_proxy::{
    credentials::{Credential, Secret, Vault},
    oauth::{OAuthRefresh, RefreshOutcome, RefreshResponse, RefreshStart},
};
use serde_json::json;
use std::{collections::BTreeMap, fs, process::Command};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

fn fixture() -> (tempfile::TempDir, Vault, Credential) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("synthetic-app-key.pem");
    let generated = Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&path)
        .arg("2048")
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let key = Secret::new(fs::read_to_string(path).unwrap());
    let vault = Vault::unlock(
        root.path().join("credentials.enc"),
        &Secret::new("synthetic test vault passphrase"),
    )
    .unwrap();
    let mut credential = Credential::new("publisher", "github_app", Secret::new(""));
    credential.client_secret = Some(key);
    credential.github_app = Some(App {
        app_id: 7,
        installation_id: 8,
        repository: "owner/repo".into(),
        permissions: BTreeMap::from([("checks".into(), "write".into())]),
    });
    vault.store(credential.clone()).unwrap();
    (root, vault, credential)
}
fn response(now: OffsetDateTime, token: &str) -> RefreshResponse {
    RefreshResponse::new(201,serde_json::to_vec(&json!({"token":token,"expires_at":(now+Duration::hours(1)).format(&Rfc3339).unwrap(),
        "repositories":[{"full_name":"owner/repo"}],"permissions":{"checks":"write","metadata":"read"}})).unwrap())
}

#[test]
fn renews_repository_scoped_tokens_and_keeps_signing_material_host_side() {
    let (root, vault, credential) = fixture();
    let now = OffsetDateTime::now_utc();
    let request = credential
        .github_app
        .as_ref()
        .unwrap()
        .token_request(
            credential.client_secret.as_ref().unwrap().expose_secret(),
            now.unix_timestamp(),
        )
        .unwrap();
    assert_eq!(
        request.endpoint,
        "https://api.github.com/app/installations/8/access_tokens"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        json!({"repositories":["repo"],"permissions":{"checks":"write"}})
    );
    let refresh = OAuthRefresh::new(vault.clone());
    let mut unqualified = credential.clone();
    unqualified.value = Secret::new("synthetic-unqualified-token");
    assert!(
        unqualified.is_expired(now).unwrap(),
        "an App value without minted expiry must renew"
    );
    let RefreshStart::Leader(first) = refresh.begin("publisher", now).unwrap() else {
        panic!("empty App token must mint under host authority")
    };
    assert_eq!(
        first.complete(Ok(response(now, "synthetic-installation-one")), now),
        RefreshOutcome::Refreshed
    );
    let stored = vault.get("publisher").unwrap().unwrap();
    assert_eq!(stored.value.expose_secret(), "synthetic-installation-one");
    assert!(stored.client_secret.is_some());
    assert!(matches!(
        refresh.begin("publisher", now).unwrap(),
        RefreshStart::NotNeeded(_)
    ));
    let later = now + Duration::hours(1);
    let RefreshStart::Leader(next) = refresh.begin("publisher", later).unwrap() else {
        panic!("expired installation token must renew")
    };
    assert_eq!(
        next.complete(Ok(response(later, "synthetic-installation-two")), later),
        RefreshOutcome::Refreshed
    );
    let metadata = serde_json::to_string(&vault.metadata().unwrap()).unwrap();
    assert!(!metadata.contains("PRIVATE KEY") && !metadata.contains("synthetic-installation"));
    let encrypted = fs::read(root.path().join("credentials.enc")).unwrap();
    assert!(!String::from_utf8_lossy(&encrypted).contains("PRIVATE KEY"));
    let reopened = Vault::unlock_existing(
        root.path().join("credentials.enc"),
        &Secret::new("synthetic test vault passphrase"),
    )
    .unwrap();
    assert_eq!(
        reopened.get("publisher").unwrap().unwrap().github_app,
        credential.github_app
    );
}

#[test]
fn refuses_broader_provider_tokens_without_personal_token_fallback() {
    let (_root, vault, _) = fixture();
    let now = OffsetDateTime::now_utc();
    let refresh = OAuthRefresh::new(vault.clone());
    let RefreshStart::Leader(attempt) = refresh.begin("publisher", now).unwrap() else {
        panic!()
    };
    let response=RefreshResponse::new(201,serde_json::to_vec(&json!({"token":"synthetic-broad-token","expires_at":(now+Duration::hours(1)).format(&Rfc3339).unwrap(),
        "repositories":[{"full_name":"owner/repo"},{"full_name":"other/repo"}],"permissions":{"checks":"write"}})).unwrap());
    assert!(matches!(
        attempt.complete(Ok(response), now),
        RefreshOutcome::Rejected(_)
    ));
    assert!(vault.get("publisher").unwrap().unwrap().value.is_empty());
}

#[test]
fn a_deleted_app_credential_is_not_restored_by_a_late_token_reply() {
    let (_root, vault, _) = fixture();
    let now = OffsetDateTime::now_utc();
    let refresh = OAuthRefresh::new(vault.clone());
    let RefreshStart::Leader(attempt) = refresh.begin("publisher", now).unwrap() else {
        panic!()
    };
    vault.remove("publisher").unwrap();
    assert_eq!(
        attempt.complete(Ok(response(now, "synthetic-late-token")), now),
        RefreshOutcome::Superseded
    );
    assert!(vault.get("publisher").unwrap().is_none());
}
