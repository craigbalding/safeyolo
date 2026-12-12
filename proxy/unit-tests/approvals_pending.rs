use super::*;

impl Store {
    #[cfg(target_os = "linux")]
    pub(crate) fn list(&self) -> Result<Vec<Record>> {
        let connection = self.connect()?;
        let mut statement = connection
            .prepare("SELECT record FROM approvals ORDER BY rowid")
            .map_err(unavailable)?;
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(unavailable)?
            .map(|row| decode_record(&row.map_err(unavailable)?))
            .collect()
    }
}

#[test]
fn pending_reads_on_an_upgraded_store_skip_terminal_history() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(directory.path().join("approvals.sqlite3"));
    store.initialize().unwrap();
    let conn = store.connect().unwrap();
    conn.execute_batch(
        "DROP INDEX approvals_pending_status;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2000)
         INSERT INTO approvals SELECT printf('closed-%d',i),'d','rejected','{}' FROM n;
         INSERT INTO approvals VALUES ('z','d','pending','1'),('a','d','pending','2');",
    )
    .unwrap();
    drop(conn);

    store.initialize().unwrap();
    let conn = store.connect().unwrap();
    let mut query = conn.prepare(STORED_PENDING_ROWS).unwrap();
    let selected: Vec<String> = query
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(selected, ["1", "2"]);
    let steps = query.get_status(rusqlite::StatementStatus::VmStep);
    assert!(steps < 200, "pending read used {steps} SQLite VM steps");
}

#[test]
fn credential_binding_preserves_records_without_subscription_metadata() {
    let guard = crate::credential_guard::CredentialGuard::new(b"legacy-binding-test");
    let credential = crate::credentials::Credential::new(
        "legacy",
        "bearer",
        crate::credentials::Secret::new("synthetic"),
    );
    assert_eq!(
        guard.approval_binding(&credential),
        "hmac256:57e9407cfc1f3222841e5477db83459e989d1e3d47737e37ada673f2615e52b5"
    );
}

#[test]
fn subscription_credential_binding_distinguishes_values_and_absence() {
    use crate::credentials::{Credential, Secret, SubscriptionClient};

    let guard = crate::credential_guard::CredentialGuard::new(b"subscription-binding-test");
    let mut bindings = std::collections::BTreeSet::new();
    for client in [
        None,
        Some(SubscriptionClient::Codex),
        Some(SubscriptionClient::Claude),
    ] {
        for scope in [None, Some(""), Some("value")] {
            for account in [None, Some(""), Some("value")] {
                let mut credential = Credential::new("fixture", "oauth2", Secret::new("synthetic"));
                credential.subscription_client = client;
                credential.refresh_scope = scope.map(str::to_owned);
                credential.chatgpt_account_id = account.map(str::to_owned);
                assert!(bindings.insert(guard.approval_binding(&credential)));
            }
        }
    }
}

#[test]
fn credential_expiry_keeps_subsecond_precision() {
    let now = crate::policy::parse_expiry("2026-10-20T05:00:00.500Z").unwrap();
    assert!(!expired_at(Some("2026-10-20T05:00:00.750Z"), now));
    assert!(expired_at(Some("2026-10-20T05:00:00.250Z"), now));
    assert!(expired_at(Some("invalid"), now));
    assert!(!expired_at(None, now));
    assert_eq!(
        normalized_expiry("2026-10-20T06:00:00.750+01:00"),
        normalized_expiry("2026-10-20T05:00:00.750Z")
    );
    let guard = crate::credential_guard::CredentialGuard::new(b"expiry-test");
    let mut credential = crate::credentials::Credential::new(
        "expiry-test",
        "bearer",
        crate::credentials::Secret::new("synthetic"),
    );
    let binding = guard.approval_binding(&credential);
    credential.expires_at = Some(String::new());
    assert_eq!(guard.approval_binding(&credential), binding);
}
