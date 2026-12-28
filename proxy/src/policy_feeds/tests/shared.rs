use super::*;

pub(super) fn source() -> Source {
    Source {
        endpoint: "https://feeds.example/private-key/list?token=synthetic-secret".into(),
        distributed: false,
        publish: None,
        redirect_endpoints: vec![],
        format: Format::Domains,
        scope: Scope::Hostname,
        cadence_seconds: 3600,
        max_age_seconds: 7200,
        timeout_seconds: 10,
        max_bytes: 1024 * 1024,
        min_entries: 1,
        max_entries: 1000,
        max_change_percent: 50,
        retry_seconds: 10,
        max_retry_seconds: 60,
        on_stale: Stale::Deny,
        on_unavailable: Unavailable::Deny,
        metadata: Metadata::None,
    }
}
pub(super) fn accepted(source: &Source, version: &str, entry: &str, at: u64) -> Snapshot {
    Snapshot {
        source: "test".into(),
        endpoint: source.redacted_endpoint(),
        format: source.format,
        scope: source.scope,
        version: version.into(),
        source_sha256: version.into(),
        acquired_at: at,
        evidence_first_observed_at: at,
        validated_at: at,
        provider_observed_at: None,
        provider_version: None,
        expires_at: None,
        withdrawn: false,
        entries: vec![entry.into()],
        config_identity: source.identity(),
    }
}
pub(super) fn setup(root: &Path, source: &Source) {
    fs::create_dir_all(directory(root, "test")).unwrap();
    let config = Configuration {
        sources: BTreeMap::from([("test".into(), source.clone())]),
    };
    fs::write(
        root.join("policy-feeds.toml"),
        toml::to_string(&config).unwrap(),
    )
    .unwrap();
}
fn decide(policy: &Policy, host: &str, at: u64) -> Effect {
    policy
        .evaluate(
            NetworkRequest {
                agent: Some("alice"),
                host,
                port: Some(443),
                method: "GET",
                path: "/",
            },
            at as f64 * 1000.,
            false,
        )
        .unwrap()
        .effect
}

/// Shared native admission fixture: use the same snapshot producer as feed controls.
pub fn write_check_feed(root: &Path, version: &str, member: &str, max_age: u64) {
    let mut config = source();
    config.max_age_seconds = max_age;
    setup(root, &config);
    atomic(
        &directory(root, "test").join("state.json"),
        &State {
            config_identity: config.adoption_identity(),
            next_refresh: now() + 86400,
            ..State::default()
        },
    )
    .unwrap();
    atomic(
        &snapshot_path(root, "test").unwrap(),
        &accepted(&config, version, member, now() - 1),
    )
    .unwrap();
}
