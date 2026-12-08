//! Adopted verifier execution and Check Run transport use the existing job,
//! delegated Gateway and Coord operation ledger. Candidate bytes remain data.
use super::*;
use rusqlite::{OptionalExtension, params};
use safeyolo_github_checks::{
    Binding, PullRequest, Receipt,
    transport::{self, LocalRefusal, Transport},
};
use std::io::Write;

const LEDGER: &str = "github.check.publication";

pub(crate) fn read(
    conn: &rusqlite::Connection,
    room_id: &str,
    id: &str,
) -> std::result::Result<Value, Error> {
    if !id
        .strip_prefix("publication-")
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid publication invocation ID".into());
    }
    let raw:Option<String>=conn.query_row("SELECT outcome_json FROM coord_operations WHERE operation_type=?1 AND operation_id GLOB ?2 ORDER BY created_at DESC,rowid DESC LIMIT 1",
        params![LEDGER,format!("{id}/*")],|r|r.get(0)).optional()?;
    let invocation: Invocation =
        serde_json::from_str(&raw.ok_or("publication invocation not found")?)?;
    let work_id = invocation
        .parent
        .as_deref()
        .and_then(|p| p.split('/').next())
        .ok_or("publication is not a native Work invocation")?;
    let found: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM coord_work WHERE room_id=?1 AND work_id=?2)",
        params![room_id, work_id],
        |r| r.get(0),
    )?;
    let Subject::Value { value } = invocation
        .evidence
        .subject
        .as_ref()
        .ok_or("publication subject unavailable")?
    else {
        return Err("publication subject is not native Work".into());
    };
    let subject: Value = serde_json::from_str(value)?;
    if !found || subject["room_id"] != room_id || subject["work_id"] != work_id {
        return Err("publication invocation not found in this room".into());
    }
    Ok(json!(invocation))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub path: PathBuf,
    #[serde(default)]
    pub by_head: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub binding: Binding,
    /// Trusted Git object store. No checkout or candidate executable is run.
    pub git: PathBuf,
    /// Host-adopted checker files copied only after their pins match.
    pub files: BTreeMap<String, crate::jobs::PinnedArtifact>,
    #[serde(default)]
    pub evidence: BTreeMap<String, Root>,
}

impl Publication {
    pub(crate) fn validate(
        &mut self,
        subject: SubjectKind,
        result: ResultType,
        source: &EvidenceSource,
        base: Option<&Path>,
    ) -> Result<()> {
        self.binding.validate().map_err(invalid)?;
        if subject != SubjectKind::Value
            || result != ResultType::Finding
            || !matches!(
                source,
                EvidenceSource::Job {
                    spec_sha256: Some(_),
                    effects: Effects::Passive,
                    ..
                }
            )
        {
            return Err(invalid(
                "publication requires a pinned passive verifier job with a value subject and typed finding",
            ));
        }
        if self.files.is_empty()
            || self.files.keys().chain(self.evidence.keys()).any(|name| {
                name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                    || matches!(name.as_str(), "." | "..")
            })
        {
            return Err(invalid(
                "publication input names must be distinct simple file names",
            ));
        }
        for path in std::iter::once(&mut self.git)
            .chain(self.files.values_mut().map(|f| &mut f.path))
            .chain(self.evidence.values_mut().map(|r| &mut r.path))
        {
            if path.is_relative() {
                *path = base.unwrap_or(Path::new(".")).join(&path);
            }
        }
        if self.files.values().any(|f| {
            f.sha256.len() != 64
                || !f
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err(invalid(
                "publication verifier files require full SHA-256 pins",
            ));
        }
        Ok(())
    }
}

fn subject(publication: &Publication, entry: &Evidence) -> std::result::Result<PullRequest, Error> {
    let Subject::Value { value } = entry
        .subject
        .as_ref()
        .ok_or("publication subject unavailable")?
    else {
        return Err("publication requires a value subject".into());
    };
    let value: Value = serde_json::from_str(value)?;
    if let Some(target) = value["target_ref"].as_str() {
        return Ok(publication.binding.subject(target)?);
    }
    let subject: PullRequest = serde_json::from_value(value)?;
    subject.validate()?;
    Ok(subject)
}

fn current(runtime: &Runtime, state: &RuntimeState) -> std::result::Result<(), Error> {
    if state.read().ok().is_none_or(|active| {
        active
            .policy
            .as_ref()
            .zip(runtime.policy.as_ref())
            .is_none_or(|(a, b)| !Arc::ptr_eq(a, b))
    }) {
        return Err(
            "publication authority changed; inspect the retained invocation before another effect"
                .into(),
        );
    }
    Ok(())
}

/// All HTTP calls use a short-lived gate listener and normal Gateway selection.
/// The request body is host-generated from the adopted binding and verifier result.
async fn authorize(
    runtime: &Runtime,
    state: &RuntimeState,
    publication: &Publication,
    method: &str,
    path: &str,
    body: Value,
) -> std::result::Result<(String, crate::credentials::Secret, Vec<u8>, String, String), Error> {
    current(runtime, state)?;
    let binding = &publication.binding;
    let capability = if matches!(method, "GET" | "HEAD") {
        &binding.read_capability
    } else {
        &binding.write_capability
    };
    let gate = if matches!(method, "GET" | "HEAD") {
        &binding.read_gate_id
    } else {
        &binding.gate_id
    };
    let policy = runtime
        .policy
        .as_ref()
        .ok_or("publication policy unavailable")?;
    let gateway = policy.gateway().ok_or("publication Gateway unavailable")?;
    if gateway.provider_for_host("api.github.com").is_some() {
        return Err("publication requires the external GitHub API".into());
    }
    let token = gateway
        .capability_token(&format!("gate:{gate}"), &binding.service, capability)
        .ok_or("missing adopted publication dependency grant")?;
    let registry = gateway
        .registry()
        .ok_or("publication service registry unavailable")?;
    let auth = registry
        .services
        .get(&binding.service)
        .and_then(|s| s.auth.as_ref());
    let (auth_header, authorization) =
        crate::services::gateway_token_header(auth, token.expose_secret());
    let body = if method == "GET" {
        Vec::new()
    } else {
        serde_json::to_vec(&body)?
    };
    let mut headers = vec![
        (
            auth_header.clone(),
            authorization.expose_secret().to_owned(),
        ),
        ("content-type".into(), "application/json".into()),
        ("user-agent".into(), "SafeYolo-check-publisher".into()),
    ];
    let decision = gateway.select(crate::services::GatewayRequest {
        identity: crate::services::TrustedIdentity::Agent(&format!("gate:{gate}")),
        host: "api.github.com",
        request: crate::contracts::ContractRequest {
            method,
            target: path,
            headers: &headers,
            body: &body,
        },
        route_mode: crate::services::RouteMode::CompiledPolicy(policy),
    });
    for (_, v) in &mut headers {
        v.zeroize();
    }
    let credential = match decision {
        crate::services::GatewayDecision::Selected { credential }
            if credential.service == binding.service
                && credential.capability == *capability
                && !credential.missing_route_allow =>
        {
            credential
        }
        _ => {
            return Err(
                "publication operation is not authorized by its adopted Gateway contract".into(),
            );
        }
    };
    let loaded = runtime.gateway_vault.load_for_injection().await?.map_err(
        |_| "publication credential storage unavailable; unlock or restore the selected host store",
    )?;
    loaded.vault.reload_if_changed()?;
    let snapshot = loaded
        .vault
        .snapshot(&credential.vault_token)?
        .ok_or("adopted GitHub App credential unavailable")?;
    let stored = snapshot.credential();
    if stored.credential_type != "github_app" || stored.reference.is_some() {
        return Err("publication requires a host-managed GitHub App credential".into());
    }
    let app = stored.github_app.as_ref().ok_or(
        "publication requires its adopted GitHub App credential; personal tokens are not accepted",
    )?;
    if app.app_id != binding.app_id
        || app.installation_id != binding.installation_id
        || app.repository != binding.repository
    {
        return Err(
            "publication credential differs from the adopted App/installation/repository".into(),
        );
    }
    let key = stored
        .client_secret
        .as_ref()
        .ok_or("GitHub App private key unavailable")?;
    app.token_request(
        key.expose_secret(),
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    if method == "POST" && app.permissions.get("checks").map(String::as_str) != Some("write") {
        return Err("publisher App credential lacks adopted Checks write".into());
    }
    if !loaded.vault.is_current(&snapshot)? {
        return Err("publication credential changed during preflight".into());
    }
    let authority = content_digest(&serde_json::to_vec(&json!([credential.vault_token, app]))?);
    Ok((auth_header, authorization, body, gate.clone(), authority))
}

async fn request(
    runtime: &Runtime,
    state: &RuntimeState,
    publication: &Publication,
    method: &str,
    path: String,
    body: Value,
) -> std::result::Result<Value, Error> {
    request_observed(runtime, state, publication, method, path, body)
        .await
        .0
}

#[cfg(not(unix))]
async fn request_observed(
    _runtime: &Runtime,
    _state: &RuntimeState,
    _publication: &Publication,
    _method: &str,
    _path: String,
    _body: Value,
) -> (std::result::Result<Value, Error>, Option<LocalRefusal>) {
    (
        Err(
            "GitHub check publication requires the Unix job network transport; no request was sent"
                .into(),
        ),
        None,
    )
}

#[cfg(unix)]
async fn request_observed(
    runtime: &Runtime,
    state: &RuntimeState,
    publication: &Publication,
    method: &str,
    path: String,
    body: Value,
) -> (std::result::Result<Value, Error>, Option<LocalRefusal>) {
    let transport = Arc::new(Transport::default());
    let mut stopped = false;
    let result: std::result::Result<Value, Error> = async {
        let (auth_header, authorization, body, gate, _) =
            authorize(runtime, state, publication, method, &path, body).await?;
        let parent = runtime
            .config
            .native_config_dir
            .as_deref()
            .ok_or("publication requires an instance root")?
            .join("data");
        let directory = tempfile::Builder::new()
            .prefix("publish-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let (listener, _) = crate::jobs::network::local(
            state.clone(),
            &gate,
            vec![],
            &directory.path().join("p.sock"),
            Some(transport.clone()),
        )?;
        let work = async {
            let socket = tokio::net::UnixStream::connect(directory.path().join("p.sock")).await?;
            let req = hyper::Request::builder()
                .method(method)
                .uri(format!("https://api.github.com{path}"))
                .header("host", "api.github.com")
                .header(auth_header, authorization.expose_secret())
                .header("content-type", "application/json")
                .header("user-agent", "SafeYolo-check-publisher")
                .body(Full::new(Bytes::from(body)))?;
            transport::exchange(socket, req).await
        };
        let result = tokio::time::timeout(Duration::from_secs(30), work).await;
        let cleanup = listener.stop().await;
        stopped = cleanup.is_ok();
        // Retain a confirmed upstream result even when listener cleanup reports a failure.
        let value = result
            .map_err(|_| "GitHub publication request timed out; reconcile its invocation")??;
        if let Err(error) = cleanup {
            eprintln!("GitHub publication listener cleanup failed after response: {error}");
        }
        // The caller retains reached effects before its final authority revalidation.
        Ok(value)
    }
    .await;
    let mut refusal = transport.refusal_after_stop(stopped);
    if let Some(ref mut refusal) = refusal {
        refusal.method = method.to_owned();
        // A locally generated success is not a provider receipt either. The
        // owned response marker, not its status or body, establishes custody.
        if let Err(error) = &result {
            let detail = error
                .downcast_ref::<transport::ResponseError>()
                .map(|response| {
                    response
                        .body
                        .to_string()
                        .chars()
                        .take(8192)
                        .collect::<String>()
                })
                .unwrap_or_else(|| error.to_string());
            refusal.reason = format!("{method} {path}: {}; {detail}", refusal.reason);
        }
        return (Err(Box::new(refusal.clone())), Some(refusal.clone()));
    }
    (result, refusal)
}

async fn preflight(
    runtime: &Runtime,
    state: &RuntimeState,
    p: &Publication,
    s: &PullRequest,
) -> std::result::Result<String, Error> {
    let read = authorize(
        runtime,
        state,
        p,
        "GET",
        &format!("/repos/{}/pulls/{}", p.binding.repository, s.number),
        Value::Null,
    )
    .await?
    .4;
    let write=authorize(runtime,state,p,"POST",&format!("/repos/{}/check-runs",p.binding.repository),
        json!({"name":p.binding.check_name,"head_sha":s.head_sha,"external_id":"preflight","status":"completed","conclusion":"failure","output":{"title":p.binding.check_name,"summary":"authority preflight"}})).await?.4;
    Ok(content_digest(&serde_json::to_vec(&json!([read, write]))?))
}

async fn pull(
    runtime: &Runtime,
    state: &RuntimeState,
    p: &Publication,
    s: &PullRequest,
) -> std::result::Result<Value, Error> {
    let pr = request(
        runtime,
        state,
        p,
        "GET",
        format!("/repos/{}/pulls/{}", p.binding.repository, s.number),
        Value::Null,
    )
    .await?;
    s.current(&pr, &p.binding.repository)?;
    Ok(pr)
}

fn pr_digest(pr: &Value) -> String {
    content_digest(&serde_json::to_vec(&json!({"number":pr["number"],"body":pr["body"],
        "head":pr["head"]["sha"],"base":pr["base"]["sha"],"repository":pr["base"]["repo"]["full_name"],"state":pr["state"]})).unwrap())
}

async fn fresh_inputs(
    p: &Publication,
    evidence: &Evidence,
    check: &Check,
) -> std::result::Result<(), Error> {
    let s = subject(p, evidence)?;
    let (mut remaining, mut entries) = match &check.source {
        EvidenceSource::Job {
            spec,
            spec_sha256,
            limits,
            ..
        } => {
            let (bytes, _) = read_bounded(spec, limits.max_input_bytes).await?;
            if spec_sha256.as_deref() != Some(content_digest(&bytes).as_str()) {
                return Err("adopted job specification changed".into());
            }
            let job: crate::jobs::JobSpec = serde_json::from_slice(&bytes)?;
            (
                job.max_input_bytes.min(limits.max_input_bytes as u64),
                job.max_input_entries,
            )
        }
        _ => return Err("publisher source is not a job".into()),
    };
    let files = &evidence
        .execution
        .as_ref()
        .ok_or("verifier execution unavailable")?["staged_inputs"]["files"];
    for (name, file) in &p.files {
        let (bytes, _) = read_bounded(&file.path, remaining as usize).await?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("adopted evidence exceeds its input bound")?;
        entries = entries
            .checked_sub(1)
            .ok_or("adopted evidence exceeds its entry bound")?;
        if content_digest(&bytes) != file.sha256 || files[name] != file.sha256 {
            return Err("adopted verifier bytes changed".into());
        }
    }
    for (name, root) in &p.evidence {
        let path = if root.by_head {
            root.path.join(&s.head_sha)
        } else {
            root.path.clone()
        };
        if files[format!("evidence/{name}")] == "absent"
            && matches!(std::fs::symlink_metadata(&path),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            continue;
        }
        if files[format!("evidence/{name}")]
            != crate::jobs::input::digest_selected(&path, &mut remaining, &mut entries)?
        {
            return Err("selected evidence bytes changed; re-evaluate the adopted job".into());
        }
    }
    Ok(())
}

/// The generated input is copied read-only by the existing job runner. The
/// Git bundle contains objects only, never candidate configuration or hooks.
pub(super) async fn stage(
    p: &Publication,
    entry: &Evidence,
    job: &crate::jobs::JobSpec,
    directory: &Path,
    runtime: &Runtime,
    state: &RuntimeState,
) -> std::result::Result<Value, Error> {
    if !matches!(job.engine, crate::jobs::JobEngine::Platform) {
        return Err("Git/evidence publication adapters require a Linux job".into());
    }
    if job.network
        && runtime
            .policy
            .as_ref()
            .and_then(|policy| policy.gateway())
            .is_some_and(|gateway| {
                gateway
                    .capability_token(
                        &format!("gate:{}", job.gate_id),
                        &p.binding.service,
                        &p.binding.write_capability,
                    )
                    .is_some()
            })
    {
        return Err(
            "the verifier job gate must not receive the publisher's write capability".into(),
        );
    }
    let s = subject(p, entry)?;
    let pr = pull(runtime, state, p, &s).await?;
    let base = pr["base"]["sha"]
        .as_str()
        .filter(|v| safeyolo_github_checks::sha(v))
        .ok_or("PR comparison base unavailable")?;
    let mut remaining = job.max_input_bytes;
    let mut entries = job.max_input_entries;
    let mut identities = BTreeMap::new();
    let files = directory.join("checks");
    std::fs::create_dir(&files)?;
    for (name, file) in &p.files {
        let (bytes, _) = read_bounded(&file.path, remaining as usize).await?;
        let actual = content_digest(&bytes);
        if actual != file.sha256 {
            return Err("adopted verifier file differs from its SHA-256 pin".into());
        }
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or("publication input byte limit exceeded")?;
        entries = entries
            .checked_sub(1)
            .ok_or("publication input entry limit exceeded")?;
        std::fs::write(files.join(name), bytes)?;
        identities.insert(name.clone(), actual);
    }
    let roots = directory.join("evidence");
    std::fs::create_dir(&roots)?;
    for (name, root) in &p.evidence {
        let path = if root.by_head {
            root.path.join(&s.head_sha)
        } else {
            root.path.clone()
        };
        if matches!(std::fs::symlink_metadata(&path),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            std::fs::create_dir(roots.join(name))?;
            identities.insert(format!("evidence/{name}"), "absent".into());
            continue;
        }
        let digest = crate::jobs::input::copy_selected(
            &path,
            &roots.join(name),
            &mut remaining,
            &mut entries,
        )?;
        identities.insert(format!("evidence/{name}"), digest);
    }
    std::fs::write(directory.join("pr.json"), serde_json::to_vec(&pr)?)?;
    // pack-objects reads a host-selected store and fixed full SHAs. It does not
    // interpret candidate files, execute hooks or create a working tree.
    let output = directory.join("repository.bundle");
    let mut bundle = std::fs::File::create(&output)?;
    write!(
        bundle,
        "# v2 git bundle\n{} refs/heads/head\n{} refs/heads/base\n\n",
        s.head_sha, base
    )?;
    let mut child = tokio::process::Command::new("git")
        .arg("--git-dir")
        .arg(&p.git)
        .args(["pack-objects", "--stdout", "--revs"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    use tokio::io::AsyncWriteExt;
    child
        .stdin
        .take()
        .ok_or("Git staging input unavailable")?
        .write_all(format!("{}\n{}\n", s.head_sha, base).as_bytes())
        .await?;
    let mut reader = child
        .stdout
        .take()
        .ok_or("Git staging output unavailable")?
        .take(remaining.saturating_add(1));
    let mut writer = tokio::fs::File::from_std(bundle);
    let copied = tokio::time::timeout(
        Duration::from_secs(job.timeout_seconds),
        tokio::io::copy(&mut reader, &mut writer),
    )
    .await??;
    if copied > remaining {
        child.kill().await?;
        let _ = child.wait().await;
        return Err("Git evidence exceeds the adopted input limit".into());
    }
    if !child.wait().await?.success() {
        return Err("adopted Git store is missing the selected PR/base objects".into());
    }
    writer.sync_all().await?;
    let body = pr_digest(&pr);
    Ok(json!({"subject":s,"comparison_base":base,"pr_sha256":body,"files":identities}))
}

#[derive(Serialize, Deserialize)]
struct Invocation {
    id: String,
    key: String,
    state: String,
    authority: String,
    subject: PullRequest,
    evidence: Evidence,
    receipt: Option<Receipt>,
    verifier_unavailable: Option<String>,
    parent: Option<String>,
}

fn append_on(conn: &rusqlite::Connection, record: &Invocation) -> std::result::Result<(), Error> {
    conn.execute("INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES('machine','github-check-publisher',?1,?2,?3,'retained',?4,?5)",
        params![LEDGER,format!("{}/{}",record.id,uuid::Uuid::new_v4().simple()),record.key,serde_json::to_string(record)?,now() as i64])?;
    Ok(())
}
fn append(root: &Path, record: &Invocation) -> std::result::Result<(), Error> {
    append_on(&crate::coord_rooms::open(root)?, record)
}

fn latest(
    conn: &rusqlite::Connection,
    key: &str,
) -> std::result::Result<Option<Invocation>, Error> {
    let raw:Option<String>=conn.query_row("SELECT outcome_json FROM coord_operations WHERE operation_type=?1 AND request_hash=?2 ORDER BY created_at DESC,rowid DESC LIMIT 1",params![LEDGER,key],|r|r.get(0)).optional()?;
    raw.map(|s| serde_json::from_str(&s).map_err(Into::into))
        .transpose()
}

async fn reconcile(
    runtime: &Runtime,
    state: &RuntimeState,
    p: &Publication,
    record: &Invocation,
) -> std::result::Result<Option<Receipt>, Error> {
    let b = &p.binding;
    let s = &record.subject;
    let qualified = record
        .evidence
        .result
        .as_ref()
        .is_some_and(|r| matches!(r.finding, Finding::Finding { positive: true }));
    let mut found = None;
    for page in 1..=10 {
        let value=request(runtime,state,p,"GET",format!("/repos/{}/commits/{}/check-runs?check_name={}&app_id={}&filter=all&per_page=100&page={page}",b.repository,s.head_sha,
            percent_encoding::utf8_percent_encode(&b.check_name,percent_encoding::NON_ALPHANUMERIC),b.app_id),Value::Null).await?;
        let runs = value["check_runs"]
            .as_array()
            .ok_or("GitHub check listing unavailable")?;
        for run in runs.iter().filter(|r| r["external_id"] == record.id) {
            let receipt = b.receipt(s, &record.id, qualified, run)?;
            if found.replace(receipt).is_some() {
                return Err(
                    "duplicate Check Runs for the retained invocation; inspect external authority"
                        .into(),
                );
            }
        }
        if runs.len() < 100 {
            return Ok(found);
        }
    }
    Err("Check Run reconciliation exceeded the GitHub retained-run bound; inspect the retained invocation".into())
}

fn retain_unavailable_read(
    root: &Path,
    mut record: Invocation,
    error: Error,
) -> std::result::Result<Evidence, Error> {
    if record.receipt.is_none() && record.state == "posting" {
        record.state = "uncertain".into();
    }
    record.evidence.unavailable = Some(format!(
        "publication {} remains {}; read unavailable: {error}",
        record.id, record.state
    ));
    let execution = record
        .evidence
        .execution
        .as_mut()
        .ok_or("retained verifier execution unavailable")?;
    execution["publication_state"] = json!(record.state);
    execution["publication_invocation_id"] = json!(record.id);
    if let Some(refusal) = error.downcast_ref::<LocalRefusal>() {
        execution["publication_refusal"] = json!(refusal);
        execution["publication_recovery"] = json!(refusal.recovery());
    }
    append(root, &record)?;
    Ok(record.evidence)
}

/// Re-read external state before accepting a retained result. This never writes.
pub(crate) async fn refresh(
    runtime: &Runtime,
    state: &RuntimeState,
    check: &Check,
    mut evidence: Evidence,
) -> std::result::Result<Evidence, Error> {
    let p = check
        .publication
        .as_ref()
        .ok_or("publication binding unavailable")?;
    let receipt: Receipt = serde_json::from_value(
        evidence
            .execution
            .as_ref()
            .ok_or("publication execution unavailable")?["publication"]
            .clone(),
    )?;
    let s = subject(p, &evidence)?;
    if receipt.binding != p.binding || receipt.subject != s || !receipt.verifier_qualified {
        return Err("publication receipt is stale, mismatched or failing".into());
    }
    let current_authority = preflight(runtime, state, p, &s).await?;
    if evidence.execution.as_ref().unwrap()["credential_authority"] != current_authority {
        return Err(
            "publication credential authority changed; re-evaluate under current adoption".into(),
        );
    }
    let pr = pull(runtime, state, p, &s).await?;
    if evidence.execution.as_ref().unwrap()["staged_inputs"]["pr_sha256"] != pr_digest(&pr) {
        return Err("PR evidence references changed; re-evaluate the adopted verifier".into());
    }
    let value = request(
        runtime,
        state,
        p,
        "GET",
        format!(
            "/repos/{}/check-runs/{}",
            p.binding.repository, receipt.check_run_id
        ),
        Value::Null,
    )
    .await?;
    p.binding
        .receipt(&s, &receipt.invocation_id, true, &value)?;
    let latest=request(runtime,state,p,"GET",format!("/repos/{}/commits/{}/check-runs?check_name={}&app_id={}&filter=latest&per_page=100&page=1",
        p.binding.repository,s.head_sha,percent_encoding::utf8_percent_encode(&p.binding.check_name,percent_encoding::NON_ALPHANUMERIC),p.binding.app_id),Value::Null).await?;
    let runs = latest["check_runs"]
        .as_array()
        .ok_or("current GitHub check state unavailable")?;
    if runs.len() != 1 || runs[0]["id"].as_u64() != Some(receipt.check_run_id) {
        return Err("a newer or ambiguous App result supersedes this publication; inspect current Check Runs".into());
    }
    fresh_inputs(p, &evidence, check).await?;
    // The verifier's own expiry is preserved. A transport read is not a new verdict.
    evidence.acquisition = "retained_publication_readback".into();
    Ok(evidence)
}

pub(super) async fn invoke(
    checks: &Checks,
    name: &str,
    check: &Check,
    entry: Evidence,
    runtime: &Runtime,
    state: &RuntimeState,
    parent: Option<&str>,
) -> std::result::Result<Evidence, Error> {
    let p = check.publication.as_ref().unwrap();
    let s = subject(p, &entry)?;
    let policy = runtime
        .policy
        .as_ref()
        .ok_or("publication policy unavailable")?;
    let root = runtime
        .config
        .native_config_dir
        .as_deref()
        .ok_or("publication requires native storage")?;
    let credential_authority = preflight(runtime, state, p, &s).await?;
    let authority = content_digest(&serde_json::to_vec(&json!([
        policy.work_authority_digest(),
        credential_authority
    ]))?);
    // Serialize the external effect for this App/name/head in the existing ledger.
    // There is no separate publisher task or retry queue.
    let key = content_digest(&serde_json::to_vec(&json!([
        p.binding.repository,
        p.binding.app_id,
        p.binding.check_name,
        s.head_sha
    ]))?);
    let maximum = match &check.source {
        EvidenceSource::Job { limits, .. } => limits.max_pending,
        _ => 0,
    };
    let serial = checks
        .execution
        .slots
        .lock()
        .map_err(|_| "publication capacity unavailable")?
        .entry(format!("publication/{key}"))
        .or_insert_with(|| {
            Arc::new(CheckExecution {
                running: Arc::new(Semaphore::new(1)),
                pending: Arc::new(Semaphore::new(maximum.saturating_add(1))),
            })
        })
        .clone();
    let _pending = serial
        .pending
        .clone()
        .try_acquire_owned()
        .map_err(|_| "publication pending limit exceeded")?;
    // Serialize the entire verifier/publication, including its input capture.
    // A prior evaluation cannot finish after a newer one for this App/name/head.
    let _serial = serial
        .running
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "publication capacity unavailable")?;
    // Keep the same target serialized across policy replacement and callers
    // using different PRs/bindings for the same App/name/head.
    let lock_path = crate::coord_rooms::directory(root)?.join(format!("publication-{key}.lock"));
    let _target_lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock_path))
            .await??;
    current(runtime, state)?;
    let previous = {
        let conn = crate::coord_rooms::open(root)?;
        latest(&conn, &key)?
    };
    if let Some(mut previous) =
        previous.filter(|p| matches!(p.state.as_str(), "posting" | "uncertain"))
    {
        if previous.authority != authority {
            return Err("uncertain publication belongs to changed authority; inspect its original invocation".into());
        }
        let reconciled = match reconcile(runtime, state, p, &previous).await {
            Ok(receipt) => receipt,
            Err(error) => return retain_unavailable_read(root, previous, error),
        };
        let Some(receipt) = reconciled else {
            return Err(format!(
                "publication {} remains uncertain; reconcile it at GitHub before another write",
                previous.id
            )
            .into());
        };
        previous.state = "confirmed".into();
        previous.receipt = Some(receipt.clone());
        previous.evidence.unavailable = previous.verifier_unavailable.clone();
        previous
            .evidence
            .execution
            .as_mut()
            .ok_or("retained verifier execution unavailable")?["publication"] = json!(receipt);
        append(root, &previous)?;
        if previous.evidence.subject == entry.subject && previous.parent.as_deref() == parent {
            return Ok(previous.evidence);
        }
        return Err(
            "prior publication reconciled; re-read Work before evaluating the changed subject"
                .into(),
        );
    }
    let mut evidence = checks
        .execute(
            name,
            check,
            entry,
            runtime,
            state,
            vec![name.into()],
            false,
            false,
            parent,
        )
        .await?;
    current(runtime, state)?;
    evidence
        .execution
        .as_mut()
        .ok_or("verifier execution unavailable")?["credential_authority"] =
        json!(credential_authority);
    evidence.execution.as_mut().unwrap()["work_binding_invocation"] = json!(parent);
    let qualified = evidence.unavailable.is_none()
        && evidence
            .result
            .as_ref()
            .is_some_and(|r| matches!(r.finding, Finding::Finding { positive: true }));
    let identity = content_digest(&serde_json::to_vec(&json!([
        name,
        parent,
        authority,
        qualified,
        check,
        evidence.subject,
        evidence.execution.as_ref().map(|e| json!([
            e["input_digest"],
            e["stdout"]["sha256"],
            e["outcome"]
        ])),
        evidence
            .result
            .as_ref()
            .map(|r| json!([r.finding, r.source]))
    ]))?);
    let id = format!("publication-{identity}");
    let previous = {
        let conn = crate::coord_rooms::open(root)?;
        latest(&conn, &key)?
    };
    if let Some(mut previous) =
        previous.filter(|previous| previous.id == id && previous.receipt.is_some())
    {
        if previous.authority != authority {
            return Err("retained publication authority changed".into());
        }
        let receipt = previous
            .receipt
            .as_ref()
            .ok_or("retained publication has no confirmed receipt; inspect its invocation")?;
        let value = request(
            runtime,
            state,
            p,
            "GET",
            format!(
                "/repos/{}/check-runs/{}",
                p.binding.repository, receipt.check_run_id
            ),
            Value::Null,
        )
        .await;
        let value = match value {
            Ok(value) => value,
            Err(error) => return retain_unavailable_read(root, previous, error),
        };
        p.binding
            .receipt(&s, &previous.id, receipt.verifier_qualified, &value)?;
        evidence
            .execution
            .as_mut()
            .ok_or("verifier execution unavailable")?["publication"] = json!(receipt);
        previous.evidence = evidence;
        previous.verifier_unavailable = previous.evidence.unavailable.clone();
        append(root, &previous)?;
        return Ok(previous.evidence);
    }
    if evidence.execution.is_none() {
        evidence.execution = Some(json!({}));
    }
    let mut record = Invocation {
        id,
        key: key.clone(),
        state: "prepared".into(),
        authority,
        subject: s.clone(),
        verifier_unavailable: evidence.unavailable.clone(),
        parent: parent.map(str::to_owned),
        evidence,
        receipt: None,
    };
    record.evidence.execution.as_mut().unwrap()["verifier_qualified"] = json!(qualified);
    {
        let mut conn = crate::coord_rooms::open(root)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if latest(&tx, &key)?
            .is_some_and(|old| matches!(old.state.as_str(), "posting" | "uncertain"))
        {
            return Err(
                "a publication effect is in flight; reconcile its retained invocation".into(),
            );
        }
        // The serialized verifier result commits before creating the external check.
        append_on(&tx, &record)?;
        tx.commit()?;
    }
    let mut dispatched = false;
    let work=async {
        let pr=pull(runtime,state,p,&s).await?;
        if record.evidence.execution.as_ref().unwrap()["staged_inputs"]["pr_sha256"]!=pr_digest(&pr) {return Err::<Receipt,Error>("PR inputs changed during verification; no Check Run was requested".into());}
        fresh_inputs(p,&record.evidence,check).await?;
        if preflight(runtime,state,p,&s).await?!=credential_authority {return Err("publication credential authority changed before dispatch".into());}
        let qualified=record.evidence.execution.as_ref().unwrap()["verifier_qualified"]==true;
        let body=json!({"name":p.binding.check_name,"head_sha":s.head_sha,"external_id":record.id,"status":"completed",
            "conclusion":if qualified{"success"}else{"failure"},"output":{"title":p.binding.check_name,
            "summary":format!("Adopted job {name}; invocation {}; verifier {}; input {}",record.id,check.implementation_version,record.evidence.execution.as_ref().unwrap()["input_digest"])}});
        record.state="posting".into();
        append(root,&record)?;
        dispatched=true;
        let (result, refusal)=request_observed(runtime,state,p,"POST",format!("/repos/{}/check-runs",p.binding.repository),body).await;
        if let Some(refusal)=refusal {
            // This proof comes from the owned listener's response boundary,
            // never from provider-controlled headers or an empty run listing.
            if refusal.before_egress { dispatched=false; }
            record.evidence.execution.as_mut().unwrap()["publication_refusal"]=json!(refusal);
            record.evidence.execution.as_mut().unwrap()["publication_recovery"]=json!(refusal.recovery());
        }
        let result=result?;
        let receipt=p.binding.receipt(&s,&record.id,qualified,&result)?;
        record.state="confirmed".into();record.receipt=Some(receipt.clone());
        record.evidence.execution.as_mut().unwrap()["publication"]=json!(receipt);
        append(root,&record)?;
        pull(runtime,state,p,&s).await?;
        Ok(receipt)
    }.await;
    match work {
        Ok(_) => return Ok(record.evidence),
        Err(error) => {
            if let Some(refusal) = error.downcast_ref::<LocalRefusal>() {
                record.evidence.execution.as_mut().unwrap()["publication_refusal"] = json!(refusal);
                record.evidence.execution.as_mut().unwrap()["publication_recovery"] =
                    json!(refusal.recovery());
            }
            record.state = if record.receipt.is_some() {
                "confirmed"
            } else if dispatched {
                "uncertain"
            } else {
                "not_requested"
            }
            .into();
            record.evidence.unavailable = Some(if record.receipt.is_some() {
                format!(
                    "publication {} is confirmed; subsequent validation unavailable: {error}",
                    record.id
                )
            } else if dispatched {
                format!(
                    "publication {} reached dispatch: {error}; reconcile its external_id before another effect",
                    record.id
                )
            } else {
                format!("publication {} was not requested: {error}", record.id)
            });
        }
    }
    record.evidence.execution.as_mut().unwrap()["publication_state"] = json!(record.state);
    record.evidence.execution.as_mut().unwrap()["publication_invocation_id"] = json!(record.id);
    append(root, &record)?;
    Ok(record.evidence)
}
