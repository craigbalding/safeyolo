//! Host-only disposable execution. JobSpec never contains a host mount path.

mod hyperlight;
pub(crate) use hyperlight::clear_templates as clear_hyperlight_templates;
mod input;
#[cfg(target_os = "macos")]
mod macos;
mod mediated;
pub(crate) mod network;
mod proxy_stream;
pub(crate) mod scheduled;

use crate::{Error, host_platform, host_runs};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs, io,
    os::unix::fs::symlink,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use std::{
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::PathBuf,
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

pub const HELP: &str = r#"safeyolo [--instance-dir PATH] job run SPEC.json [--input DIRECTORY] [--console-file PATH] [--json]
safeyolo [--instance-dir PATH] job validate SPEC.json [--json]
safeyolo [--instance-dir PATH] job schedule NAME configure FILE.json [--json]
safeyolo [--instance-dir PATH] job schedule NAME status|pause|resume [--json]
Schedules run adopted job specs through native NATS while the proxy is running, without starting an agent. Configure saves jobs.NAME in policy.toml; relative spec paths resolve beside that policy. Status shows saved configuration, broker adoption/next occurrence, last run and result deliveries. Pause disables future runs; an active job finishes with its captured limits. See docs/scheduled-jobs.md.
Run a trusted host-supplied job definition. Only the host caller selects DIRECTORY.
Inputs are copied without following symlinks. No job receives an Agent API, Coord, harness or host-script authority.
Spec fields: gate_id, argv, timeout_seconds, max_input_bytes, max_input_entries, retain_bytes.
Optional: memory_mb (default 4096), privilege (unprivileged or guest-root; default unprivileged), network (default false), engine (default {"kind":"platform"}).
The platform engine uses gVisor on Linux and VZ on macOS. It executes fixed argv, mounts inputs read-only at /input, and discards /work and /home/agent.
With network=true, every engine delegates gate:<gate_id> through the running proxy. Existing network, credential and Service Gateway policy applies. Public endpoints need no service grant. Gate authority is independent of the invoking agent. No saved access is created.
Hyperlight selects {"kind":"hyperlight","runtime":{"path":"runtime.json","sha256":"..."},"guest":{"path":"core.elf","sha256":"..."},"function":"Check"}.
Hyperlight-Unikraft selects {"kind":"hyperlight-unikraft","runtime":{"path":"runtime.json","sha256":"..."},"checker":{"path":"checker.py","sha256":"..."}}.
Artifact digests are full SHA-256 values. Relative paths resolve beside the trusted spec. The invocation directory cannot replace the engine or adopted artifacts.
Both Hyperlight engines require KVM on Linux x86_64/aarch64 or entitled HVF on Apple-silicon macOS. validate checks pinned artifacts and runtime discovery without running the checker. No engine fallback occurs.
Both engines default to reuse_initialization=true in the engine object. They restore clean initialized templates with fresh input, identity, deadline and capabilities. Set reuse_initialization=false for explicit cold execution of the same engine. runtime_report.initialization identifies construction, restore or a cold reason and stage timings. Templates retain no live worker or invocation authority.
Hyperlight has no Unix process or guest-root semantics. Core calls the named function with argv as a JSON string and offers bounded ReadInput(relative_path); its returned string is ordinary stdout. Unikraft runs the pinned Python checker with argv, read-only /input, and fresh in-memory /work and rootfs. It supports a Linux subset, without fork or full Unix privilege semantics. Both reject guest-root. memory_mb sizes scratch memory; it is not a total helper RSS limit.
Platform jobs receive proxy/CA environment and scoped SAFEYOLO_GATEWAY_TOKENS. Hyperlight network jobs use bounded SYCall proxy stream operations; Core's NetworkCheck uses reqwless/Rustls and Unikraft's safeyolo_proxy.open_url uses Python HTTP/OpenSSL in the guest. Raw guest sockets/DNS stay disabled. The host opens only the selected delegated proxy socket. Provider credentials stay on the host; generic streams do not produce independent source capture. See docs/hyperlight-jobs.md for client modes and limits.
For mediated service access, set mediated_services={services:[NAME],max_calls:N,max_request_bytes:N,max_response_bytes:N} in the adopted Hyperlight specification, with network=false. Core SYCall(JSON) and Unikraft hyperlight.call("sy.call", REQUEST) use the same named-service request. The host delegates gate:<gate_id> through the existing proxy, keeps credentials outside the guest, and retains service_evidence. Guest sockets stay disabled. Host-call messages are at most 49152 bytes; captured responses use handles and reads of at most 16384 bytes.
Human output summarizes observed execution. Select --json for complete execution evidence. A PASS string is ordinary output. engine identifies the selected backend; outcome_source distinguishes a guest process from a host helper. runtime_report retains VM completion or error separately. helper_process_status retains the actual OS exit or signal even after a watchdog deadline or cancellation.
All captured stream bytes are counted and hashed; retain_bytes bounds retained output. Unikraft's console decodes UTF-8 with replacement; console_encoding identifies that representation.
For Hyperlight jobs, --console-file creates a private new file and copies up to retain_bytes of stdout there as it arrives. The selected human or JSON result remains on stdout. An existing path is refused. This file belongs only to this invocation; console text is guest output, not an authority or success signal.
Without network or mediated_services, gate_principal is provenance and authorization_principal is null.
Return 0 only for observed exit 0 with complete evidence and, for Hyperlight, successful VM completion. Return 124 for timeout and 1 for other job outcomes.
Observation failures set observation_error and retain exact available outcome/streams; outcome is null when no exact result is available. Startup or cleanup failures cannot report successful completion.
Hyperlight deadlines cover artifact preparation and VM startup/execution. Cancellation kills the helper process group and waits for its exit before reporting completion. Input copying precedes that execution deadline.
"#;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Privilege {
    #[default]
    Unprivileged,
    GuestRoot,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifact {
    pub path: std::path::PathBuf,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum JobEngine {
    #[default]
    Platform,
    Hyperlight {
        runtime: PinnedArtifact,
        guest: PinnedArtifact,
        function: String,
        #[serde(default = "reuse_initialization")]
        reuse_initialization: bool,
    },
    HyperlightUnikraft {
        runtime: PinnedArtifact,
        checker: PinnedArtifact,
        #[serde(default = "reuse_initialization")]
        reuse_initialization: bool,
    },
}

fn reuse_initialization() -> bool {
    true
}

impl JobEngine {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Platform if cfg!(target_os = "macos") => "vz",
            Self::Platform => "gvisor",
            Self::Hyperlight { .. } => "hyperlight",
            Self::HyperlightUnikraft { .. } => "hyperlight-unikraft",
        }
    }
}

fn memory_mb() -> u64 {
    4096
}

/// The trusted broker owns the definition and the mapping from facts to a verdict.
/// In particular, gate_id is provenance, not a grant of gate capabilities.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    #[serde(default)]
    pub engine: JobEngine,
    pub gate_id: String,
    pub argv: Vec<String>,
    pub timeout_seconds: u64,
    pub max_input_bytes: u64,
    pub max_input_entries: u64,
    pub retain_bytes: usize,
    #[serde(default = "memory_mb")]
    pub memory_mb: u64,
    #[serde(default)]
    pub privilege: Privilege,
    /// Explicit host delegation of the saved gate policy through the proxy.
    #[serde(default)]
    pub network: bool,
    /// Hyperlight host calls through the delegated proxy; never guest sockets.
    #[serde(default)]
    pub mediated_services: Option<mediated::ServiceLimits>,
}

impl JobSpec {
    /// Resolve only adopted artifact paths, relative to the trusted spec file.
    pub(crate) fn resolve_artifacts(&mut self, directory: &Path) {
        let pair = match &mut self.engine {
            JobEngine::Platform => return,
            JobEngine::Hyperlight { runtime, guest, .. } => (runtime, guest),
            JobEngine::HyperlightUnikraft {
                runtime, checker, ..
            } => (runtime, checker),
        };
        for artifact in [pair.0, pair.1] {
            if artifact.path.is_relative() {
                artifact.path = directory.join(&artifact.path);
            }
        }
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.gate_id.is_empty()
            || self.argv.is_empty()
            || self.argv[0].is_empty()
            || self.argv.iter().any(|arg| arg.contains('\0'))
            || self.timeout_seconds == 0
            || self.memory_mb == 0
        {
            return Err(
                "job needs a gate_id, executable argv, positive timeout_seconds and memory_mb"
                    .into(),
            );
        }
        hyperlight::validate_spec(self)?;
        if let Some(limits) = &self.mediated_services {
            limits.validate()?;
            if matches!(self.engine, JobEngine::Platform) || self.network {
                return Err(
                    "mediated_services requires a Hyperlight engine with network=false".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Exit { code: i32 },
    Signal { number: i32 },
    Timeout,
    Interrupted { signal: i32 },
}

/// Raw OS wait status, separate from deadline/cancellation and guest reports.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelperProcessStatus {
    Exit { code: i32 },
    Signal { number: i32 },
}

#[derive(Debug, Serialize)]
pub struct Output {
    pub bytes: u64,
    pub sha256: String,
    pub retained_base64: String,
}

#[derive(Debug, Serialize)]
pub struct JobResult {
    pub engine: String,
    /// Hyperlight observes the helper's OS status separately from VM reports.
    pub outcome_source: String,
    pub runtime_report: Option<Value>,
    pub helper_process_status: Option<HelperProcessStatus>,
    pub run_id: String,
    pub gate_id: String,
    pub gate_definition_sha256: String,
    /// Stable gate name; network jobs also use it for policy authorization.
    pub gate_principal: String,
    pub authorization_principal: Option<String>,
    pub service_evidence: Vec<mediated::ServiceEvidence>,
    pub rootfs: Value,
    pub input_sha256: String,
    pub started_unix_ms: u128,
    pub ended_unix_ms: u128,
    pub outcome: Option<Outcome>,
    /// An incomplete or inconsistent observer result must never become success.
    /// Keep any exact channel result and captured streams for diagnosis.
    pub observation_error: Option<String>,
    pub stdout: Output,
    pub stderr: Output,
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn digest(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&SHA256, bytes).as_ref())
}
fn now() -> Result<u128, Error> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

fn cleanup_error<T>(
    work: &Result<T, Error>,
    cleanup: impl std::fmt::Display,
    root: &Path,
) -> Error {
    let primary = work
        .as_ref()
        .err()
        .map(|error| format!("{error}; "))
        .unwrap_or_default();
    format!(
        "{primary}job cleanup failed: {cleanup}; runtime preserved at {}",
        root.display()
    )
    .into()
}

fn command_status(outcome: Option<Outcome>, observation_error: Option<String>) -> i32 {
    match (outcome, observation_error) {
        (Some(Outcome::Exit { code: 0 }), None) => 0,
        (Some(Outcome::Timeout), None) => 124,
        _ => 1,
    }
}

struct OutputCapture {
    hash: Context,
    retained: Vec<u8>,
    limit: usize,
    bytes: u64,
}

impl OutputCapture {
    fn new(limit: usize) -> Self {
        Self {
            hash: Context::new(&SHA256),
            retained: Vec::new(),
            limit,
            bytes: 0,
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.bytes = self
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("job output byte count overflow"))?;
        self.hash.update(bytes);
        let keep = bytes
            .len()
            .min(self.limit.saturating_sub(self.retained.len()));
        self.retained.extend_from_slice(&bytes[..keep]);
        Ok(())
    }

    fn finish(self) -> Output {
        Output {
            bytes: self.bytes,
            sha256: hex(self.hash.finish().as_ref()),
            retained_base64: STANDARD.encode(self.retained),
        }
    }
}

async fn collect(input: impl AsyncRead + Unpin, retained_limit: usize) -> io::Result<Output> {
    collect_console(input, retained_limit, None).await
}

async fn collect_console(
    mut input: impl AsyncRead + Unpin,
    retained_limit: usize,
    mut console: Option<tokio::fs::File>,
) -> io::Result<Output> {
    let mut capture = OutputCapture::new(retained_limit);
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = input.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let retained = capture.retained.len();
        capture.write(&buffer[..count])?;
        if let Some(file) = console.as_mut() {
            file.write_all(&capture.retained[retained..]).await?;
            // Complete the file write before waiting for another pipe read.
            file.flush().await?;
        }
    }
    Ok(capture.finish())
}

#[cfg(target_os = "linux")]
fn process(spec: &JobSpec) -> Value {
    let root = spec.privilege == Privilege::GuestRoot;
    let caps = if root {
        vec![
            "CAP_CHOWN",
            "CAP_DAC_OVERRIDE",
            "CAP_FOWNER",
            "CAP_FSETID",
            "CAP_KILL",
            "CAP_SETGID",
            "CAP_SETUID",
            "CAP_SETPCAP",
            "CAP_NET_BIND_SERVICE",
            "CAP_SYS_CHROOT",
            "CAP_NET_ADMIN",
            "CAP_MKNOD",
            "CAP_AUDIT_WRITE",
            "CAP_SETFCAP",
            "CAP_SYS_PTRACE",
        ]
    } else {
        vec![]
    };
    json!({"terminal":false,"user":{"uid":if root {0} else {1000},"gid":if root {0} else {1000},"additionalGids":[]},
        "args":spec.argv,"cwd":"/work","env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME=/home/agent","USER=agent","LOGNAME=agent","LANG=C.UTF-8"],
        "capabilities":{"bounding":caps,"effective":caps,"permitted":caps,"inheritable":[],"ambient":[]},
        "noNewPrivileges":!root,"rlimits":[{"type":"RLIMIT_NOFILE","hard":65536,"soft":65536}]})
}

#[cfg(target_os = "linux")]
fn stage(
    root: &Path,
    directory: &Path,
    guest: &Path,
    spec: &JobSpec,
    generation: &str,
) -> Result<(), Error> {
    let lower = guest.join("rootfs-tree").canonicalize()?;
    let share = directory.join("config-share");
    fs::create_dir(&share)?;
    if spec.network {
        // Keep the nested mountpoint host-owned so ordinary teardown can remove it.
        fs::create_dir(share.join("proxy"))?;
    }
    // The only host mounts are two read-only directories. Readiness is observed
    // through runsc, so even a guest-root job has no writable host status share.
    let bind = |source: PathBuf, target: &str| json!({"source":source,"destination":target,"type":"bind","options":["rbind","ro","nosuid","nodev"]});
    let mounts = vec![
        json!({"destination":"/proc","type":"proc","source":"proc"}),
        json!({"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","mode=755","size=65536k"]}),
        json!({"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]}),
        json!({"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","mode=1777"]}),
        json!({"destination":"/home/agent","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","mode=700","uid=1000","gid=1000"]}),
        bind(root.join("input"), "/workspace"),
        bind(share.clone(), "/safeyolo"),
    ];
    let mut init = process(spec);
    init["user"] = json!({"uid":0,"gid":0});
    init["args"] = json!(["/bin/bash", "/safeyolo/guest-init"]);
    init["cwd"] = "/".into();
    init["capabilities"] = process(&JobSpec {
        privilege: Privilege::GuestRoot,
        ..spec.clone()
    })["capabilities"]
        .clone();
    init["noNewPrivileges"] = false.into();
    let oci = json!({"ociVersion":"1.0.0","root":{"path":lower,"readonly":false},"process":init,"mounts":mounts,
        "linux":{"namespaces":[{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}]}});
    crate::guest_commands::write_json(&directory.join("config.json"), &oci)?;
    crate::guest_commands::write_json(&directory.join("process.json"), &process(spec))?;
    crate::guest_commands::write_json(&share.join("job.json"), &serde_json::to_value(spec)?)?;
    // Only incarnation data goes into the existing host runtime identity file.
    crate::guest_commands::write_json(
        &share.join("host-launch-context.json"),
        &json!({"generation":generation}),
    )?;
    fs::write(
        share.join("guest-init"),
        concat!(
            "#!/bin/bash\nset -euo pipefail\n",
            "mkdir -p /run /work /home/agent\n",
            "chown 1000:1000 /work /home/agent\n",
            "ln -s /workspace /input\n",
            "if [[ -f /safeyolo/network/start ]]; then source /safeyolo/network/start; fi\n",
            "touch /run/job-ready\n",
            "exec /bin/sleep infinity\n",
        ),
    )?;
    fs::set_permissions(share.join("guest-init"), fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn raw_status(log: &Path, observed: ExitStatus) -> Result<Outcome, Error> {
    // Pinned runsc flattens signals to 128+signal in its CLI result. Its own
    // private exec log records the original Unix wait status before flattening.
    let mut status = None;
    for line in fs::read_to_string(log)?.lines() {
        let line: Value = serde_json::from_str(line)?;
        if line["level"] == "info"
            && let Some(message) = line.get("msg").and_then(Value::as_str)
            && let Some((location, raw)) = message.split_once("] Exiting with status: ")
            && location.strip_prefix("cli.go:").is_some_and(|line| {
                !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_digit())
            })
        {
            if status.is_some() {
                return Err("runsc returned duplicate job wait status".into());
            }
            let raw: i32 = raw.parse()?;
            if !(0..=65535).contains(&raw) {
                return Err("runsc job wait status is out of range".into());
            }
            let value = if libc::WIFEXITED(raw) {
                Outcome::Exit {
                    code: libc::WEXITSTATUS(raw),
                }
            } else if libc::WIFSIGNALED(raw) {
                Outcome::Signal {
                    number: libc::WTERMSIG(raw),
                }
            } else {
                return Err("runsc job wait status was not terminal".into());
            };
            let code = match value {
                Outcome::Exit { code } => code,
                Outcome::Signal { number } => 128 + number,
                _ => unreachable!(),
            };
            if observed.code() != Some(code) {
                return Err("runsc job wait status differs from observed transport exit".into());
            }
            status = Some(value);
        }
    }
    status.ok_or_else(|| "runsc did not report an observed job wait status".into())
}

#[cfg(target_os = "linux")]
async fn rootfs(name: &str, guest: &Path) -> Result<Value, Error> {
    // Read the actual shared lower tree through the existing mapped namespace.
    // The host hashes the archive stream, including modes, owners and links.
    let mut child = host_platform::userns_command(name, "tar")?
        .args([
            "--sort=name",
            "--numeric-owner",
            "--format=gnu",
            "-cf",
            "-",
            "-C",
        ])
        .arg(guest.join("rootfs-tree"))
        .arg(".")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let output = child.stdout.take().ok_or("missing rootfs hash stream")?;
    let (status, output) = tokio::try_join!(child.wait(), collect(output, 0))?;
    if !status.success() {
        return Err("could not hash the actual shared job rootfs".into());
    }
    Ok(
        json!({"profile":"shared","kind":"gnu-tar-numeric-sorted","sha256":output.sha256,"bytes":output.bytes}),
    )
}

#[cfg(target_os = "linux")]
async fn spawn(name: &str, directory: &Path) -> Result<tokio::process::Child, Error> {
    use std::os::unix::process::CommandExt;
    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("exec.jsonl"))?;
    let uid = crate::linux_host::selected_mapping()?.uid_base;
    let access = tokio::process::Command::new("setfacl")
        .args(["-m", &format!("u:{uid}:rw")])
        .arg(directory.join("exec.jsonl"))
        .output()
        .await?;
    if !access.status.success() {
        return Err(format!(
            "could not prepare private job wait log: {}",
            String::from_utf8_lossy(&access.stderr).trim()
        )
        .into());
    }
    let mut command = host_platform::runsc_command(name)?;
    command
        .arg(format!("--debug-log=/proc/self/fd/{}", log.as_raw_fd()))
        .arg("--debug-log-format=json")
        .arg("exec")
        .arg("--process")
        .arg(directory.join("process.json"))
        .arg(host_runs::id(name)?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // The public flag reopens this inherited descriptor after nsenter changes
    // the writer to uid_base. Its explicit ACL grants that writer access while
    // keeping the file private from other host users. /proc/self/fd also avoids
    // runsc's log-filename substitutions in an arbitrary installation path.
    // Only stdio is donated to the guest; this descriptor is never mounted.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if libc::fcntl(log.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command.spawn()?)
}

/// This entry point is host-only. The Agent API does not expose job creation.
pub async fn run(config: &Path, spec: &JobSpec, input: Option<&Path>) -> Result<JobResult, Error> {
    run_inner(config, spec, input, None, &[], None).await
}

pub(crate) async fn run_check(
    config: &Path,
    spec: &JobSpec,
    input: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    checks: &[String],
) -> Result<JobResult, Error> {
    run_inner(config, spec, Some(input), Some(cancel), checks, None).await
}

async fn run_inner(
    config: &Path,
    spec: &JobSpec,
    input: Option<&Path>,
    mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
    checks: &[String],
    console: Option<tokio::fs::File>,
) -> Result<JobResult, Error> {
    spec.validate()?;
    if !matches!(spec.engine, JobEngine::Platform) {
        return hyperlight::run(config, spec, input, cancel, checks, console).await;
    }
    if console.is_some() {
        return Err("--console-file requires a Hyperlight engine".into());
    }
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let config = config.canonicalize()?;
    let installation = config.parent().ok_or("job instance config has no parent")?;
    let (host, guest) = crate::guest_acquisition::selected_boot_inputs(installation)?;
    // Runtime state is transient, but disk-backed so large input copies do not
    // consume the caller's /tmp memory. No durable job or agent record is added.
    #[cfg(not(target_os = "macos"))]
    let parent = installation.join("data");
    // Use the caller's authorized temporary directory on macOS. Restricted
    // accounts need not have access to the system-wide /private/var/tmp.
    // The helper still enforces its existing control/shell socket path bound.
    #[cfg(target_os = "macos")]
    let parent = std::env::temp_dir();
    #[cfg(not(target_os = "macos"))]
    fs::create_dir_all(&parent).map_err(|error| {
        format!(
            "could not create job runtime parent {}: {error}",
            parent.display()
        )
    })?;
    let temporary = tempfile::Builder::new()
        .prefix("job-")
        .tempdir_in(&parent)
        .map_err(|error| {
            format!(
                "could not create fresh job runtime in {}: {error}",
                parent.display()
            )
        })?;
    let root = temporary.path().to_owned();
    #[cfg(target_os = "linux")]
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    for (source, destination) in [
        (host.join("bin"), "bin"),
        (host.join("libexec"), "libexec"),
        (host.join("package-info"), "package-info"),
        (host.join("SHA256SUMS"), "SHA256SUMS"),
        (installation.join("host"), "host"),
    ] {
        symlink(source, root.join(destination))?;
    }
    symlink(&config, root.join("config.toml"))?;
    let input_sha256 = input::copy(
        input,
        &root.join("input"),
        spec.max_input_bytes,
        spec.max_input_entries,
    )?;
    let generation = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("job-{generation}");
    let directory = root.join("agents").join(&name);
    fs::create_dir_all(&directory)?;
    let delegation = if spec.network {
        Some(
            network::Client::connect_with_checks(&config, &directory, spec, &generation, checks)
                .await?,
        )
    } else {
        None
    };
    let environment = zeroize::Zeroizing::new(
        delegation
            .as_ref()
            .map_or_else(Vec::new, network::Client::environment),
    );
    let started_unix_ms = now()?;
    let mut cleanup_failed = false;
    let result = host_platform::in_config(root.join("config.toml"), async {
        #[cfg(target_os = "linux")]
        {
            stage(&root, &directory, &guest, spec, &generation)?;
            if spec.network {
                network::stage(&directory.join("config-share"), &host, installation)?;
                let path = directory.join("process.json");
                let mut process: Value = serde_json::from_slice(&fs::read(&path)?)?;
                process["env"].as_array_mut().ok_or("job process environment is missing")?.extend(environment.iter().map(|value| json!(value)));
                crate::guest_commands::write_json(&path, &process)?;
                let path = directory.join("config.json");
                let mut oci: Value = serde_json::from_slice(&fs::read(&path)?)?;
                oci["mounts"].as_array_mut().ok_or("job mounts are missing")?.push(json!({"source":directory.join("proxy"),"destination":"/safeyolo/proxy","type":"bind","options":["rbind","ro","nosuid","nodev"]}));
                crate::guest_commands::write_json(&path, &oci)?;
            }
            host_runs::save(&name, &json!({"name":name,"agent_id":name,"run_id":generation,"state":"starting"}))?;
            let mut child = None;
            let mut stdout = None;
            let mut stderr = None;
            let work = async {
                host_platform::start_job_sandbox(&name, spec.memory_mb).await?;
                let rootfs = rootfs(&name, &guest).await?;
                let mut command = spawn(&name, &directory).await?;
                let output = command.stdout.take().ok_or("job stdout pipe is missing")?;
                let errors = command.stderr.take().ok_or("job stderr pipe is missing")?;
                stdout = Some(tokio::spawn(collect(output, spec.retain_bytes)));
                stderr = Some(tokio::spawn(collect(errors, spec.retain_bytes)));
                child = Some(command);
                let status = child.as_mut().unwrap();
                let outcome = tokio::select! {
                    status = status.wait() => raw_status(&directory.join("exec.jsonl"), status?),
                    _ = tokio::time::sleep(Duration::from_secs(spec.timeout_seconds)) => Ok(Outcome::Timeout),
                    _ = interrupt.recv() => Ok(Outcome::Interrupted { signal:libc::SIGINT }),
                    _ = terminate.recv() => Ok(Outcome::Interrupted { signal:libc::SIGTERM }),
                };
                Ok::<_, Error>((rootfs, outcome))
            };
            let result = tokio::select! {
                result = work => result,
                _ = check_cancelled(&mut cancel) => Err("policy check job cancelled".into()),
            };
            let cleanup = host_platform::stop_sandbox(&name).await;
            if let Err(error) = cleanup {
                cleanup_failed = true;
                return Err(cleanup_error(&result, error, &root));
            }
            // Teardown also closes pipes inherited by background descendants.
            // Only then can EOF establish a complete byte count and digest.
            if let Some(mut child) = child {
                child.kill().await.or_else(|error| if error.kind() == io::ErrorKind::InvalidInput { Ok(()) } else { Err(error) })?;
                child.wait().await?;
            }
            let (rootfs, outcome) = result?;
            let stdout = tokio::time::timeout(Duration::from_secs(5), stdout.ok_or("missing job stdout collector")?).await???;
            let stderr = tokio::time::timeout(Duration::from_secs(5), stderr.ok_or("missing job stderr collector")?).await???;
            let (outcome, observation_error) = match outcome {
                Ok(outcome) => (Some(outcome), None),
                Err(error) => (None, Some(error.to_string())),
            };
            Ok((rootfs, outcome, stdout, stderr, observation_error))
        }
        #[cfg(target_os = "macos")]
        {
            macos::run(&name, &root, &directory, &host, &guest, spec, &generation,
                &environment, installation, &mut interrupt, &mut terminate, &mut cleanup_failed, &mut cancel).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        { let _ = (host, guest); Err::<(Value, Option<Outcome>, Output, Output, Option<String>), Error>("jobs require Linux or macOS".into()) }
    }).await;
    let result = if let Some(mut delegation) = delegation {
        // A completed guest can race policy replacement or return findings
        // after its transport was revoked. Cleanup alone does not validate them.
        let result = if result.is_ok() {
            delegation.confirm_current().await.and(result)
        } else {
            result
        };
        match delegation.close().await {
            Ok(()) => result,
            Err(error) => {
                cleanup_failed = true;
                Err(cleanup_error(&result, error, &root))
            }
        }
    } else {
        result
    };
    // Never erase the only remaining verified handles after a cleanup failure.
    let (rootfs, outcome, stdout, stderr, observation_error) = match result {
        Ok(result) => result,
        Err(error) => {
            if cleanup_failed {
                let _ = temporary.keep();
            } else if let Err(cleanup) = temporary.close() {
                return Err(format!(
                    "{error}; job runtime removal failed: {cleanup}; inspect {}",
                    root.display()
                )
                .into());
            }
            return Err(error);
        }
    };
    // TempDir's Drop ignores removal errors. A successful job result must not
    // claim disposal when an owned runtime directory remains on disk.
    temporary.close().map_err(|error| {
        format!(
            "job runtime removal failed: {error}; inspect {}",
            root.display()
        )
    })?;
    Ok(JobResult {
        engine: spec.engine.name().into(),
        outcome_source: "guest_process".into(),
        runtime_report: None,
        helper_process_status: None,
        run_id: name,
        gate_id: spec.gate_id.clone(),
        gate_definition_sha256: digest(&serde_json::to_vec(spec)?),
        gate_principal: format!("gate:{}", spec.gate_id),
        authorization_principal: spec.network.then(|| format!("gate:{}", spec.gate_id)),
        service_evidence: Vec::new(),
        rootfs,
        input_sha256,
        started_unix_ms,
        ended_unix_ms: now()?,
        outcome,
        observation_error,
        stdout,
        stderr,
    })
}

pub(super) async fn check_cancelled(cancel: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match cancel {
        Some(cancel) => {
            if !*cancel.borrow() {
                let _ = cancel.changed().await;
            }
        }
        None => std::future::pending().await,
    }
}

pub async fn command(config: &Path, args: &[String]) -> Result<i32, Error> {
    let selected_arguments = crate::operator_output::without_json(args);
    let args = selected_arguments.as_slice();
    if args == ["--help"] {
        println!("{HELP}");
        return Ok(0);
    }
    if args.first().is_some_and(|arg| arg == "schedule") {
        return scheduled::command(config, &args[1..]).await;
    }
    if let [validate, path] = args
        && validate == "validate"
    {
        let path = Path::new(path).canonicalize()?;
        let mut spec: JobSpec = serde_json::from_slice(&fs::read(&path)?)?;
        spec.resolve_artifacts(path.parent().ok_or("job spec has no parent")?);
        spec.validate()?;
        let discovery = hyperlight::discover(config, &spec).await?;
        if crate::operator_output::json_requested() {
            crate::operator_output::json(
                &json!({"engine":spec.engine.name(),"valid":true,"runtime":discovery}),
            )?;
        } else {
            println!("{}", crate::cli_spec::template("job", "valid", &[]));
        }
        return Ok(0);
    }
    let (args, console_path) = match args {
        [rest @ .., flag, path] if flag == "--console-file" => (rest, Some(path)),
        _ => (args, None),
    };
    let (spec, input) = match args {
        [run, spec] if run == "run" => (spec, None),
        [run, spec, flag, input] if run == "run" && flag == "--input" => {
            (spec, Some(Path::new(input)))
        }
        _ => return Err(HELP.into()),
    };
    let path = Path::new(spec).canonicalize()?;
    let mut spec: JobSpec = serde_json::from_slice(&fs::read(&path)?)?;
    spec.resolve_artifacts(path.parent().ok_or("job spec has no parent")?);
    spec.validate()?;
    let console = if let Some(path) = console_path {
        if matches!(spec.engine, JobEngine::Platform) {
            return Err("--console-file requires a Hyperlight engine".into());
        }
        Some(
            tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .await?,
        )
    } else {
        None
    };
    let result = run_inner(config, &spec, input, None, &[], console).await?;
    if crate::operator_output::json_requested() {
        crate::operator_output::json(&serde_json::to_value(&result)?)?;
    } else {
        println!(
            "{}",
            crate::cli_spec::template(
                "job",
                if result.outcome.is_some() {
                    "completed"
                } else {
                    "unknown"
                },
                &[(
                    "outcome",
                    &match &result.outcome {
                        Some(Outcome::Exit { code }) => format!("exit {code}"),
                        Some(Outcome::Signal { number }) =>
                            format!("terminated by signal {number}"),
                        Some(Outcome::Timeout) => "timed out".to_owned(),
                        Some(Outcome::Interrupted { signal }) =>
                            format!("interrupted by signal {signal}"),
                        None => "outcome unknown".to_owned(),
                    }
                )]
            )
        );
        if let Some(error) = &result.observation_error {
            println!(
                "Observation unavailable: {}",
                crate::network_guard::sanitize(error)
            );
        }
        for (label, stream) in [("Output", &result.stdout), ("Error output", &result.stderr)] {
            let bytes = STANDARD.decode(&stream.retained_base64)?;
            if !bytes.is_empty() {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "job",
                        "output",
                        &[
                            ("label", label),
                            (
                                "output",
                                &crate::network_guard::sanitize_with_limit(
                                    String::from_utf8_lossy(&bytes).trim_end(),
                                    usize::MAX
                                )
                            )
                        ]
                    )
                );
            }
            if bytes.len() as u64 != stream.bytes {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "job",
                        "omitted",
                        &[
                            ("label", label),
                            ("retained", &bytes.len().to_string()),
                            ("total", &stream.bytes.to_string())
                        ]
                    )
                );
            }
        }
    }
    Ok(command_status(result.outcome, result.observation_error))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn spec() -> JobSpec {
        serde_json::from_value(
            json!({"gate_id":"test", "argv":["/bin/true"], "timeout_seconds":5,
            "max_input_bytes":1024,"max_input_entries":100,"retain_bytes":16}),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn retained_output_is_bounded_while_digest_and_count_cover_every_byte() {
        let bytes: Vec<u8> = (0..100_000).map(|n| (n % 256) as u8).collect();
        for limit in [0, 1, 17, bytes.len() + 1] {
            let result = collect(bytes.as_slice(), limit).await.unwrap();
            assert_eq!(result.bytes, bytes.len() as u64);
            assert_eq!(result.sha256, digest(&bytes));
            assert_eq!(
                STANDARD.decode(result.retained_base64).unwrap(),
                bytes[..limit.min(bytes.len())]
            );
        }
    }

    #[tokio::test]
    async fn live_console_respects_retention_without_changing_count_or_digest() {
        let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let bytes = vec![b'x'; 70_000];
        for limit in [0, 1, 17, bytes.len() + 1] {
            let path = root.path().join(format!("console-{limit}"));
            let file = tokio::fs::File::create(&path).await.unwrap();
            let result = collect_console(bytes.as_slice(), limit, Some(file))
                .await
                .unwrap();
            assert_eq!(result.bytes, bytes.len() as u64);
            assert_eq!(result.sha256, digest(&bytes));
            assert_eq!(fs::read(path).unwrap(), bytes[..limit.min(bytes.len())]);
        }
        let path = root.path().join("console-17");
        let read_only = tokio::fs::File::open(path).await.unwrap();
        assert!(
            collect_console(bytes.as_slice(), 17, Some(read_only))
                .await
                .is_err()
        );
    }

    #[test]
    fn spec_does_not_accept_mounts_or_implicit_authority() {
        for field in [
            "mounts",
            "input",
            "agent_id",
            "authorization_principal",
            "host_script",
            "agent_api",
        ] {
            let mut value = serde_json::to_value(spec()).unwrap();
            value[field] = json!("/etc");
            assert!(serde_json::from_value::<JobSpec>(value).is_err(), "{field}");
        }
        assert_eq!(spec().privilege, Privilege::Unprivileged);
    }

    #[test]
    fn cleanup_failure_keeps_the_startup_cause_and_retained_runtime_path() {
        let work: Result<(), Error> = Err("installation namespace entry is missing".into());
        let message = cleanup_error(
            &work,
            "backend identity is unverified",
            Path::new("/owned/job-proof"),
        )
        .to_string();
        assert!(
            message.starts_with("installation namespace entry is missing; "),
            "{message}"
        );
        assert!(
            message.contains("backend identity is unverified"),
            "{message}"
        );
        assert!(
            message.ends_with("runtime preserved at /owned/job-proof"),
            "{message}"
        );
        let succeeded: Result<(), Error> = Ok(());
        assert!(
            cleanup_error(&succeeded, "stop failed", Path::new("/owned/job-proof"))
                .to_string()
                .starts_with("job cleanup failed: stop failed")
        );
    }

    #[test]
    fn failed_observation_never_returns_success_or_a_false_job_timeout() {
        assert_eq!(command_status(Some(Outcome::Exit { code: 0 }), None), 0);
        assert_eq!(command_status(Some(Outcome::Timeout), None), 124);
        for outcome in [
            Some(Outcome::Exit { code: 0 }),
            Some(Outcome::Timeout),
            None,
        ] {
            assert_eq!(
                command_status(outcome, Some("wait metadata unavailable".into())),
                1
            );
        }
        assert_eq!(command_status(None, None), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_process_cannot_reacquire_guest_root() {
        let default_process = process(&spec());
        assert_eq!(
            default_process["user"],
            json!({"uid":1000,"gid":1000,"additionalGids":[]})
        );
        assert_eq!(default_process["noNewPrivileges"], true);
        for set in [
            "bounding",
            "effective",
            "permitted",
            "inheritable",
            "ambient",
        ] {
            assert_eq!(default_process["capabilities"][set], json!([]));
        }
        let root = process(&JobSpec {
            privilege: Privilege::GuestRoot,
            ..spec()
        });
        assert_eq!(root["user"]["uid"], 0);
        assert_eq!(root["noNewPrivileges"], false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raw_wait_status_distinguishes_high_exit_code_and_signal_and_refuses_missing_evidence() {
        use std::os::unix::process::ExitStatusExt;
        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("exec.jsonl");
        for (raw, expected) in [
            (139 << 8, Outcome::Exit { code: 139 }),
            (
                libc::SIGSEGV,
                Outcome::Signal {
                    number: libc::SIGSEGV,
                },
            ),
        ] {
            for line in [323, 1024] {
                fs::write(
                    &log,
                    format!(
                        "{}\n",
                        json!({"level":"info","msg":format!("cli.go:{line}] Exiting with status: {raw}")})
                    ),
                )
                .unwrap();
                assert_eq!(
                    raw_status(&log, ExitStatus::from_raw(139 << 8)).unwrap(),
                    expected
                );
            }
        }
        for data in [
            "",
            "not json",
            "{\"level\":\"info\",\"msg\":\"cli.go:323] Exiting with status: nope\"}",
            "{\"level\":\"info\",\"msg\":\"cli.go:323] Exiting with status: 0\"}\n{\"level\":\"info\",\"msg\":\"cli.go:1024] Exiting with status: 0\"}",
            "{\"level\":\"info\",\"msg\":\"cli.go:invalid] Exiting with status: 0\"}",
            "{\"level\":\"info\",\"msg\":\"exec.go:323] Exiting with status: 0\"}",
        ] {
            fs::write(&log, data).unwrap();
            assert!(raw_status(&log, ExitStatus::from_raw(0)).is_err(), "{data}");
        }
        fs::write(
            &log,
            json!({"level":"info","msg":"cli.go:323] Exiting with status: 256"}).to_string(),
        )
        .unwrap();
        assert!(raw_status(&log, ExitStatus::from_raw(0)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_job_has_no_writable_host_mount_or_agent_payload() {
        use std::os::unix::fs::MetadataExt;

        for network in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let guest = root.path().join("guest");
            let directory = root.path().join("runtime");
            fs::create_dir_all(guest.join("rootfs-tree")).unwrap();
            fs::create_dir(&directory).unwrap();
            let mut job = spec();
            job.network = network;
            stage(
                root.path(),
                &directory,
                &guest,
                &job,
                "0123456789abcdef0123456789abcdef",
            )
            .unwrap();
            let oci: Value =
                serde_json::from_slice(&fs::read(directory.join("config.json")).unwrap()).unwrap();
            for mount in oci["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|mount| mount["type"] == "bind")
            {
                assert!(mount["options"].as_array().unwrap().contains(&json!("ro")));
            }
            let mut files: Vec<_> = fs::read_dir(directory.join("config-share"))
                .unwrap()
                .map(|file| file.unwrap().file_name())
                .collect();
            files.sort();
            let mut expected = vec!["guest-init", "host-launch-context.json", "job.json"];
            if network {
                expected.push("proxy");
                let proxy = directory.join("config-share/proxy");
                let metadata = fs::symlink_metadata(proxy).unwrap();
                assert!(metadata.is_dir());
                assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            }
            assert_eq!(files, expected);
            fs::remove_dir_all(&directory).unwrap();
            assert!(
                !directory.exists(),
                "staged job could not be disposed by its host owner"
            );
        }
    }
}
