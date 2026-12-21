//! The standalone server keeps the shared signed HTTP routes on an explicitly
//! protected local transport. Transport access never replaces issuer authorization.
#[cfg(windows)]
use crate::windows::{security::protected, transport::Pipe as UnixStream};
use crate::*;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    net::{UnixListener, UnixStream},
};
#[cfg(unix)]
use std::sync::mpsc;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

static CONFIGURATION: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub target: Target,
    pub ledger: LedgerLimits,
    pub native: NativeRuntime,
    pub connections: u16,
    pub connection_timeout_seconds: u64,
    #[serde(default)]
    pub catalogue: Option<CatalogueAdoption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https: Option<crate::https::Listener>,
}

fn unavailable(error: impl std::fmt::Display) -> Refusal {
    Refusal {
        code: RefusalCode::Unavailable,
        message: format!("host executor: {error}"),
    }
}

#[cfg(unix)]
pub(crate) fn protected_path_metadata(path: &Path) -> Result<fs::Metadata, Refusal> {
    #[cfg(target_os = "linux")]
    {
        // virtiofs path attributes can disagree with an opened descriptor. Use
        // the descriptor for access checks and the path only for identity.
        // O_PATH observes metadata without requiring directory read access or
        // opening a device/FIFO for I/O. O_NOFOLLOW pins a symlink itself.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(unavailable)?;
        let metadata = file.metadata().map_err(unavailable)?;
        let observed = fs::symlink_metadata(path).map_err(unavailable)?;
        require(
            (metadata.dev(), metadata.ino()) == (observed.dev(), observed.ino()),
            RefusalCode::Unavailable,
            "protected path changed while opening it",
        )?;
        Ok(metadata)
    }
    #[cfg(not(target_os = "linux"))]
    fs::symlink_metadata(path).map_err(unavailable)
}

/// Protect the path and its parents. A workload cannot replace target inputs by
/// renaming a file in a writable parent, following a symlink or adding an alias.
#[cfg(unix)]
pub(crate) fn protected(path: &Path, directory: bool) -> Result<PathBuf, Refusal> {
    let canonical = path.canonicalize().map_err(unavailable)?;
    require(
        path.is_absolute() && canonical == path,
        RefusalCode::Unavailable,
        "configuration/state paths must be canonical absolute paths",
    )?;
    let uid = unsafe { libc::geteuid() };
    for parent in canonical.ancestors() {
        let meta = protected_path_metadata(parent)?;
        require(
            (meta.uid() == 0 || meta.uid() == uid)
                && (meta.mode() & 0o022 == 0 || meta.is_dir() && meta.mode() & 0o1000 != 0),
            RefusalCode::Unavailable,
            "configuration/state parents must prevent replacement by another account; writable shared parents require the sticky bit",
        )?;
    }
    let meta = protected_path_metadata(path)?;
    require(
        if directory {
            meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0
        } else {
            meta.is_file() && meta.nlink() == 1
        },
        RefusalCode::Unavailable,
        "state must be a private executor-owned directory; configuration must be a regular file with one link",
    )?;
    Ok(canonical)
}

pub fn load(config: &Path, state: &Path) -> Result<Configuration, Refusal> {
    let config = protected(config, false)?;
    let state = protected(state, true)?;
    #[cfg(unix)]
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&config)
        .map_err(unavailable)?;
    #[cfg(windows)]
    let input = crate::windows::security::read_file(&config)?;
    // This is protected operator input, not an agent request. Do not introduce
    // an arbitrary catalogue-size policy while parsing the adopted definition.
    let mut settings: Configuration =
        serde_json::from_reader(BufReader::new(input)).map_err(unavailable)?;
    settings.ledger.validate(&settings.target.target_id)?;
    require(
        settings.connections > 0
            && settings.connection_timeout_seconds > 0
            && settings.ledger.request_bytes <= isize::MAX as u64,
        RefusalCode::Budget,
        "connection count, read deadline and request ceiling must be finite and positive",
    )?;
    #[cfg(windows)]
    require(
        settings.https.is_some() || settings.connections < 253,
        RefusalCode::Budget,
        "Windows control pipe requires fewer than 253 workers to retain a finite instance count",
    )?;
    let mut protected = vec![config, state];
    if let Some(https) = &settings.https {
        https.configuration()?;
        #[cfg(windows)]
        {
            let NativeRuntime::Windows(runtime) = &settings.native;
            crate::windows::security::deny_workload_read(
                &https.private_key,
                &crate::windows::security::workload(&runtime.credential)?,
            )?;
        }
        protected.push(https.certificate.clone());
        protected.push(https.private_key.clone());
    }
    if let Some(adoption) = &settings.catalogue {
        require(
            revision(&settings.target.package) == revision(&adoption.active.catalogue.package),
            RefusalCode::Stale,
            "configured target and retained adopted catalogue differ",
        )?;
        let mut plan = adoption.plan(now())?;
        let mut target = settings.target.clone();
        target.package = plan.package.clone();
        match settings.native.validate(&target, &protected) {
            Ok(()) => {
                // The entire target has qualified before it becomes visible.
                settings
                    .catalogue
                    .as_mut()
                    .expect("configured adoption")
                    .advance(&plan);
                target.catalogue = Some(plan.status);
                settings.target = target;
            }
            Err(error) => {
                plan.status.state = "refused".into();
                plan.status.reason = format!("candidate platform qualification failed: {error}");
                plan.status.qualified = None;
                plan.status.active = revision(&settings.target.package);
                settings
                    .catalogue
                    .as_mut()
                    .expect("configured adoption")
                    .advance(&plan);
                settings.target.catalogue = Some(plan.status.clone());
                settings
                    .native
                    .validate(&settings.target, &protected)
                    .map_err(|e| {
                        unavailable(format!(
                            "no usable active catalogue: {e}; status={}",
                            serde_json::to_string(&plan.status).unwrap_or_default()
                        ))
                    })?;
            }
        }
    } else {
        settings.native.validate(&settings.target, &protected)?;
    }
    Ok(settings)
}

pub fn command(args: Vec<String>) -> Result<(), Refusal> {
    #[cfg(target_os = "linux")]
    if crate::linux::rust_build::select_command(&args)? {
        return Ok(());
    }
    #[cfg(unix)]
    if crate::enrolment::command(&args)? {
        return Ok(());
    }
    if crate::workflow::command(&args)? {
        return Ok(());
    }
    if crate::https::command(&args)? {
        return Ok(());
    }
    if args.as_slice() == ["--help"] || args.is_empty() {
        println!(
            "Usage: safeyolo-host-executor <check|serve|status> --config ABSOLUTE_JSON --state ABSOLUTE_DIRECTORY\nsafeyolo-host-executor enrol --request-base64 PREPARED_PUBLIC_REQUEST --directory PRIVATE_CONTROL_DIRECTORY [--serve] (Unix)\nsafeyolo-host-executor tls-create --name DNS_NAME --directory PRIVATE_DIRECTORY\nsafeyolo-host-executor key-create --directory PRIVATE_DIRECTORY\nsafeyolo-host-executor starter --root ABSOLUTE_DIRECTORY --service FIXED_SERVICE --output NEW_PACKAGE_JSON [--credential WINDOWS_WORKLOAD_CREDENTIAL]\nsafeyolo-host-executor scopes --package JSON --selection JSON --output NEW_SCOPES_JSON\nsafeyolo-host-executor prepare-issuer --settings JSON --output NEW_ISSUERS_JSON\nsafeyolo-host-executor prepare --settings JSON --output NEW_CONFIG_JSON\nsafeyolo-host-executor demo --directory NEW_SYNTHETIC_DIRECTORY\nsafeyolo-host-executor inspect --root ABSOLUTE_PATH --kind directory|content --limit COUNT_OR_BYTES\n\ncheck validates the complete adopted target without running its programs.\nThe selected state directory must exist, be private and owned by this account.\nRequired enforcement that the selected backend cannot apply is refused.\nAn adopted https listener serves the same signed protocol on Linux, macOS and Windows. tls-create writes target.pem and target-key.pem without granting any issuer access.\nstarter binds shipped examples to actual executable hashes, account and selected paths. prepare combines that package with explicit target settings; absent issuers and ceilings grant no access. Neither executes a package program."
        );
        #[cfg(unix)]
        println!(
            "serve uses STATE/control.sock for the shared signed HTTP routes.\nLinux requires pinned bubblewrap and delegated cgroup v2 memory/pids controls, with permission to place jobs from the executor's current cgroup.\nmacOS requires Seatbelt and explicit broader memory and executor_restart authority; a controller crash can leave work running until recovery. Multi-process operations also require broader processes authority, launchd and macOS 14.4 or later. Their kernel coalition retains descendants across fork/exec, posix_spawn and group/session changes. Process count and memory are polled. Cancellation and restart use generation-bound signals and release concurrency after coalition quiescence; prior effects remain uncertain."
        );
        #[cfg(target_os = "linux")]
        println!(
            "artifact-select --root ADOPTED_ARTIFACT_ROOT --key SHA256 --index NUMBER --output FIXED_TEST_PATH copies verified bytes for a separately bounded test operation. Gateway callers need the adopted artifact-selection and test code classes; this helper grants no path authority."
        );
        #[cfg(windows)]
        println!(
            "serve uses the local pipe \\\\.\\pipe\\safeyolo-host-TARGET_ID.\nservice-install --name SCM_NAME --config ABSOLUTE_JSON --state ABSOLUTE_DIRECTORY --account DOMAIN\\user reads the service account password from stdin and creates a demand-start service. service-remove --name SCM_NAME marks only that service for deletion.\nservice --name SCM_NAME --config ABSOLUTE_JSON --state ABSOLUTE_DIRECTORY runs the selected configuration under the installed Windows Service account.\ncredential-store --name NAME --account DOMAIN\\user reads the workload password as UTF-8 from stdin and stores it in this executor account's Windows Credential Manager. credential-remove --name NAME removes it for this executor account.\nidentity --credential NAME prints the selected workload SID and stable groups.\nWindows requires a separate ordinary workload account and explicit broader filesystem, registry, network_ipc and delegated_services authority. Job Objects enforce process/resource lifetime, not those permissions.\nThe executor account needs SeImpersonatePrivilege or the assign-primary-token/quota privileges for native launch. Service installation and privileges remain explicit operator choices."
        );
        return Ok(());
    }
    require(
        args.len() == 5
            && matches!(args[0].as_str(), "check" | "serve")
            && args[1] == "--config"
            && args[3] == "--state",
        RefusalCode::Arguments,
        "use --help for explicit check/serve arguments",
    )?;
    let config = PathBuf::from(&args[2]);
    let state = PathBuf::from(&args[4]);
    let settings = load(&config, &state)?;
    if args[0] == "check" {
        println!(
            "target {}: complete catalogue validated; no command launched",
            settings.target.target_id
        );
        for (id, operation) in &settings.target.package.operations {
            #[cfg(unix)]
            if settings.target.allowed_verbs.contains(&Verb::File)
                && !operation.execution.filesystem.write.is_empty()
            {
                println!(
                    "operation {id}: file retrieval paths {:?}; requires the issuer's file verb and current operation/resource scope, intersected with the job's admitted paths. Reads are bounded live observations, not atomic snapshots or proof of file authorship. Every path component must be symlink-free. Host files retain their operator-selected lifetime; retrieval adds no copy, rollback or file-storage quota.",
                    operation.execution.filesystem.write
                );
            }
            if operation
                .execution
                .broader
                .contains(&BroaderBound::LinuxOrdinaryOutbound)
                || !operation.execution.network.destinations.is_empty()
                || !operation.execution.network.listeners.is_empty()
                || operation.execution.network.listener_handoff.is_some()
                || operation
                    .execution
                    .broader
                    .contains(&BroaderBound::Processes)
                || operation
                    .execution
                    .broader
                    .contains(&BroaderBound::ProcessVisibility)
            {
                for fact in settings.native.network_enforcement(operation) {
                    println!("operation {id}: {fact}");
                }
            }
        }
        for family in &settings.target.families {
            for fact in settings.native.network_enforcement(&family.rule.ceiling) {
                println!("standing task-code class {}: {fact}", family.prefix);
            }
        }
        if let Some(status) = &settings.target.catalogue {
            let saved: Configuration =
                serde_json::from_slice(&std::fs::read(&config).map_err(unavailable)?)
                    .map_err(unavailable)?;
            let mut status = status.clone();
            status.active = revision(&saved.target.package);
            if status.qualified.is_some() {
                status.state = "qualified".into();
            }
            status.reason = format!(
                "Validation only; no configuration saved or running activation observed. {}",
                status.reason
            );
            println!("{}", serde_json::to_string(&status).map_err(unavailable)?);
        }
        return Ok(());
    }
    serve(config, state, settings)
}

pub fn serve(config: PathBuf, state: PathBuf, settings: Configuration) -> Result<(), Refusal> {
    if settings.https.is_some() {
        crate::https::serve(config, state, settings)
    } else {
        serve_local(config, state, settings)
    }
}

#[cfg(unix)]
fn serve_local(config: PathBuf, state: PathBuf, settings: Configuration) -> Result<(), Refusal> {
    let mut ledger = Ledger::open(&state, &settings.target.target_id, settings.ledger.clone())?;
    let settings = reconcile_configuration(&config, &state)?;
    settings.native.reconcile(&mut ledger)?;
    let socket = state.join("control.sock");
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        require(
            meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() },
            RefusalCode::Unavailable,
            "existing control socket has a different type or owner",
        )?;
        match UnixStream::connect(&socket) {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&socket).map_err(unavailable)?
            }
            _ => {
                return Err(unavailable(
                    "control socket remains live or its status is unknown",
                ));
            }
        }
    }
    let listener = UnixListener::bind(&socket).map_err(unavailable)?;
    eprintln!(
        "target {} ready on {}",
        settings.target.target_id,
        socket.display()
    );
    let ledger = Arc::new(Mutex::new(ledger));
    // Fixed workers and a zero-capacity channel bound both active connections
    // and user-space pending work. The Unix listener has a finite kernel queue.
    let (tx, rx) = mpsc::sync_channel(0);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..settings.connections {
        let (rx, config, state, ledger, original) = (
            rx.clone(),
            config.clone(),
            state.clone(),
            ledger.clone(),
            settings.clone(),
        );
        std::thread::spawn(move || {
            loop {
                let stream = match rx.lock().expect("connection queue").recv() {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                if let Err(error) = connection(stream, &config, &state, &original, &ledger) {
                    eprintln!("{error}");
                }
            }
        });
    }
    for stream in listener.incoming() {
        tx.send(stream.map_err(unavailable)?).map_err(unavailable)?;
    }
    Ok(())
}

#[cfg(windows)]
fn serve_local(config: PathBuf, state: PathBuf, settings: Configuration) -> Result<(), Refusal> {
    crate::windows::transport::serve(config, state, settings)
}

pub(crate) trait DeadlineStream: Read + Write {
    fn set_read_timeout(&mut self, value: Option<Duration>) -> std::io::Result<()>;
    fn set_write_timeout(&mut self, value: Option<Duration>) -> std::io::Result<()>;
}
impl DeadlineStream for UnixStream {
    fn set_read_timeout(&mut self, value: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_read_timeout(self, value)
    }
    fn set_write_timeout(&mut self, value: Option<Duration>) -> std::io::Result<()> {
        UnixStream::set_write_timeout(self, value)
    }
}

pub(crate) fn connection(
    mut stream: impl DeadlineStream,
    config: &Path,
    state: &Path,
    original: &Configuration,
    ledger: &Arc<Mutex<Ledger>>,
) -> Result<(), Refusal> {
    let deadline = Duration::from_secs(original.connection_timeout_seconds);
    stream
        .set_read_timeout(Some(deadline))
        .map_err(unavailable)?;
    stream
        .set_write_timeout(Some(deadline))
        .map_err(unavailable)?;
    let response = (|| {
        let expires = std::time::Instant::now()
            .checked_add(deadline)
            .ok_or_else(|| unavailable("connection deadline exceeds clock range"))?;
        let (path, body) = request(
            &mut DeadlineRead {
                stream: &mut stream,
                expires,
            },
            original.ledger.request_bytes,
        )?;
        // Consume the bounded request before refusing a changed configuration.
        // Closing a Unix socket with unread bytes can reset the connection and
        // discard the refusal. Reload still precedes authorization/admission.
        let settings = load_selected(config, state, original)?;
        let mut admission_ledger = ledger.lock().map_err(unavailable)?;
        if let Some(catalogue) = &settings.catalogue {
            if let Some(previous) = &catalogue.previous {
                admission_ledger.recover_adoption(previous)?;
            }
            admission_ledger.recover_adoption(&catalogue.active)?;
        }
        let admitted = admission_ledger.handle_adopting(
            &settings.target,
            &path,
            &body,
            now(),
            &settings.native,
            &mut |signed, package| adopt_code(config, state, &settings, signed, package),
        )?;
        drop(admission_ledger);
        if admitted.dispatch {
            let Response::Job { receipt } = &admitted.response else {
                return Err(unavailable("dispatch without an admitted receipt"));
            };
            let (ledger, job_id) = (ledger.clone(), receipt.job_id.clone());
            let (config, state, original) = (config.to_owned(), state.to_owned(), original.clone());
            #[cfg(windows)]
            let executing = crate::windows::transport::Execution::new();
            std::thread::spawn(move || {
                #[cfg(windows)]
                let _executing = executing;
                if let Err(error) = dispatch(&config, &state, &original, ledger.clone(), &job_id) {
                    if let Ok(mut ledger) = ledger.lock() {
                        if let Ok(receipt) = ledger.observe(&job_id) {
                            if matches!(receipt.state, JobState::Admitted | JobState::Queued) {
                                let next = if receipt.cancellation_requested {
                                    JobState::Cancelled
                                } else {
                                    JobState::Failed
                                };
                                if let Err(record_error) = ledger.finish(
                                    &job_id,
                                    next,
                                    true,
                                    now(),
                                    format!("no process launched: {error}"),
                                ) {
                                    eprintln!("{job_id}: {record_error}");
                                }
                            }
                        }
                    }
                    eprintln!("{job_id}: {error}");
                }
            });
        }
        Ok(admitted.response)
    })()
    .unwrap_or_else(|refusal| Response::Refused { refusal });
    let body = serde_json::to_vec(&response).map_err(unavailable)?;
    let mut output = DeadlineWrite {
        stream: &mut stream,
        expires: std::time::Instant::now()
            .checked_add(deadline)
            .ok_or_else(|| unavailable("response deadline exceeds clock range"))?,
    };
    write!(output, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).map_err(unavailable)?;
    output.write_all(&body).map_err(unavailable)?;
    output.flush().map_err(unavailable)
}

fn dispatch(
    config: &Path,
    state: &Path,
    original: &Configuration,
    ledger: Arc<Mutex<Ledger>>,
    job_id: &str,
) -> Result<(), Refusal> {
    #[cfg(target_os = "linux")]
    let mut staged = None;
    loop {
        // Refresh protected policy at every pending check and immediately before
        // begin reauthenticates the original signed request. A lost connection
        // never releases the process owner's reservation.
        let current = load_selected(config, state, original)?;
        let mut protected = vec![config.to_owned(), state.to_owned()];
        if let Some(https) = &current.https {
            protected.extend([https.certificate.clone(), https.private_key.clone()]);
        }
        #[cfg(target_os = "linux")]
        {
            let NativeRuntime::Linux(runtime) = &current.native;
            if let Some(build) = &runtime.rust_build {
                let receipt = ledger.lock().map_err(unavailable)?.observe(job_id)?;
                if receipt.prepared.invocation.operation_id == build.operation_id {
                    ledger.lock().map_err(unavailable)?.queued_authorized(
                        &current.target,
                        job_id,
                        now(),
                    )?;
                    if staged.is_none() {
                        staged = Some(build.stage(
                            &current.target.package.operations[&build.operation_id],
                            &receipt,
                        )?);
                        continue;
                    }
                    let staged = staged.as_ref().expect("staged build");
                    if let Some(cached) = build.cached(staged)? {
                        ledger.lock().map_err(unavailable)?.complete_cached(
                            &current.target,
                            job_id,
                            cached,
                            now(),
                        )?;
                        build.discard_snapshot(staged)?;
                        return Ok(());
                    }
                    let started = ledger.lock().map_err(unavailable)?.begin_queued(
                        &current.target,
                        job_id,
                        now(),
                    )?;
                    if let Some(receipt) = started {
                        protected.extend([build.snapshots.clone(), build.artifacts.clone()]);
                        let result = build.execute(
                            runtime,
                            &current.target,
                            ledger.clone(),
                            receipt,
                            staged,
                            &protected,
                        );
                        if ledger
                            .lock()
                            .map_err(unavailable)?
                            .observe(job_id)?
                            .native
                            .as_ref()
                            .is_some_and(|n| n.processes_stopped)
                        {
                            build.discard_snapshot(staged)?;
                        }
                        return result;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            }
        }
        return current
            .native
            .execute(&current.target, ledger, job_id, &protected);
    }
}

fn load_selected(
    config: &Path,
    state: &Path,
    original: &Configuration,
) -> Result<Configuration, Refusal> {
    let settings = reconcile_configuration(config, state)?;
    require(
        settings.target.target_id == original.target.target_id
            && revision(&(
                &settings.native,
                &settings.ledger,
                settings.connections,
                settings.connection_timeout_seconds,
                &settings.https,
            )) == revision(&(
                &original.native,
                &original.ledger,
                original.connections,
                original.connection_timeout_seconds,
                &original.https,
            )),
        RefusalCode::Stale,
        "runtime, limits or target identity changed; restart this selected executor",
    )?;
    Ok(settings)
}

// The executor's existing configuration retains its last qualified catalogue.
// Serialize worker reloads; the existing ledger excludes another live executor
// for this state. An external owner edit observed before replacement refuses
// the update. No candidate program runs while configuring or qualifying it.
pub(crate) fn reconcile_configuration(
    config: &Path,
    state: &Path,
) -> Result<Configuration, Refusal> {
    let _guard = CONFIGURATION.lock().map_err(unavailable)?;
    protected(config, false)?;
    let before = std::fs::read(config).map_err(unavailable)?;
    let previous: Configuration = serde_json::from_slice(&before).map_err(unavailable)?;
    let settings = load(config, state)?;
    let changed = revision(&previous.catalogue) != revision(&settings.catalogue);
    if !changed {
        return Ok(settings);
    }
    save_configuration(config, &settings, &before)?;
    Ok(settings)
}

fn save_configuration(
    config: &Path,
    settings: &Configuration,
    before: &[u8],
) -> Result<(), Refusal> {
    let mut random = [0; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| unavailable("cannot create catalogue save identity"))?;
    let temporary = config.with_file_name(format!(
        ".host-catalogue-{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _remove = Remove(temporary.clone());
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(unavailable)?;
    #[cfg(windows)]
    let mut file = crate::windows::security::private_file(&temporary)?;
    file.write_all(&serde_json::to_vec(&settings).map_err(unavailable)?)
        .map_err(unavailable)?;
    #[cfg(unix)]
    file.set_permissions(
        std::fs::metadata(config)
            .map_err(unavailable)?
            .permissions(),
    )
    .map_err(unavailable)?;
    file.sync_all().map_err(unavailable)?;
    drop(file);
    require(
        std::fs::read(config).map_err(unavailable)? == before,
        RefusalCode::Stale,
        "target configuration changed during catalogue qualification; read current adoption before another attempt",
    )?;
    std::fs::rename(&temporary, config).map_err(unavailable)?;
    #[cfg(unix)]
    std::fs::File::open(
        config
            .parent()
            .ok_or_else(|| unavailable("configuration has no parent"))?,
    )
    .and_then(|f| f.sync_all())
    .map_err(unavailable)?;
    if let Some(status) = &settings.target.catalogue {
        eprintln!(
            "host catalogue adoption: active={} observed={} policy={} state={}",
            status.active, status.observed, status.policy_sha256, status.state
        );
    }
    Ok(())
}

fn adopt_code(
    config: &Path,
    state: &Path,
    expected: &Configuration,
    signed: &SignedRequest,
    package: &Package,
) -> Result<Response, Refusal> {
    let _guard = CONFIGURATION.lock().map_err(unavailable)?;
    let before = std::fs::read(config).map_err(unavailable)?;
    let mut settings = load(config, state)?;
    require(
        revision(&settings.target) == revision(&expected.target),
        RefusalCode::Stale,
        "target adoption changed during code qualification; inspect the original request",
    )?;
    let authenticated = settings.target.authenticate(
        "POST",
        Verb::Adopt.path(),
        &serde_json::to_vec(signed).map_err(unavailable)?,
        now(),
    )?;
    require(
        revision(&authenticated.agent_code_package()?) == revision(package),
        RefusalCode::Stale,
        "code qualification inputs changed",
    )?;
    let observed = SignedCatalogue::from_agent_request(signed.clone(), package.clone())?;
    let adoption = settings
        .catalogue
        .as_mut()
        .ok_or_else(|| unavailable("target has no adopted code catalogue"))?;
    require(
        adoption.observed_file.is_none(),
        RefusalCode::Unavailable,
        "this catalogue follows a publisher file; its owner must select direct task-code adoption before agent intake",
    )?;
    adoption.observed = observed.clone();
    let plan = adoption.plan(now())?;
    require(
        plan.status.qualified.as_deref() == Some(revision(package).as_str()),
        RefusalCode::Authority,
        &plan.status.reason,
    )?;
    settings.target.package = plan.package.clone();
    settings.target.catalogue = Some(plan.status.clone());
    let mut protected = vec![config.to_owned(), state.to_owned()];
    if let Some(https) = &settings.https {
        protected.extend([https.certificate.clone(), https.private_key.clone()]);
    }
    settings.native.validate(&settings.target, &protected)?;
    settings
        .catalogue
        .as_mut()
        .expect("adopted catalogue")
        .advance(&plan);
    save_configuration(config, &settings, &before)?;
    observed.adoption_response()
}

struct DeadlineRead<'a, T: DeadlineStream> {
    stream: &'a mut T,
    expires: std::time::Instant,
}
impl<T: DeadlineStream> Read for DeadlineRead<'_, T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .expires
            .checked_duration_since(std::time::Instant::now())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP request deadline elapsed",
                )
            })?;
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(bytes)
    }
}

struct DeadlineWrite<'a, T: DeadlineStream> {
    stream: &'a mut T,
    expires: std::time::Instant,
}
impl<T: DeadlineStream> Write for DeadlineWrite<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let remaining = self
            .expires
            .checked_duration_since(std::time::Instant::now())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP response deadline elapsed",
                )
            })?;
        self.stream.set_write_timeout(Some(remaining))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn request(stream: &mut impl Read, max: u64) -> Result<(String, Vec<u8>), Refusal> {
    let mut reader = BufReader::new(stream);
    let mut header = Vec::new();
    while header.len() < 8192 {
        let n = reader
            .by_ref()
            .take((8192 - header.len()) as u64)
            .read_until(b'\n', &mut header)
            .map_err(unavailable)?;
        if n == 0 || header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    require(
        header.ends_with(b"\r\n\r\n"),
        RefusalCode::Malformed,
        "incomplete or oversized HTTP header",
    )?;
    let text = std::str::from_utf8(&header).map_err(unavailable)?;
    let mut lines = text.split("\r\n");
    let request: Vec<_> = lines.next().unwrap_or_default().split(' ').collect();
    require(
        request.len() == 3 && request[0] == "POST" && request[2] == "HTTP/1.1",
        RefusalCode::Protocol,
        "signed routes require POST and HTTP/1.1",
    )?;
    let mut length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| unavailable("invalid HTTP header"))?;
        require(
            !name.eq_ignore_ascii_case("transfer-encoding"),
            RefusalCode::Protocol,
            "chunked requests are not supported",
        )?;
        if name.eq_ignore_ascii_case("content-length") {
            require(
                length.is_none(),
                RefusalCode::Malformed,
                "duplicate Content-Length",
            )?;
            length = Some(value.trim().parse::<u64>().map_err(unavailable)?);
        }
    }
    let length = length.ok_or_else(|| unavailable("Content-Length is required"))?;
    require(
        length <= max && length <= isize::MAX as u64,
        RefusalCode::Budget,
        "request body exceeds target byte ceiling",
    )?;
    let mut bytes = vec![0; length as usize];
    reader.read_exact(&mut bytes).map_err(unavailable)?;
    Ok((request[1].into(), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn protected_root() -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "host-protected-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        root.canonicalize().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn protected_paths_preserve_private_modes_links_and_types() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = protected_root();
        let state = root.join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("config.json");
        fs::write(&config, b"{}").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(protected(&state, true).unwrap(), state);
        assert_eq!(protected(&config, false).unwrap(), config);
        assert!(protected(&state, false).is_err());
        assert!(protected(&config, true).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o710)).unwrap();
        assert!(protected(&state, true).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(protected(&state, true).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(protected(&state, true).is_ok());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::hard_link(&config, root.join("config-alias.json")).unwrap();
        assert!(protected(&config, false).is_err());
        fs::remove_file(root.join("config-alias.json")).unwrap();
        symlink(&state, root.join("state-link")).unwrap();
        assert!(protected(&root.join("state-link"), true).is_err());
        symlink(&root, root.join("parent-link")).unwrap();
        assert!(protected(&root.join("parent-link/state"), true).is_err());
        assert!(protected(&config, false).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a C compiler for controlled path-versus-descriptor metadata"]
    fn protected_paths_use_descriptor_attributes_when_path_owner_differs() {
        // Opening a directory can refresh virtiofs path attributes. Keep path
        // ownership stale through both real callers without changing the filesystem.
        if let Some(path) = std::env::var_os("SAFEYOLO_TEST_PATH_METADATA") {
            let path = PathBuf::from(path);
            let observed = fs::symlink_metadata(&path).unwrap();
            let opened = fs::File::open(&path).unwrap().metadata().unwrap();
            assert_ne!(observed.uid(), opened.uid());
            if std::env::var_os("SAFEYOLO_TEST_PATH_INODE_MISMATCH").is_some() {
                assert_ne!(observed.ino(), opened.ino());
                assert!(
                    protected(&path, true)
                        .unwrap_err()
                        .message
                        .contains("protected path changed while opening it")
                );
            } else {
                assert_eq!(observed.ino(), opened.ino());
                assert_eq!(observed.dev(), opened.dev());
                protected(&path, true).unwrap();
                let ledger = Ledger::open(
                    &path,
                    "fixture",
                    LedgerLimits {
                        jobs: 1,
                        mutation_records: 2,
                        output_bytes: 4096,
                        database_bytes: 128 * 1024,
                        request_bytes: 4096,
                    },
                )
                .unwrap();
                drop(ledger);
                // Every path observation remains stale. No lookup refresh is
                // needed for either the path guard or the ledger to validate.
                assert_ne!(fs::symlink_metadata(&path).unwrap().uid(), opened.uid());
            }
            return;
        }
        use std::{os::unix::fs::PermissionsExt, process::Command};
        let root = protected_root();
        let state = root.join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let library = root.join("path-metadata.so");
        let compilation = Command::new("cc")
            .args(["-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/path_metadata.c"
            ))
            .arg("-o")
            .arg(&library)
            .arg("-ldl")
            .output()
            .unwrap();
        assert!(
            compilation.status.success(),
            "{}",
            String::from_utf8_lossy(&compilation.stderr)
        );
        for mismatch in [false, true] {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "server::tests::protected_paths_use_descriptor_attributes_when_path_owner_differs",
                    "--ignored",
                    "--nocapture",
                ])
                .env("LD_PRELOAD", &library)
                .env("SAFEYOLO_TEST_PATH_METADATA", &state)
                .env_remove("SAFEYOLO_TEST_PATH_INODE_MISMATCH");
            if mismatch {
                child.env("SAFEYOLO_TEST_PATH_INODE_MISMATCH", "1");
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "inode mismatch={mismatch}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bounded_http_framing_preserves_signed_bytes_and_rejects_ambiguous_lengths() {
        let data = b"POST /v1/host-execution/job HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            request(&mut &data[..], 2).unwrap(),
            (Verb::Job.path().into(), b"{}".to_vec())
        );
        assert!(request(&mut &data[..], 1).is_err());
        for header in [
            "Content-Length: 2\r\nContent-Length: 3",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
            "Content-Length: 4096",
        ] {
            let data = format!("POST /v1/host-execution/job HTTP/1.1\r\n{header}\r\n\r\n{{}}");
            assert!(request(&mut data.as_bytes(), 16).is_err());
        }
        assert!(request(&mut &b"POST / HTTP/1.1\r\n"[..], 16).is_err());
        assert!(
            request(
                &mut format!("POST / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(8192)).as_bytes(),
                16
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_reload_returns_a_complete_refusal_before_closing_the_request() {
        let root = std::env::temp_dir().join(format!(
            "host-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let limits = LedgerLimits {
            jobs: 1,
            mutation_records: 2,
            output_bytes: 4096,
            database_bytes: 128 * 1024,
            request_bytes: 4096,
        };
        let ledger = Arc::new(Mutex::new(
            Ledger::open(&root, "fixture", limits.clone()).unwrap(),
        ));
        let original = Configuration {
            https: None,
            catalogue: None,
            target: Target {
                families: Vec::new(),
                catalogue: None,
                target_id: "fixture".into(),
                ceiling_revision: "1".into(),
                allowed_verbs: Default::default(),
                max_authority_age_seconds: 600,
                issuers: Default::default(),
                ceiling: Default::default(),
                package: Package {
                    semantics: None,
                    format: VERSION.into(),
                    name: "fixture".into(),
                    version: 1,
                    source: Source { location: "fixture".into(), version: "1".into() },
                    operations: Default::default(),
                },
            },
            ledger: limits,
            native: serde_json::from_value(if cfg!(target_os = "linux") {
                serde_json::json!({"platform":"linux", "bubblewrap":"/unused", "bubblewrap_sha256":"", "cgroup":"/unused", "executable_bytes":4096})
            } else {
                serde_json::json!({"platform":"macos", "executable_bytes":4096})
            }).unwrap(),
            connections: 1,
            connection_timeout_seconds: 1,
        };
        // The changed configuration is unreadable. No native launch or valid
        // issuer is needed to exercise the transport's refusal path.
        let (server, mut client) = UnixStream::pair().unwrap();
        client
            .write_all(b"POST /v1/host-execution/job HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
        connection(
            server,
            &root.join("missing.json"),
            &root,
            &original,
            &ledger,
        )
        .unwrap();
        let mut output = Vec::new();
        client.read_to_end(&mut output).unwrap();
        let end = output.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(matches!(
            serde_json::from_slice::<Response>(&output[end..]).unwrap(),
            Response::Refused { .. }
        ));
        drop(ledger);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn response_deadline_bounds_an_unread_socket_response() {
        let (mut writer, _held_reader) = UnixStream::pair().unwrap();
        let mut output = DeadlineWrite {
            stream: &mut writer,
            expires: std::time::Instant::now() + Duration::from_millis(30),
        };
        let error = output.write_all(&vec![0; 1024 * 1024]).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
    }

    #[cfg(unix)]
    #[test]
    fn request_deadline_bounds_a_partial_socket_request() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"PO").unwrap();
        let mut input = DeadlineRead {
            stream: &mut reader,
            expires: std::time::Instant::now() + Duration::from_millis(30),
        };
        let mut data = [0; 4];
        let error = input.read_exact(&mut data).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
    }
}
