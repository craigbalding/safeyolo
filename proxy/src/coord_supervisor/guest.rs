//! Guest process ownership for a host-dispatched harness. This checkpoint is
//! cleanup state only; it is never accepted as scheduling evidence.
use super::*;
use std::process::Stdio;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Harness {
    generation: String,
    invocation: String,
    stopping: bool,
    owner: Option<Owned>,
    child: Option<Owned>,
}

fn path() -> Result<PathBuf, Error> {
    Ok(
        PathBuf::from(std::env::var_os("HOME").ok_or("HOME is missing")?)
            .join(".safeyolo/coord-harness.json"),
    )
}

fn load(path: &Path, generation: &str, invocation: &str) -> Result<Harness, Error> {
    let state: Harness = serde_json::from_value(read(path)?)?;
    if state.generation != generation || state.invocation != invocation {
        return Err(
            "guest harness belongs to another run or invocation; cleanup is unverified".into(),
        );
    }
    Ok(state)
}

fn save(path: &Path, state: &Harness) -> Result<(), Error> {
    atomic_write(path, &serde_json::to_vec(state)?, 0o600)
}

pub async fn harness_prepare(generation: &str, invocation: &str) -> Result<(), Error> {
    let path = path()?;
    let _lock = process::lock(&path)?;
    if path.try_exists()? {
        let prior: Harness = serde_json::from_value(read(&path)?)?;
        // A replaced sandbox has a different host generation. Never apply
        // old guest PIDs to that run, even if a PID/birth token happens to recur.
        if prior.generation == generation && (prior.child.is_some() || prior.owner.is_some()) {
            return Err(
                "prior guest harness cleanup is unverified; stop its exact invocation first".into(),
            );
        }
    }
    if generation.is_empty() || !invocation.starts_with("invocation-") {
        return Err("invalid guest harness invocation".into());
    }
    save(
        &path,
        &Harness {
            generation: generation.into(),
            invocation: invocation.into(),
            stopping: false,
            owner: None,
            child: None,
        },
    )
}

pub async fn harness_stop(generation: &str, invocation: &str) -> Result<(), Error> {
    process::require_pid_handles()?;
    let path = path()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    // The live relay owns the lock and cleans its children on TERM. If it
    // died, take the same lock and recover its retained birth identities.
    let _lock = loop {
        match process::lock(&path) {
            Ok(lock) => break lock,
            Err(error) if error.to_string() == "another supervisor owns this checkpoint" => {
                let state = load(&path, generation, invocation)?;
                if let Some(owner) = &state.owner
                    && process::token(owner.pid).as_deref() == Some(&owner.token)
                {
                    process::terminate(owner, libc::SIGTERM)?;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(
                        "guest harness cleanup owner did not stop; checkpoint retained".into(),
                    );
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error),
        }
    };
    let mut state = load(&path, generation, invocation)?;
    // A prepared but not yet spawned relay also sees this fence before exec.
    state.stopping = true;
    save(&path, &state)?;
    if let Some(child) = &mut state.child {
        let result = process::cleanup(child, 5).await;
        save(&path, &state)?;
        result?;
    }
    state.child = None;
    state.owner = None;
    save(&path, &state)
}

#[cfg(unix)]
pub(super) async fn execute(mut command: tokio::process::Command) -> Result<i32, Error> {
    process::require_pid_handles()?;
    let generation = std::env::var("SAFEYOLO_HOST_GENERATION")?;
    let invocation = std::env::var("SAFEYOLO_HOST_INVOCATION")?;
    let path = path()?;
    let _lock = process::lock(&path)?;
    let mut state = load(&path, &generation, &invocation)?;
    if state.stopping || state.child.is_some() || state.owner.is_some() {
        return Err("guest harness is stopped or its prior cleanup is unverified".into());
    }
    state.owner = Some(Owned {
        pid: std::process::id() as i32,
        token: process::token(std::process::id() as i32).ok_or("cannot identify guest relay")?,
        descendants: BTreeMap::new(),
    });
    save(&path, &state)?;
    let mut terminate = safeyolo_operator_cli::process_signals::terminate()?;
    let mut interrupt = safeyolo_operator_cli::process_signals::interrupt()?;
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let pid = child.id().ok_or("guest harness has no PID")? as i32;
    let token = process::token(pid).ok_or("cannot identify guest harness")?;
    state.child = Some(Owned {
        pid,
        token,
        descendants: BTreeMap::new(),
    });
    save(&path, &state)?;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let result = loop {
        tokio::select! {
            result = child.wait() => break result,
            _ = terminate.recv() => break child.try_wait().map(|s|s.unwrap_or_else(||std::os::unix::process::ExitStatusExt::from_raw(libc::SIGTERM))),
            _ = interrupt.recv() => break child.try_wait().map(|s|s.unwrap_or_else(||std::os::unix::process::ExitStatusExt::from_raw(libc::SIGINT))),
            _ = tick.tick() => {
                process::capture_descendants(state.child.as_mut().unwrap())?;
                save(&path, &state)?;
            }
        }
    };
    let cleaned = process::cleanup(state.child.as_mut().unwrap(), 5).await;
    save(&path, &state)?;
    cleaned?;
    child.wait().await?;
    state.child = None;
    state.owner = None;
    state.stopping = true;
    save(&path, &state)?;
    use std::os::unix::process::ExitStatusExt;
    let status = result?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(windows)]
pub(super) async fn execute(_command: tokio::process::Command) -> Result<i32, Error> {
    Err("host-dispatched harness commands must execute in the Linux guest".into())
}
