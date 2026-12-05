//! Answer guest reads through the selected run's existing mounts.
use super::{host_agents, host_platform, host_runs};
use crate::{Error, guest_commands, operator_output};
use serde_json::{Value, json};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{FileExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::signal::unix::{SignalKind, signal};

const SESSION_PREFIX: &str = ".safeyolo-troubleshoot-";
const GUEST_HELPER: &str = include_str!("troubleshoot_guest.py");

const INVESTIGATE: &str = "/safeyolo/investigate";
const INVESTIGATION_GUIDE: &str = include_str!(
    "../../../cli/src/safeyolo/agent_context/skills/safeyolo/references/investigate.md"
);

fn publish(path: &Path, contents: &str) -> Result<(), Error> {
    let mut temporary = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing share")?)?;
    temporary.write_all(contents.as_bytes())?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.persist(path)?;
    Ok(())
}

// The harness skill links resolve into this host-owned read-only guest mount.
// An upgrade can open a session long before the operator restarts the guest.
fn refresh_investigation_guide(share: &Path) -> Result<(), Error> {
    let skill = share.join("skills/safeyolo");
    fs::create_dir_all(skill.join("references"))?;
    publish(
        &skill.join("references/investigate.md"),
        INVESTIGATION_GUIDE,
    )?;
    let entry = skill.join("SKILL.md");
    let mut text = match fs::read_to_string(&entry) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound =>
            "---\nname: safeyolo\ndescription: Help the operator investigate a SafeYOLO instance.\n---\n".to_owned(),
        Err(error) => return Err(error.into()),
    };
    if !text.contains("(references/investigate.md)") {
        text.push_str("\nWhen asked to investigate or troubleshoot this running instance, follow [Investigate a running SafeYOLO instance](references/investigate.md) and make the first read yourself.\n");
        publish(&entry, &text)?;
    }
    Ok(())
}

pub(crate) fn clear_troubleshooting_sessions(
    share: &Path,
    status: &Path,
    current: &str,
) -> std::io::Result<()> {
    for entry in fs::read_dir(share)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_prefix(SESSION_PREFIX))
        else {
            continue;
        };
        if uuid::Uuid::parse_str(id).is_err() {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => (),
            Ok(_) => continue,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        let recipient = match fs::read_to_string(entry.path().join(".recipient-generation")) {
            Ok(id) => id,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if recipient == current {
            continue;
        }
        // Unlink only our inbox name. The guest can replace it in its mount.
        match fs::remove_file(status.join(&name)) {
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::IsADirectory) => {}
            result => result?,
        }
        match fs::remove_dir_all(entry.path()) {
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            result => result?,
        }
    }
    Ok(())
}

mod activity;
mod state;

// Read only the regular file the host opened. A guest replacement, symlink
// or special file under its writable mount must never be opened by the host.
fn request(file: &fs::File) -> Result<Option<(uuid::Uuid, String)>, Error> {
    let mut buffer = [0; 256];
    let len = file.read_at(&mut buffer, 0)?;
    let Some((id, query)) = std::str::from_utf8(&buffer[..len])
        .ok()
        .and_then(|line| line.split_once('\n'))
        .and_then(|(line, _)| line.split_once(' '))
    else {
        return Ok(None);
    };
    Ok(uuid::Uuid::parse_str(id)
        .ok()
        .map(|id| (id, query.to_owned())))
}

const READER_FLAG: &str = "--internal-troubleshoot-read";

// Both operator entry points use their own installed executable. A stalled
// filesystem read can then be killed without delaying revocation or exit.
pub async fn troubleshooting_reader(args: &[std::ffi::OsString]) -> Result<bool, Error> {
    let [flag, config, query] = args else {
        return Ok(false);
    };
    if flag != READER_FLAG {
        return Ok(false);
    }
    let result = host_platform::in_config(
        config.into(),
        state::answer(query.to_str().ok_or("invalid query")?),
    )
    .await;
    println!("{}", serde_json::to_string(&result)?);
    Ok(true)
}

async fn read_in_worker(query: &str) -> Value {
    let read = async {
        let output = tokio::process::Command::new(std::env::current_exe()?)
            .arg(READER_FLAG)
            .arg(host_platform::config_path())
            .arg(query)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await?;
        if !output.status.success() {
            return Err("troubleshooting reader exited".into());
        }
        Ok::<Value, Error>(serde_json::from_slice(&output.stdout)?)
    };
    // Reply before the ten-second guest helper deadline. Drop kills this
    // request's reader, leaving other evidence sources available.
    match tokio::time::timeout(Duration::from_secs(8), read).await {
        Ok(Ok(reply)) => reply,
        _ => {
            json!({"status":"unavailable","error":"The host reader did not complete. Other references can still be queried."})
        }
    }
}

async fn reply_to_request(
    file: &fs::File,
    directory: &Path,
    previous: &mut Option<uuid::Uuid>,
    investigator: &str,
    check_recipient: &impl Fn() -> Result<(), Error>,
    read: impl AsyncFn(&str) -> Value,
) -> Result<(), Error> {
    let Some((id, query)) = request(file)? else {
        return Ok(());
    };
    if *previous == Some(id) {
        return Ok(());
    }
    check_recipient()?;
    let mut result = read(&query).await;
    if query == "list" && result["references"].is_array() {
        result["investigator_reference"] = json!(format!("agents/{investigator}"));
    }
    let reply = json!({"id":id.to_string(),"result":result});
    check_recipient()?;
    guest_commands::write_json_with_mode(&directory.join("reply.json"), &reply, 0o644)?;
    *previous = Some(id);
    Ok(())
}

pub(super) async fn run(name: &str) -> Result<i32, Error> {
    if !host_platform::valid_agent_name(name) {
        return Err("Supply a configured agent name.".into());
    }
    let root = host_platform::config_dir();
    let agents = host_agents::list()?;
    let selected = agents
        .iter()
        .find(|agent| agent.name == name)
        .ok_or_else(|| {
            let names = agents
                .iter()
                .map(|agent| agent.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if names.is_empty() {
                format!("No agents are configured in {}.", root.display())
            } else {
                format!(
                    "Unknown agent {name} in {}. Configured agents: {names}.",
                    root.display()
                )
            }
        })?;
    host_agents::by_id(&agents, &selected.id)?;
    let current = || host_runs::authority(&root, name, &selected.id);
    let recipient = current().ok_or_else(|| {
        format!(
            "Cannot verify a running sandbox for {name} in {}.",
            root.display()
        )
    })?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let directory = root.join("agents").join(name);
    let share = directory.join("config-share");
    let inbox_name = format!("{SESSION_PREFIX}{}", uuid::Uuid::new_v4());
    let mut files = tempfile::Builder::new();
    files.prefix(&inbox_name).rand_bytes(0);
    let session = files.tempdir_in(&share)?;
    fs::write(
        session.path().join(".recipient-generation"),
        &recipient.run_id,
    )?;
    let inbox = files.tempfile_in(directory.join("status"))?;
    let helper = session.path().join("query");
    fs::write(&helper, GUEST_HELPER)?;
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o644))?;
    inbox
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o666))?;
    fs::set_permissions(session.path(), fs::Permissions::from_mode(0o755))?;
    publish(&share.join("investigate"), GUEST_HELPER)?;
    if let Err(error) = refresh_investigation_guide(&share) {
        eprintln!(
            "Could not refresh the investigator’s skill guide: {error}. The guest entry point is {INVESTIGATE}."
        );
    }
    let check = || -> Result<(), Error> {
        if current().as_ref() != Some(&recipient) {
            return Err(format!(
                "The selected sandbox for {name} ended or changed. Open a new session."
            )
            .into());
        }
        Ok(())
    };
    check()?;
    if operator_output::json_requested() {
        operator_output::json(
            &json!({"instance_dir":root,"agent":name,"agent_id":recipient.agent_id,
            "run_id":recipient.run_id,"scope":"instance-wide operational metadata","guest_query":INVESTIGATE}),
        )?;
    } else {
        println!(
            "Sharing instance-wide operational metadata from {} with {name}: agents, launches, saved support grants, recorded approvals, audit, Coord and flows.",
            root.display()
        );
        println!(
            "In your existing chat with {name}, describe the failure and ask it to investigate."
        );
        println!("Press Ctrl-C to close this session.");
    }
    std::io::stdout().flush()?;
    let mut previous = None;
    let mut queries = tokio::time::interval(Duration::from_millis(150));
    let mut liveness = tokio::time::interval(Duration::from_secs(1));
    let serve = async {
        loop {
            queries.tick().await;
            if let Err(error) = reply_to_request(
                inbox.as_file(),
                session.path(),
                &mut previous,
                &recipient.agent_id,
                &check,
                read_in_worker,
            )
            .await
            {
                break Err(error);
            }
        }
    };
    let verify = async {
        loop {
            liveness.tick().await;
            if let Err(error) = check() {
                break Err(error);
            }
        }
    };
    let outcome: Result<(), Error> = tokio::select! {
        result = serve => result,
        result = verify => result,
        _ = interrupt.recv() => Ok(()),
        _ = terminate.recv() => Ok(()),
    };
    outcome?;
    inbox.close()?;
    session.close()?;
    if !operator_output::json_requested() {
        println!("Closed the troubleshooting session for {name}.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    #[test]
    fn existing_guest_can_find_the_guide_without_restarting() {
        let share = tempfile::tempdir().unwrap();
        let skill = share.path().join("skills/safeyolo");
        fs::create_dir_all(&skill).unwrap();
        let path = skill.join("SKILL.md");
        let prior = "---\nname: safeyolo\n---\nExisting installed guidance.\n";
        fs::write(&path, prior).unwrap();
        refresh_investigation_guide(share.path()).unwrap();
        refresh_investigation_guide(share.path()).unwrap();
        let updated = fs::read_to_string(path).unwrap();
        assert!(updated.starts_with(prior));
        assert_eq!(updated.matches("(references/investigate.md)").count(), 1);
        assert_eq!(
            fs::read_to_string(skill.join("references/investigate.md")).unwrap(),
            INVESTIGATION_GUIDE
        );
    }

    #[test]
    fn replacement_run_removes_only_previous_session_files() {
        let share = tempfile::tempdir().unwrap();
        let status = tempfile::tempdir().unwrap();
        let session = format!("{SESSION_PREFIX}{}", uuid::Uuid::new_v4());
        let reply_dir = share.path().join(&session);
        let inbox = status.path().join(&session);
        fs::create_dir(&reply_dir).unwrap();
        fs::write(reply_dir.join(".recipient-generation"), "previous").unwrap();
        fs::write(reply_dir.join("reply.json"), "old response").unwrap();
        fs::write(&inbox, "old request").unwrap();
        let unrelated = share.path().join("troubleshoot");
        fs::create_dir(&unrelated).unwrap();
        clear_troubleshooting_sessions(share.path(), status.path(), "previous").unwrap();
        assert!(reply_dir.join("reply.json").is_file());
        clear_troubleshooting_sessions(share.path(), status.path(), "next").unwrap();
        assert!(!reply_dir.exists());
        assert!(!inbox.exists());
        assert!(unrelated.is_dir());
    }

    #[tokio::test]
    async fn guest_helper_queries_the_host_and_cannot_reuse_a_stale_reply() {
        let share = tempfile::tempdir().unwrap();
        let status = tempfile::tempdir().unwrap();
        let session = tempfile::Builder::new()
            .prefix(&format!("{SESSION_PREFIX}{}", uuid::Uuid::new_v4()))
            .rand_bytes(0)
            .tempdir_in(share.path())
            .unwrap();
        let inbox =
            fs::File::create_new(status.path().join(session.path().file_name().unwrap())).unwrap();
        let helper = share.path().join("investigate");
        let guest = GUEST_HELPER.replace(
            "Path(\"/safeyolo-status\")",
            &format!("Path({:?})", status.path()),
        );
        fs::write(&helper, &guest).unwrap();
        fs::write(session.path().join("query"), &guest).unwrap();
        fs::write(session.path().join(".recipient-generation"), "current").unwrap();
        // The guest must work without reading the host-private launch record.
        // A killed host can leave a newer same-run directory behind.
        // Discovery must still find the responder and send reads only there.
        let abandoned = tempfile::Builder::new()
            .prefix(&format!("{SESSION_PREFIX}{}", uuid::Uuid::new_v4()))
            .rand_bytes(0)
            .tempdir_in(share.path())
            .unwrap();
        fs::write(abandoned.path().join(".recipient-generation"), "current").unwrap();
        fs::write(abandoned.path().join("query"), &guest).unwrap();
        let unused = status.path().join(abandoned.path().file_name().unwrap());
        fs::write(&unused, "").unwrap();
        let mut previous = None;
        for args in [
            vec![],
            vec!["list"],
            vec!["read", "proxy/process"],
            vec!["read", "proxy/process"],
        ] {
            let mut guest = Command::new("python3")
                .arg(&helper)
                .args(&args)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let last = previous;
            let deadline = Instant::now() + Duration::from_secs(8);
            while guest.try_wait().unwrap().is_none() {
                reply_to_request(
                    &inbox,
                    session.path(),
                    &mut previous,
                    "ag-adviser",
                    &|| Ok(()),
                    state::answer,
                )
                .await
                .unwrap();
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
            let output = guest.wait_with_output().unwrap();
            assert!(output.status.success());
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            if args.is_empty() {
                assert!(result["observations"][0]["verified"].is_boolean());
                assert_eq!(result["observations"][1]["reference"], "agents/ag-adviser");
                assert!(result["references"].as_array().unwrap().len() >= 4);
            } else if args[0] == "list" {
                assert_eq!(result["references"][0], "proxy/process");
            } else {
                assert_eq!(result["reference"], "proxy/process");
                assert!(result["verified"].is_boolean());
            }
            assert_ne!(previous, last);
        }
        assert!(
            fs::read_to_string(&unused)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .ends_with(" list")
        );
        let reply = session.path().join("reply.json");
        let before = fs::read(&reply).unwrap();
        inbox
            .write_at(format!("{} list\n", uuid::Uuid::new_v4()).as_bytes(), 0)
            .unwrap();
        assert!(
            reply_to_request(
                &inbox,
                session.path(),
                &mut previous,
                "ag-adviser",
                &|| Err("recipient changed".into()),
                state::answer
            )
            .await
            .is_err()
        );
        // A rebind during the source read must fail the publication check.
        let valid = std::cell::Cell::new(true);
        assert!(
            reply_to_request(
                &inbox,
                session.path(),
                &mut previous,
                "ag-adviser",
                &|| if valid.get() {
                    Ok(())
                } else {
                    Err("rebound".into())
                },
                async |_: &str| {
                    valid.set(false);
                    json!({"fresh":true})
                }
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read(reply).unwrap(), before);
        clear_troubleshooting_sessions(share.path(), status.path(), "replacement").unwrap();
        let closed = Command::new("python3").arg(&helper).output().unwrap();
        assert!(!closed.status.success());
        assert!(String::from_utf8_lossy(&closed.stderr).contains("No troubleshooting session"));
    }
}
