#![cfg(target_os = "macos")]
//! Native macOS descendants and retained host-file failure through signed routes.
use super::*;

fn install(f: &mut Fixture, operations: BTreeMap<String, Operation>) {
    let path = f.root.join("target.json");
    let mut config: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    config.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = config.target.clone();
    fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
}
fn writer(f: &Fixture, mode: &str, work: &Path) -> Operation {
    let mut op = f.target.package.operations["observe"].clone();
    op.execution.filesystem.write = vec![work.to_str().unwrap().into()];
    op.execution.filesystem.read.push("/bin".into());
    op.execution.broader.insert(BroaderBound::Processes);
    op.execution.resources.processes = 8;
    op.execution.argv = [
        mode.into(),
        work.to_str().unwrap().into(),
        std::process::id().to_string(),
        "0".into(),
    ]
    .into_iter()
    .map(|value| Word::Literal { value })
    .collect();
    op
}
fn live(pid: u32) -> bool {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let n = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if n == size {
        return unsafe { info.assume_init() }.pbi_status != 5;
    }
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    false
}
fn coalition(pid: u32) -> u64 {
    let mut ids = [0u64; 5];
    assert_eq!(
        unsafe { libc::proc_pidinfo(pid as i32, 20, 0, ids.as_mut_ptr().cast(), 40) },
        40
    );
    ids[0]
}

#[test]
#[ignore = "requires the owned native macOS launchd/Seatbelt fixture"]
fn installed_macos_descendants_keep_ownership_through_session_changes_and_restart() {
    let mut f = fixture(24, 96 * 1024);
    let work = f.root.join("persistent-results");
    fs::create_dir(&work).unwrap();
    let modes = ["exit", "closed", "cancel", "timeout", "restart"];
    let mut ops = f.target.package.operations.clone();
    for mode in modes {
        let name = format!("mac-tree-{mode}");
        let mut op = writer(&f, &name, &work);
        if mode == "timeout" {
            op.execution.resources.timeout_seconds = 2;
        }
        ops.insert(name, op);
    }
    ops.insert("limit".into(), writer(&f, "mac-tree-limit", &work));
    let mut escape = writer(&f, "mac-group-escapes", &work);
    escape.execution.argv = [
        "mac-group-escapes".into(),
        work.to_str().unwrap().into(),
        f.network_listener.local_addr().unwrap().port().to_string(),
    ]
    .into_iter()
    .map(|value| Word::Literal { value })
    .collect();
    ops.insert("escape".into(), escape);
    install(&mut f, ops);
    let config_path = f.root.join("target.json");
    let saved = fs::read(&config_path).unwrap();
    let mut missing: Configuration = serde_json::from_slice(&saved).unwrap();
    missing
        .target
        .package
        .operations
        .get_mut("mac-tree-exit")
        .unwrap()
        .execution
        .broader
        .remove(&BroaderBound::Processes);
    missing.target = common::target(
        missing.target.target_id.clone(),
        missing.target.package.operations.clone(),
        &f.key,
    );
    fs::write(&config_path, serde_json::to_vec(&missing).unwrap()).unwrap();
    let refused = Command::new(executor())
        .args(["check", "--config"])
        .arg(&config_path)
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("broader processes authority"));
    fs::write(config_path, saved).unwrap();
    f.check_file_results();
    let check = Command::new(executor())
        .args(["check", "--config"])
        .arg(f.root.join("target.json"))
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(String::from_utf8_lossy(&check.stdout).contains("coalition"));
    for mode in modes {
        let name = format!("mac-tree-{mode}");
        let (job, replay) = f.invoke(&name);
        let path = work.join(format!("{name}-result"));
        let pid_file = work.join(format!("{name}-pid"));
        let deadline = Instant::now() + Duration::from_secs(4);
        while !pid_file.exists() || f.job(&job.job_id).output_bytes == 0 {
            assert!(Instant::now() < deadline, "descendant did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let pids: Vec<u32> = fs::read_to_string(&pid_file)
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [launcher, pid] = pids.as_slice() else {
            panic!("launcher/descendant IDs")
        };
        while live(*launcher) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(live(*pid));
        let running = f.job(&job.job_id);
        assert_eq!(running.state, JobState::Running, "{running:?}");
        let process = running.process.as_ref().unwrap();
        let scope = process.macos_coalition.as_ref().unwrap();
        assert_eq!(coalition(*pid), scope.id);
        assert_ne!(scope.id, coalition(std::process::id()));
        eprintln!(
            "{mode}: launcher {launcher} exited, descendant {pid} remains owned by coalition {}",
            scope.id
        );
        let blocked = f.invocation(&name);
        assert!(
            matches!(f.call(Action::Invoke {invocation:blocked}),Response::Refused {refusal} if refusal.code==RefusalCode::Budget)
        );
        assert_eq!(fs::read(&path).unwrap(), b"retained child result\n");
        match mode {
            "exit" | "closed" => fs::write(work.join("finish"), b"finish").unwrap(),
            "cancel" => {
                f.call(Action::Cancel {
                    job_id: job.job_id.clone(),
                    expected_revision: running.revision,
                });
            }
            "restart" => {
                f.restart();
            }
            _ => (),
        }
        let result = f.terminal(&job.job_id);
        eprintln!(
            "{mode}: state={:?}, stopped={:?}, reason={:?}",
            result.state,
            result.native.as_ref().map(|n| n.processes_stopped),
            result.native.as_ref().map(|n| &n.termination_reason)
        );
        assert_eq!(
            result.state,
            match mode {
                "cancel" => JobState::Cancelled,
                "timeout" => JobState::Failed,
                "restart" => JobState::Uncertain,
                _ => JobState::Completed,
            }
        );
        if mode == "restart" {
            assert!(result.detail.contains("observed quiescence"));
        } else {
            assert!(result.native.as_ref().unwrap().processes_stopped);
        }
        assert!(!live(*pid), "released reservation with a live descendant");
        assert!(
            !f.root
                .join("state")
                .join(format!("{}.executable", job.job_id))
                .exists()
        );
        let expected: &[u8] = if matches!(mode, "exit" | "closed") {
            fs::remove_file(work.join("finish")).unwrap();
            b"retained child result\nfinished after launcher\n"
        } else {
            b"retained child result\n"
        };
        f.assert_file_result(&job.job_id, &path, expected);
        let before = f.job(&job.job_id);
        assert!(matches!(
            f.call_bytes(Verb::Invoke, &replay),
            Response::Job { .. }
        ));
        assert_eq!(f.job(&job.job_id).revision, before.revision);
    }
    let (limited, _) = f.invoke("limit");
    let stopped = f.terminal(&limited.job_id);
    assert_eq!(stopped.state, JobState::Failed, "{stopped:?}");
    assert_eq!(
        stopped.native.as_ref().unwrap().termination_reason,
        "observed_process_limit"
    );
    assert!(stopped.native.as_ref().unwrap().processes_stopped);
    f.assert_file_result(
        &limited.job_id,
        &work.join("mac-tree-limit-result"),
        b"retained child result\n",
    );
    let (job, _) = f.invoke("escape");
    let result = f.terminal(&job.job_id);
    assert_eq!(result.state, JobState::Completed, "{result:?}");
    assert!(result.native.as_ref().unwrap().processes_stopped);
    assert!(!result.native.as_ref().unwrap().output_truncated);
    assert!(work.join("escaped-done").exists());
    f.assert_no_side_effects();
}

#[test]
#[ignore = "requires an empty owned HFS disk image <=32MiB at SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM"]
fn installed_macos_host_filesystem_full_preserves_partial_results_and_authorised_recovery() {
    use std::os::unix::ffi::OsStrExt;
    let filesystem = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM")
            .expect("provide bounded owned HFS disk image"),
    );
    let name = std::ffi::CString::new(filesystem.as_os_str().as_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    assert_eq!(unsafe { libc::statfs(name.as_ptr(), stat.as_mut_ptr()) }, 0);
    let stat = unsafe { stat.assume_init() };
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) }.to_bytes(),
        b"hfs",
        "never fill the shared host filesystem"
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(stat.f_mntonname.as_ptr()) }.to_bytes(),
        filesystem.as_os_str().as_bytes()
    );
    assert!(stat.f_blocks * u64::from(stat.f_bsize) <= 32 * 1024 * 1024);
    assert!(stat.f_bavail * u64::from(stat.f_bsize) >= 1024 * 1024);
    let mut f = fixture(8, 32 * 1024);
    let work = filesystem.join(f.root.file_name().unwrap());
    fs::create_dir(&work).unwrap();
    let mut ops = f.target.package.operations.clone();
    ops.insert("full".into(), writer(&f, "mac-file-full", &work));
    install(&mut f, ops);
    let (job, replay) = f.invoke("full");
    let result = f.terminal(&job.job_id);
    eprintln!(
        "host filesystem full: state={:?}, exit={:?}, stopped={:?}, truncated={:?}",
        result.state,
        result.native.as_ref().and_then(|n| n.exit_code),
        result.native.as_ref().map(|n| n.processes_stopped),
        result.native.as_ref().map(|n| n.output_truncated)
    );
    assert_eq!(result.state, JobState::Failed);
    let native = result.native.as_ref().unwrap();
    assert_eq!(native.exit_code, Some(28));
    assert!(native.processes_stopped && !native.output_truncated);
    let path = work.join("partial");
    let total = fs::metadata(&path).unwrap().len();
    assert!(total > 4096 && total < 32 * 1024 * 1024);
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: job.job_id.clone(),
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("original failure stream")
    };
    let original = STANDARD.decode(data_base64).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&original),
        format!("host_file_failure_errno=28 partial_bytes={total}\n")
    );
    let chunk = |f: &mut Fixture, offset| {
        let response = f.call(Action::File {
            job_id: job.job_id.clone(),
            path: path.to_str().unwrap().into(),
            offset,
            max_bytes: 4096,
            expected_file_revision: None,
        });
        let Response::File {
            data_base64,
            total_bytes,
            ..
        } = response
        else {
            panic!("partial file: {response:?}")
        };
        assert_eq!(total_bytes, total);
        assert_eq!(STANDARD.decode(data_base64).unwrap(), vec![b'Z'; 4096]);
    };
    chunk(&mut f, 0);
    f.restart();
    chunk(&mut f, total - 4096);
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: job.job_id.clone(),
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("retained failure stream")
    };
    assert_eq!(STANDARD.decode(data_base64).unwrap(), original);
    assert!(matches!(
        f.call_bytes(Verb::Invoke, &replay),
        Response::Job { .. }
    ));
    assert_eq!(f.job(&job.job_id).state, JobState::Failed);
    let config = f.root.join("target.json");
    let saved = fs::read(&config).unwrap();
    let mut settings: Configuration = serde_json::from_slice(&saved).unwrap();
    settings
        .target
        .issuers
        .get_mut("issuer")
        .unwrap()
        .authority
        .grants
        .get_mut("grant")
        .unwrap()
        .expires_at = now() - 1;
    f.target = settings.target.clone();
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    assert!(matches!(
        f.call(Action::File {
            job_id: job.job_id.clone(),
            path: path.to_str().unwrap().into(),
            offset: 0,
            max_bytes: 4096,
            expected_file_revision: None
        }),
        Response::Refused { .. }
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), total);
    f.target = serde_json::from_slice::<Configuration>(&saved)
        .unwrap()
        .target;
    fs::write(config, saved).unwrap();
    chunk(&mut f, 0);
    f.assert_no_side_effects();
    fs::remove_file(path).unwrap();
    fs::remove_dir(work).unwrap();
}
