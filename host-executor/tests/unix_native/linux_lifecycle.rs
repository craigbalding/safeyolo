//! Focused Linux lifecycle proof through the installed signed job/file routes.
use super::*;

fn install_operations(f: &mut Fixture, operations: BTreeMap<String, Operation>) {
    let path = f.root.join("target.json");
    let mut settings: Configuration = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    settings.target = common::target(f.target.target_id.clone(), operations, &f.key);
    f.target = settings.target.clone();
    fs::write(path, serde_json::to_vec(&settings).unwrap()).unwrap();
}

fn writer(f: &Fixture, mode: &str, directory: &Path) -> Operation {
    let mut op = f.target.package.operations["observe"].clone();
    op.execution.filesystem.write = vec![directory.to_str().unwrap().into()];
    op.execution.argv = [
        mode.into(),
        directory.to_str().unwrap().into(),
        std::process::id().to_string(),
        "0".into(),
    ]
    .into_iter()
    .map(|value| Word::Literal { value })
    .collect();
    op
}

fn file_chunk(f: &mut Fixture, id: &str, path: &Path, offset: u64) -> u64 {
    let response = f.call(Action::File {
        job_id: id.into(),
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
        panic!("selected partial file unavailable: {response:?}");
    };
    let data = STANDARD.decode(data_base64).unwrap();
    assert!(!data.is_empty());
    assert!(data.iter().all(|b| *b == b'Z'));
    total_bytes
}

#[test]
#[ignore = "requires the owned native Linux bubblewrap/cgroup fixture"]
fn installed_linux_persistent_descendants_keep_job_ownership_and_retained_files() {
    let mut f = fixture(20, 96 * 1024);
    let work = f.root.join("persistent-results");
    fs::create_dir(&work).unwrap();
    let modes = ["exit", "closed", "cancel", "timeout", "restart"];
    let mut operations = f.target.package.operations.clone();
    for mode in modes {
        let name = format!("linux-tree-{mode}");
        let mut op = writer(&f, &name, &work);
        op.execution.broader.insert(BroaderBound::ProcessVisibility);
        if mode == "timeout" {
            op.execution.resources.timeout_seconds = 2;
        }
        operations.insert(name, op);
    }
    install_operations(&mut f, operations);
    f.check_file_results();
    let check = Command::new(executor())
        .args(["check", "--config"])
        .arg(f.root.join("target.json"))
        .arg("--state")
        .arg(f.root.join("state"))
        .output()
        .unwrap();
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("EXPLICIT BROADER PROCESS VISIBILITY"));
    for mode in modes {
        let name = format!("linux-tree-{mode}");
        let (job, replay) = f.invoke(&name);
        let path = work.join(format!("{name}-result"));
        let pid_file = work.join(format!("{name}-pid"));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !pid_file.exists() || f.job(&job.job_id).output_bytes == 0 {
            assert!(Instant::now() < deadline, "background probe did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let pids: Vec<u32> = fs::read_to_string(pid_file)
            .unwrap()
            .split_whitespace()
            .map(|value| value.parse().unwrap())
            .collect();
        let [launcher, pid] = pids.as_slice() else {
            panic!("launcher/child identities")
        };
        // The launcher has returned, but its original cgroup still has a live,
        // session-escaped child. Inspect the actual host process, not kill(0).
        let group = f.cgroup.join(&job.job_id);
        while fs::read_to_string(group.join("cgroup.procs"))
            .unwrap()
            .lines()
            .any(|value| value == launcher.to_string())
        {
            assert!(Instant::now() < deadline, "launcher did not actually exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert_ne!(
            stat.split_once(") ").unwrap().1.split_whitespace().next(),
            Some("Z")
        );
        assert!(
            fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .unwrap()
                .contains(&job.job_id)
        );
        assert_eq!(
            fs::read_to_string(group.join("memory.max")).unwrap().trim(),
            "67108864"
        );
        assert_eq!(
            fs::read_to_string(group.join("pids.max")).unwrap().trim(),
            "12"
        );
        let running = f.job(&job.job_id);
        assert_eq!(running.state, JobState::Running, "{running:?}");
        let blocked = f.invocation(&name);
        assert!(
            matches!(f.call(Action::Invoke { invocation: blocked }), Response::Refused { refusal } if refusal.code == RefusalCode::Budget)
        );
        assert_eq!(fs::read(&path).unwrap(), b"retained child result\n");
        match mode {
            "exit" | "closed" => {
                fs::write(work.join("finish"), b"finish").unwrap();
            }
            "cancel" => {
                assert!(matches!(
                    f.call(Action::Cancel {
                        job_id: job.job_id.clone(),
                        expected_revision: running.revision,
                    }),
                    Response::Job { .. }
                ));
            }
            "restart" => {
                f.server.kill().unwrap();
                f.server.wait().unwrap();
                assert!(
                    fs::read_to_string(group.join("cgroup.events"))
                        .unwrap()
                        .contains("populated 1")
                );
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
                assert_ne!(
                    stat.split_once(") ").unwrap().1.split_whitespace().next(),
                    Some("Z")
                );
                f.server = start(&f.root);
            }
            _ => (),
        }
        let result = f.terminal(&job.job_id);
        eprintln!("{name}: {result:?}");
        if mode == "restart" {
            assert_eq!(result.state, JobState::Uncertain);
            assert!(result.detail.contains("observed quiescence"));
        } else {
            let native = result.native.as_ref().unwrap();
            assert!(native.processes_stopped);
            assert_eq!(
                native.termination_reason,
                match mode {
                    "cancel" => "cancelled",
                    "timeout" => "timeout",
                    _ => "exited",
                }
            );
            assert_eq!(
                result.state,
                match mode {
                    "cancel" => JobState::Cancelled,
                    "timeout" => JobState::Failed,
                    _ => JobState::Completed,
                }
            );
        }
        assert!(
            !f.cgroup.join(&job.job_id).exists(),
            "release requires cgroup quiescence"
        );
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            assert_eq!(
                stat.split_once(") ").unwrap().1.split_whitespace().next(),
                Some("Z")
            );
        }
        let expected: &[u8] = if matches!(mode, "exit" | "closed") {
            fs::remove_file(work.join("finish")).unwrap();
            b"retained child result\nfinished after launcher\n"
        } else {
            b"retained child result\n"
        };
        // Retrieval itself includes a real restart and refusal of stale and
        // outside paths. No workload is dispatched a second time.
        f.assert_file_result(&job.job_id, &path, expected);
        let before = f.job(&job.job_id);
        assert!(matches!(
            f.call_bytes(Verb::Invoke, &replay),
            Response::Job { .. }
        ));
        assert_eq!(f.job(&job.job_id).revision, before.revision);
    }
    // Existing narrow grants retain their separate PID namespace and refusal
    // controls; the broader profile did not grant writes or IPC to this recipe.
    let (job, _) = f.invoke("observe");
    assert_eq!(f.terminal(&job.job_id).state, JobState::Completed);
    f.assert_no_side_effects();
}

#[test]
#[ignore = "requires an empty owned tmpfs <=32MiB at SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM"]
fn installed_linux_host_filesystem_full_retains_partial_file_and_error_across_restart() {
    use std::os::unix::ffi::OsStrExt;
    let filesystem = PathBuf::from(
        std::env::var_os("SAFEYOLO_HOST_EXECUTOR_FULL_FILESYSTEM")
            .expect("provide bounded owned tmpfs"),
    );
    let name = std::ffi::CString::new(filesystem.as_os_str().as_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    assert_eq!(unsafe { libc::statfs(name.as_ptr(), stat.as_mut_ptr()) }, 0);
    let stat = unsafe { stat.assume_init() };
    assert_eq!(
        stat.f_type,
        libc::TMPFS_MAGIC,
        "never exhaust a shared host filesystem"
    );
    assert!(stat.f_blocks * stat.f_bsize as u64 <= 32 * 1024 * 1024);
    assert!(stat.f_bavail * stat.f_bsize as u64 >= 1024 * 1024);
    let mut f = fixture(8, 32 * 1024);
    let work = filesystem.join(f.root.file_name().unwrap());
    fs::create_dir(&work).unwrap();
    let mut operations = f.target.package.operations.clone();
    operations.insert(
        "linux-file-full".into(),
        writer(&f, "linux-file-full", &work),
    );
    install_operations(&mut f, operations);
    let (job, replay) = f.invoke("linux-file-full");
    let result = f.terminal(&job.job_id);
    eprintln!("actual host filesystem full: {result:?}");
    assert_eq!(result.state, JobState::Failed);
    let native = result.native.as_ref().unwrap();
    assert_eq!(native.exit_code, Some(28));
    assert!(native.processes_stopped && !native.output_truncated);
    let path = work.join("partial");
    let total = fs::metadata(&path).unwrap().len();
    assert!(total > 0 && total < 64 * 1024 * 1024);
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: job.job_id.clone(),
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("original failure output must be retained")
    };
    let original = STANDARD.decode(&data_base64).unwrap();
    assert!(
        String::from_utf8_lossy(&original)
            .contains(&format!("host_file_failure_errno=28 partial_bytes={total}"))
    );
    assert_eq!(file_chunk(&mut f, &job.job_id, &path, 0), total);
    f.restart();
    assert_eq!(file_chunk(&mut f, &job.job_id, &path, total - 4096), total);
    assert_eq!(f.job(&job.job_id).state, JobState::Failed);
    let Response::Output { data_base64, .. } = f.call(Action::Output {
        job_id: job.job_id.clone(),
        offset: 0,
        max_bytes: 4096,
    }) else {
        panic!("failure output after restart")
    };
    assert_eq!(STANDARD.decode(data_base64).unwrap(), original);
    assert!(matches!(
        f.call_bytes(Verb::Invoke, &replay),
        Response::Job { .. }
    ));
    // Expiry removes retrieval authority without deleting the retained file.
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
            expected_file_revision: None,
        }),
        Response::Refused { .. }
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), total);
    f.target = serde_json::from_slice::<Configuration>(&saved)
        .unwrap()
        .target;
    fs::write(config, saved).unwrap();
    assert_eq!(file_chunk(&mut f, &job.job_id, &path, 0), total);
    f.assert_no_side_effects();
    fs::remove_file(path).unwrap();
    fs::remove_dir(work).unwrap();
}
