//! Trusted one-shot helper for placing a job in its own launchd coalition.
//! Admission stays in the existing executor. The helper receives only an already
//! admitted command and descriptors after its coalition is durably recorded.
use super::*;
use coalition::{Launch, LaunchdJob};
use std::{
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    process::{Command, Stdio},
};

fn descriptors(stream: &UnixStream, files: &[i32]) -> Result<(), Refusal> {
    let mut byte = [1u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let length = unsafe { libc::CMSG_SPACE(std::mem::size_of_val(files) as u32) } as usize;
    // usize storage keeps cmsghdr aligned on both native architectures.
    let mut control = vec![0usize; length.div_ceil(std::mem::size_of::<usize>())];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = length as u32;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(files) as u32);
        std::ptr::copy_nonoverlapping(
            files.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(header),
            std::mem::size_of_val(files),
        );
    }
    require(
        unsafe { libc::sendmsg(stream.as_raw_fd(), &message, 0) } == 1,
        RefusalCode::Unavailable,
        "could not pass admitted job descriptors to launchd helper",
    )
}

fn receive(stream: &UnixStream) -> Result<Vec<File>, Refusal> {
    let mut byte = [0u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 16];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as u32;
    require(
        unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, 0) } == 1
            && message.msg_flags & libc::MSG_CTRUNC == 0,
        RefusalCode::Unavailable,
        "admitted job descriptor transfer is incomplete",
    )?;
    let mut files = Vec::new();
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        require(
            !header.is_null()
                && (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS,
            RefusalCode::Unavailable,
            "admitted job descriptors missing",
        )?;
        let count = ((*header).cmsg_len - libc::CMSG_LEN(0)) as usize / std::mem::size_of::<i32>();
        require(
            (2..=3).contains(&count),
            RefusalCode::Unavailable,
            "invalid admitted descriptor count",
        )?;
        let fds = libc::CMSG_DATA(header).cast::<i32>();
        for n in 0..count {
            let fd = *fds.add(n);
            let file = File::from_raw_fd(fd);
            require(
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == 0,
                RefusalCode::Unavailable,
                "could not protect received descriptor",
            )?;
            files.push(file);
        }
    }
    Ok(files)
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(super) fn spawn(
    args: &[String],
    environment: &std::collections::BTreeMap<String, String>,
    cwd: &str,
    listener: Option<i32>,
    root: &Path,
    job_id: &str,
    ledger: &Arc<Mutex<Ledger>>,
) -> Result<MacChild, Refusal> {
    coalition::validate()?;
    let label = format!("org.safeyolo.job.{}", &hash(job_id.as_bytes())[..32]);
    let uid = unsafe { libc::geteuid() };
    let gui = format!("gui/{uid}");
    let domain = if Command::new("/bin/launchctl")
        .args(["print", &gui])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(unavailable)?
        .success()
    {
        gui
    } else {
        format!("user/{uid}")
    };
    let service = format!("{domain}/{label}");
    let mut nonce = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(unavailable)?;
    let socket_root = PathBuf::from(format!(
        "/private/tmp/safeyolo-job-{}",
        hash(&nonce)[..24].to_owned()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&socket_root)
        .map_err(unavailable)?;
    // The short private path avoids Darwin's small sockaddr_un pathname limit.
    let socket = socket_root.join("launch");
    let result = (|| {
        let accept = UnixListener::bind(&socket).map_err(unavailable)?;
        accept.set_nonblocking(true).map_err(unavailable)?;
        let plist = root.join(format!("{job_id}.launch.plist"));
        let executable = std::env::current_exe().map_err(unavailable)?;
        let source = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array><string>{}</string><string>--macos-job</string><string>{}</string></array><key>RunAtLoad</key><true/><key>LaunchOnlyOnce</key><true/><key>AbandonProcessGroup</key><true/></dict></plist>",
            xml(&executable.to_string_lossy()),
            xml(&socket.to_string_lossy())
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&plist)
            .map_err(unavailable)?;
        file.write_all(source.as_bytes()).map_err(unavailable)?;
        file.sync_all().map_err(unavailable)?;
        let bootstrap = Command::new("/bin/launchctl")
            .arg("bootstrap")
            .arg(&domain)
            .arg(&plist)
            .output()
            .map_err(unavailable)?;
        require(
            bootstrap.status.success(),
            RefusalCode::Unavailable,
            &format!(
                "cannot create native job in launchd {domain}: {}",
                String::from_utf8_lossy(&bootstrap.stderr)
            ),
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match accept.accept() {
                Ok(stream) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    require(
                        Instant::now() < deadline,
                        RefusalCode::Unavailable,
                        "launchd job helper did not connect; no workload was admitted to it",
                    )?;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(unavailable(e)),
            }
        };
        let mut pid = 0i32;
        let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
        require(
            unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    0,
                    2,
                    (&mut pid as *mut i32).cast(),
                    &mut size,
                )
            } == 0
                && pid > 0
                && size as usize == std::mem::size_of_val(&pid),
            RefusalCode::Unavailable,
            "launchd helper peer identity unavailable",
        )?;
        let printed = Command::new("/bin/launchctl")
            .args(["print", &service])
            .output()
            .map_err(unavailable)?;
        require(
            printed.status.success()
                && String::from_utf8_lossy(&printed.stdout)
                    .lines()
                    .any(|line| line.trim() == format!("pid = {pid}")),
            RefusalCode::Unavailable,
            "connected helper does not match the selected launchd job",
        )?;
        let id = coalition::process_coalition(pid as u32)?
            .ok_or_else(|| unavailable("launchd helper coalition missing"))?;
        require(
            coalition::process_coalition(std::process::id())? != Some(id),
            RefusalCode::Unavailable,
            "launchd did not isolate the job from the executor coalition",
        )?;
        let scope = MacCoalition { id, service };
        let mut process =
            birth(pid as u32)?.ok_or_else(|| unavailable("launchd helper identity missing"))?;
        process.macos_coalition = Some(scope.clone());
        // The helper cannot spawn until after this durable ownership capture.
        ledger
            .lock()
            .map_err(unavailable)?
            .attach_process(job_id, process.clone())?;
        let (pipes, writes) = output_pipes()?;
        let mut fds = writes.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>();
        fds.extend(listener);
        descriptors(&stream, &fds)?;
        let payload = serde_json::to_vec(&Launch {
            args: args.to_vec(),
            environment: environment.clone(),
            cwd: cwd.into(),
            listener: listener.is_some(),
        })
        .map_err(unavailable)?;
        stream
            .write_all(&(payload.len() as u64).to_ne_bytes())
            .map_err(unavailable)?;
        stream.write_all(&payload).map_err(unavailable)?;
        Ok(MacChild {
            pid: pid as u32,
            pipes,
            reaped: false,
            launch: Some(LaunchdJob::new(scope, stream)?),
            birth: Some(process),
        })
    })();
    // The live stream owns the handshake after acceptance. No pathname is
    // needed by the workload or by recovery.
    let _ = fs::remove_file(socket);
    let _ = fs::remove_dir(socket_root);
    result
}

pub(super) fn helper(path: &str) -> Result<(), Refusal> {
    let mut stream = UnixStream::connect(path).map_err(unavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(unavailable)?;
    let mut files = receive(&stream)?;
    let mut size = [0u8; 8];
    stream.read_exact(&mut size).map_err(unavailable)?;
    let length = u64::from_ne_bytes(size);
    require(
        length <= 16 * 1024 * 1024,
        RefusalCode::Budget,
        "admitted launch payload exceeds the native request limit",
    )?;
    let mut bytes = vec![0u8; length as usize];
    stream.read_exact(&mut bytes).map_err(unavailable)?;
    let launch: Launch = serde_json::from_slice(&bytes).map_err(unavailable)?;
    require(
        files.len() == if launch.listener { 3 } else { 2 } && !launch.args.is_empty(),
        RefusalCode::Unavailable,
        "admitted launch descriptors or command missing",
    )?;
    let listener = if launch.listener { files.pop() } else { None };
    let stderr = files.pop().unwrap();
    let stdout = files.pop().unwrap();
    let mut command = Command::new(&launch.args[0]);
    command
        .args(&launch.args[1..])
        .env_clear()
        .envs(&launch.environment)
        .current_dir(&launch.cwd)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    let listener_fd = listener.as_ref().map(AsRawFd::as_raw_fd);
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = listener_fd {
                if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(unavailable)?;
    drop(listener);
    let status = child.wait().map_err(unavailable)?.into_raw();
    stream
        .write_all(&status.to_ne_bytes())
        .map_err(unavailable)?;
    // Remain a known trusted member until the executor finishes observation.
    // A lost controller closes the stream; recovery owns the retained coalition.
    stream.set_read_timeout(None).map_err(unavailable)?;
    let mut ack = [0u8; 1];
    let _ = stream.read(&mut ack);
    Ok(())
}
