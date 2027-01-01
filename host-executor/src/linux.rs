//! Linux execution with a private cgroup and bubblewrap namespaces. This path
//! supports selected file reads and writes under the executor's identity.
//! TCP uses explicitly broader address/port authority with separate direction gates.
//! Only the pinned native service client receives its fixed manager channel.
use crate::*;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command as ProcessCommand, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

pub mod landlock;
mod runtime_files;
mod writes;

pub fn platform_capabilities() -> crate::enrolment::PlatformCapabilities {
    let landlock_abi = landlock::probe_abi().ok();
    let linux_tcp_bind_port_enforcement = landlock::probe_tcp_port_enforcement().is_ok();
    crate::enrolment::PlatformCapabilities {
        landlock_abi,
        linux_tcp_bind_port_enforcement,
    }
}

#[derive(Clone, Copy, Default)]
struct TcpAccess {
    connect: bool,
    listen: bool,
    ordinary_outbound: bool,
}

impl TcpAccess {
    fn selected(operation: &Operation) -> Self {
        let ordinary_outbound = operation
            .execution
            .broader
            .contains(&BroaderBound::LinuxOrdinaryOutbound);
        Self {
            connect: ordinary_outbound,
            ordinary_outbound,
            listen: !operation.execution.network.listeners.is_empty(),
        }
    }

    fn enabled(self) -> bool {
        self.connect || self.listen
    }
}

pub(crate) fn network_enforcement_with_port_filter(
    operation: &Operation,
    enforce_tcp_ports: bool,
) -> Vec<String> {
    let tcp = TcpAccess::selected(operation);
    if !tcp.enabled() {
        return vec![if operation.execution.delegated_services.is_empty() {
            if operation.execution.network.listener_handoff.is_some() {
                "Socket creation and outbound connects are denied. The workload can accept connections on its inherited listener, which retains the target network context; its own network namespace remains separate.".into()
            } else {
                "Network namespace is disconnected; socket creation is denied.".into()
            }
        } else {
            "Disconnected network namespace; only the fixed trusted OS client's Unix service channel is permitted.".into()
        }];
    }
    if tcp.ordinary_outbound {
        return vec![
            "TCP, UDP and ping · Any reachable destination".into(),
            "Shares the host network namespace, including host-local services. No TCP listen or accept, raw sockets or Unix sockets. UDP clients can receive datagrams on their automatically assigned local port.".into(),
        ];
    }
    if enforce_tcp_ports {
        let ports = landlock::TcpBindPorts::from_listeners(&operation.execution.network.listeners);
        return vec![
            format!(
                "TCP connect={}, listen/accept={}; IPv4/IPv6 stream sockets only. Linux Landlock ABI v4+ enforces TCP bind ports [{}]; outbound connect is denied by seccomp and Landlock.",
                tcp.connect,
                tcp.listen,
                ports.describe()
            ),
            "EXPLICIT BROADER NETWORK/IPC: the workload shares the target executor's network namespace. Landlock ABI v4+ enforces the declared TCP bind ports (failing closed at launch if Landlock v4 is unavailable), not bind IP addresses or network interfaces — a workload may bind those ports on any interface accessible to the target account. Exact IP+port pinning requires listener_handoff. Other socket families, UDP and raw sockets remain denied.".into(),
            "Target routing, firewall, VPN, proxy and service permissions remain effective. The executor does not mediate workload TCP through the issuing instance's proxy, infer application authentication/TLS, or prove binding, readiness, publication or audience reachability. Program behavior and unobserved forwarding remain unknown.".into(),
        ];
    }
    vec![
        format!("TCP connect={}, listen/accept={}; IPv4/IPv6 stream sockets only. Destinations do not confer listen/accept permission, and listeners do not confer connect permission.", tcp.connect, tcp.listen),
        "EXPLICIT BROADER NETWORK/IPC: the workload shares the target executor's network namespace. Declared hosts, local addresses and ports describe the selected action; this profile does not enforce those address or port restrictions. Each permitted direction reaches any TCP endpoint accessible to the target account, including host-local services. Binding a local source address is permitted. Other socket families, UDP and raw sockets remain denied.".into(),
        "Target routing, firewall, VPN, proxy and service permissions remain effective. The executor does not mediate workload TCP through the issuing instance's proxy, infer application authentication/TLS, or prove binding, readiness, publication or audience reachability. Program behavior and unobserved forwarding remain unknown.".into(),
    ]
}

pub(crate) fn process_enforcement(operation: &Operation) -> Vec<String> {
    if !operation
        .execution
        .broader
        .contains(&BroaderBound::ProcessVisibility)
        || !operation.execution.delegated_services.is_empty()
    {
        return Vec::new();
    }
    vec![
        "EXPLICIT BROADER PROCESS VISIBILITY: the workload shares the host PID namespace; host /proc is not mounted implicitly. Signalling processes and inspecting/changing another process's limits, memory or descriptors are denied. Descendants remain in the private memory/pids cgroup after their launcher exits.".into(),
        "The job remains running and holds its concurrency reservation until the cgroup is empty, cancellation or its admitted deadline. The exit code describes the launcher, not every descendant. Executor interruption can lose stream bytes and exit status; restart terminates the old cgroup and reports an uncertain outcome after observing quiescence. Selected host files are not deleted.".into(),
    ]
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxRuntime {
    pub bubblewrap: PathBuf,
    pub bubblewrap_sha256: String,
    /// A dedicated, operator-delegated cgroup v2 subtree for this target.
    pub cgroup: PathBuf,
    pub executable_bytes: u64,
    /// Require Linux Landlock ABI v4+ exact TCP bind port enforcement for
    /// self-bound TCP listeners. Set automatically during enrolment when the
    /// target kernel attests Landlock ABI v4+, or configured explicitly. Fails
    /// closed at validation and launch if Landlock v4 is unavailable.
    #[serde(default)]
    pub enforce_tcp_ports: bool,
}

fn unavailable(error: impl std::fmt::Display) -> Refusal {
    Refusal {
        code: RefusalCode::Unavailable,
        message: format!("Linux execution: {error}"),
    }
}

pub use crate::now;

fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
}

fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Hold a bounded, sealed snapshot of the verified executable. Replacing or
/// modifying its original inode cannot change the bytes subsequently launched.
fn executable(path: &Path, expected: &str, max: u64) -> Result<File, Refusal> {
    snapshot(path, expected, max, true)
}

fn snapshot(path: &Path, expected: &str, max: u64, executable: bool) -> Result<File, Refusal> {
    require(
        absolute(path) && max > 0 && max <= isize::MAX as u64,
        RefusalCode::Unavailable,
        "executable needs an absolute path and finite snapshot ceiling",
    )?;
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(unavailable)?;
    let metadata = source.metadata().map_err(unavailable)?;
    require(
        metadata.is_file()
            && (!executable || metadata.mode() & 0o111 != 0)
            && metadata.len() <= max,
        RefusalCode::Unavailable,
        "executable must be an executable regular file within the snapshot ceiling",
    )?;
    let mut bytes = Vec::new();
    source
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unavailable)?;
    require(
        bytes.len() as u64 <= max && hash(&bytes) == expected,
        RefusalCode::Stale,
        "executable or dependency content differs from adoption",
    )?;
    // SAFETY: the NUL-terminated constant lives through the call. The returned
    // descriptor has one File owner and is closed on all error paths.
    let fd = unsafe {
        libc::memfd_create(
            c"safeyolo-executable".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    let mut snapshot = unsafe { File::from_raw_fd(fd) };
    snapshot.write_all(&bytes).map_err(unavailable)?;
    snapshot.seek(SeekFrom::Start(0)).map_err(unavailable)?;
    // SAFETY: fd is owned above; these fcntl operations take integer arguments.
    if unsafe {
        libc::fcntl(
            fd,
            libc::F_ADD_SEALS,
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
        )
    } < 0
    {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    Ok(snapshot)
}

fn dependency_snapshot(
    operation: &Operation,
    path: &str,
    dependency: &Dependency,
) -> Result<File, Refusal> {
    let path = Path::new(path);
    require(
        absolute(path)
            && path.canonicalize().map_err(unavailable)? == path
            && path != Path::new(&operation.execution.executable)
            && operation
                .execution
                .filesystem
                .read
                .iter()
                .any(|read| path.starts_with(read)),
        RefusalCode::Unavailable,
        "dependency paths must be canonical absolute paths inside adopted reads and distinct from the executable; alias closure is not a pinned dependency guarantee",
    )?;
    snapshot(path, &dependency.sha256, dependency.bytes, false)
}

impl LinuxRuntime {
    pub fn enforces_tcp_bind_ports(&self, operation: &Operation) -> bool {
        let tcp = TcpAccess::selected(operation);
        tcp.listen
            && !tcp.ordinary_outbound
            && (self.enforce_tcp_ports || operation.execution.network.enforce_tcp_bind_ports)
    }

    pub(crate) fn network_enforcement(&self, operation: &Operation) -> Vec<String> {
        network_enforcement_with_port_filter(operation, self.enforces_tcp_bind_ports(operation))
    }

    fn write_mounts(
        &self,
        paths: &[String],
        protected: &[PathBuf],
    ) -> Result<Vec<writes::WriteMount>, Refusal> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut protected = protected.to_vec();
        protected.push(self.cgroup.clone());
        protected.push(self.bubblewrap.canonicalize().map_err(unavailable)?);
        protected.extend(runtime_files::dependencies(&self.bubblewrap)?);
        writes::open(paths, &protected)
    }

    /// Pure filesystem validation: never run an adopted command for discovery,
    /// qualification, startup or reload. Every entry uses the same validation.
    pub fn validate(&self, target: &Target, protected: &[PathBuf]) -> Result<(), Refusal> {
        target.validate().map_err(unavailable)?;
        require(
            absolute(&self.cgroup)
                && self.cgroup.canonicalize().map_err(unavailable)? == self.cgroup,
            RefusalCode::Unavailable,
            "cgroup subtree must be a canonical absolute path",
        )?;
        let metadata = fs::metadata(&self.cgroup).map_err(unavailable)?;
        // SAFETY: identity accessors have no pointer arguments.
        let uid = unsafe { libc::geteuid() };
        require(
            metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0,
            RefusalCode::Unavailable,
            "cgroup subtree must be executor-owned and not writable by another account",
        )?;
        let fs_name = std::ffi::CString::new(self.cgroup.as_os_str().as_encoded_bytes())
            .map_err(unavailable)?;
        let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: both pointers are valid through statfs; status is read only
        // after successful initialization by the kernel.
        if unsafe { libc::statfs(fs_name.as_ptr(), status.as_mut_ptr()) } != 0 {
            return Err(unavailable(std::io::Error::last_os_error()));
        }
        require(
            unsafe { status.assume_init() }.f_type == 0x63677270,
            RefusalCode::Unavailable,
            "memory, task and cleanup enforcement require a real cgroup v2 filesystem",
        )?;
        self.validate_migration()?;
        let controls =
            fs::read_to_string(self.cgroup.join("cgroup.subtree_control")).map_err(unavailable)?;
        require(
            ["memory", "pids"]
                .iter()
                .all(|name| controls.split_whitespace().any(|s| s == *name)),
            RefusalCode::Unavailable,
            "delegated cgroup needs enabled memory and pids controllers",
        )?;
        executable(
            &self.bubblewrap,
            &self.bubblewrap_sha256,
            self.executable_bytes,
        )?;
        for operation in target.package.operations.values() {
            self.validate_operation(operation, protected)?;
        }
        Ok(())
    }

    fn validate_migration(&self) -> Result<(), Refusal> {
        let memberships = fs::read_to_string("/proc/self/cgroup").map_err(unavailable)?;
        let current = memberships
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or_else(|| unavailable("unified current cgroup observation is missing"))?;
        let mounts = mounts()?;
        let mount = mounts
            .iter()
            .filter(|m| m.filesystem == "cgroup2" && self.cgroup.starts_with(&m.path))
            .max_by_key(|m| m.path.components().count())
            .ok_or_else(|| unavailable("selected cgroup filesystem is not visible"))?;
        let relative = Path::new(current).strip_prefix(&mount.root).map_err(|_| {
            unavailable("current cgroup is outside the visible delegated hierarchy")
        })?;
        let current = mount.path.join(relative);
        let common = self
            .cgroup
            .ancestors()
            .find(|path| current.starts_with(path))
            .ok_or_else(|| {
                unavailable("current and selected cgroups have no visible common ancestor")
            })?;
        // Linux checks this permission on migration in addition to the target
        // cgroup.procs. Opening for write checks access but moves no process.
        OpenOptions::new().write(true).custom_flags(libc::O_CLOEXEC)
            .open(common.join("cgroup.procs"))
            .map_err(|error| unavailable(format!("cannot place jobs from current cgroup {} into {}: common-ancestor cgroup.procs {}: {error}; launch this executor within its properly delegated hierarchy", current.display(), self.cgroup.display(), common.display())))?;
        Ok(())
    }

    fn validate_operation(
        &self,
        operation: &Operation,
        protected: &[PathBuf],
    ) -> Result<(), Refusal> {
        let execution = &operation.execution;
        let service = crate::unix_services::validate(operation)?;
        let endpoint = crate::endpoints::validate(operation)?;
        let tcp = TcpAccess::selected(operation);
        require(
            service
                || execution.broader.iter().all(|b| {
                    matches!(
                        b,
                        BroaderBound::NetworkIpc
                            | BroaderBound::LinuxOrdinaryOutbound
                            | BroaderBound::ProcessVisibility
                    )
                }),
            RefusalCode::Unavailable,
            "this Linux profile supports selected filesystem/process bounds, broader process_visibility for descendants that outlive their launcher, and explicit broader TCP network authority; other broader profiles are unavailable",
        )?;
        require(
            !tcp.enabled() || execution.broader.contains(&BroaderBound::NetworkIpc),
            RefusalCode::Unavailable,
            "Linux TCP requires explicit broader network_ipc authority: bind IP address/interface restrictions are not enforced by self-bound TCP (use listener_handoff for exact IP+port pinning); adopt matching issuer and target scopes or retain disconnected execution",
        )?;
        if execution.network.enforce_tcp_bind_ports {
            require(
                !execution.network.listeners.is_empty() && !tcp.ordinary_outbound,
                RefusalCode::Unavailable,
                "exact TCP bind port enforcement requires declared self-bound TCP listeners and is separate from ordinary outbound",
            )?;
        }
        require(
            execution
                .network
                .destinations
                .iter()
                .all(|d| matches!(d.transport, NetworkTransport::Tcp | NetworkTransport::Udp))
                && execution
                    .network
                    .listeners
                    .iter()
                    .all(|l| matches!(l.transport, NetworkTransport::Tcp)),
            RefusalCode::Unavailable,
            "Linux destination entries support TCP/UDP; self-bound listeners use TCP",
        )?;
        if self.enforces_tcp_bind_ports(operation) {
            landlock::probe_tcp_port_enforcement().map_err(|reason| {
                unavailable(format!(
                    "exact TCP bind port enforcement requires Linux Landlock ABI v4+ (no silent downgrade to unrestricted TCP): {reason}"
                ))
            })?;
        }
        require(
            execution.network.destinations.is_empty() || tcp.ordinary_outbound,
            RefusalCode::Unavailable,
            "select linux_ordinary_outbound for Linux outbound networking; destination entries describe intent",
        )?;
        if tcp.ordinary_outbound {
            require(
                !tcp.listen
                    && execution.network.listener_handoff.is_none()
                    && !endpoint
                    && !service,
                RefusalCode::Unavailable,
                "ordinary outbound is a separate profile from listeners and fixed service helpers",
            )?;
            for (family, protocol) in [
                (libc::AF_INET, libc::IPPROTO_ICMP),
                (libc::AF_INET6, libc::IPPROTO_ICMPV6),
            ] {
                let fd = unsafe {
                    libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, protocol)
                };
                if fd < 0 {
                    return Err(unavailable(format!(
                        "ordinary outbound requires IPv4 and IPv6 ping sockets for the executor: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                unsafe { libc::close(fd) };
            }
        }
        // SAFETY: these identity accessors have no pointer arguments. getgroups
        // is given a vector sized by its immediately preceding count query.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count < 0 {
            return Err(unavailable(std::io::Error::last_os_error()));
        }
        let mut groups = vec![0; count as usize];
        let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if actual < 0 {
            return Err(unavailable(std::io::Error::last_os_error()));
        }
        groups.truncate(actual as usize);
        let mut expected: Vec<u32> = execution
            .identity
            .groups
            .iter()
            .map(|v| v.parse().map_err(unavailable))
            .collect::<Result<_, _>>()?;
        groups.sort_unstable();
        groups.dedup();
        expected.sort_unstable();
        expected.dedup();
        require(
            execution.identity.principal == uid.to_string()
                && groups == expected
                && groups.contains(&gid),
            RefusalCode::Unavailable,
            "this backend retains this executor host UID and all its supplementary host GIDs; identity cannot select another account or a group subset",
        )?;
        require(
            service || execution.network.ipc.is_empty() && execution.delegated_services.is_empty(),
            RefusalCode::Unavailable,
            "Unix IPC requires the fixed native OS service client profile; direct TCP does not grant IPC or service-manager authority",
        )?;
        let mut protected = protected.to_vec();
        protected.push(self.cgroup.clone());
        self.write_mounts(&execution.filesystem.write, &protected)?;
        let mounts = mounts()?;
        for endpoint in &execution.network.ipc {
            let IpcEndpoint::UnixSocket { path } = endpoint else {
                return Err(unavailable(
                    "Linux service control needs its native Unix socket",
                ));
            };
            let path = Path::new(path);
            require(
                absolute(path)
                    && path.canonicalize().map_err(unavailable)? == path
                    && fs::symlink_metadata(path)
                        .map_err(unavailable)?
                        .file_type()
                        .is_socket()
                    && !protected
                        .iter()
                        .any(|p| path.starts_with(p) || p.starts_with(path)),
                RefusalCode::Unavailable,
                "service channel must be a canonical socket outside executor state",
            )?;
            validate_read_mounts(path, &protected, &mounts)?;
        }
        let mut read_paths = execution.filesystem.read.clone();
        if endpoint {
            read_paths.extend(crate::endpoints::runtime_reads());
        }
        for path in &read_paths {
            let path = Path::new(path);
            require(
                absolute(path),
                RefusalCode::Unavailable,
                "filesystem reads need absolute paths without parent traversal",
            )?;
            let canonical = path.canonicalize().map_err(unavailable)?;
            require(
                !protected
                    .iter()
                    .any(|p| canonical.starts_with(p) || p.starts_with(&canonical)),
                RefusalCode::Unavailable,
                "filesystem scope exposes executor state, configuration or cgroup authority",
            )?;
            validate_read_mounts(&canonical, &protected, &mounts)?;
            let meta = fs::metadata(&canonical).map_err(unavailable)?;
            require(
                meta.is_file() || meta.is_dir(),
                RefusalCode::Unavailable,
                "read scope must name a regular file or directory",
            )?;
        }
        require(
            absolute(Path::new(&execution.working_directory)),
            RefusalCode::Unavailable,
            "working directory must be absolute",
        )?;
        executable(
            Path::new(&execution.executable),
            &execution.executable_sha256,
            self.executable_bytes,
        )?;
        for (path, dependency) in &execution.dependencies {
            dependency_snapshot(operation, path, dependency)?;
        }
        Ok(())
    }

    pub fn reconcile(&self, ledger: &mut Ledger) -> Result<(), Refusal> {
        for receipt in ledger.recover(now())? {
            let path = self.cgroup.join(&receipt.job_id);
            if path.exists() {
                fs::write(path.join("cgroup.kill"), b"1").map_err(unavailable)?;
                let deadline = Instant::now() + Duration::from_secs(5);
                while !empty(&path)? && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                require(
                    empty(&path)?,
                    RefusalCode::Unavailable,
                    "prior job cgroup remains populated; reservation retained",
                )?;
                fs::remove_dir(&path).map_err(unavailable)?;
            }
            ledger.confirm_quiescent(&receipt.job_id, now(), "dedicated cgroup absent or observed unpopulated after cgroup.kill; prior side effects/exit remain unknown")?;
        }
        Ok(())
    }

    pub fn execute(
        &self,
        target: &Target,
        ledger: Arc<Mutex<Ledger>>,
        job_id: &str,
        protected: &[PathBuf],
    ) -> Result<(), Refusal> {
        crate::native::execute_job(target, ledger, job_id, |op, receipt, ledger| {
            self.run(op, receipt, ledger, protected)
        })
    }

    fn run(
        &self,
        operation: &Operation,
        receipt: &Receipt,
        ledger: &Arc<Mutex<Ledger>>,
        protected: &[PathBuf],
    ) -> Result<NativeObservation, Refusal> {
        let path = self.cgroup.join(&receipt.job_id);
        let mut group = None;
        let mut spawn_attempted = false;
        let result = (|| {
            // Keep descriptor 3 occupied while opening the adapter's other inputs.
            // Only the selected listener is duplicated into 3 in the child.
            let descriptor_three = operation
                .execution
                .network
                .listener_handoff
                .as_ref()
                .map(|_| File::open("/dev/null"))
                .transpose()
                .map_err(unavailable)?;
            // Pin and check the actual writable referents before creating a job.
            // The bind mounts use these descriptors, never a second path lookup.
            let writes = match self
                .validate_operation(operation, protected)
                .and_then(|()| self.write_mounts(&operation.execution.filesystem.write, protected))
            {
                Ok(writes) => writes,
                Err(error) => {
                    return Ok(crate::native::launch_refused(
                        "linux-bubblewrap-cgroup-v2",
                        error,
                    ));
                }
            };
            let listener = match crate::endpoints::bind_for_job(
                operation.execution.network.listener_handoff.as_ref(),
                ledger,
                &receipt.job_id,
            ) {
                Ok(listener) => listener,
                Err(error) => {
                    return Ok(crate::native::launch_refused(
                        "linux-bubblewrap-cgroup-v2",
                        error,
                    ));
                }
            };
            fs::create_dir(&path).map_err(unavailable)?;
            let group = group.insert(JobCgroup {
                path: path.clone(),
                child: None,
            });
            let swap_capped = set_cgroup_limits(
                &group.path,
                operation.execution.resources.memory_bytes,
                operation.execution.resources.processes,
                Path::new("/proc/meminfo"),
            )?;
            let attach = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(group.path.join("cgroup.procs"))
                .map_err(unavailable)?;
            let binary = executable(
                Path::new(&operation.execution.executable),
                &operation.execution.executable_sha256,
                self.executable_bytes,
            )?;
            let helper = executable(
                &self.bubblewrap,
                &self.bubblewrap_sha256,
                self.executable_bytes,
            )?;
            let service = crate::unix_services::validate(operation)?;
            let endpoint = crate::endpoints::validate(operation)?;
            let background = !service
                && operation
                    .execution
                    .broader
                    .contains(&BroaderBound::ProcessVisibility);
            let host_processes = service || background;
            let tcp = TcpAccess::selected(operation);
            let enforce_tcp_bind_ports = self.enforces_tcp_bind_ports(operation);
            let landlock_ruleset = if enforce_tcp_bind_ports {
                let ports =
                    landlock::TcpBindPorts::from_listeners(&operation.execution.network.listeners);
                Some(landlock::create_tcp_bind_ruleset(&ports)?)
            } else {
                None
            };
            let seccomp =
                socket_filter(service, tcp, endpoint, listener.is_some(), host_processes)?;
            let command = operation.command(&receipt.prepared.invocation.arguments)?;
            let mut native = ProcessCommand::new(format!("/proc/self/fd/{}", helper.as_raw_fd()));
            native
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            native.args([
                "--unshare-user",
                "--unshare-ipc",
                "--unshare-uts",
                "--disable-userns",
                "--assert-userns-disabled",
                "--new-session",
                "--die-with-parent",
                "--cap-drop",
                "ALL",
                "--clearenv",
            ]);
            if !tcp.enabled() && !endpoint {
                native.arg("--unshare-net");
            }
            if !host_processes {
                native.arg("--unshare-pid");
            }
            native.args([
                "--uid",
                &operation.execution.identity.principal,
                "--gid",
                &unsafe { libc::getegid() }.to_string(),
            ]);
            let mut reads = Vec::new();
            let mut read_paths = operation.execution.filesystem.read.clone();
            if endpoint {
                read_paths.extend(crate::endpoints::runtime_reads());
            }
            for path in &read_paths {
                let file = File::open(path).map_err(unavailable)?;
                native.args(["--ro-bind-fd", &file.as_raw_fd().to_string(), path]);
                reads.push(file);
            }
            for mount in &writes {
                native.args([
                    "--bind-fd",
                    &mount.file.as_raw_fd().to_string(),
                    &mount.path,
                ]);
            }
            for (path, dependency) in &operation.execution.dependencies {
                let file = dependency_snapshot(operation, path, dependency)?;
                native.args([
                    "--perms",
                    "0444",
                    "--ro-bind-data",
                    &file.as_raw_fd().to_string(),
                    path,
                ]);
                reads.push(file);
            }
            for endpoint in &operation.execution.network.ipc {
                let IpcEndpoint::UnixSocket { path } = endpoint else {
                    return Err(unavailable("unsupported Linux service socket"));
                };
                // O_PATH pins a Unix socket without connecting or running a probe.
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(path)
                    .map_err(unavailable)?;
                require(
                    file.metadata()
                        .map_err(unavailable)?
                        .file_type()
                        .is_socket(),
                    RefusalCode::Unavailable,
                    "service endpoint changed before launch",
                )?;
                native.args(["--ro-bind-fd", &file.as_raw_fd().to_string(), path]);
                reads.push(file);
            }
            native.args([
                "--perms",
                "0555",
                "--ro-bind-data",
                &binary.as_raw_fd().to_string(),
                &command.executable,
            ]);
            native.args([
                "--seccomp",
                &seccomp.as_raw_fd().to_string(),
                "--chdir",
                &command.working_directory,
            ]);
            for (key, value) in &command.environment {
                native.args(["--setenv", key, value]);
            }
            // The otherwise-empty namespace root is also read-only. Read-only bind
            // mounts alone would leave writable scratch in bubblewrap's root tmpfs.
            native.args(["--remount-ro", "/"]);
            native
                .arg("--")
                .arg(&command.executable)
                .args(&command.argv);
            let fds: Vec<i32> = reads
                .iter()
                .chain(writes.iter().map(|mount| &mount.file))
                .chain([&binary, &helper, &seccomp])
                .map(|f| f.as_raw_fd())
                .collect();
            let attach_fd = attach.as_raw_fd();
            let listener_fd = listener.as_ref().map(AsRawFd::as_raw_fd);
            let landlock_fd = landlock_ruleset.as_ref().map(AsRawFd::as_raw_fd);
            require(
                listener_fd.is_none() || (!fds.contains(&3) && landlock_fd != Some(3)),
                RefusalCode::Unavailable,
                "listener descriptor conflicts with a native launch input",
            )?;
            let parent = unsafe { libc::getpid() };
            // SAFETY: pre_exec uses only async-signal-safe syscalls and preallocated
            // values. Every workload starts in its cgroup before bwrap executes.
            unsafe {
                native.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                        || libc::getppid() != parent
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    if libc::write(attach_fd, b"0".as_ptr().cast(), 1) != 1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let zero = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    for fd in &fds {
                        if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if let Some(fd) = listener_fd
                    // dup2(fd, fd) preserves FD_CLOEXEC. Clear it even when
                    // a concurrently closed parent descriptor freed slot 3.
                    && (libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0)
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if let Some(ruleset_fd) = landlock_fd {
                        landlock::restrict_self(ruleset_fd)?;
                    }
                    Ok(())
                });
            }
            spawn_attempted = true;
            group.child = Some(native.spawn().map_err(|error| {
                unavailable(format!("place and launch the cgroup workload: {error}"))
            })?);
            drop((
                binary,
                helper,
                seccomp,
                landlock_ruleset,
                reads,
                writes,
                attach,
                listener,
                descriptor_three,
            ));
            let child = group.child.as_mut().expect("spawned child");
            let stdout = child.stdout.take().expect("piped stdout");
            let stderr = child.stderr.take().expect("piped stderr");
            // A bounded channel applies backpressure rather than accumulating output
            // in memory. Readers hold no ledger lock and stop when its receiver ends.
            let (tx, rx) = mpsc::sync_channel::<std::io::Result<Vec<u8>>>(2);
            let readers: Vec<_> = [Box::new(stdout) as Box<dyn Read + Send>, Box::new(stderr)]
                .into_iter()
                .map(|mut pipe| {
                    let tx = tx.clone();
                    std::thread::spawn(move || {
                        let mut bytes = [0; 4096];
                        loop {
                            match pipe.read(&mut bytes) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if tx.send(Ok(bytes[..n].to_vec())).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e));
                                    break;
                                }
                            }
                        }
                    })
                })
                .collect();
            drop(tx);
            let deadline =
                Instant::now() + Duration::from_secs(receipt.deadline.saturating_sub(now()));
            let mut status = None;
            let mut truncated = false;
            let mut reason = "exited";
            let mut output_open = true;
            loop {
                // Once both streams close, continue observing a live background
                // tree without spinning on the disconnected channel.
                if !output_open {
                    std::thread::sleep(Duration::from_millis(10));
                }
                match rx.recv_timeout(Duration::from_millis(10)) {
                    Ok(Ok(bytes)) => {
                        let take = ledger.lock().map_err(unavailable)?.append_output(
                            &receipt.job_id,
                            &bytes,
                            now(),
                        )?;
                        if take < bytes.len() {
                            truncated = true;
                            reason = "output_limit";
                            break;
                        }
                    }
                    Ok(Err(e)) => return Err(unavailable(e)),
                    Err(mpsc::RecvTimeoutError::Disconnected) => output_open = false,
                    Err(mpsc::RecvTimeoutError::Timeout) => (),
                }
                if ledger
                    .lock()
                    .map_err(unavailable)?
                    .observe(&receipt.job_id)?
                    .cancellation_requested
                {
                    reason = "cancelled";
                    break;
                }
                if Instant::now() >= deadline {
                    reason = "timeout";
                    break;
                }
                if status.is_none() {
                    status = group
                        .child
                        .as_mut()
                        .expect("spawned")
                        .try_wait()
                        .map_err(unavailable)?;
                }
                if status.is_some() && (!background || empty(&group.path)?) {
                    break;
                }
            }
            // A shared-PID job can outlive its launcher, but never its admitted
            // deadline/cancellation. Quiescence, not launcher exit, releases it.
            fs::write(group.path.join("cgroup.kill"), b"1").map_err(unavailable)?;
            let stop = Instant::now() + Duration::from_secs(5);
            while !empty(&group.path)? && Instant::now() < stop {
                std::thread::sleep(Duration::from_millis(10));
            }
            let quiescent = empty(&group.path)?;
            if quiescent {
                if status.is_none() {
                    status = Some(
                        group
                            .child
                            .as_mut()
                            .expect("spawned")
                            .wait()
                            .map_err(unavailable)?,
                    );
                }
                while output_open {
                    match rx.recv_timeout(Duration::from_millis(10)) {
                        Ok(Ok(bytes)) => {
                            let take = ledger.lock().map_err(unavailable)?.append_output(
                                &receipt.job_id,
                                &bytes,
                                now(),
                            )?;
                            truncated |= take < bytes.len();
                        }
                        Ok(Err(e)) => return Err(unavailable(e)),
                        Err(mpsc::RecvTimeoutError::Disconnected) => output_open = false,
                        Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= stop => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => (),
                    }
                }
            }
            drop(rx);
            // Readers are guaranteed EOF only after observed cgroup quiescence.
            if quiescent {
                for reader in readers {
                    reader
                        .join()
                        .map_err(|_| unavailable("output reader failed"))?;
                }
            }
            let mut result = NativeObservation {
            backend: "linux-bubblewrap-cgroup-v2".into(),
            enforcement: vec!["opened read-only mounts and selected descriptor-pinned writable roots; sealed executable snapshot".into(), "separate user/PID/network/IPC/UTS namespaces; no sockets or nested namespaces".into(), "cgroup memory.max, memory.swap.max=0 and pids.max include runtime overhead".into(), "bounded retained merged output, deadline and descendant termination".into()],
            dependencies: vec![format!("host UID {} and supplementary host GIDs {:?}; the user namespace maps the primary GID, while supplementary GIDs are retained for host ACL checks and appear as the kernel overflow GID inside it", operation.execution.identity.principal, operation.execution.identity.groups), "pinned bubblewrap; kernel user namespaces, seccomp and delegated cgroup v2".into(), "adopted read paths include mutable host-owned runtime dependencies; their content is not pinned".into()],
            exit_code: status.and_then(|s| s.code()), signal: status.and_then(|s| s.signal()),
            processes_stopped: quiescent, output_truncated: truncated || output_open,
            termination_reason: reason.into(),
        };
            if !swap_capped {
                result.enforcement[2] = "cgroup memory.max and pids.max include runtime overhead; memory.swap.max is absent and the host reported SwapTotal: 0 kB before launch".into();
            }
            if endpoint {
                result.enforcement[1] = "Pinned trusted endpoint helper in the target network context; no workload-selected code, environment, files or service channel. Native helper filters interface facts and probes only the authorised typed selector.".into();
                result.enforcement.extend(crate::endpoints::disclosure());
            }
            if !operation.execution.filesystem.write.is_empty() {
                result.dependencies.push(format!("selected host write roots {:?}; files persist after job cleanup, cancellation and restart; output_bytes bounds stdout/stderr, not file storage; the Output route does not retrieve selected files", operation.execution.filesystem.write));
            }
            if service {
                result.enforcement[1] = "separate user/network/IPC/UTS namespaces; only AF_UNIX sockets and the fixed systemd user channel; host process signalling and cross-process memory/FD access are denied".into();
                result.dependencies.push("EXPLICIT BROADER PROCESS VISIBILITY: the trusted OS client shares the host PID namespace so the service owner has a visible peer PID for SO_PEERCRED authentication. Host /proc is not mounted. The cgroup still bounds and terminates the helper and its descendants".into());
                result.dependencies.push(crate::unix_services::disclosure());
            }
            if tcp.ordinary_outbound {
                result.enforcement[1] = self.network_enforcement(operation).join(". ");
                result
                    .dependencies
                    .extend(self.network_enforcement(operation));
            } else if tcp.enabled() {
                result.enforcement[1] = if enforce_tcp_bind_ports {
                    let ports = landlock::TcpBindPorts::from_listeners(
                        &operation.execution.network.listeners,
                    );
                    format!(
                        "separate user/PID/IPC/UTS namespaces; shared target network namespace; seccomp permits TCP IPv4/IPv6 listen/accept and denies connect; Linux Landlock ABI v4+ enforces TCP bind ports [{}] (port-only; bind IP requires listener_handoff); no other sockets or nested namespaces",
                        ports.describe()
                    )
                } else {
                    "separate user/PID/IPC/UTS namespaces; shared target network namespace; seccomp permits TCP IPv4/IPv6 with separately declared connect and listen/accept directions; no other sockets or nested namespaces".into()
                };
                if enforce_tcp_bind_ports {
                    result
                        .dependencies
                        .push("Linux Landlock ABI v4+ TCP bind port ruleset".into());
                }
                result
                    .dependencies
                    .extend(self.network_enforcement(operation));
            }
            if operation.execution.network.listener_handoff.is_some() {
                if !tcp.enabled() {
                    result.enforcement[1] = "separate user/PID/network/IPC/UTS namespaces; the inherited listener retains the target network context; socket creation, bind/listen and outbound connect are denied; accept uses the inherited socket".into();
                }
                result
                    .dependencies
                    .extend(crate::endpoints::handoff_disclosure(operation));
            }
            if host_processes && !service {
                result.enforcement[1] = if tcp.ordinary_outbound {
                    "Shared host PID and network namespaces; TCP, UDP and ping to any reachable destination; host process control is denied".into()
                } else if enforce_tcp_bind_ports {
                    let ports = landlock::TcpBindPorts::from_listeners(
                        &operation.execution.network.listeners,
                    );
                    format!(
                        "separate user/IPC/UTS namespaces; shared host PID and network namespaces; Linux Landlock ABI v4+ enforces TCP bind ports [{}] (port-only; bind IP requires listener_handoff); outbound connect, other sockets, host process control and nested namespaces are denied",
                        ports.describe()
                    )
                } else if tcp.enabled() {
                    "separate user/IPC/UTS namespaces; shared host PID and network namespaces; TCP directions are enforced; other sockets, host process control and nested namespaces are denied".into()
                } else {
                    "separate user/network/IPC/UTS namespaces; shared host PID namespace; socket creation, host process control and nested namespaces are denied".into()
                };
            }
            result.dependencies.extend(process_enforcement(operation));
            if quiescent {
                fs::remove_dir(&group.path).map_err(unavailable)?;
            }
            Ok(result)
        })();
        match result {
            Err(error) if !spawn_attempted => refuse_before_spawn(&path, group.is_some(), error),
            result => result,
        }
    }
}

fn write_cgroup_control(path: &Path, value: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?
        .write_all(value)
}

fn set_cgroup_limits(
    path: &Path,
    memory_bytes: u64,
    processes: u32,
    meminfo: &Path,
) -> Result<bool, Refusal> {
    for (name, value) in [
        ("memory.max", memory_bytes.to_string()),
        ("memory.oom.group", "1".into()),
        ("pids.max", processes.to_string()),
    ] {
        write_cgroup_control(&path.join(name), value.as_bytes())
            .map_err(|error| unavailable(format!("set {name}: {error}")))?;
    }
    match write_cgroup_control(&path.join("memory.swap.max"), b"0") {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let info = fs::read_to_string(meminfo).map_err(unavailable)?;
            require(
                info.lines()
                    .find(|line| line.starts_with("SwapTotal:"))
                    .is_some_and(|line| line.split_whitespace().eq(["SwapTotal:", "0", "kB"])),
                RefusalCode::Unavailable,
                "memory.swap.max is absent and the host does not report zero swap",
            )?;
            Ok(false)
        }
        Err(error) => Err(unavailable(format!("set memory.swap.max: {error}"))),
    }
}

fn refuse_before_spawn(
    path: &Path,
    created_group: bool,
    error: Refusal,
) -> Result<NativeObservation, Refusal> {
    // The caller has not attempted spawn. A receipt without a process identity
    // is not this proof. Never remove a pre-existing group or infer quiescence
    // from a failed observation or best-effort Drop cleanup.
    let cleanup = if created_group {
        empty(path).and_then(|stopped| {
            require(
                stopped,
                RefusalCode::Unavailable,
                "pre-spawn job cgroup remains populated",
            )?;
            fs::remove_dir(path).map_err(unavailable)
        })
    } else {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(unavailable(error)),
            Ok(_) => Err(unavailable(
                "pre-existing job cgroup requires reconciliation",
            )),
        }
    };
    cleanup.map_err(|cleanup| {
        unavailable(format!("{error}; pre-spawn cleanup unconfirmed: {cleanup}"))
    })?;
    Ok(crate::native::launch_refused(
        "linux-bubblewrap-cgroup-v2",
        error,
    ))
}

fn empty(path: &Path) -> Result<bool, Refusal> {
    let events = fs::read_to_string(path.join("cgroup.events")).map_err(unavailable)?;
    require(
        events
            .lines()
            .any(|l| l == "populated 0" || l == "populated 1"),
        RefusalCode::Unavailable,
        "missing cgroup populated observation",
    )?;
    Ok(events.lines().any(|l| l == "populated 0"))
}

struct Mount {
    device: String,
    root: PathBuf,
    path: PathBuf,
    filesystem: String,
}

fn mounts() -> Result<Vec<Mount>, Refusal> {
    fn decode(value: &str) -> PathBuf {
        value
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
            .into()
    }
    fs::read_to_string("/proc/self/mountinfo")
        .map_err(unavailable)?
        .lines()
        .map(|line| {
            let (left, right) = line
                .split_once(" - ")
                .ok_or_else(|| unavailable("invalid mount observation"))?;
            let words: Vec<_> = left.split_whitespace().collect();
            require(
                words.len() >= 6,
                RefusalCode::Unavailable,
                "invalid mount observation",
            )?;
            Ok(Mount {
                device: words[2].into(),
                root: decode(words[3]),
                path: decode(words[4]),
                filesystem: right
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| unavailable("missing mount type"))?
                    .into(),
            })
        })
        .collect()
}

fn backing<'a>(path: &Path, mounts: &'a [Mount]) -> Result<(&'a str, PathBuf), Refusal> {
    let mount = mounts
        .iter()
        .filter(|m| path.starts_with(&m.path))
        .max_by_key(|m| m.path.components().count())
        .ok_or_else(|| unavailable("filesystem scope has no observed mount"))?;
    Ok((
        &mount.device,
        mount
            .root
            .join(path.strip_prefix(&mount.path).map_err(unavailable)?),
    ))
}

fn validate_read_mounts(
    path: &Path,
    protected: &[PathBuf],
    mounts: &[Mount],
) -> Result<(), Refusal> {
    let covered = std::iter::once(backing(path, mounts)?).chain(
        mounts
            .iter()
            .filter(|m| m.path.starts_with(path))
            .map(|m| (m.device.as_str(), m.root.clone())),
    );
    for (device, range) in covered {
        for secret in protected {
            let (secret_device, secret_path) = backing(secret, mounts)?;
            require(
                device != secret_device
                    || !(range.starts_with(&secret_path) || secret_path.starts_with(&range)),
                RefusalCode::Unavailable,
                "read scope exposes a mount alias of executor state or authority",
            )?;
        }
    }
    for mount in mounts
        .iter()
        .filter(|m| m.path.starts_with(path) || path.starts_with(&m.path))
    {
        // Do not mount an ancestor procfs, device, cgroup or other kernel control
        // filesystem into the workload namespace. Read-only procfs can still
        // expose an ancestor process's memory and filesystem through aliases.
        if mount.path.starts_with(path)
            || mounts
                .iter()
                .filter(|m| path.starts_with(&m.path))
                .max_by_key(|m| m.path.components().count())
                .is_some_and(|m| std::ptr::eq(m, mount))
        {
            require(
                ![
                    "proc",
                    "sysfs",
                    "cgroup",
                    "cgroup2",
                    "devtmpfs",
                    "devpts",
                    "debugfs",
                    "tracefs",
                    "securityfs",
                    "configfs",
                    "bpf",
                    "mqueue",
                    "nsfs",
                    "efivarfs",
                ]
                .contains(&mount.filesystem.as_str()),
                RefusalCode::Unavailable,
                "read scope includes an ancestor kernel/control filesystem",
            )?;
        }
    }
    Ok(())
}

struct JobCgroup {
    path: PathBuf,
    child: Option<Child>,
}
impl Drop for JobCgroup {
    fn drop(&mut self) {
        // This guard only signals this job's private cgroup. Failed cleanup is
        // retained in place for restart reconciliation, never reported stopped.
        let _ = fs::write(self.path.join("cgroup.kill"), b"1");
        if let Some(child) = &mut self.child {
            let _ = child.try_wait();
        }
    }
}

fn socket_filter(
    service: bool,
    tcp: TcpAccess,
    endpoint: bool,
    handoff: bool,
    host_processes: bool,
) -> Result<File, Refusal> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("Linux native seccomp requires a qualified syscall architecture");
    let stmt = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |k, jt, jf| libc::sock_filter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    let mut filter = vec![
        stmt(0x20, 4),
        jump(ARCH, 1, 0),
        stmt(0x06, 0x80000000),
        stmt(0x20, 0),
        // x32 shares the x86-64 audit architecture but uses different syscall
        // numbers. Reject its ABI bit before comparing native syscall numbers.
        libc::sock_filter {
            code: 0x35,
            jt: 0,
            jf: 1,
            k: 0x40000000,
        },
        stmt(0x06, 0x00050000 | libc::EPERM as u32),
    ];
    if tcp.ordinary_outbound {
        // Only datagrams use this branch. Other socket types proceed to the
        // existing TCP-only clause with the syscall number reloaded.
        let mut datagrams = vec![
            stmt(0x20, 24),
            stmt(0x54, !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32),
            jump(libc::SOCK_DGRAM as u32, 0, 0),
        ];
        for (family, echo) in [
            (libc::AF_INET, libc::IPPROTO_ICMP),
            (libc::AF_INET6, libc::IPPROTO_ICMPV6),
        ] {
            datagrams.extend([
                stmt(0x20, 16),
                jump(family as u32, 0, 6),
                stmt(0x20, 32),
                jump(0, 3, 0),
                jump(libc::IPPROTO_UDP as u32, 2, 0),
                jump(echo as u32, 1, 0),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
                stmt(0x06, 0x7fff0000),
            ]);
        }
        datagrams.push(stmt(0x06, 0x00050000 | libc::EPERM as u32));
        datagrams[2].jf = (datagrams.len() - 3) as u8;
        datagrams.push(stmt(0x20, 0));
        filter.push(jump(libc::SYS_socket as u32, 0, datagrams.len() as u8));
        filter.extend(datagrams);
        // Keep ordinary outbound distinct from self-bound listeners.
        filter.extend([
            jump(libc::SYS_bind as u32, 0, 1),
            stmt(0x06, 0x00050000 | libc::EPERM as u32),
        ]);
    }
    if tcp.enabled() {
        // seccomp_data.args are 64-bit words on both supported little-endian
        // ABIs. Accept only native IPv4/IPv6 TCP streams, including normal
        // CLOEXEC/NONBLOCK flags. MPTCP, datagrams and raw sockets are not TCP
        // direction guarantees supplied by this profile.
        filter.extend([
            jump(libc::SYS_socket as u32, 0, 13),
            stmt(0x20, 16),
            jump(libc::AF_INET as u32, 2, 0),
            jump(libc::AF_INET6 as u32, 1, 0),
            stmt(0x06, 0x00050000 | libc::EPERM as u32),
            stmt(0x20, 24),
            stmt(0x54, !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32),
            jump(libc::SOCK_STREAM as u32, 1, 0),
            stmt(0x06, 0x00050000 | libc::EPERM as u32),
            stmt(0x20, 32),
            jump(0, 2, 0),
            jump(libc::IPPROTO_TCP as u32, 1, 0),
            stmt(0x06, 0x00050000 | libc::EPERM as u32),
            stmt(0x06, 0x7fff0000),
        ]);
    }
    for syscall in [libc::SYS_socket, libc::SYS_socketpair]
        .into_iter()
        .filter(|_| !endpoint)
    {
        if service {
            filter.extend([
                jump(syscall as u32, 0, 4),
                stmt(0x20, 16),
                jump(libc::AF_UNIX as u32, 1, 0),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
                stmt(0x20, 0),
            ]);
        } else {
            filter.extend([
                jump(syscall as u32, 0, 1),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
            ]);
        }
    }
    if tcp.enabled() || handoff {
        if handoff && !tcp.enabled() {
            filter.extend([
                jump(libc::SYS_bind as u32, 0, 1),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
            ]);
        }
        if !tcp.connect {
            filter.extend([
                jump(libc::SYS_connect as u32, 0, 1),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
            ]);
            // TCP Fast Open can initiate a connection through sendto/sendmsg
            // without connect(). Reject that flag, including batched sends.
            for (syscall, flags) in [
                (libc::SYS_sendto, 40),
                (libc::SYS_sendmsg, 32),
                (libc::SYS_sendmmsg, 40),
            ] {
                filter.extend([
                    jump(syscall as u32, 0, 4),
                    stmt(0x20, flags),
                    libc::sock_filter {
                        code: 0x45,
                        jt: 0,
                        jf: 1,
                        k: libc::MSG_FASTOPEN as u32,
                    },
                    stmt(0x06, 0x00050000 | libc::EPERM as u32),
                    stmt(0x20, 0),
                ]);
            }
        }
        if !tcp.listen {
            for syscall in [libc::SYS_listen].into_iter().chain(
                [libc::SYS_accept, libc::SYS_accept4]
                    .into_iter()
                    .filter(|_| !handoff),
            ) {
                filter.extend([
                    jump(syscall as u32, 0, 1),
                    stmt(0x06, 0x00050000 | libc::EPERM as u32),
                ]);
            }
        }
    }
    if host_processes {
        for syscall in [
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_pidfd_send_signal,
        ]
        .into_iter()
        .chain(
            [
                libc::SYS_rt_sigqueueinfo,
                libc::SYS_rt_tgsigqueueinfo,
                libc::SYS_process_madvise,
                libc::SYS_process_mrelease,
                libc::SYS_migrate_pages,
                libc::SYS_move_pages,
                libc::SYS_kcmp,
            ]
            .into_iter()
            .filter(|_| !service),
        ) {
            filter.extend([
                jump(syscall as u32, 0, 1),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
            ]);
        }
        // Allow these operations only with the kernel's self selector. PID
        // visibility must not confer control of an unrelated host process.
        // The pinned service client keeps its existing qualified filter. The
        // additional guards apply to arbitrary shared-PID background code.
        for (syscall, argument) in [(libc::SYS_prlimit64, 16)].into_iter().chain(
            [
                (libc::SYS_sched_setparam, 16),
                (libc::SYS_sched_setscheduler, 16),
                (libc::SYS_sched_setattr, 16),
                (libc::SYS_sched_setaffinity, 16),
                (libc::SYS_get_robust_list, 16),
                (libc::SYS_setpriority, 24),
                (libc::SYS_ioprio_set, 24),
            ]
            .into_iter()
            .filter(|_| !service),
        ) {
            filter.extend([
                jump(syscall as u32, 0, 4),
                stmt(0x20, argument),
                jump(0, 1, 0),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
                stmt(0x20, 0),
            ]);
        }
        for syscall in [libc::SYS_setpriority, libc::SYS_ioprio_set]
            .into_iter()
            .filter(|_| !service)
        {
            filter.extend([
                jump(syscall as u32, 0, 4),
                stmt(0x20, 16),
                // PRIO_PROCESS is 0; IOPRIO_WHO_PROCESS is 1.
                jump(u32::from(syscall == libc::SYS_ioprio_set), 1, 0),
                stmt(0x06, 0x00050000 | libc::EPERM as u32),
                stmt(0x20, 0),
            ]);
        }
    }
    // Block socket creation (including io_uring), privilege/namespace changes,
    // cross-process inspection and huge-page allocations outside memory.max.
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_memfd_create,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmctl,
    ] {
        filter.extend([
            jump(syscall as u32, 0, 1),
            stmt(0x06, 0x00050000 | libc::EPERM as u32),
        ]);
    }
    // HugeTLB anonymous mappings may be accounted outside memory.max. Ordinary
    // mmap remains available; reject only the huge-page allocation flag.
    filter.extend([
        jump(libc::SYS_mmap as u32, 0, 4),
        stmt(0x20, 40), // seccomp_data.args[3], low flag word on supported LE ABIs
        libc::sock_filter {
            code: 0x45,
            jt: 0,
            jf: 1,
            k: libc::MAP_HUGETLB as u32,
        },
        stmt(0x06, 0x00050000 | libc::EPERM as u32),
        stmt(0x20, 0),
    ]);
    filter.push(stmt(0x06, 0x7fff0000));
    let fd = unsafe { libc::memfd_create(c"safeyolo-seccomp".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    // SAFETY: sock_filter is a fixed C layout; the slice covers exactly the
    // initialized vector, and write_all does not outlive that vector.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            filter.as_ptr().cast(),
            filter.len() * std::mem::size_of::<libc::sock_filter>(),
        )
    };
    file.write_all(bytes).map_err(unavailable)?;
    file.seek(SeekFrom::Start(0)).map_err(unavailable)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn cgroup_limits_require_caps_and_absent_swap_needs_a_no_swap_host() {
        let root = std::env::temp_dir().join(format!("cgroup-limits-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let meminfo = root.join("meminfo");
        let required = ["memory.max", "memory.oom.group", "pids.max"];
        for name in required {
            fs::write(root.join(name), "max").unwrap();
        }
        fs::write(&meminfo, "MemTotal: 1024 kB\nSwapTotal: 0 kB\n").unwrap();
        assert!(!set_cgroup_limits(&root, 4096, 12, &meminfo).unwrap());
        assert!(!root.join("memory.swap.max").exists());
        for (name, value) in [
            ("memory.max", "4096"),
            ("memory.oom.group", "1"),
            ("pids.max", "12"),
        ] {
            assert_eq!(fs::read_to_string(root.join(name)).unwrap(), value);
        }
        let swap = root.join("memory.swap.max");
        fs::write(&swap, "max").unwrap();
        // A present control needs no fallback observation of host swap.
        assert!(set_cgroup_limits(&root, 4096, 12, &root.join("unreadable-meminfo")).unwrap());
        assert_eq!(fs::read_to_string(&swap).unwrap(), "0");
        fs::remove_file(&swap).unwrap();
        fs::create_dir(&swap).unwrap();
        assert!(
            set_cgroup_limits(&root, 4096, 12, &meminfo)
                .unwrap_err()
                .message
                .contains("set memory.swap.max")
        );
        fs::remove_dir(&swap).unwrap();
        for name in required {
            fs::remove_file(root.join(name)).unwrap();
            assert!(
                set_cgroup_limits(&root, 4096, 12, &meminfo)
                    .unwrap_err()
                    .message
                    .contains(name)
            );
            assert!(!root.join(name).exists());
            fs::write(root.join(name), "max").unwrap();
        }
        for info in [
            "SwapTotal: 1 kB\n",
            "SwapTotal: unknown\n",
            "MemTotal: 1024 kB\n",
        ] {
            fs::write(&meminfo, info).unwrap();
            assert!(set_cgroup_limits(&root, 4096, 12, &meminfo).is_err());
        }
        fs::remove_file(&meminfo).unwrap();
        assert!(set_cgroup_limits(&root, 4096, 12, &meminfo).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "requires native Linux kernel seccomp; run with the installed contract fixtures"]
    fn service_filter_allows_unix_ipc_and_denies_host_process_control() {
        let mut file = socket_filter(true, TcpAccess::default(), false, false, true).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let parent = unsafe { libc::getpid() };
        // SAFETY: the child uses only libc/syscalls and preallocated memory,
        // then _exit. It sends signal 0 (a permission probe), never a signal
        // that could alter its parent. The BPF lives until that child exits.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                let program = libc::sock_fprog {
                    len: (bytes.len() / std::mem::size_of::<libc::sock_filter>()) as u16,
                    filter: bytes.as_ptr().cast_mut().cast(),
                };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(1);
                }
                if libc::prctl(libc::PR_SET_SECCOMP, 2, &program) != 0 {
                    libc::_exit(2);
                }
                let unix = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                if unix < 0 {
                    libc::_exit(3);
                }
                libc::close(unix);
                if libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) != -1
                    || *libc::__errno_location() != libc::EPERM
                {
                    libc::_exit(4);
                }
                if libc::kill(parent, 0) != -1 || *libc::__errno_location() != libc::EPERM {
                    libc::_exit(5);
                }
                let mut limits = libc::rlimit64 {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::prlimit64(parent, libc::RLIMIT_NOFILE, std::ptr::null(), &mut limits) != -1
                    || *libc::__errno_location() != libc::EPERM
                {
                    libc::_exit(6);
                }
                if libc::prlimit64(0, libc::RLIMIT_NOFILE, std::ptr::null(), &mut limits) != 0 {
                    libc::_exit(7);
                }
                libc::_exit(0);
            }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn executable_snapshot_is_bounded_digest_bound_and_immutable() {
        let path = std::env::temp_dir().join(format!("safeyolo-executable-{}", std::process::id()));
        let mut cleanup = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .unwrap();
        cleanup.write_all(b"first executable").unwrap();
        drop(cleanup);
        let result = std::panic::catch_unwind(|| {
            assert!(executable(&path, &hash(b"first executable"), 4).is_err());
            assert!(executable(&path, &hash(b"wrong"), 1024).is_err());
            let mut snapshot = executable(&path, &hash(b"first executable"), 1024).unwrap();
            fs::write(&path, b"replacement").unwrap();
            let mut bytes = Vec::new();
            snapshot.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"first executable");
            assert!(snapshot.write_all(b"changed").is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(executable(&path, &hash(b"replacement"), 1024).is_err());
        });
        let _ = fs::remove_file(path);
        result.unwrap();
    }

    #[test]
    fn dependency_snapshot_detects_same_size_mtime_updates_and_holds_launch_bytes() {
        let root = std::env::temp_dir().join(format!("dependency-snapshot-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("config");
        fs::write(&path, b"original").unwrap();
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        let mut op: Operation = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!(
                "../../proxy/tests/fixtures/host_execution/package.json"
            ))
            .unwrap()["operations"]["restart"]
                .clone(),
        )
        .unwrap();
        op.execution.filesystem.read = vec![root.to_string_lossy().into_owned()];
        let dependency = Dependency {
            sha256: hash(b"original"),
            bytes: 8,
        };
        let mut held = dependency_snapshot(&op, path.to_str().unwrap(), &dependency).unwrap();
        fs::write(&path, b"replaced").unwrap();
        File::open(&path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 8);
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        assert_eq!(
            dependency_snapshot(&op, path.to_str().unwrap(), &dependency)
                .err()
                .unwrap()
                .code,
            RefusalCode::Stale
        );
        let mut retained = Vec::new();
        held.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, b"original");
        assert!(held.write_all(b"mutated!").is_err());
        std::os::unix::fs::symlink(&path, root.join("alias")).unwrap();
        assert_eq!(
            dependency_snapshot(&op, root.join("alias").to_str().unwrap(), &dependency)
                .err()
                .unwrap()
                .code,
            RefusalCode::Unavailable
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn read_mount_aliases_and_ancestor_kernel_filesystems_are_refused() {
        let mount = |device: &str, root: &str, path: &str, filesystem: &str| Mount {
            device: device.into(),
            root: root.into(),
            path: path.into(),
            filesystem: filesystem.into(),
        };
        let mounts = vec![
            mount("8:1", "/", "/", "ext4"),
            mount("8:1", "/private", "/alias", "ext4"),
            mount("0:2", "/", "/proc", "proc"),
            mount("0:2", "/", "/read/nested", "proc"),
        ];
        let protected = vec![PathBuf::from("/private/state")];
        for read in [
            "/alias",
            "/alias/state/jobs.sqlite",
            "/proc/version",
            "/read",
            "/",
        ] {
            assert!(
                validate_read_mounts(Path::new(read), &protected, &mounts).is_err(),
                "{read}"
            );
        }
        assert!(validate_read_mounts(Path::new("/usr"), &protected, &mounts).is_ok());
        assert!(validate_read_mounts(Path::new("/etc/hostname"), &protected, &mounts).is_ok());
    }

    #[test]
    fn network_enforcement_distinguishes_landlock_v4_port_filtering_port_zero_and_direction_only() {
        let mut op: Operation = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!(
                "../../proxy/tests/fixtures/host_execution/package.json"
            ))
            .unwrap()["operations"]["restart"]
                .clone(),
        )
        .unwrap();
        op.execution.broader.insert(BroaderBound::NetworkIpc);
        op.execution.network.listeners = vec![
            NetworkListener {
                address: "127.0.0.1".parse().unwrap(),
                port: 18446,
                transport: NetworkTransport::Tcp,
            },
            NetworkListener {
                address: "127.0.0.1".parse().unwrap(),
                port: 18448,
                transport: NetworkTransport::Tcp,
            },
        ];

        let enforced = network_enforcement_with_port_filter(&op, true);
        let joined = enforced.join("\n");
        assert!(
            joined.contains("Landlock ABI v4+ enforces TCP bind ports [18446, 18448]"),
            "{joined}"
        );
        assert!(
            joined.contains("not bind IP addresses or network interfaces"),
            "{joined}"
        );
        assert!(joined.contains("listener_handoff"), "{joined}");

        let fallback = network_enforcement_with_port_filter(&op, false);
        let fallback_joined = fallback.join("\n");
        assert!(
            fallback_joined.contains("does not enforce those address or port restrictions"),
            "{fallback_joined}"
        );

        op.execution.network.listeners = vec![NetworkListener {
            address: "127.0.0.1".parse().unwrap(),
            port: 0,
            transport: NetworkTransport::Tcp,
        }];
        let ephemeral = network_enforcement_with_port_filter(&op, true).join("\n");
        assert!(
            ephemeral.contains("0 (kernel-allocated ephemeral port range)"),
            "{ephemeral}"
        );
    }

    #[test]
    fn validate_operation_fails_closed_when_tcp_port_enforcement_lacks_landlock_v4_or_listeners() {
        let mut op: Operation = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!(
                "../../proxy/tests/fixtures/host_execution/package.json"
            ))
            .unwrap()["operations"]["restart"]
                .clone(),
        )
        .unwrap();
        let runtime = LinuxRuntime {
            bubblewrap: PathBuf::from("/usr/bin/bwrap"),
            bubblewrap_sha256: "0".repeat(64),
            cgroup: PathBuf::from("/sys/fs/cgroup/test"),
            executable_bytes: 1024 * 1024,
            enforce_tcp_ports: true,
        };

        // enforce_tcp_bind_ports without any declared listeners fails closed.
        op.execution.network.enforce_tcp_bind_ports = true;
        op.execution.network.listeners.clear();
        let err = runtime.validate_operation(&op, &[]).unwrap_err();
        assert_eq!(err.code, RefusalCode::Unavailable);
        assert!(
            err.message.contains("declared self-bound TCP listeners"),
            "{}",
            err.message
        );

        // With declared listeners, if this host lacks Landlock ABI v4+,
        // validate_operation must fail closed (never silently downgrade).
        op.execution.broader.insert(BroaderBound::NetworkIpc);
        op.execution.network.listeners.push(NetworkListener {
            address: "127.0.0.1".parse().unwrap(),
            port: 18446,
            transport: NetworkTransport::Tcp,
        });
        assert!(runtime.enforces_tcp_bind_ports(&op));
        if landlock::probe_tcp_port_enforcement().is_err() {
            let err = runtime.validate_operation(&op, &[]).unwrap_err();
            assert_eq!(err.code, RefusalCode::Unavailable);
            assert!(
                err.message.contains("Landlock ABI v4+"),
                "expected fail-closed Landlock refusal: {}",
                err.message
            );
        }
    }
}
