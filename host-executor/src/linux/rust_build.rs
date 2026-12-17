//! Managed Cargo uses the executor's signed jobs and native process containment.
//! The job ledger is the pending list; no second scheduler owns build lifetime.
use super::*;
use crate::rust_build::{BuildArtifact, BuildReceipt};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::FileTimes;
use std::io::{BufRead, BufReader, BufWriter};
use std::os::unix::fs::PermissionsExt;
use std::time::SystemTime;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceTree {
    pub path: PathBuf,
    /// Omitted paths are absent from the build namespace, not unrecorded inputs.
    pub exclude: Vec<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RustBuild {
    pub operation_id: String,
    pub volume: PathBuf,
    pub device: String,
    pub filesystem: String,
    pub reserve_bytes: u64,
    pub sources: BTreeMap<String, SourceTree>,
    pub source_mount: PathBuf,
    pub snapshots: PathBuf,
    pub artifacts: PathBuf,
    pub target: PathBuf,
    pub cargo_home: PathBuf,
    pub scratch: PathBuf,
    pub source_bytes: u64,
    pub source_files: u64,
}

pub(crate) struct StagedBuild {
    snapshot: PathBuf,
    receipt: BuildReceipt,
    operation: Operation,
}

#[derive(Deserialize, Serialize)]
struct SourceTimes {
    source_mount: PathBuf,
    target: PathBuf,
    target_identity: (u64, u64),
    entries: BTreeMap<String, (serde_json::Value, Option<SystemTime>)>,
}

fn text(path: &Path) -> Result<String, Refusal> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| unavailable("build paths must be UTF-8"))
}

fn hash(file: &mut File) -> Result<String, Refusal> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut bytes = [0; 64 * 1024];
    loop {
        let count = file.read(&mut bytes).map_err(unavailable)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }
    Ok(digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|p| matches!(p, Component::Normal(_) | Component::CurDir))
}

fn snapshot_links(inventory: &BTreeMap<String, serde_json::Value>) -> Result<(), Refusal> {
    for (name, entry) in inventory {
        if entry["kind"] != "symlink" {
            continue;
        }
        let mut pending = Path::new(name)
            .components()
            .map(|p| p.as_os_str().to_owned())
            .collect::<VecDeque<_>>();
        let mut resolved = PathBuf::new();
        let mut followed = 0;
        while let Some(part) = pending.pop_front() {
            if part == "." {
                continue;
            }
            if part == ".." {
                require(
                    resolved.pop(),
                    RefusalCode::Arguments,
                    "source symlink chain escapes the snapshot",
                )?;
                continue;
            }
            resolved.push(part);
            if let Some(target) = inventory
                .get(&text(&resolved)?)
                .and_then(|entry| entry["target"].as_str())
            {
                resolved.pop();
                let mut target = Path::new(target)
                    .components()
                    .map(|p| p.as_os_str().to_owned())
                    .collect::<VecDeque<_>>();
                target.append(&mut pending);
                pending = target;
                followed += 1;
                // Linux refuses resolution that needs more than 40 symlinks.
                // Cyclic/dangling fixture links can stay in source.
                if followed > 40 {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Fixed native helper for a separately scoped artifact-selection operation.
/// The operation's adopted argv owns root/output; callers select key/index.
pub(crate) fn select_command(arguments: &[String]) -> Result<bool, Refusal> {
    if arguments.first().map(String::as_str) != Some("artifact-select") {
        return Ok(false);
    }
    require(
        arguments.len() == 9
            && arguments[1] == "--root"
            && arguments[3] == "--key"
            && arguments[5] == "--index"
            && arguments[7] == "--output"
            && crate::digest(&arguments[4]),
        RefusalCode::Arguments,
        "artifact-select needs --root ROOT --key SHA256 --index NUMBER --output FIXED_CLASS_PATH",
    )?;
    let root = Path::new(&arguments[2]);
    let output = Path::new(&arguments[8]);
    require(
        root.is_absolute()
            && root.canonicalize().map_err(unavailable)? == root
            && output.is_absolute()
            && output
                .parent()
                .is_some_and(|p| p.canonicalize().is_ok_and(|real| real == p)),
        RefusalCode::Arguments,
        "artifact selection needs canonical adopted publication and output paths",
    )?;
    let directory = root.join(&arguments[4]);
    let build: BuildReceipt =
        serde_json::from_slice(&fs::read(directory.join("receipt.json")).map_err(unavailable)?)
            .map_err(unavailable)?;
    let index: usize = arguments[6].parse().map_err(unavailable)?;
    let artifact = build
        .artifacts
        .get(index)
        .ok_or_else(|| unavailable("artifact index is absent from the trusted build receipt"))?;
    let input = Path::new(&artifact.path);
    require(
        build.key == arguments[4]
            && input.parent() == Some(directory.as_path())
            && input.canonicalize().map_err(unavailable)? == input,
        RefusalCode::Stale,
        "selected artifact is outside its immutable publication",
    )?;
    let temporary = output.with_extension(format!(
        "select-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(unavailable)?
            .as_nanos()
    ));
    // Publication is target-owned and read-only in this helper's namespace.
    // The narrow selection operation needs no procfs mount or controller FDs.
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(input)
        .map_err(unavailable)?;
    let metadata = source.metadata().map_err(unavailable)?;
    require(
        metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o222 == 0,
        RefusalCode::Unavailable,
        "selected binary must be an immutable regular file",
    )?;
    let mut destination = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&temporary)
        .map_err(unavailable)?;
    std::io::copy(
        &mut std::io::Read::by_ref(&mut source).take(artifact.bytes.saturating_add(1)),
        &mut destination,
    )
    .map_err(unavailable)?;
    destination.seek(SeekFrom::Start(0)).map_err(unavailable)?;
    if destination.metadata().map_err(unavailable)?.len() != artifact.bytes
        || hash(&mut destination)? != artifact.sha256
    {
        fs::remove_file(&temporary).map_err(unavailable)?;
        return Err(unavailable(
            "selected binary digest differs; test location was not changed",
        ));
    }
    destination.sync_all().map_err(unavailable)?;
    fs::rename(&temporary, output).map_err(unavailable)?;
    File::open(output.parent().expect("validated parent"))
        .and_then(|f| f.sync_all())
        .map_err(unavailable)?;
    println!(
        "{}",
        serde_json::json!({"key":build.key,"index":index,"sha256":artifact.sha256,"path":output})
    );
    Ok(true)
}

// Directory descriptors and O_PATH pin untrusted source entries. A symlink,
// FIFO or renamed parent cannot make the privileged reader open another path.
fn child(parent: &File, name: &std::ffi::OsStr) -> Result<File, Refusal> {
    let name = std::ffi::CString::new(name.as_encoded_bytes()).map_err(unavailable)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(unavailable(std::io::Error::last_os_error()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn pin(path: &Path) -> Result<File, Refusal> {
    let mut file = File::open("/").map_err(unavailable)?;
    for part in path.components() {
        if let Component::Normal(name) = part {
            file = child(&file, name)?;
            require(
                !file
                    .metadata()
                    .map_err(unavailable)?
                    .file_type()
                    .is_symlink(),
                RefusalCode::Unavailable,
                "build path changed to a symlink",
            )?;
        }
    }
    Ok(file)
}

/// Hash the exact bytes copied, including names, executable bits and link text.
/// Read-only tool and dependency trees use the same content inventory. Mutable
/// outputs and explicitly omitted source paths are never used as cache inputs.
fn tree(
    input: &File,
    relative_path: &Path,
    output: Option<&Path>,
    exclude: &[PathBuf],
    inventory: &mut BTreeMap<String, serde_json::Value>,
    remaining: &mut (u64, u64),
) -> Result<(), Refusal> {
    if exclude.iter().any(|p| relative_path.starts_with(p)) {
        return Ok(());
    }
    let meta = input.metadata().map_err(unavailable)?;
    require(
        remaining.1 > 0,
        RefusalCode::Budget,
        "build input exceeds the configured file limit",
    )?;
    remaining.1 -= 1;
    let key = text(relative_path)?;
    let descriptor = PathBuf::from(format!("/proc/self/fd/{}", input.as_raw_fd()));
    if meta.is_dir() {
        if let Some(output) = output {
            fs::create_dir(output).map_err(unavailable)?;
        }
        inventory.insert(key, serde_json::json!({"kind":"directory"}));
        let mut entries = Vec::new();
        for entry in fs::read_dir(&descriptor).map_err(unavailable)? {
            require(
                (entries.len() as u64) < remaining.1,
                RefusalCode::Budget,
                "build input exceeds the configured file limit",
            )?;
            entries.push(entry.map_err(unavailable)?.file_name());
        }
        entries.sort();
        for name in entries {
            let selected = relative_path.join(&name);
            if exclude.iter().any(|path| selected.starts_with(path)) {
                continue;
            }
            let file = child(input, &name)?;
            require(
                output.is_none() || file.metadata().map_err(unavailable)?.dev() == meta.dev(),
                RefusalCode::Unavailable,
                "source snapshot cannot cross a filesystem mount",
            )?;
            tree(
                &file,
                &selected,
                output.map(|p| p.join(&name)).as_deref(),
                exclude,
                inventory,
                remaining,
            )?;
        }
    } else if meta.is_file() {
        require(
            meta.len() <= remaining.0,
            RefusalCode::Budget,
            "build input exceeds the configured byte limit",
        )?;
        remaining.0 -= meta.len();
        let mut file = File::open(&descriptor).map_err(unavailable)?;
        let sha256 = if let Some(output) = output {
            let mut destination = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(output)
                .map_err(unavailable)?;
            std::io::copy(
                &mut std::io::Read::by_ref(&mut file).take(meta.len().saturating_add(1)),
                &mut destination,
            )
            .map_err(unavailable)?;
            require(
                destination.metadata().map_err(unavailable)?.len() == meta.len(),
                RefusalCode::Stale,
                "source file changed during snapshot",
            )?;
            destination.sync_all().map_err(unavailable)?;
            fs::set_permissions(
                output,
                fs::Permissions::from_mode(if meta.mode() & 0o111 != 0 {
                    0o500
                } else {
                    0o400
                }),
            )
            .map_err(unavailable)?;
            hash(&mut File::open(output).map_err(unavailable)?)?
        } else {
            hash(&mut file)?
        };
        inventory.insert(key, serde_json::json!({"kind":"file","sha256":sha256,"executable":meta.mode() & 0o111 != 0}));
    } else if meta.file_type().is_symlink() {
        let mut buffer = vec![0u8; 4096];
        let count = unsafe {
            libc::readlinkat(
                input.as_raw_fd(),
                c"".as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        require(
            count >= 0 && (count as usize) < buffer.len(),
            RefusalCode::Unavailable,
            "cannot read complete input symlink",
        )?;
        buffer.truncate(count as usize);
        let target = PathBuf::from(String::from_utf8(buffer).map_err(unavailable)?);
        if output.is_some() {
            require(
                !target.is_absolute(),
                RefusalCode::Arguments,
                "source links must stay inside the snapshot",
            )?;
            let mut depth = relative_path
                .parent()
                .unwrap_or(Path::new(""))
                .components()
                .count();
            for part in target.components() {
                match part {
                    Component::Normal(_) => depth += 1,
                    Component::CurDir => (),
                    Component::ParentDir if depth > 0 => depth -= 1,
                    _ => return Err(unavailable("source symlink escapes the snapshot")),
                }
            }
        }
        if let Some(output) = output {
            std::os::unix::fs::symlink(&target, output).map_err(unavailable)?;
        }
        inventory.insert(key, serde_json::json!({"kind":"symlink","target":target}));
    } else {
        return Err(unavailable(
            "build inputs must be regular files, directories or symlinks",
        ));
    }
    Ok(())
}

pub(crate) fn cargo_arguments(arguments: &[String], target: &Path) -> Result<Vec<String>, Refusal> {
    require(
        arguments
            .first()
            .is_some_and(|s| matches!(s.as_str(), "build" | "test" | "check")),
        RefusalCode::Arguments,
        "managed Cargo supports build, test --no-run and check with the adopted toolchain",
    )?;
    for (index, word) in arguments.iter().enumerate().skip(1) {
        require(
            word != "--"
                && !word.starts_with("-j")
                && !word.starts_with("-Z")
                && ![
                    "--jobs",
                    "--config",
                    "--target-dir",
                    "--message-format",
                    "--out-dir",
                    "--artifact-dir",
                    "--lockfile-path",
                ]
                .iter()
                .any(|flag| word == flag || word.starts_with(&format!("{flag}="))),
            RefusalCode::Arguments,
            "managed Cargo owns jobs, configuration, output and message paths; pass test arguments to the independent test runner",
        )?;
        if arguments[index - 1] == "--manifest-path" || word.starts_with("--manifest-path=") {
            let path = word.strip_prefix("--manifest-path=").unwrap_or(word);
            require(
                relative(Path::new(path)),
                RefusalCode::Arguments,
                "manifest path must be relative to the source snapshot",
            )?;
        }
    }
    let mut normalized = arguments.to_vec();
    normalized.extend([
        "--frozen".into(),
        "--jobs=1".into(),
        "--message-format=json".into(),
        format!("--target-dir={}", target.display()),
    ]);
    if arguments[0] == "test" && !arguments.iter().any(|s| s == "--no-run") {
        normalized.push("--no-run".into());
    }
    Ok(normalized)
}

impl RustBuild {
    pub(crate) fn check_volume(&self) -> Result<(), Refusal> {
        let paths = self.paths();
        let observed = mounts()?;
        let mount = observed
            .iter()
            .find(|m| m.path == self.volume)
            .ok_or_else(|| unavailable("required build volume is not mounted"))?;
        require(
            mount.device == self.device && mount.filesystem == self.filesystem,
            RefusalCode::Unavailable,
            "build volume has a different device or filesystem",
        )?;
        let device = fs::metadata(&self.volume).map_err(unavailable)?.dev();
        for path in &paths {
            require(
                path.starts_with(&self.volume)
                    && path.canonicalize().map_err(unavailable)? == *path
                    && fs::metadata(path).map_err(unavailable)?.dev() == device,
                RefusalCode::Unavailable,
                "all build paths must resolve to the selected external volume",
            )?;
        }
        for mount in observed
            .iter()
            .filter(|mount| paths[..6].iter().any(|path| mount.path.starts_with(path)))
        {
            require(
                mount.device == self.device && mount.filesystem == self.filesystem,
                RefusalCode::Unavailable,
                "a nested build mount is outside the selected external volume",
            )?;
        }
        let path = std::ffi::CString::new(self.volume.as_os_str().as_encoded_bytes())
            .map_err(unavailable)?;
        let mut status = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), status.as_mut_ptr()) } != 0 {
            return Err(unavailable(std::io::Error::last_os_error()));
        }
        let status = unsafe { status.assume_init() };
        require(
            (status.f_bavail as u128) * (status.f_frsize as u128) >= self.reserve_bytes as u128,
            RefusalCode::Budget,
            "external build volume is below its configured reserve",
        )
    }

    fn paths(&self) -> Vec<PathBuf> {
        [
            &self.source_mount,
            &self.snapshots,
            &self.artifacts,
            &self.target,
            &self.cargo_home,
            &self.scratch,
        ]
        .into_iter()
        .cloned()
        .chain(self.sources.values().map(|s| s.path.clone()))
        .collect()
    }

    pub(crate) fn validate(&self, target: &Target) -> Result<(), Refusal> {
        let op = target
            .package
            .operations
            .get(&self.operation_id)
            .ok_or_else(|| unavailable("managed Cargo operation is not adopted"))?;
        require(
            self.source_bytes > 0
                && self.source_files > 0
                && self.reserve_bytes > 0
                && !self.sources.is_empty()
                && self.sources.keys().all(|s| op.resources.contains(s))
                && target
                    .ceiling
                    .get(&self.operation_id)
                    .is_some_and(|s| s.budgets.concurrent == 1)
                && Path::new(&op.execution.working_directory) == self.source_mount
                && op
                    .execution
                    .filesystem
                    .read
                    .contains(&text(&self.source_mount)?)
                && op.execution.network.destinations.is_empty()
                && op.execution.network.listeners.is_empty()
                && op.execution.network.ipc.is_empty()
                && op.execution.delegated_services.is_empty(),
            RefusalCode::Unavailable,
            "managed Cargo needs one exact operation with one target slot, selected source roots and disconnected execution",
        )?;
        let paths = self.paths();
        self.check_volume()?;
        for path in [
            &self.source_mount,
            &self.snapshots,
            &self.artifacts,
            &self.target,
            &self.cargo_home,
            &self.scratch,
        ] {
            crate::server::protected(path, true)?;
        }
        for (index, path) in paths[..6].iter().enumerate() {
            require(
                paths[..6]
                    .iter()
                    .enumerate()
                    .all(|(other, q)| index == other || !path.starts_with(q)),
                RefusalCode::Unavailable,
                "managed source, cache, scratch and publication directories must be separate",
            )?;
        }
        for source in self.sources.values() {
            require(
                paths[..6]
                    .iter()
                    .all(|path| !source.path.starts_with(path) && !path.starts_with(&source.path)),
                RefusalCode::Unavailable,
                "source roots must be separate from managed build and publication directories",
            )?;
            require(
                source.exclude.iter().all(|p| relative(p)) && source.path != self.source_mount,
                RefusalCode::Arguments,
                "source exclusions must be relative paths",
            )?;
        }
        require(
            op.execution.filesystem.write.iter().all(|p| {
                let path = Path::new(p);
                path == self.target
                    || path == self.scratch
                    || path.parent() == Some(self.cargo_home.as_path())
                        && matches!(
                            path.file_name().and_then(|s| s.to_str()),
                            Some(
                                ".package-cache"
                                    | ".package-cache-mutate"
                                    | ".global-cache"
                                    | ".global-cache-wal"
                                    | ".global-cache-shm"
                            )
                        )
            }) && op.execution.filesystem.write.contains(&text(&self.target)?)
                && op
                    .execution
                    .filesystem
                    .write
                    .contains(&text(&self.scratch)?)
                && op
                    .execution
                    .filesystem
                    .read
                    .contains(&text(&self.cargo_home)?),
            RefusalCode::Unavailable,
            "Cargo may write only target, scratch and Cargo bookkeeping; registry and Git inputs must be read-only",
        )?;
        Ok(())
    }

    pub(crate) fn stage(&self, op: &Operation, job: &Receipt) -> Result<StagedBuild, Refusal> {
        self.check_volume()?;
        let source = self
            .sources
            .get(&job.prepared.invocation.resource_id)
            .ok_or_else(|| unavailable("build source is not configured for this resource"))?;
        let snapshot = self.snapshots.join(&job.job_id);
        let mut inventory = BTreeMap::new();
        tree(
            &pin(&source.path)?,
            Path::new(""),
            Some(&snapshot),
            &source.exclude,
            &mut inventory,
            &mut (self.source_bytes, self.source_files),
        )?;
        snapshot_links(&inventory)?;
        let source_sha256 = revision(&inventory);
        let mut operation = op.clone();
        let command = op.command(&job.prepared.invocation.arguments)?;
        let argv = cargo_arguments(&command.argv, &self.target)?;
        operation.execution.environment = command
            .environment
            .into_iter()
            .map(|(name, value)| (name, Word::Literal { value }))
            .collect();
        operation.execution.argv = argv
            .iter()
            .map(|s| Word::Literal { value: s.clone() })
            .collect();
        for (name, value) in [
            ("CARGO_HOME", &self.cargo_home),
            ("CARGO_TARGET_DIR", &self.target),
            ("TMPDIR", &self.scratch),
            ("TMP", &self.scratch),
            ("TEMP", &self.scratch),
        ] {
            operation.execution.environment.insert(
                name.into(),
                Word::Literal {
                    value: text(value)?,
                },
            );
        }
        operation.execution.environment.insert(
            "CARGO_BUILD_JOBS".into(),
            Word::Literal { value: "1".into() },
        );
        let inputs_sha256 = self.inputs(&operation)?;
        let key = revision(&(
            &source_sha256,
            &inputs_sha256,
            &argv,
            &operation.execution.environment,
            &self.source_mount,
            &self.device,
        ));
        self.check_volume()?;
        let inventory_path = self.snapshots.join(format!("{}.inputs.json", job.job_id));
        let recorded = (|| {
            let mut file = BufWriter::new(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&inventory_path)
                    .map_err(unavailable)?,
            );
            serde_json::to_writer(&mut file, &inventory).map_err(unavailable)?;
            file.flush().map_err(unavailable)
        })();
        if let Err(error) = recorded {
            let _ = fs::remove_file(inventory_path);
            let _ = fs::remove_dir_all(&snapshot);
            return Err(error);
        }
        Ok(StagedBuild {
            snapshot,
            operation,
            receipt: BuildReceipt {
                key,
                source_sha256,
                inputs_sha256,
                cargo_arguments: argv,
                producer_job_id: job.job_id.clone(),
                artifacts: vec![],
                reused: false,
            },
        })
    }

    fn prepare_source_times(&self, staged: &StagedBuild) -> Result<(), Refusal> {
        // Run under the build slot. Another source can compile after this job
        // is snapshotted, and even a failed compile can update the warm target.
        let job = &staged.receipt.producer_job_id;
        let inventory: BTreeMap<String, serde_json::Value> =
            serde_json::from_reader(BufReader::new(
                File::open(self.snapshots.join(format!("{job}.inputs.json")))
                    .map_err(unavailable)?,
            ))
            .map_err(unavailable)?;
        let history_path = self.snapshots.join(".warm-source-times.json");
        let target = fs::metadata(&self.target).map_err(unavailable)?;
        let target_identity = (target.dev(), target.ino());
        let previous = match File::open(&history_path) {
            Ok(file) => {
                let history: SourceTimes =
                    serde_json::from_reader(BufReader::new(file)).map_err(unavailable)?;
                if history.source_mount == self.source_mount
                    && history.target == self.target
                    && history.target_identity == target_identity
                {
                    history.entries
                } else {
                    BTreeMap::new()
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(unavailable(error)),
        };

        let mut changed = BTreeSet::new();
        let mut symlink_changed = false;
        for name in previous.keys().chain(inventory.keys()) {
            let old = previous.get(name).map(|(input, _)| input);
            let new = inventory.get(name);
            if old != new {
                changed.extend(Path::new(name).ancestors());
                symlink_changed |= [old, new]
                    .into_iter()
                    .flatten()
                    .any(|input| input["kind"] == "symlink");
            }
        }

        // Cargo follows symlinks when checking freshness. An edited link can
        // otherwise point at an older unchanged file and retain a wrong unit.
        let temporary = self.snapshots.join(format!("{job}.warm-times.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(unavailable)?;
        // Use the clock of the volume that also holds Cargo's fingerprints.
        let fresh = file
            .metadata()
            .and_then(|meta| meta.modified())
            .map_err(unavailable)?;
        let mut entries = BTreeMap::new();
        for (name, input) in &inventory {
            let time = if input["kind"] == "symlink" {
                None
            } else {
                let time = if symlink_changed || changed.contains(Path::new(name)) {
                    fresh
                } else {
                    previous[name].1.unwrap_or(fresh)
                };
                let source = File::open(staged.snapshot.join(name)).map_err(unavailable)?;
                source
                    .set_times(FileTimes::new().set_modified(time))
                    .map_err(unavailable)?;
                Some(
                    source
                        .metadata()
                        .and_then(|meta| meta.modified())
                        .map_err(unavailable)?,
                )
            };
            entries.insert(name.clone(), (input.clone(), time));
        }
        let history = SourceTimes {
            source_mount: self.source_mount.clone(),
            target: self.target.clone(),
            target_identity,
            entries,
        };
        let mut writer = BufWriter::new(&mut file);
        serde_json::to_writer(&mut writer, &history).map_err(unavailable)?;
        writer.flush().map_err(unavailable)?;
        drop(writer);
        file.sync_all().map_err(unavailable)?;
        fs::rename(temporary, history_path).map_err(unavailable)?;
        File::open(&self.snapshots)
            .and_then(|directory| directory.sync_all())
            .map_err(unavailable)
    }

    fn inputs(&self, op: &Operation) -> Result<String, Refusal> {
        let mut inputs = BTreeMap::new();
        for root in &op.execution.filesystem.read {
            let path = Path::new(root);
            if path == self.source_mount {
                continue;
            }
            let exclude = op
                .execution
                .filesystem
                .write
                .iter()
                .filter_map(|p| Path::new(p).strip_prefix(path).ok().map(Path::to_owned))
                .collect::<Vec<_>>();
            let mut inventory = BTreeMap::new();
            tree(
                &pin(&path.canonicalize().map_err(unavailable)?)?,
                Path::new(""),
                None,
                &exclude,
                &mut inventory,
                &mut (u64::MAX, u64::MAX),
            )?;
            inputs.insert(root, revision(&inventory));
        }
        // The adopted executable and pinned dependencies are revalidated by
        // native launch. Bind their expected identities as well as read trees.
        Ok(revision(&(
            inputs,
            &op.execution.executable,
            &op.execution.executable_sha256,
            &op.execution.dependencies,
        )))
    }

    pub(crate) fn cached(&self, staged: &StagedBuild) -> Result<Option<BuildReceipt>, Refusal> {
        let directory = self.artifacts.join(&staged.receipt.key);
        let bytes = match fs::read(directory.join("receipt.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unavailable(error)),
        };
        let mut saved: BuildReceipt = serde_json::from_slice(&bytes).map_err(unavailable)?;
        require(
            saved.key == staged.receipt.key
                && saved.source_sha256 == staged.receipt.source_sha256
                && saved.inputs_sha256 == staged.receipt.inputs_sha256
                && saved.cargo_arguments == staged.receipt.cargo_arguments,
            RefusalCode::Stale,
            "immutable build receipt does not match the requested inputs",
        )?;
        require(
            self.inputs(&staged.operation)? == staged.receipt.inputs_sha256,
            RefusalCode::Stale,
            "toolchain or dependency inputs changed before artifact reuse",
        )?;
        self.verify_artifacts(&saved, true)?;
        saved.reused = true;
        Ok(Some(saved))
    }

    fn verify_artifacts(&self, build: &BuildReceipt, content: bool) -> Result<(), Refusal> {
        require(
            crate::digest(&build.key),
            RefusalCode::Stale,
            "invalid artifact key",
        )?;
        for artifact in &build.artifacts {
            let path = Path::new(&artifact.path);
            require(
                path.parent() == Some(self.artifacts.join(&build.key).as_path())
                    && path.canonicalize().map_err(unavailable)? == path,
                RefusalCode::Stale,
                "artifact path is outside immutable publication",
            )?;
            let meta = fs::symlink_metadata(path).map_err(unavailable)?;
            require(
                meta.is_file()
                    && meta.nlink() == 1
                    && meta.mode() & 0o222 == 0
                    && meta.len() == artifact.bytes
                    && (!content
                        || hash(&mut File::open(path).map_err(unavailable)?)? == artifact.sha256),
                RefusalCode::Stale,
                "immutable build artifact was altered",
            )?;
        }
        Ok(())
    }

    pub(crate) fn artifact_roots(&self, job: &Receipt) -> Result<Option<Vec<String>>, Refusal> {
        let Some(build) = &job.rust_build else {
            return Ok(None);
        };
        require(
            job.prepared.invocation.operation_id == self.operation_id
                && job.state == JobState::Completed,
            RefusalCode::Authority,
            "artifacts need a completed managed build owned by the caller",
        )?;
        self.verify_artifacts(build, false)?;
        Ok(Some(vec![text(&self.artifacts.join(&build.key))?]))
    }

    pub(crate) fn discard_snapshot(&self, staged: &StagedBuild) -> Result<(), Refusal> {
        fs::remove_dir_all(&staged.snapshot).map_err(unavailable)?;
        for suffix in ["stdout", "inputs.json", "warm-times.tmp"] {
            match fs::remove_file(
                self.snapshots
                    .join(format!("{}.{suffix}", staged.receipt.producer_job_id)),
            ) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(unavailable(error)),
            }
        }
        Ok(())
    }

    pub(crate) fn execute(
        &self,
        runtime: &LinuxRuntime,
        target: &Target,
        ledger: Arc<Mutex<Ledger>>,
        job: Receipt,
        staged: &StagedBuild,
        protected: &[PathBuf],
    ) -> Result<(), Refusal> {
        crate::native::execute_started(target, ledger, job, |_, receipt, ledger| {
            let ready = self
                .check_volume()
                .and_then(|()| {
                    require(
                        self.inputs(&staged.operation)? == staged.receipt.inputs_sha256,
                        RefusalCode::Stale,
                        "toolchain or dependency inputs changed while the build was queued",
                    )
                })
                .and_then(|()| self.prepare_source_times(staged));
            if let Err(error) = ready {
                return Ok(crate::native::launch_refused(
                    "linux-bubblewrap-cgroup-v2",
                    error,
                ));
            }
            let stdout = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.snapshots.join(format!("{}.stdout", receipt.job_id)));
            let mut stdout = match stdout {
                Ok(stdout) => stdout,
                Err(error) => {
                    return super::refuse_before_spawn(
                        &runtime.cgroup.join(&receipt.job_id),
                        false,
                        unavailable(error),
                    );
                }
            };
            let mut native = runtime.run_with_source(
                &staged.operation,
                receipt,
                ledger,
                protected,
                Some((&self.source_mount, &staged.snapshot)),
                Some(&mut stdout),
            )?;
            if native.processes_stopped
                && native.exit_code == Some(0)
                && native.termination_reason == "exited"
                && !native.output_truncated
            {
                let result = (|| {
                    stdout.seek(SeekFrom::Start(0)).map_err(unavailable)?;
                    let build = self.publish(staged, &mut stdout)?;
                    ledger
                        .lock()
                        .map_err(unavailable)?
                        .attach_rust_build(&receipt.job_id, build)
                })();
                if let Err(error) = result {
                    native.termination_reason =
                        format!("artifact publication failed after confirmed cleanup: {error}");
                }
            }
            Ok(native)
        })
    }

    fn publish(&self, staged: &StagedBuild, output: &mut File) -> Result<BuildReceipt, Refusal> {
        require(
            self.inputs(&staged.operation)? == staged.receipt.inputs_sha256,
            RefusalCode::Stale,
            "build inputs changed during Cargo execution",
        )?;
        self.check_volume()?;
        let directory = self.artifacts.join(&staged.receipt.key);
        if directory.exists() {
            return self
                .cached(staged)?
                .ok_or_else(|| unavailable("existing publication is incomplete"));
        }
        let temporary = self
            .artifacts
            .join(format!(".{}", staged.receipt.producer_job_id));
        fs::create_dir(&temporary).map_err(unavailable)?;
        let mut build = staged.receipt.clone();
        for line in BufReader::new(output).lines() {
            let line = line.map_err(unavailable)?;
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if value["reason"] != "compiler-artifact"
                || value["target"]["kind"]
                    .as_array()
                    .is_some_and(|k| k.iter().any(|k| k == "custom-build"))
            {
                continue;
            }
            let Some(executable) = value["executable"].as_str() else {
                continue;
            };
            let path = Path::new(executable);
            require(
                path.starts_with(&self.target) && path.canonicalize().map_err(unavailable)? == path,
                RefusalCode::Unavailable,
                "Cargo executable must resolve inside its selected target directory",
            )?;
            let input = pin(path)?;
            let meta = input.metadata().map_err(unavailable)?;
            require(
                meta.is_file(),
                RefusalCode::Unavailable,
                "Cargo artifact must be a regular file",
            )?;
            let name = format!("binary-{}", build.artifacts.len());
            let destination = temporary.join(&name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o500)
                .open(&destination)
                .map_err(unavailable)?;
            std::io::copy(
                &mut File::open(format!("/proc/self/fd/{}", input.as_raw_fd()))
                    .map_err(unavailable)?,
                &mut file,
            )
            .map_err(unavailable)?;
            file.sync_all().map_err(unavailable)?;
            build.artifacts.push(BuildArtifact {
                path: text(&directory.join(name))?,
                sha256: hash(&mut File::open(&destination).map_err(unavailable)?)?,
                bytes: meta.len(),
                test: value["profile"]["test"].as_bool().unwrap_or(false),
            });
        }
        if build.cargo_arguments[0] == "test" {
            require(
                build.artifacts.iter().any(|a| a.test),
                RefusalCode::Unavailable,
                "Cargo reported no completed test executable",
            )?;
        }
        let mut receipt = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(temporary.join("receipt.json"))
            .map_err(unavailable)?;
        receipt
            .write_all(&serde_json::to_vec(&build).map_err(unavailable)?)
            .map_err(unavailable)?;
        receipt.sync_all().map_err(unavailable)?;
        File::open(&temporary)
            .and_then(|f| f.sync_all())
            .map_err(unavailable)?;
        fs::rename(&temporary, &directory).map_err(unavailable)?;
        File::open(&self.artifacts)
            .and_then(|f| f.sync_all())
            .map_err(unavailable)?;
        Ok(build)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: PathBuf,
        build: RustBuild,
        operation: Operation,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "managed-cargo-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let mount = mounts()
                .unwrap()
                .into_iter()
                .filter(|m| root.starts_with(&m.path))
                .max_by_key(|m| m.path.components().count())
                .unwrap();
            for name in [
                "source",
                "source-mount",
                "snapshots",
                "artifacts",
                "target",
                "cargo-home",
                "scratch",
                "toolchain",
            ] {
                fs::create_dir(root.join(name)).unwrap();
                fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o700)).unwrap();
            }
            fs::write(
                root.join("source/Cargo.toml"),
                "[package]\nname='demo'\nversion='0.1.0'\n",
            )
            .unwrap();
            fs::write(root.join("source/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
            fs::write(root.join("toolchain/cargo"), "pinned toolchain fixture").unwrap();
            let build = RustBuild {
                operation_id: "rust-build".into(),
                volume: mount.path,
                device: mount.device,
                filesystem: mount.filesystem,
                reserve_bytes: 1,
                sources: [(
                    "source".into(),
                    SourceTree {
                        path: root.join("source"),
                        exclude: vec![".git".into()],
                    },
                )]
                .into(),
                source_mount: root.join("source-mount"),
                snapshots: root.join("snapshots"),
                artifacts: root.join("artifacts"),
                target: root.join("target"),
                cargo_home: root.join("cargo-home"),
                scratch: root.join("scratch"),
                source_bytes: 4096,
                source_files: 32,
            };
            let package: Package = serde_json::from_str(include_str!(
                "../../../proxy/tests/fixtures/host_execution/package.json"
            ))
            .unwrap();
            let mut operation = package.operations["restart"].clone();
            operation.arguments.clear();
            operation.execution.argv = ["test", "--manifest-path", "Cargo.toml"]
                .into_iter()
                .map(|value| Word::Literal {
                    value: value.into(),
                })
                .collect();
            operation.execution.environment.clear();
            operation.execution.working_directory = text(&build.source_mount).unwrap();
            operation.execution.filesystem.read = [
                &build.source_mount,
                &root.join("toolchain"),
                &build.cargo_home,
            ]
            .into_iter()
            .map(|p| text(p).unwrap())
            .collect();
            operation.execution.filesystem.write = [&build.target, &build.scratch]
                .into_iter()
                .map(|p| text(p).unwrap())
                .collect();
            Self {
                root,
                build,
                operation,
            }
        }
        fn job(&self, id: &str) -> Receipt {
            serde_json::from_value(serde_json::json!({
                "target_id":"build", "issuer_id":"issuer", "grant_id":"grant", "request_id":id, "request_sha256":"0".repeat(64),
                "principal":{"run":{"agent":"forge","agent_id":"ag-forge","run_id":"run-forge"},"task_id":"task"},
                "job_id":id,"revision":1,"state":"queued", "admitted_at":1,"updated_at":1,"deadline":300,"cancellation_requested":false,
                "output_bytes":0,"output_sha256":null,"native":null,"process":null,"listener_handoff":null,"detail":"queued",
                "prepared":{"invocation":{"operation_id":"rust-build","resource_id":"source","operation_sha256":"0".repeat(64),
                    "implementation_sha256":"0".repeat(64),"arguments":{},"expected_assessment_sha256":null},
                    "revisions":{"trust":"1","authority":"1","ceiling":"1","assessment":"1"},
                    "limits":{"calls":10,"concurrent":1,"timeout_seconds":60,"output_bytes":8192},
                    "valid_until":300,"assessment_sha256":"0".repeat(64),"file_roots":[]}
            })).unwrap()
        }
        fn staged(&self, id: &str) -> StagedBuild {
            self.build.stage(&self.operation, &self.job(id)).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn warm_source_times_follow_execution_order_and_preserve_unchanged_dependencies() {
        let mut f = Fixture::new();
        let other = f.root.join("other-source");
        for root in [&f.root.join("source"), &other] {
            fs::create_dir_all(root.join("dependency")).unwrap();
            fs::write(root.join("dependency/lib.rs"), "unchanged").unwrap();
        }
        fs::copy(f.root.join("source/Cargo.toml"), other.join("Cargo.toml")).unwrap();
        fs::write(other.join("lib.rs"), "edited").unwrap();
        f.build.sources.insert(
            "other".into(),
            SourceTree {
                path: other,
                exclude: vec![],
            },
        );

        let first = f.staged("job-first");
        let mut other_job = f.job("job-second");
        other_job.prepared.invocation.resource_id = "other".into();
        let second = f.build.stage(&f.operation, &other_job).unwrap();
        let third = f.staged("job-third");
        assert_eq!(first.receipt.key, third.receipt.key);

        let mtime = |build: &StagedBuild, path: &str| {
            fs::metadata(build.snapshot.join(path))
                .unwrap()
                .modified()
                .unwrap()
        };
        f.build.prepare_source_times(&first).unwrap();
        let dependency = mtime(&first, "dependency/lib.rs");
        let first_root = mtime(&first, "lib.rs");
        f.build.discard_snapshot(&first).unwrap();

        f.build.prepare_source_times(&second).unwrap();
        let second_root = mtime(&second, "lib.rs");
        assert!(second_root > first_root);
        assert_eq!(mtime(&second, "dependency/lib.rs"), dependency);
        f.build.discard_snapshot(&second).unwrap();

        f.build.prepare_source_times(&third).unwrap();
        let third_root = mtime(&third, "lib.rs");
        assert!(third_root > second_root);
        assert_eq!(mtime(&third, "dependency/lib.rs"), dependency);
        f.build.discard_snapshot(&third).unwrap();

        let edited = f.root.join("source/dependency/lib.rs");
        fs::write(&edited, "changed dependency").unwrap();
        File::open(edited)
            .unwrap()
            .set_times(FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
        let fourth = f.staged("job-dependency");
        f.build.prepare_source_times(&fourth).unwrap();
        assert!(mtime(&fourth, "dependency/lib.rs") > dependency);
        assert_eq!(mtime(&fourth, "lib.rs"), third_root);
        assert!(mtime(&fourth, "dependency") > dependency);
        f.build.discard_snapshot(&fourth).unwrap();
        assert!(
            !f.build
                .snapshots
                .join("job-dependency.inputs.json")
                .exists()
        );
        assert!(
            !f.build
                .snapshots
                .join("job-dependency.warm-times.tmp")
                .exists()
        );
    }

    #[test]
    fn warm_source_times_invalidate_changed_links_and_replaced_targets() {
        let f = Fixture::new();
        let source = f.root.join("source");
        fs::write(source.join("alternate.rs"), "another input").unwrap();
        std::os::unix::fs::symlink("lib.rs", source.join("alias.rs")).unwrap();
        let first = f.staged("job-first");
        f.build.prepare_source_times(&first).unwrap();
        let mtime = |build: &StagedBuild| {
            fs::metadata(build.snapshot.join("alternate.rs"))
                .unwrap()
                .modified()
                .unwrap()
        };
        let first_time = mtime(&first);
        f.build.discard_snapshot(&first).unwrap();

        fs::remove_file(source.join("alias.rs")).unwrap();
        std::os::unix::fs::symlink("alternate.rs", source.join("alias.rs")).unwrap();
        let second = f.staged("job-link");
        f.build.prepare_source_times(&second).unwrap();
        let second_time = mtime(&second);
        assert!(second_time > first_time);
        f.build.discard_snapshot(&second).unwrap();

        fs::rename(&f.build.target, f.root.join("old-target")).unwrap();
        fs::create_dir(&f.build.target).unwrap();
        let third = f.staged("job-target");
        f.build.prepare_source_times(&third).unwrap();
        assert!(mtime(&third) > second_time);
    }

    #[test]
    fn warm_source_times_refresh_directories_for_added_and_removed_inputs() {
        let f = Fixture::new();
        let source = f.root.join("source");
        let mtime = |build: &StagedBuild, path: &str| {
            fs::metadata(build.snapshot.join(path))
                .unwrap()
                .modified()
                .unwrap()
        };
        let first = f.staged("job-first");
        f.build.prepare_source_times(&first).unwrap();
        let first_root = mtime(&first, "");
        let unchanged = mtime(&first, "lib.rs");
        f.build.discard_snapshot(&first).unwrap();

        fs::write(source.join("added.rs"), "new input").unwrap();
        let second = f.staged("job-added");
        f.build.prepare_source_times(&second).unwrap();
        let second_root = mtime(&second, "");
        assert!(second_root > first_root);
        assert!(mtime(&second, "added.rs") > first_root);
        assert_eq!(mtime(&second, "lib.rs"), unchanged);
        f.build.discard_snapshot(&second).unwrap();

        fs::remove_file(source.join("added.rs")).unwrap();
        let third = f.staged("job-removed");
        f.build.prepare_source_times(&third).unwrap();
        assert!(mtime(&third, "") > second_root);
        assert_eq!(mtime(&third, "lib.rs"), unchanged);
    }

    #[test]
    fn finished_binary_is_content_bound_and_shared_across_source_roots() {
        let mut f = Fixture::new();
        let staged = f.staged("job-forge");
        assert!(f.build.cached(&staged).unwrap().is_none());
        let executable = f.build.target.join("test-demo");
        fs::write(&executable, b"exact binary bytes").unwrap();
        let log = f.root.join("cargo.json");
        fs::write(&log, format!("{}\n", serde_json::json!({"reason":"compiler-artifact","target":{"kind":["test"]},"profile":{"test":true},"executable":executable}))).unwrap();
        let published = f
            .build
            .publish(&staged, &mut File::open(log).unwrap())
            .unwrap();
        assert_eq!(published.artifacts.len(), 1);
        assert_ne!(published.artifacts[0].path, executable.to_str().unwrap());
        assert_eq!(
            fs::metadata(&published.artifacts[0].path).unwrap().mode() & 0o222,
            0
        );
        let lens = f.root.join("lens-source");
        fs::create_dir(&lens).unwrap();
        for name in ["Cargo.toml", "lib.rs"] {
            fs::copy(f.root.join("source").join(name), lens.join(name)).unwrap();
        }
        f.build.sources.get_mut("source").unwrap().path = lens;
        let second = f.staged("job-lens");
        let hit = f.build.cached(&second).unwrap().unwrap();
        assert!(hit.reused);
        assert_eq!(hit.producer_job_id, "job-forge");
        assert_eq!(hit.key, published.key);
        let selected = f.root.join("selected-test");
        let selection = vec![
            "artifact-select".into(),
            "--root".into(),
            text(&f.build.artifacts).unwrap(),
            "--key".into(),
            hit.key.clone(),
            "--index".into(),
            "0".into(),
            "--output".into(),
            text(&selected).unwrap(),
        ];
        assert!(select_command(&selection).unwrap());
        assert_eq!(fs::read(&selected).unwrap(), b"exact binary bytes");
        fs::set_permissions(&hit.artifacts[0].path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&hit.artifacts[0].path, b"altered binary").unwrap();
        assert!(f.build.cached(&second).is_err());
        assert!(select_command(&selection).is_err());
        assert_eq!(fs::read(&selected).unwrap(), b"exact binary bytes");
    }

    #[test]
    fn source_profile_features_flags_and_toolchain_change_identity() {
        let mut f = Fixture::new();
        let baseline = f.staged("job-base").receipt.key;
        for (index, arguments) in [
            vec!["--release"],
            vec!["--features", "extra"],
            vec!["--target", "aarch64-unknown-linux-gnu"],
        ]
        .into_iter()
        .enumerate()
        {
            let mut op = f.operation.clone();
            op.execution.argv.extend(
                arguments
                    .into_iter()
                    .map(|s| Word::Literal { value: s.into() }),
            );
            assert_ne!(
                f.build
                    .stage(&op, &f.job(&format!("job-{index}")))
                    .unwrap()
                    .receipt
                    .key,
                baseline
            );
        }
        f.operation.execution.environment.insert(
            "RUSTFLAGS".into(),
            Word::Literal {
                value: "-Copt-level=1".into(),
            },
        );
        assert_ne!(f.staged("job-flags").receipt.key, baseline);
        f.operation.execution.environment.clear();
        f.operation.arguments.insert(
            "flags".into(),
            Argument {
                kind: ArgumentType::String,
                required: false,
                default: Some(serde_json::json!("-Copt-level=1")),
                options: vec![],
            },
        );
        f.operation.execution.environment.insert(
            "RUSTFLAGS".into(),
            Word::Argument {
                name: "flags".into(),
            },
        );
        let bound_environment = f.staged("job-env-one").receipt.key;
        f.operation.arguments.get_mut("flags").unwrap().default =
            Some(serde_json::json!("-Copt-level=2"));
        assert_ne!(f.staged("job-env-two").receipt.key, bound_environment);
        fs::write(f.root.join("toolchain/cargo"), "other toolchain").unwrap();
        assert_ne!(f.staged("job-tools").receipt.key, baseline);
        fs::write(
            f.root.join("source/lib.rs"),
            "pub fn value() -> u32 { 2 }\n",
        )
        .unwrap();
        assert_ne!(f.staged("job-source").receipt.key, baseline);
    }

    #[test]
    fn source_snapshot_does_not_follow_links_or_ignore_inputs_visible_to_cargo() {
        let f = Fixture::new();
        fs::create_dir(f.root.join("source/.git")).unwrap();
        fs::write(f.root.join("source/.git/private"), "not a build input").unwrap();
        std::os::unix::fs::symlink("lib.rs", f.root.join("source/alias")).unwrap();
        let staged = f.staged("job-links");
        assert!(!staged.snapshot.join(".git").exists());
        assert_eq!(
            fs::read_link(staged.snapshot.join("alias")).unwrap(),
            Path::new("lib.rs")
        );
        fs::write(f.root.join("source/lib.rs"), "changed after snapshot").unwrap();
        assert_ne!(
            fs::read(staged.snapshot.join("lib.rs")).unwrap(),
            fs::read(f.root.join("source/lib.rs")).unwrap()
        );
        std::os::unix::fs::symlink("../../outside", f.root.join("source/escape")).unwrap();
        assert!(f.build.stage(&f.operation, &f.job("job-escape")).is_err());
        fs::remove_file(f.root.join("source/escape")).unwrap();
        fs::create_dir(f.root.join("source/directory")).unwrap();
        std::os::unix::fs::symlink("..", f.root.join("source/directory/root")).unwrap();
        std::os::unix::fs::symlink(
            "root/../outside",
            f.root.join("source/directory/transitive"),
        )
        .unwrap();
        assert!(
            f.build
                .stage(&f.operation, &f.job("job-transitive-escape"))
                .is_err()
        );
    }

    #[test]
    fn missing_wrong_mount_and_source_limits_refuse_before_cargo() {
        let mut f = Fixture::new();
        f.build.device.push_str("wrong");
        assert!(f.build.stage(&f.operation, &f.job("job-device")).is_err());
        f.build.volume = f.root.join("source");
        assert!(
            f.build
                .stage(&f.operation, &f.job("job-unmounted"))
                .is_err()
        );
        let mut f = Fixture::new();
        f.build.source_bytes = 1;
        assert!(f.build.stage(&f.operation, &f.job("job-limit")).is_err());
    }

    #[test]
    fn cargo_admission_owns_jobs_paths_and_test_execution() {
        let arguments = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let valid = cargo_arguments(
            &arguments(&["test", "--release", "--features", "a"]),
            Path::new("/build/target"),
        )
        .unwrap();
        assert!(
            valid.contains(&"--jobs=1".into())
                && valid.contains(&"--no-run".into())
                && valid.contains(&"--frozen".into())
        );
        for invalid in [
            vec!["test", "-j8"],
            vec!["build", "--config=x"],
            vec!["test", "--", "--ignored"],
            vec!["test", "--manifest-path", "../Cargo.toml"],
            vec!["build", "--target-dir=/tmp"],
            vec!["run"],
        ] {
            assert!(
                cargo_arguments(&arguments(&invalid), Path::new("/build/target")).is_err(),
                "{invalid:?}"
            );
        }
    }
}
