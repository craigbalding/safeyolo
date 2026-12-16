//! Private host-text requests. The trusted caller supplies approved read copies.
//! The VM sees only another request-specific copy and an optional private stage.
//! This entry point neither approves access nor publishes live host changes.

use crate::{Error, template};
use hyperlight_unikraft::{Mount, SandboxBuilder};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use similar::TextDiff;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    rootfs: PathBuf,
    rootfs_sha256: String,
    input: PathBuf,
    files: Vec<PathBuf>,
    script: String,
    edit: bool,
    scratch: PathBuf,
    template_directory: Option<PathBuf>,
    memory_mb: usize,
    max_input_bytes: u64,
    max_output_bytes: u64,
    timeout_ms: u64,
    preview_offset: usize,
    preview_bytes: usize,
}

#[derive(Deserialize, Serialize)]
struct Prepared {
    request: Request,
    directory: PathBuf,
    parent_pid: u32,
    deadline_monotonic_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct CandidateFile {
    path: PathBuf,
    original_sha256: String,
    candidate_sha256: String,
}

#[derive(Deserialize, Serialize)]
struct Completion {
    selection: Option<String>,
    files: Vec<CandidateFile>,
    initialization: serde_json::Value,
    preview_sha256: Option<String>,
    helper_max_rss_bytes: Option<u64>,
    guest_ready_us: u128,
    execution_us: u128,
    teardown_us: u128,
}

static CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel(_: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
}

struct TextChild(std::process::Child);

impl Drop for TextChild {
    fn drop(&mut self) {
        // kill can report an already reaped child. wait still reaps a live child.
        let _ = self.0.kill();
        if let Err(error) = self.0.wait() {
            eprintln!("text child cleanup failed: {error}");
        }
    }
}

struct TextDirectory(Option<tempfile::TempDir>);

// A guest can chmod its private stage. Restore directory traversal after its
// worker is reaped. Do not follow staged symlinks during cleanup.
fn traversable(path: &Path) -> std::io::Result<()> {
    if path.symlink_metadata()?.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? {
            traversable(&entry?.path())?;
        }
    }
    Ok(())
}

impl TextDirectory {
    fn path(&self) -> &Path {
        self.0.as_ref().expect("owned text directory").path()
    }

    fn keep(mut self) -> PathBuf {
        self.0.take().expect("owned text directory").keep()
    }

    fn close(mut self) -> Result<(), Error> {
        traversable(self.path())?;
        self.0.take().expect("owned text directory").close()?;
        Ok(())
    }
}

impl Drop for TextDirectory {
    fn drop(&mut self) {
        if let Some(directory) = self.0.take() {
            if let Err(error) = traversable(directory.path()) {
                eprintln!(
                    "text stage cleanup could not restore directory access at {}: {error}",
                    directory.path().display()
                );
            }
            if let Err(error) = directory.close() {
                eprintln!("text stage cleanup failed: {error}");
            }
        }
    }
}

fn decode_selection(text: &str) -> Result<String, Error> {
    let bytes: Vec<_> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return Err("incomplete selection capture".into());
    }
    let mut decoded = Vec::new();
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let padding = usize::from(chunk[3] == b'=') + usize::from(chunk[2] == b'=');
        if padding > 0 && (index + 1) * 4 != bytes.len() {
            return Err("invalid selection capture padding".into());
        }
        let mut values = [0u8; 4];
        for (i, byte) in chunk.iter().copied().enumerate() {
            values[i] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if i >= 4 - padding => 0,
                _ => return Err("invalid selection capture".into()),
            };
        }
        if (padding == 2 && values[1] & 15 != 0) || (padding == 1 && values[2] & 3 != 0) {
            return Err("invalid selection capture tail".into());
        }
        decoded.push(values[0] << 2 | values[1] >> 4);
        if padding < 2 {
            decoded.push(values[1] << 4 | values[2] >> 2);
        }
        if padding == 0 {
            decoded.push(values[2] << 6 | values[3]);
        }
    }
    Ok(String::from_utf8(decoded)?)
}

fn names(files: &[PathBuf]) -> Result<BTreeSet<PathBuf>, Error> {
    let mut selected = BTreeSet::new();
    for path in files {
        let mut relative = PathBuf::new();
        for part in path.components() {
            match part {
                Component::Normal(name) => relative.push(name),
                Component::CurDir => {}
                _ => return Err("input names must be distinct relative file paths".into()),
            }
        }
        if relative.as_os_str().is_empty() || !selected.insert(relative) {
            return Err("input names must be distinct relative file paths".into());
        }
    }
    Ok(selected)
}

fn hash(mut reader: impl Read) -> Result<String, Error> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect());
        }
        digest.update(&buffer[..count]);
    }
}

fn copy_inputs(request: &Request, directory: &Path) -> Result<(), Error> {
    names(&request.files)?;
    let source = cap_std::fs::Dir::open_ambient_dir(&request.input, cap_std::ambient_authority())?;
    let mut remaining = request.max_input_bytes;
    fs::create_dir(directory.join("input"))?;
    if request.edit {
        fs::create_dir(directory.join("stage"))?;
    }
    for name in &request.files {
        if !source.symlink_metadata(name)?.is_file() {
            return Err("selected input is not a regular file".into());
        }
        let file = source.open(name)?;
        if !file.metadata()?.is_file() {
            return Err("selected input changed file type".into());
        }
        let target = directory.join("input").join(name);
        fs::create_dir_all(target.parent().ok_or("input has no parent")?)?;
        let mut output = File::create(&target)?;
        let bytes = std::io::copy(&mut file.take(remaining.saturating_add(1)), &mut output)?;
        remaining = remaining
            .checked_sub(bytes)
            .ok_or("input byte budget exhausted")?;
        if request.edit {
            let stage = directory.join("stage").join(name);
            fs::create_dir_all(stage.parent().ok_or("stage has no parent")?)?;
            fs::copy(target, stage)?;
        }
    }
    Ok(())
}

fn unchanged(request: &Request, directory: &Path) -> Result<(), Error> {
    let source = cap_std::fs::Dir::open_ambient_dir(&request.input, cap_std::ambient_authority())?;
    for name in &request.files {
        if !source.symlink_metadata(name)?.is_file()
            || hash(source.open(name)?)? != hash(File::open(directory.join("input").join(name))?)?
        {
            return Err("selected original changed during the request".into());
        }
    }
    Ok(())
}

fn staged_files(
    directory: &Path,
    prefix: &Path,
    expected: &BTreeSet<PathBuf>,
) -> Result<(), Error> {
    for entry in fs::read_dir(directory.join(prefix))? {
        let entry = entry?;
        let name = prefix.join(entry.file_name());
        let metadata = entry.path().symlink_metadata()?;
        if metadata.is_dir() && expected.iter().any(|file| file.starts_with(&name)) {
            staged_files(directory, &name, expected)?;
        } else if !metadata.is_file() || metadata.nlink() != 1 || !expected.contains(&name) {
            return Err("unexpected staged path or file type".into());
        }
    }
    Ok(())
}

// Escape terminal controls before diffing. Retain LF framing and missing LF.
fn display(text: &str) -> String {
    let mut result = String::new();
    for character in text.chars() {
        match character {
            '\n' | '\'' | '"' => result.push(character),
            _ => result.extend(character.escape_debug()),
        }
    }
    result
}

fn collect(request: &Request, directory: &Path) -> Result<Vec<CandidateFile>, Error> {
    staged_files(
        &directory.join("stage"),
        Path::new(""),
        &names(&request.files)?,
    )?;
    let mut files = Vec::new();
    let mut preview = File::create(directory.join("preview.diff"))?;
    let mut remaining = request.max_output_bytes;
    for name in &request.files {
        let path = directory.join("stage").join(name);
        let metadata = path.symlink_metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err("missing independent staged file".into());
        }
        remaining = remaining
            .checked_sub(metadata.len())
            .ok_or("stage byte budget exhausted")?;
        let before = fs::read_to_string(directory.join("input").join(name))?;
        let after = fs::read_to_string(path)?;
        if after.contains('\0') {
            return Err("candidate contains a NUL byte".into());
        }
        files.push(CandidateFile {
            path: name.clone(),
            original_sha256: hash(before.as_bytes())?,
            candidate_sha256: hash(after.as_bytes())?,
        });
        if before == after {
            continue;
        }
        let name_text = name.to_str().ok_or("candidate name is not UTF-8")?;
        let diff = TextDiff::from_lines(&display(&before), &display(&after))
            .unified_diff()
            .header(
                &format!("a/{}", name_text.escape_debug()),
                &format!("b/{}", name_text.escape_debug()),
            )
            .to_string();
        preview.write_all(diff.as_bytes())?;
    }
    Ok(files)
}

fn run(prepared: &Prepared) -> Result<Completion, Error> {
    let request = &prepared.request;
    let directory = &prepared.directory;
    let image = directory.join("rootfs.cpio");
    if hash(File::open(&image)?)? != request.rootfs_sha256 {
        return Err("rootfs digest mismatch".into());
    }
    // Console capture decodes invalid UTF-8 lossily. Encode read output inside
    // the guest so that the host can validate the original bytes instead.
    let capture_limit = if request.edit {
        request.max_output_bytes
    } else {
        let encoded = request
            .max_output_bytes
            .checked_add(2)
            .and_then(|n| (n / 3).checked_mul(4))
            .ok_or("selection capture budget overflow")?;
        encoded
            .checked_add(encoded / 76 + 4)
            .ok_or("selection capture budget overflow")?
    };
    let capture_limit = usize::try_from(capture_limit)?;
    let fresh = || {
        SandboxBuilder::from_initrd(&image)
            .scratch_mb(request.memory_mb)
            .entry("/usr/local/bin/hl_bashdriver")
            .env("PATH", "/bin")
            .echo_output(false)
            .output_limit(capture_limit)
    };
    let mut initialization = template::Observation::default();
    let template_request = request
        .template_directory
        .as_ref()
        .map(|directory| template::Request {
            directory: directory.clone(),
            key: format!(
                "host-text:{}:{}:{}:{}:{}",
                request.rootfs_sha256,
                hyperlight_unikraft::SNAPSHOT_KEY,
                std::env::consts::OS,
                std::env::consts::ARCH,
                request.memory_mb
            ),
        });
    let selected = template::select(template_request.as_ref(), &mut initialization, || {
        let mut guest = fresh().boot()?;
        if !guest.has_driver() {
            return Err("BusyBox command driver is unavailable".into());
        }
        // Capture before any request mount or script is attached.
        Ok(guest.snapshot()?)
    });
    let started = Instant::now();
    let mut builder = match &selected.snapshot {
        Some(snapshot) => SandboxBuilder::from_snapshot(snapshot.clone())
            .echo_output(false)
            .output_limit(capture_limit),
        None => fresh(),
    };
    builder = builder
        .mount(Mount::ro(directory.join("input"), "/input"))
        .mount(Mount::ro(directory.join("script"), "/request"));
    if request.edit {
        builder = builder.mount(Mount::rw(directory.join("stage"), "/stage"));
    }
    // The default has no network or listeners. No service callback is installed.
    let mut guest = builder.boot()?;
    let guest_ready_us = started.elapsed().as_micros();
    // The request's file budget must not limit checked template creation.
    let mut previous_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes this limit for the current process.
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut previous_limit) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let limit = libc::rlimit {
        rlim_cur: request.max_output_bytes.min(previous_limit.rlim_cur),
        rlim_max: previous_limit.rlim_max,
    };
    // SAFETY: setrlimit reads this initialized limit for the current process.
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if selected.snapshot.is_some() {
        initialization.restore_ms = started.elapsed().as_millis();
    } else {
        initialization.construction_ms = started.elapsed().as_millis();
    }
    let started = Instant::now();
    let result = guest.run("/bin/busybox sh /request/run.sh");
    let stderr = guest.take_stderr();
    let output = guest.take_output();
    let execution_us = started.elapsed().as_micros();
    let teardown = Instant::now();
    drop(guest);
    let teardown_us = teardown.elapsed().as_micros();
    // No guest code remains. Control reports and previews are not guest files.
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &previous_limit) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    initialization.payload_ms = started.elapsed().as_millis();
    result.map_err(|error| format!("text guest failed: {error}"))?;
    if output.truncated() || stderr.truncated() {
        return Err("guest output capture exhausted; no candidate".into());
    }
    if !stderr.text.is_empty() || (request.edit && !output.text.is_empty()) {
        return Err("unexpected guest diagnostics; no candidate".into());
    }
    let selection = if request.edit {
        None
    } else {
        Some(decode_selection(&output.text)?)
    };
    if selection
        .as_ref()
        .is_some_and(|text| text.len() as u64 > request.max_output_bytes)
    {
        return Err("selection byte budget exhausted".into());
    }
    if selection.as_ref().is_some_and(|text| text.contains('\0')) {
        return Err("selection contains a NUL byte".into());
    }
    let files = if request.edit {
        collect(request, directory)?
    } else {
        Vec::new()
    };
    let preview_sha256 = if request.edit {
        Some(hash(File::open(directory.join("preview.diff"))?)?)
    } else {
        None
    };
    Ok(Completion {
        selection,
        files,
        initialization: serde_json::to_value(initialization)?,
        preview_sha256,
        helper_max_rss_bytes: crate::max_rss_bytes(),
        guest_ready_us,
        execution_us,
        teardown_us,
    })
}

pub fn worker(args: &[OsString]) -> Result<(), Error> {
    let [path, report] = args else {
        return Err("invalid private text worker arguments".into());
    };
    let prepared: Prepared = serde_json::from_slice(&fs::read(path)?)?;
    crate::guard_lifetime(prepared.parent_pid, prepared.deadline_monotonic_ms)?;
    let result = run(&prepared);
    fs::write(
        report,
        serde_json::to_vec(&result.as_ref().map_err(|error| error.to_string()))?,
    )?;
    result.map(|_| ())
}

fn page(directory: &Path, offset: usize, count: usize) -> Result<serde_json::Value, Error> {
    let mut file = File::open(directory.join("preview.diff"))?;
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(u64::try_from(offset)?))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(count)?).read_to_end(&mut bytes)?;
    let valid = match std::str::from_utf8(&bytes) {
        Ok(_) => bytes.len(),
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        Err(error) => return Err(error.into()),
    };
    if valid == 0 && !bytes.is_empty() {
        return Err("preview budget is too small for the next character".into());
    }
    bytes.truncate(valid);
    let next = offset.checked_add(valid).ok_or("preview offset overflow")?;
    Ok(
        json!({"offset":offset,"text":String::from_utf8(bytes)?,"next_offset":next,"more":(next as u64)<length}),
    )
}

fn verify_candidate(directory: &Path, completion: &Completion) -> Result<(), Error> {
    if let Some(expected) = &completion.preview_sha256
        && &hash(File::open(directory.join("preview.diff"))?)? != expected
    {
        return Err("preview no longer matches the reviewed candidate".into());
    }
    let expected = names(
        &completion
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>(),
    )?;
    if completion.preview_sha256.is_some() {
        staged_files(&directory.join("stage"), Path::new(""), &expected)?;
    }
    for file in &completion.files {
        for (root, expected) in [
            ("input", &file.original_sha256),
            ("stage", &file.candidate_sha256),
        ] {
            let path = directory.join(root).join(&file.path);
            let meta = path.symlink_metadata()?;
            if !meta.is_file() || meta.nlink() != 1 || &hash(File::open(path)?)? != expected {
                return Err("candidate no longer matches the reviewed bytes".into());
            }
        }
    }
    Ok(())
}

pub fn preview(args: &[OsString]) -> Result<(), Error> {
    let [directory, offset, count] = args else {
        return Err("private preview needs CANDIDATE OFFSET BYTES".into());
    };
    let directory = Path::new(directory);
    let completion: Completion =
        serde_json::from_slice(&fs::read(directory.join("manifest.json"))?)?;
    verify_candidate(directory, &completion)?;
    println!(
        "{}",
        page(
            directory,
            offset.to_str().ok_or("invalid offset")?.parse()?,
            count.to_str().ok_or("invalid byte count")?.parse()?
        )?
    );
    Ok(())
}

pub fn request(args: &[OsString]) -> Result<(), Error> {
    let [path] = args else {
        return Err("private text request needs REQUEST.json".into());
    };
    let started = Instant::now();
    let request: Request = serde_json::from_slice(&fs::read(path)?)?;
    if request.timeout_ms == 0 {
        return Err("text request needs a positive time budget".into());
    }
    // Signal handlers only set an atomic flag. The parent owns cleanup and reaping.
    unsafe {
        libc::signal(libc::SIGINT, cancel as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, cancel as *const () as libc::sighandler_t);
    }
    let directory = TextDirectory(Some(
        tempfile::Builder::new()
            .prefix("host-text-")
            .tempdir_in(&request.scratch)?,
    ));
    copy_inputs(&request, directory.path())?;
    fs::copy(&request.rootfs, directory.path().join("rootfs.cpio"))?;
    fs::create_dir(directory.path().join("script"))?;
    fs::write(
        directory.path().join("script/user.sh"),
        format!("set -e\nset -o pipefail\n{}\n", request.script),
    )?;
    fs::write(
        directory.path().join("script/run.sh"),
        format!(
            "set -e\nset -o pipefail\n/bin/busybox sh /request/user.sh{}\n",
            if request.edit {
                ""
            } else {
                " | /bin/busybox base64"
            }
        ),
    )?;
    if CANCELLED.load(Ordering::Relaxed) {
        return Err("text request cancelled during preparation".into());
    }
    let deadline = crate::monotonic_ms()?
        .checked_add(request.timeout_ms)
        .ok_or("deadline overflow")?;
    let prepared = Prepared {
        request,
        directory: directory.path().to_path_buf(),
        parent_pid: std::process::id(),
        deadline_monotonic_ms: deadline,
    };
    let worker_request = directory.path().join("worker-request.json");
    let worker_report = directory.path().join("worker-report.json");
    fs::write(&worker_request, serde_json::to_vec(&prepared)?)?;
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            OsString::from("--text-worker"),
            worker_request.into_os_string(),
            worker_report.clone().into_os_string(),
        ])
        .stdin(Stdio::null())
        .stdout(File::create(directory.path().join("worker.stdout"))?)
        .stderr(File::create(directory.path().join("worker.stderr"))?);
    let mut child = TextChild(command.spawn()?);
    let preparation_ms = started.elapsed().as_millis();
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if CANCELLED.load(Ordering::Relaxed) || crate::monotonic_ms()? >= deadline {
            child.0.kill()?;
            child.0.wait()?;
            return Err(if CANCELLED.load(Ordering::Relaxed) {
                "text request cancelled; stage discarded".into()
            } else {
                "text request deadline exhausted; stage discarded".into()
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.code() == Some(124) {
        return Err("text request deadline exhausted; stage discarded".into());
    }
    if status.signal() == Some(libc::SIGXFSZ) {
        return Err("text output file budget exhausted; stage discarded".into());
    }
    let validation = Instant::now();
    let result: Result<Completion, String> = match fs::read(&worker_report) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if !status.success() => return Err(format!("text worker failed ({status}); resource exhaustion or backend failure; no candidate: {error}").into()),
        Err(error) => return Err(error.into()),
    };
    if !status.success() {
        return Err(result
            .err()
            .unwrap_or_else(|| format!("text worker failed: {status}"))
            .into());
    }
    let completion = result.map_err(|error| -> Error { error.into() })?;
    unchanged(&prepared.request, directory.path())?;
    verify_candidate(directory.path(), &completion)?;
    let preview = if prepared.request.edit {
        Some(page(
            directory.path(),
            prepared.request.preview_offset,
            prepared.request.preview_bytes,
        )?)
    } else {
        None
    };
    let changes: Vec<_> = completion
        .files
        .iter()
        .filter(|file| file.original_sha256 != file.candidate_sha256)
        .collect();
    let candidate_guard = if changes.is_empty() {
        directory.close()?;
        None
    } else {
        fs::write(
            directory.path().join("manifest.json"),
            serde_json::to_vec(&completion)?,
        )?;
        for name in [
            "rootfs.cpio",
            "worker-request.json",
            "worker-report.json",
            "worker.stdout",
            "worker.stderr",
        ] {
            fs::remove_file(directory.path().join(name))?;
        }
        fs::remove_dir_all(directory.path().join("script"))?;
        Some(directory)
    };
    if CANCELLED.load(Ordering::Relaxed) {
        return Err("text request cancelled during validation; stage discarded".into());
    }
    if crate::monotonic_ms()? >= deadline {
        return Err("text request deadline exhausted during validation; stage discarded".into());
    }
    let candidate = candidate_guard.as_ref().map(|directory| directory.path());
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        json!({"selection":completion.selection,"changes":changes,
        "candidate_directory":candidate,"preview":preview,"initialization":completion.initialization,
        "helper_max_rss_bytes":completion.helper_max_rss_bytes,"end_to_end_ms":started.elapsed().as_millis(),
        "preparation_ms":preparation_ms,"validation_ms":validation.elapsed().as_millis(),
        "guest_ready_us":completion.guest_ready_us,"execution_us":completion.execution_us,"teardown_us":completion.teardown_us,
        "runtime":crate::identity(),"rootfs_sha256":prepared.request.rootfs_sha256})
    )?;
    stdout.flush()?;
    // Keep a candidate only after the complete result reached the caller's pipe.
    if let Some(directory) = candidate_guard {
        directory.keep();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixture() -> (tempfile::TempDir, Request) {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("input")).unwrap();
        fs::create_dir(directory.path().join("stage")).unwrap();
        for root in ["input", "stage"] {
            fs::write(
                directory.path().join(root).join("conf"),
                b"caf\xc3\xa9\r\nlast",
            )
            .unwrap();
        }
        let request = Request {
            rootfs: "unused".into(),
            rootfs_sha256: String::new(),
            input: directory.path().join("input"),
            files: vec!["conf".into()],
            script: String::new(),
            edit: true,
            scratch: directory.path().into(),
            template_directory: None,
            memory_mb: 64,
            max_input_bytes: 1 << 20,
            max_output_bytes: 1 << 20,
            timeout_ms: 1000,
            preview_offset: 0,
            preview_bytes: 17,
        };
        (directory, request)
    }

    #[test]
    fn read_capture_preserves_bytes_and_rejects_invalid_utf8_or_framing() {
        for (encoded, expected) in [
            ("", ""),
            ("YQ==\n", "a"),
            ("YWI=", "ab"),
            ("YWJjZA==", "abcd"),
            ("Y2Fmw6kNCmxhc3Q=", "café\r\nlast"),
        ] {
            assert_eq!(decode_selection(encoded).unwrap(), expected);
        }
        for encoded in ["YQ=", "YQ==AAAA", "?AAA", "=AAA", "YR==", "YWJ=", "/w=="] {
            assert!(decode_selection(encoded).is_err(), "{encoded}");
        }
    }

    #[test]
    fn candidate_bytes_and_preview_are_bound_and_invalid_types_are_rejected() {
        let (directory, mut request) = fixture();
        request.files.push("unchanged".into());
        for root in ["input", "stage"] {
            fs::write(directory.path().join(root).join("unchanged"), "same").unwrap();
        }
        let path = directory.path().join("stage/conf");
        fs::write(&path, b"\x1b[31mred\r\nlast").unwrap();
        let files = collect(&request, directory.path()).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[1].original_sha256, files[1].candidate_sha256);
        let diff = fs::read_to_string(directory.path().join("preview.diff")).unwrap();
        assert!(!diff.contains(['\x1b', '\r']));
        assert!(diff.contains("No newline at end of file"));
        let completion = Completion {
            selection: None,
            files,
            initialization: json!({}),
            preview_sha256: Some(hash(diff.as_bytes()).unwrap()),
            helper_max_rss_bytes: None,
            guest_ready_us: 0,
            execution_us: 0,
            teardown_us: 0,
        };
        verify_candidate(directory.path(), &completion).unwrap();
        for root in ["input", "stage"] {
            let unchanged = directory.path().join(root).join("unchanged");
            fs::write(&unchanged, "different").unwrap();
            assert!(verify_candidate(directory.path(), &completion).is_err());
            fs::remove_file(&unchanged).unwrap();
            assert!(verify_candidate(directory.path(), &completion).is_err());
            fs::write(&unchanged, "same").unwrap();
        }
        let extra = directory.path().join("stage/extra");
        fs::write(&extra, "extra").unwrap();
        assert!(verify_candidate(directory.path(), &completion).is_err());
        fs::remove_file(extra).unwrap();
        verify_candidate(directory.path(), &completion).unwrap();
        fs::write(directory.path().join("preview.diff"), "different preview").unwrap();
        assert!(verify_candidate(directory.path(), &completion).is_err());
        for bytes in [b"\0".as_slice(), b"\xff".as_slice()] {
            fs::write(&path, bytes).unwrap();
            assert!(collect(&request, directory.path()).is_err());
        }
        fs::remove_file(&path).unwrap();
        symlink(directory.path().join("input/conf"), &path).unwrap();
        assert!(collect(&request, directory.path()).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(directory.path().join("input/conf"), &path).unwrap();
        assert!(collect(&request, directory.path()).is_err());
        fs::remove_file(&path).unwrap();
        fs::copy(directory.path().join("input/conf"), &path).unwrap();
        fs::write(directory.path().join("stage/extra"), "extra").unwrap();
        assert!(collect(&request, directory.path()).is_err());
        assert!(names(&["../outside".into()]).is_err());
        assert!(names(&["conf".into(), "conf".into()]).is_err());
        assert!(names(&["./conf".into()]).is_ok());
        assert!(names(&["conf".into(), "./conf".into()]).is_err());
    }

    #[test]
    fn byte_pages_do_not_expand_with_long_input_lines() {
        let directory = tempfile::tempdir().unwrap();
        let expected = "café長".repeat(10_000);
        fs::write(directory.path().join("preview.diff"), &expected).unwrap();
        let mut offset = 0;
        let mut result = String::new();
        loop {
            let value = page(directory.path(), offset, 257).unwrap();
            let text = value["text"].as_str().unwrap();
            assert!(text.len() <= 257);
            result.push_str(text);
            offset = value["next_offset"].as_u64().unwrap() as usize;
            if !value["more"].as_bool().unwrap() {
                break;
            }
        }
        assert_eq!(result, expected);
    }

    #[test]
    fn preview_headers_escape_newlines_in_selected_file_names() {
        let (directory, mut request) = fixture();
        request.files = vec!["con\nf".into()];
        for root in ["input", "stage"] {
            fs::rename(
                directory.path().join(root).join("conf"),
                directory.path().join(root).join("con\nf"),
            )
            .unwrap();
        }
        fs::write(directory.path().join("stage/con\nf"), "changed").unwrap();
        collect(&request, directory.path()).unwrap();
        let diff = fs::read_to_string(directory.path().join("preview.diff")).unwrap();
        assert!(diff.starts_with("--- a/con\\nf\n+++ b/con\\nf\n"));
    }
}
