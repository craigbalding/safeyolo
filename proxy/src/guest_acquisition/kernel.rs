//! Obtain and use analysis files for a recorded kernel Image, never today's Image.

use std::{collections::BTreeMap, process::Command};

use super::*;

pub(super) const HELP: &str = "safeyolo guest kernel-assets (--image-sha256 sha256:DIGEST | --snapshot-metadata FILE) [--store DIRECTORY] [--assets DIRECTORY] [--json] [--address 0xADDRESS --kaslr-offset 0xOFFSET] [--addr2line PROGRAM]\nObtain verified ARM64 kernel analysis files for a recorded boot Image.\nThe optional analysis archive comes from the existing guest OCI repository. Ordinary installation does not download it.\n--snapshot-metadata reads kernelSHA256 from the recorded VZ snapshot fingerprint.\n--assets uses an already obtained kernel-analysis directory without network access.\n--store uses the existing persistent guest cache; the default is HOME/.local/share/safeyolo/guests.\nCustom or older Images without retained assets report unavailable; today's installed Image is never a fallback.\n\nAdd --address 0xADDRESS --kaslr-offset 0xOFFSET to resolve a recorded kernel address.\nThe offset must come from the subject boot; use 0x0 only for a known unrelocated address.\n--addr2line PROGRAM selects an ARM64-capable GNU or LLVM addr2line (default: llvm-addr2line, then aarch64-linux-gnu-addr2line).\nMissing relocation information or unresolved addresses remain explicit limits. This command does not change a running kernel or enable crash capture.";

const FILES: [&str; 9] = [
    "Image",
    "vmlinux",
    "System.map",
    "config",
    "source.tar.xz",
    "defconfig",
    "inputs.json",
    "verification.json",
    "builder.txt",
];

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    image_sha256: String,
    architecture: String,
    files: BTreeMap<String, Descriptor>,
}

fn verify(directory: &Path, subject: &str) -> Result<Manifest, Error> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(directory.join("manifest.json"))?)?;
    if manifest.schema != "safeyolo.kernel-analysis/v1" || manifest.architecture != "arm64" {
        return Err("unsupported kernel analysis manifest".into());
    }
    if manifest.image_sha256 != subject {
        return Err("kernel analysis Image differs from the recorded subject".into());
    }
    if manifest.files.len() != FILES.len() {
        return Err("incomplete kernel analysis file inventory".into());
    }
    for name in FILES {
        let descriptor = manifest
            .files
            .get(name)
            .ok_or("missing kernel analysis file identity")?;
        let path = directory.join(name);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(format!("kernel analysis file must be regular: {name}").into());
        }
        descriptor
            .verify(fs::File::open(path)?)
            .map_err(|error| format!("kernel analysis integrity failed for {name}: {error}"))?;
    }
    if manifest.files["Image"].digest != subject {
        return Err("kernel analysis Image identity disagrees with its manifest".into());
    }
    let mut header = [0; 20];
    fs::File::open(directory.join("vmlinux"))?.read_exact(&mut header)?;
    if &header[..6] != b"\x7fELF\x02\x01" || header[18..20] != [183, 0] {
        return Err("kernel analysis vmlinux must be an ARM64 ELF file".into());
    }
    Ok(manifest)
}

fn extract(
    mut input: fs::File,
    destination: &Path,
    subject: &str,
    cancelled: &AtomicBool,
) -> Result<(), Error> {
    let parent = destination.parent().ok_or("kernel cache has no parent")?;
    let stage = tempfile::tempdir_in(parent)?;
    let mut decoded = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut zstd::Decoder::new(&mut input)?, &mut decoded)?;
    // Stream only fixed member contents to files we create. Archive paths,
    // owners, links and permissions never control host filesystem extraction.
    for name in FILES.into_iter().chain(["manifest.json"]) {
        if cancelled.load(Ordering::Relaxed) {
            return Err("kernel analysis extraction interrupted".into());
        }
        let output = fs::File::create(stage.path().join(name))?;
        let result = Command::new("tar")
            .args(["-xOf"])
            .arg(decoded.path())
            .arg(format!("./{name}"))
            .stdout(output)
            .output()?;
        if !result.status.success() {
            return Err(format!(
                "cannot read kernel analysis member {name}: {}",
                String::from_utf8_lossy(&result.stderr)
            )
            .into());
        }
    }
    verify(stage.path(), subject)?;
    if cancelled.load(Ordering::Relaxed) {
        return Err("kernel analysis extraction interrupted".into());
    }
    fs::rename(stage.path(), destination)?;
    Ok(())
}

async fn obtain(store: &Path, subject: &str) -> Result<PathBuf, Error> {
    let directory = store
        .join("kernel-analysis")
        .join(guest_oci::sha256_hex(subject)?);
    fs::create_dir_all(&directory)?;
    let _lock = crate::host_platform::lock_host_state(&store.join("acquire.lock"))?;
    let assets = directory.join("assets");
    if assets.try_exists()? {
        return Ok(assets);
    }
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    eprintln!("SafeYolo: obtaining kernel analysis for recorded Image {subject}.");
    let input = tokio::select! {
        result = download(store, subject, &directory) => result,
        _ = terminate.recv() => Err("kernel analysis download interrupted; verified blobs remain reusable".into()),
        _ = interrupt.recv() => Err("kernel analysis download interrupted; verified blobs remain reusable".into()),
    }?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = cancelled.clone();
    let destination = assets.clone();
    let subject = subject.to_owned();
    let preparation = tokio::task::spawn_blocking(move || {
        extract(input, &destination, &subject, &worker_cancelled)
    });
    finish_preparation(preparation, cancelled, &mut terminate, &mut interrupt).await?;
    Ok(assets)
}

async fn download(store: &Path, subject: &str, directory: &Path) -> Result<fs::File, Error> {
    let client = registry_client()?;
    let receipt = directory.join("publication.json");
    let (bytes, descriptor) = if receipt.try_exists()? {
        let descriptor: Descriptor = serde_json::from_slice(&fs::read(&receipt)?)?;
        let bytes = match retained_manifest(store, &descriptor.digest)? {
            Some(bytes) => bytes,
            None => {
                let reference =
                    format!("{}@{}", guest_oci::REPOSITORY, descriptor.digest).parse()?;
                client
                    .pull_manifest_raw(
                        &reference,
                        &RegistryAuth::Anonymous,
                        &[guest_oci::MANIFEST_MEDIA_TYPE],
                    )
                    .await?
                    .0
            }
        };
        (bytes, descriptor)
    } else {
        let reference = format!(
            "{}:kernel-{}",
            guest_oci::REPOSITORY,
            guest_oci::sha256_hex(subject)?
        )
        .parse()?;
        let (bytes, digest) = client.pull_manifest_raw(&reference, &RegistryAuth::Anonymous,
            &[guest_oci::MANIFEST_MEDIA_TYPE]).await.map_err(|error| {
                format!("kernel analysis assets unavailable for Image {subject}: {error}. Supply matching retained files with --assets; the installed Image was not selected")
            })?;
        let descriptor = Descriptor {
            digest,
            size: bytes.len() as u64,
        };
        (bytes, descriptor)
    };
    descriptor.verify(bytes.as_ref())?;
    let (kernel, config) = guest_oci::KernelAssets::parse(&bytes, subject)?;
    if config
        .verify(br#"{"os":"darwin","architecture":"arm64"}"#.as_slice())
        .is_err()
    {
        let pinned = format!("{}@{}", guest_oci::REPOSITORY, descriptor.digest).parse()?;
        let mut input = blob(&client, &pinned, &config, store, &mut None, None).await?;
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes)?;
        guest_oci::validate_platform_config(&config, ConsumerPlatform::DarwinArm64, &bytes)?;
    }
    retain_manifest(store, &descriptor.digest, &bytes)?;
    let mut record = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut record, &descriptor)?;
    record.persist(&receipt)?;
    let pinned = format!("{}@{}", guest_oci::REPOSITORY, descriptor.digest).parse()?;
    eprintln!(
        "SafeYolo: verifying/acquiring analysis archive ({} bytes).",
        kernel.archive.size
    );
    blob(&client, &pinned, &kernel.archive, store, &mut None, None).await
}

fn hex(value: &str) -> Result<u64, Error> {
    Ok(u64::from_str_radix(
        value
            .strip_prefix("0x")
            .ok_or("address and offset must start with 0x")?,
        16,
    )?)
}

fn resolve(
    directory: &Path,
    address: &str,
    offset: &str,
    program: Option<&OsString>,
) -> Result<String, Error> {
    let address = hex(address)?
        .checked_sub(hex(offset)?)
        .ok_or("address is below the supplied KASLR offset")?;
    let invoke = |program: &std::ffi::OsStr| {
        Command::new(program)
            .args(["-f", "-C", "-i", "-e"])
            .arg(directory.join("vmlinux"))
            .arg(format!("0x{address:x}"))
            .output()
    };
    let output = match program {
        Some(program) => invoke(program)?,
        None => match invoke(std::ffi::OsStr::new("llvm-addr2line")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                invoke(std::ffi::OsStr::new("aarch64-linux-gnu-addr2line"))
                    .map_err(|error| format!("ARM64 addr2line unavailable: {error}; install LLVM or cross-binutils, or select --addr2line PROGRAM"))?
            }
            result => result?,
        },
    };
    let text = String::from_utf8(output.stdout)?;
    if !output.status.success() || text.contains("??") || text.trim().is_empty() {
        return Err(format!(
            "source resolution unavailable for 0x{address:x}: {}{}",
            text,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(text.trim_end().into())
}

pub(super) async fn run(arguments: &[OsString]) -> Result<(), Error> {
    if arguments == [OsString::from("--help")] {
        println!("{HELP}");
        return Ok(());
    }
    let mut options = BTreeMap::new();
    let mut json = false;
    let mut arguments = arguments.iter();
    while let Some(option) = arguments.next() {
        if option == "--json" && !json {
            json = true;
            continue;
        }
        let key = option
            .to_str()
            .ok_or("kernel analysis option must be UTF-8")?;
        if !matches!(
            key,
            "--image-sha256"
                | "--snapshot-metadata"
                | "--store"
                | "--assets"
                | "--address"
                | "--kaslr-offset"
                | "--addr2line"
        ) {
            return Err(format!("unknown kernel analysis option: {key}\n{HELP}").into());
        }
        let value = arguments
            .next()
            .ok_or("kernel analysis option requires a value")?;
        if options.insert(key, value).is_some() {
            return Err(format!("duplicate kernel analysis option: {key}").into());
        }
    }
    let text = |key| -> Result<Option<&str>, Error> {
        options
            .get(key)
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| "kernel identity and address must be UTF-8".into())
            })
            .transpose()
    };
    let subject = match (text("--image-sha256")?, options.get("--snapshot-metadata")) {
        (Some(subject), None) => subject.to_owned(),
        (None, Some(path)) => {
            let record: serde_json::Value = serde_json::from_slice(&fs::read(Path::new(path))?)?;
            if record["schema"] != 4 {
                return Err("snapshot metadata must be a current VZ fingerprint (schema 4)".into());
            }
            format!(
                "sha256:{}",
                record["kernelSHA256"]
                    .as_str()
                    .ok_or("snapshot metadata has no recorded kernelSHA256")?
            )
        }
        _ => {
            return Err(format!(
                "select one recorded subject with --image-sha256 or --snapshot-metadata\n{HELP}"
            )
            .into());
        }
    };
    guest_oci::sha256_hex(&subject)?;
    if options.contains_key("--address") != options.contains_key("--kaslr-offset") {
        return Err("source resolution requires both --address and the subject's --kaslr-offset; no relocation is guessed".into());
    }
    let assets = match options.get("--assets") {
        Some(path) => PathBuf::from(*path),
        None => {
            obtain(
                &guest_store_directory(options.get("--store").map(|path| PathBuf::from(*path)))?,
                &subject,
            )
            .await?
        }
    };
    verify(&assets, &subject)?;
    let config = fs::read_to_string(assets.join("config"))?;
    let enabled = |name: &str| {
        config
            .lines()
            .any(|line| line == format!("CONFIG_{name}=y"))
    };
    let resolution = text("--address")?
        .map(|address| {
            resolve(
                &assets,
                address,
                text("--kaslr-offset")?.ok_or("missing relocation")?,
                options.get("--addr2line").copied(),
            )
        })
        .transpose()?;
    if json {
        println!(
            "{}",
            serde_json::json!({"image_sha256":subject,"assets":assets,
            "support":{"debug_info":enabled("DEBUG_INFO"),"kallsyms":enabled("KALLSYMS"),
                "kfence":enabled("KFENCE"),"kexec":enabled("KEXEC"),
                "kexec_file":enabled("KEXEC_FILE"),"crash_dump":enabled("CRASH_DUMP"),
                "proc_vmcore":enabled("PROC_VMCORE")},
            "resolution":resolution})
        );
    } else {
        println!(
            "Kernel analysis verified for {subject}\nAssets: {}",
            assets.display()
        );
        println!(
            "Build configuration: debug information={}, kallsyms={}, KFENCE={}, kexec={}, kexec file loading={}, crash dump={}, proc vmcore={}",
            enabled("DEBUG_INFO"),
            enabled("KALLSYMS"),
            enabled("KFENCE"),
            enabled("KEXEC"),
            enabled("KEXEC_FILE"),
            enabled("CRASH_DUMP"),
            enabled("PROC_VMCORE")
        );
        if let Some(resolution) = resolution {
            println!("{resolution}");
        }
    }
    Ok(())
}
