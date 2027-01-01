//! Core Linux runtime-environment probes shared between `safeyolo-proxy-runtime`
//! (`host_platform`, `linux_host`) and `safeyolo-host-lifecycle` (`linux_host::prepare`).

use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    Error,
    linux_host::{Mapping, Settings},
};

// Execute this installation's launcher so the kernel applies its attachment.
// change_profile (including aa-exec) retains restricted unconfined on newer hosts.
pub const NAMESPACE_ENTRY: &[u8] = b"#!/bin/sh\nexec \"$@\"\n";

pub fn namespace_entry(root: &Path) -> PathBuf {
    root.join("host/namespace-entry")
}

pub fn runsc_platform(mapping: Mapping) -> Result<&'static str, Error> {
    match std::env::var("SAFEYOLO_RUNSC_PLATFORM")
        .unwrap_or_default()
        .as_str()
    {
        "systrap" => Ok("systrap"),
        requested @ ("" | "auto" | "kvm") => {
            match check_kvm_access(Path::new("/dev/kvm"), mapping) {
                Ok(()) => Ok("kvm"),
                Err(error) if requested == "kvm" => Err(format!(
                    "the selected KVM backend is unavailable: {error}; run safeyolo host prepare with SAFEYOLO_RUNSC_PLATFORM=kvm, then retry"
                )
                .into()),
                Err(_) => Ok("systrap"),
            }
        }
        _ => Err("SAFEYOLO_RUNSC_PLATFORM must be auto, systrap or kvm".into()),
    }
}

pub fn check_kvm_access(path: &Path, mapping: Mapping) -> Result<(), Error> {
    // nsenter selects the mapped root and clears host supplementary groups.
    // runsc opens the device with that identity when creating the sandbox.
    let metadata = fs::metadata(path)
        .map_err(|error| format!("cannot check KVM device {}: {error}", path.display()))?;
    let acl = read_acl(path)?;
    if !acl_allows(&metadata, &acl, mapping.uid_base, &[mapping.gid_base], 6) {
        return Err(format!(
            "mapped root UID {} cannot read and write {}",
            mapping.uid_base,
            path.display()
        )
        .into());
    }
    Ok(())
}

pub fn profile_name(runtime: &Path, prefix: &str) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        runtime.as_os_str().as_encoded_bytes(),
    );
    format!(
        "{prefix}-{}",
        digest.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

pub fn profile_text(name: &str, runtime: &Path) -> Result<String, Error> {
    let path = runtime
        .to_str()
        .ok_or("AppArmor runtime path must be UTF-8")?;
    // Quote AppArmor path metacharacters as literals, not additional rules.
    let mut escaped = String::new();
    for c in path.chars() {
        if matches!(c, '\n' | '\r' | '\0') {
            return Err("AppArmor runtime path contains a control character".into());
        }
        if matches!(c, '\\' | '"' | '*' | '?' | '[' | ']' | '{' | '}' | '^') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    Ok(format!(
        "abi <abi/4.0>,\ninclude <tunables/global>\n\n# SafeYolo permits rootless namespaces for this installed runtime.\nprofile {name} \"{escaped}\" flags=(unconfined) {{\n  userns,\n}}\n"
    ))
}

pub fn permissions(value: &str) -> u32 {
    value.chars().take(3).fold(0, |bits, c| {
        bits | match c {
            'r' => 4,
            'w' => 2,
            'x' => 1,
            _ => 0,
        }
    })
}

pub fn permission_text(bits: u32) -> String {
    format!(
        "{}{}{}",
        if bits & 4 != 0 { 'r' } else { '-' },
        if bits & 2 != 0 { 'w' } else { '-' },
        if bits & 1 != 0 { 'x' } else { '-' }
    )
}

pub fn read_acl(path: &Path) -> Result<String, Error> {
    let output = Command::new("getfacl").args(["-ncp"]).arg(path).output()?;
    if !output.status.success() {
        return Err(format!("cannot check access to {}", path.display()).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

pub fn acl_allows(
    metadata: &fs::Metadata,
    acl: &str,
    uid: u32,
    groups: &[u32],
    needed: u32,
) -> bool {
    let bits = metadata.permissions().mode();
    if metadata.uid() == uid {
        return (bits >> 6) & needed == needed;
    }
    let entry = |prefix: &str| {
        acl.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(permissions)
    };
    let mask = entry("mask::").unwrap_or(7);
    if let Some(named) = entry(&format!("user:{uid}:")) {
        return named & mask & needed == needed;
    }
    // A matching group must grant the whole requested operation. Do not
    // combine separate read and write entries to infer O_RDWR access.
    let mut matched_group = false;
    for gid in groups {
        for rights in [
            (metadata.gid() == *gid).then(|| entry("group::")).flatten(),
            entry(&format!("group:{gid}:")),
        ]
        .into_iter()
        .flatten()
        {
            matched_group = true;
            if rights & mask & needed == needed {
                return true;
            }
        }
    }
    !matched_group && bits & needed == needed
}

pub fn restricted() -> Result<bool, Error> {
    match fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") {
        Ok(text) => match text.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err("invalid AppArmor namespace restriction setting".into()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub fn namespace_command(root: &Path, program: &str) -> io::Result<Command> {
    let restricts = restricted().map_err(io::Error::other)?;
    #[cfg(any(test, feature = "runtime-tests"))]
    let restricts = match std::env::var("SAFEYOLO_TEST_FAILED_START_LAUNCH").as_deref() {
        Ok("direct") => false,
        Ok("apparmor" | "missing-entry") => true,
        _ => restricts,
    };
    Ok(if restricts {
        let entry = namespace_entry(root);
        fs::metadata(&entry).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "namespace entry {} is unavailable: {error}; run safeyolo host prepare, then retry",
                    entry.display(),
                ),
            )
        })?;
        let mut command = Command::new(entry);
        command.arg(program);
        command
    } else {
        Command::new(program)
    })
}

#[cfg(any(test, feature = "runtime-tests"))]
pub struct TestNamespaceProfile(Option<PathBuf>);

#[cfg(any(test, feature = "runtime-tests"))]
impl TestNamespaceProfile {
    pub fn load(entry: &Path) -> Self {
        if !restricted().unwrap() {
            return Self(None);
        }
        let entry = entry.canonicalize().unwrap();
        let profile = entry.with_extension("apparmor");
        fs::write(
            &profile,
            profile_text(&profile_name(&entry, "safeyolo-test-userns"), &entry).unwrap(),
        )
        .unwrap();
        assert!(
            Command::new("sudo")
                .args(["-n", "apparmor_parser", "-r"])
                .arg(&profile)
                .status()
                .unwrap()
                .success()
        );
        Self(Some(profile))
    }
}

#[cfg(any(test, feature = "runtime-tests"))]
impl Drop for TestNamespaceProfile {
    fn drop(&mut self) {
        if let Some(profile) = &self.0 {
            let status = Command::new("sudo")
                .args(["-n", "apparmor_parser", "-R"])
                .arg(profile)
                .status()
                .unwrap();
            assert!(
                status.success(),
                "namespace fixture profile was not removed"
            );
        }
    }
}

pub fn command_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|p| p.join(name))
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

pub const REQUIRED_PACKAGES: &[(&str, &[&str])] = &[
    ("uidmap", &["newuidmap", "newgidmap"]),
    ("acl", &["setfacl", "getfacl"]),
    ("util-linux", &["unshare", "nsenter"]),
    ("setpriv", &["setpriv"]),
    ("iproute2", &["ip"]),
    ("openssh-client", &["ssh"]),
    ("curl", &["curl"]),
    ("tar", &["tar"]),
];

pub fn host_tool_ready(name: &str) -> bool {
    let Some(path) = command_path(name) else {
        return false;
    };
    let arguments: &[&str] = match name {
        // Guest extraction preserves owners, ACLs and extended attributes.
        "tar" => &[
            "--numeric-owner",
            "--same-owner",
            "--acls",
            "--xattrs",
            "--xattrs-include=*",
            "--version",
        ],
        // Inspect one device's metadata without walking a host directory.
        // These are the ownership predicates used by guest acquisition.
        "find" => &[
            "/dev/null",
            "-xdev",
            "(",
            "-uid",
            "0",
            "-o",
            "-gid",
            "0",
            ")",
            "-print",
            "-quit",
        ],
        // Shared-directory Gofers need their child to stop with the launcher.
        // --version checks option parsing without creating a namespace.
        "unshare" => &["--kill-child=SIGKILL", "--version"],
        "setpriv" => &[
            "--reuid=1000",
            "--regid=1000",
            "--keep-groups",
            "--pdeathsig=keep",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--version",
        ],
        _ => return false,
    };
    Command::new(path)
        .args(arguments)
        .output()
        .is_ok_and(|output| output.status.success())
}

pub fn check_prerequisites(
    root: &Path,
    settings: Option<&Settings>,
    mapping: Mapping,
) -> Result<&'static str, Error> {
    namespaces_enabled()?;
    let missing: Vec<_> = REQUIRED_PACKAGES
        .iter()
        .flat_map(|(_, commands)| commands.iter().copied())
        .filter(|name| command_path(name).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "rootless Linux host tools are missing: {}; run safeyolo host prepare, then retry",
            missing.join(", ")
        )
        .into());
    }
    if restricted()? && settings.is_some_and(|s| s.apparmor_profile.is_none()) {
        return Err(
            "the selected runtime needs an AppArmor profile; run safeyolo host prepare, then retry"
                .into(),
        );
    }
    probe_namespace(root)?;
    runsc_platform(mapping)
}

pub fn namespaces_enabled() -> Result<(), Error> {
    for (file, disabled) in [
        ("/proc/sys/user/max_user_namespaces", "0"),
        ("/proc/sys/kernel/unprivileged_userns_clone", "0"),
    ] {
        match fs::read_to_string(file) {
            Ok(text) if text.trim() == disabled => return Err(format!("{file} disables unprivileged user namespaces. Ask the host administrator to enable supported rootless namespaces, then retry. SafeYolo did not change this global setting").into()),
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub fn probe_namespace(root: &Path) -> Result<(), Error> {
    let mut command = namespace_command(root, "unshare")?;
    command.args(["-Urn", "true"]);
    let started = time::OffsetDateTime::now_utc();
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let finished = time::OffsetDateTime::now_utc();
        let read = |path: &Path| match fs::read_to_string(path) {
            Ok(text) => text.trim_end().to_owned(),
            Err(error) => format!("read failed: {error}"),
        };
        let mut diagnosis = format!(
            "namespace probe pid={pid} status={} started={started} finished={finished}\nsource={} command={command:?}\n",
            output.status,
            crate::build_revision(),
        );
        for name in [
            "apparmor_restrict_unprivileged_userns",
            "apparmor_restrict_unprivileged_unconfined",
        ] {
            diagnosis.push_str(&format!(
                "kernel.{name}={}\n",
                read(&Path::new("/proc/sys/kernel").join(name))
            ));
        }
        // Observe the selected transition separately, without changing the
        // namespace command or replacing its failed result.
        match namespace_command(root, "/bin/cat") {
            Ok(mut label) => {
                label.arg("/proc/self/attr/current");
                diagnosis.push_str(&format!("AppArmor label command={label:?}\n"));
                match label.output() {
                    Ok(label) => diagnosis.push_str(&format!(
                        "AppArmor label status={}\n{}{}",
                        label.status,
                        String::from_utf8_lossy(&label.stdout),
                        String::from_utf8_lossy(&label.stderr),
                    )),
                    Err(error) => {
                        diagnosis.push_str(&format!("AppArmor label read failed: {error}\n"))
                    }
                }
            }
            Err(error) => diagnosis.push_str(&format!("AppArmor label read failed: {error}\n")),
        }
        // Query only this probe's AppArmor denials during its execution window.
        // Do not request privilege or turn missing audit access into probe success.
        let mut audit = Command::new("journalctl");
        audit
            .args([
                "--dmesg",
                "--no-pager",
                "--output=short-iso-precise",
                "--since",
            ])
            .arg(format!("@{}", started.unix_timestamp()))
            .arg("--until")
            .arg(format!("@{}", finished.unix_timestamp() + 1))
            .arg("--grep")
            .arg(format!(r#"apparmor="DENIED".* pid={pid}( |$)"#));
        diagnosis.push_str(&format!("AppArmor audit command={audit:?}\n"));
        match audit.output() {
            Ok(audit) => diagnosis.push_str(&format!(
                "AppArmor audit status={}\n{}{}",
                audit.status,
                String::from_utf8_lossy(&audit.stdout),
                String::from_utf8_lossy(&audit.stderr),
            )),
            Err(error) => diagnosis.push_str(&format!("AppArmor audit read failed: {error}\n")),
        }
        return Err(format!("rootless namespace check failed: {}; repair the host namespace or AppArmor setup, then retry. No agent was started\n{diagnosis}",String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(())
}
