//! A controlled runsc backend with real, mapped user/network namespace ownership.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::json;

#[path = "runsc_cmdline.rs"]
mod runsc_cmdline;

/// Supply controlled commands through the same complete, checked package
/// layout as production, including a native executable for the version probe.
#[allow(dead_code)] // Several namespace fixtures use OwnedRun without commands.
pub fn install_runtime(root: &Path, script: &str) {
    let directory = root.join("libexec");
    fs::create_dir_all(directory.join("gvisor-bin")).unwrap();
    let script_path = directory.join("fixture-runsc.sh");
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    let source = directory.join("fixture-runsc.c");
    fs::write(
        &source,
        format!(
            r#"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {{
  if (argc == 2 && strcmp(argv[1], "--version") == 0) {{
    puts("runsc version release-20261222.0-safeyolo.1");
    return 0;
  }}
  execv({}, argv);
  return 127;
}}
"#,
            serde_json::to_string(&script_path).unwrap()
        ),
    )
    .unwrap();
    let output = Command::new("/usr/bin/cc")
        // Callers restrict PATH to exercise missing runtime tools. Keep the
        // compiler's assembler and linker available only during fixture setup.
        .env("PATH", "/usr/bin:/bin")
        .arg(&source)
        .arg("-o")
        .arg(directory.join("runsc"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let files = [
        "runsc",
        "gvisor-bin/gvisor_sentry",
        "gvisor-bin/gvisor-sentry-prewarmer",
        "gvisor-bin/runsc-fd-parking",
        "gvisor-bin/gvisor-proc-umounter",
    ];
    let mut sums = String::new();
    for name in files {
        let path = directory.join(name);
        if name != "runsc" {
            fs::copy(directory.join("runsc"), &path).unwrap();
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, &fs::read(path).unwrap());
        let hex = digest
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        sums.push_str(&format!("{hex}  ./libexec/{name}\n"));
    }
    fs::write(root.join("SHA256SUMS"), sums).unwrap();
    // Existing lifecycle fixtures put this directory first on PATH. Any
    // accidental fallback must fail instead of exercising the selected script.
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(
        root.join("bin/runsc"),
        "#!/bin/sh\necho 'unrelated PATH runsc executed' >&2\nexit 97\n",
    )
    .unwrap();
    fs::set_permissions(root.join("bin/runsc"), fs::Permissions::from_mode(0o755)).unwrap();
}

pub struct OwnedRun {
    pub child: Child,
    directory: PathBuf,
}

pub fn process_token(pid: u32) -> String {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    format!("linux:{}:{pid}:{ticks}", boot.trim())
}

pub fn subordinate_bases() -> (u32, u32) {
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success());
    let account = std::str::from_utf8(&account.stdout).unwrap().trim();
    let base = |group| {
        let mut command = Command::new("/usr/bin/getsubids");
        if group {
            command.arg("-g");
        }
        let output = command.arg(account).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        // These fixtures use one complete allocation per ID kind. Keep the
        // legacy base when owned, otherwise use the lowest owned range, as
        // the production selector does. Production still validates ownership
        // and rejects conflicts before it can control this namespace.
        std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let start = fields.get(2)?.parse::<u32>().ok()?;
                let count = fields.get(3)?.parse::<u32>().ok()?;
                let end = start.checked_add(count)?;
                (count >= 65536).then_some(if start <= 100000 && end >= 165536 {
                    100000
                } else {
                    start
                })
            })
            .min_by_key(|start| (*start != 100000, *start))
            .expect("native fixture requires an owned range of 65536 subordinate IDs")
    };
    (base(false), base(true))
}

impl OwnedRun {
    pub fn start(root: &Path) -> Self {
        Self::start_agent(root, "alice")
    }

    pub fn start_agent(root: &Path, name: &str) -> Self {
        // Namespace checks read real host allocations, including when a caller
        // removes system tools from PATH to test a missing executable.
        let getent = root.join("bin/getent");
        if !getent.exists() {
            symlink("/usr/bin/getent", getent).unwrap();
        }
        let (uid_base, gid_base) = subordinate_bases();
        let directory = root.join("agents").join(name);
        fs::create_dir_all(directory.join("config-share")).unwrap();
        let generation = uuid::Uuid::new_v4().simple().to_string();
        let id = format!("safeyolo-{generation}");
        let child = Command::new("/usr/bin/unshare")
            .args([
                "--user",
                "--net",
                "/bin/bash",
                "-c",
                "exec -a runsc-sandbox /bin/sh -c 'read -r finish' \"$@\"",
                "fixture",
            ])
            .arg(format!("--root={}", root.join("run").display()))
            .args(["boot", &id])
            .stdin(Stdio::piped())
            .spawn()
            .expect("native fixture requires unshare user/network namespaces");
        let mut run = Self { child, directory };
        let proc = PathBuf::from(format!("/proc/{}", run.child.id()));
        let deadline = Instant::now() + Duration::from_secs(3);
        while ["user", "net"].iter().any(|kind| {
            fs::metadata(proc.join("ns").join(kind)).unwrap().ino()
                == fs::metadata(Path::new("/proc/self/ns").join(kind))
                    .unwrap()
                    .ino()
        }) {
            assert!(
                run.child.try_wait().unwrap().is_none(),
                "namespace fixture exited"
            );
            assert!(
                Instant::now() < deadline,
                "namespace fixture did not enter its namespaces"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // Use direct mapping when CAP_SETUID/CAP_SETGID permits it. Ordinary
        // rootless hosts use the same ID helpers as native sandbox startup.
        for (kind, identity, base) in [
            ("uid", unsafe { libc::getuid() }, uid_base),
            ("gid", unsafe { libc::getgid() }, gid_base),
        ] {
            if kind == "gid" {
                fs::write(proc.join("setgroups"), "deny").unwrap();
            }
            let tail = base + 1001;
            let mapping = format!("0 {base} 1000\n1000 {identity} 1\n1001 {tail} 64535\n");
            if let Err(error) = fs::write(proc.join(format!("{kind}_map")), &mapping) {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{error}"
                );
                let status = Command::new(format!("/usr/bin/new{kind}map"))
                    .args([
                        run.child.id().to_string(),
                        "0".into(),
                        base.to_string(),
                        "1000".into(),
                        "1000".into(),
                        identity.to_string(),
                        "1".into(),
                        "1001".into(),
                        tail.to_string(),
                        "64535".into(),
                    ])
                    .status()
                    .expect("native fixture requires uidmap and owned subordinate IDs");
                assert!(status.success(), "{kind} mapping failed");
            }
        }
        let runsc_root = root.join("run");
        runsc_cmdline::wait_for_runsc_cmdline(&mut run.child, &generation, &runsc_root);
        let token = process_token(run.child.id());
        fs::write(
            run.directory.join("config-share/host-launch-context.json"),
            serde_json::to_vec(&json!({"generation":generation})).unwrap(),
        )
        .unwrap();
        fs::write(
            run.directory.join("runtime.json"),
            serde_json::to_vec(&json!({
                "run_id":generation, "holder_pid":run.child.id(), "holder_token":token,
                "backend_pid":run.child.id(), "backend_token":token
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(run.directory.join("userns.pid"), run.child.id().to_string()).unwrap();
        // The fake runsc commands manipulate test-owned host files. Enter the
        // verified namespaces but retain their mapped operator credentials.
        // Production namespace and process checks run unchanged before this.
        let nsenter = root.join("bin/nsenter");
        fs::write(
            &nsenter,
            "#!/bin/sh\nexec /usr/bin/nsenter --preserve-credentials \"$@\"\n",
        )
        .unwrap();
        fs::set_permissions(nsenter, fs::Permissions::from_mode(0o755)).unwrap();
        unsafe {
            std::env::set_var("FAKE_RUN_ID", id);
        }
        run
    }

    pub fn assert_exited(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.child.try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < deadline,
                "owned namespace backend survived teardown"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for OwnedRun {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
