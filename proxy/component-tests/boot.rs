use super::*;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
#[test]
fn scheduler_spool_is_per_agent_and_survives_boot_staging() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let rootfs = root.join("rootfs");
    let alice = root.join("agents/alice");
    let bob = root.join("agents/bob");
    let spool = alice.join("overlay/var/spool/cron");
    fs::create_dir_all(&rootfs).unwrap();
    let spec = |directory: &Path, ephemeral| {
        oci(
            "0123456789abcdef0123456789abcdef",
            root,
            directory,
            &rootfs,
            root,
            root,
            &[],
            ephemeral,
            false,
        )
        .unwrap()
    };
    let mounted_spool = |spec: Value| {
        spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["destination"] == "/var/spool/cron")
            .cloned()
    };
    // Custom images that omit the integration need no new bind target.
    assert!(mounted_spool(spec(&alice, false)).is_none());
    assert!(!spool.exists());
    fs::create_dir_all(rootfs.join("usr/local/lib/safeyolo")).unwrap();
    fs::write(rootfs.join("usr/local/lib/safeyolo/scheduling.sh"), "").unwrap();
    let mount = mounted_spool(spec(&alice, false)).unwrap();
    assert_eq!(mount["source"], json!(spool));
    for option in ["rw", "nosuid", "nodev"] {
        assert!(
            mount["options"]
                .as_array()
                .unwrap()
                .contains(&json!(option))
        );
    }
    for job in ["crontabs/agent", "atjobs/a00001000000"] {
        let path = spool.join(job);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, job).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // A later run must reuse the queues without rewriting job metadata.
    assert_eq!(mounted_spool(spec(&alice, false)).unwrap(), mount);
    for job in ["crontabs/agent", "atjobs/a00001000000"] {
        assert_eq!(fs::read_to_string(spool.join(job)).unwrap(), job);
        assert_eq!(fs::metadata(spool.join(job)).unwrap().mode() & 0o777, 0o600);
    }
    let bob_spool = bob.join("overlay/var/spool/cron");
    assert_eq!(
        mounted_spool(spec(&bob, false)).unwrap()["source"],
        json!(bob_spool)
    );
    assert_eq!(fs::read_dir(&bob_spool).unwrap().count(), 0);
    assert!(mounted_spool(spec(&alice, true)).is_none());
    assert!(spool.join("crontabs/agent").is_file());
    // Reset/removal of the existing overlay also discards the queues.
    fs::remove_dir_all(alice.join("overlay")).unwrap();
    spec(&alice, false);
    assert_eq!(fs::read_dir(&spool).unwrap().count(), 0);
    fs::remove_dir_all(bob.join("overlay")).unwrap();
    fs::write(bob.join("overlay"), "not a directory").unwrap();
    assert!(
        oci(
            "0123456789abcdef0123456789abcdef",
            root,
            &bob,
            &rootfs,
            root,
            root,
            &[],
            false,
            false
        )
        .is_err()
    );
}

#[tokio::test]
async fn installed_skills_replace_stale_files_and_survive_missing_input() {
    let fixture = tempfile::tempdir().unwrap();
    let source = fixture.path().join("assets/skills");
    let share = fixture.path().join("share");
    fs::create_dir_all(source.join("safeyolo")).unwrap();
    fs::create_dir_all(share.join("skills")).unwrap();
    fs::write(source.join("safeyolo/SKILL.md"), "installed skill").unwrap();
    fs::write(share.join("skills/retired.py"), "old input").unwrap();
    stage_skills(&source, &share).await.unwrap();
    assert!(!share.join("skills/retired.py").exists());
    assert_eq!(
        fs::read_to_string(share.join("skills/safeyolo/SKILL.md")).unwrap(),
        "installed skill"
    );
    fs::remove_file(source.join("safeyolo/SKILL.md")).unwrap();
    assert!(stage_skills(&source, &share).await.is_err());
    assert!(share.join("skills/safeyolo/SKILL.md").is_file());
}
#[test]
fn vz_boot_uses_one_staged_selection_and_preserves_explicit_rootfs() {
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path();
    let directory = config.join("agents/alice");
    std::fs::create_dir_all(&directory).unwrap();
    let selected = config.join("share/guest-versions/sha256/selected");
    let context = serde_json::json!({"guest_inputs":selected});
    // Other boot inputs exist, but must not be mixed into this incarnation.
    std::fs::create_dir_all(config.join("share")).unwrap();
    std::fs::write(config.join("share/Image"), "different kernel").unwrap();
    assert_eq!(
        vz_boot_inputs(config, &directory, &context),
        (
            selected.join("rootfs-base.ext4"),
            selected.join("Image"),
            selected.join("initramfs.cpio.gz"),
        )
    );
    std::fs::write(directory.join("rootfs.ext4"), "custom profile").unwrap();
    assert_eq!(
        vz_boot_inputs(config, &directory, &context),
        (
            directory.join("rootfs.ext4"),
            selected.join("Image"),
            selected.join("initramfs.cpio.gz"),
        )
    );
    std::fs::remove_file(directory.join("rootfs.ext4")).unwrap();
    assert_eq!(
        vz_boot_inputs(config, &directory, &serde_json::json!({})).0,
        config.join("share/rootfs-base.ext4")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn runsc_boot_accepts_sentry_serialization_and_exact_split_arguments() {
    let id = "safeyolo-f9c7cbfd6d8744b6bd6cbde0d10101f7";
    let root = std::path::Path::new("/home/agent/f817n/a/run");
    for program in ["runsc", "/usr/local/bin/runsc", "runsc-sandbox"] {
        for root_arguments in [
            "--root\0/home/agent/f817n/a/run",
            "--root=/home/agent/f817n/a/run",
        ] {
            let command = format!("{program}\0{root_arguments}\0--platform=systrap\0boot\0{id}\0");
            assert!(is_runsc_boot(command.as_bytes(), id, root), "{command:?}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn runsc_boot_rejects_a_foreign_root_run_or_command() {
    let id = "safeyolo-f9c7cbfd6d8744b6bd6cbde0d10101f7";
    let root = std::path::Path::new("/home/agent/f817n/a/run");
    for (program, root_arguments, operation, run) in [
        (
            "runsc-sandbox",
            "--root=/home/agent/f817n/b/run",
            "boot",
            id,
        ),
        ("runsc", "--root\0/home/agent/f817n/b/run", "boot", id),
        (
            "runsc-sandbox",
            "--root=/home/agent/f817n/a/run-other",
            "boot",
            id,
        ),
        (
            "runsc-sandbox",
            "--root=/home/agent/f817n/a/run",
            "boot",
            "safeyolo-0123456789abcdef0123456789abcdef",
        ),
        (
            "runsc-sandbox",
            "--root=/home/agent/f817n/a/run",
            "boot",
            "prefix-safeyolo-f9c7cbfd6d8744b6bd6cbde0d10101f7",
        ),
        (
            "runsc-sandbox",
            "--root=/home/agent/f817n/a/run",
            "state",
            id,
        ),
        (
            "not-runsc-sandbox",
            "--root=/home/agent/f817n/a/run",
            "boot",
            id,
        ),
        ("sleep", "--root=/home/agent/f817n/a/run", "boot", id),
    ] {
        let command = format!("{program}\0{root_arguments}\0{operation}\0{run}\0");
        assert!(!is_runsc_boot(command.as_bytes(), id, root), "{command:?}");
    }
}
