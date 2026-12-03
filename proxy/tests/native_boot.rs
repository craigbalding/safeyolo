//! Composite boot checks against the production library and focused components.
#[cfg(target_os = "linux")]
use safeyolo_proxy::{
    guest_commands, guest_oci,
    host_commands::{Agent, stage_guest_boot as stage},
    linux_host,
};
use safeyolo_proxy::{
    host_commands::{self, configure_agent, process_token, rollback_preboot_start},
    native_config,
};
use serde_json::{Value, json};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::{fs, os::unix::fs::PermissionsExt, path::Path};
fn write_json(path: &std::path::Path, value: &Value) -> Result<(), safeyolo_proxy::Error> {
    std::fs::create_dir_all(path.parent().unwrap())?;
    safeyolo_proxy::guest_commands::write_json(path, value)
}
fn agent_dir(name: &str) -> PathBuf {
    native_config::config_dir().join("agents").join(name)
}
fn runtime_path(name: &str) -> PathBuf {
    agent_dir(name).join("runtime.json")
}
fn save_run(name: &str, value: &Value) -> Result<(), safeyolo_proxy::Error> {
    write_json(&runtime_path(name), value)
}
#[cfg(target_os = "linux")]
fn read_run(name: &str) -> Result<Option<Value>, safeyolo_proxy::Error> {
    guest_commands::read_state(&runtime_path(name))
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn boot_stages_selected_rootfs_and_caches_together_without_discovery() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    fs::write(root.join("config.toml"), "").unwrap();
    let mapping = linux_host::mapping_for_root(root).unwrap();
    let platform = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    };
    fs::write(root.join("package-info"), format!(
            "source_commit={}\nprofile=debug\nplatform=linux-{platform}\nminimum_runtime=2.34\nguest_compatibility=v1\nguest_repository={}\nguest_discovery_tag=compat-v1\n",
            "a".repeat(40), guest_oci::REPOSITORY,
        )).unwrap();
    fs::create_dir_all(root.join("assets/guest")).unwrap();
    for name in [
        "guest-init",
        "guest-init-static",
        "guest-init-per-run",
        "guest-proxy-forwarder",
        "guest-shell-bridge",
        "guest-desktop",
    ] {
        fs::write(root.join("assets/guest").join(name), "#!/bin/sh\n").unwrap();
    }
    fs::write(
        root.join("assets/guest/safeyolo-guest"),
        b"\x7fELF0000000000000000",
    )
    .unwrap();
    fs::create_dir_all(root.join("assets/skills/safeyolo")).unwrap();
    fs::write(root.join("assets/skills/safeyolo/SKILL.md"), "fixture").unwrap();
    fs::create_dir(root.join("certs")).unwrap();
    fs::write(root.join("certs/mitmproxy-ca-cert.pem"), "fixture CA").unwrap();
    for version in ["g1", "g2"] {
        let inputs = root.join(version);
        for path in [
            "etc",
            "workspace",
            "safeyolo",
            "safeyolo-status",
            "home/agent",
            "usr/local/share/ca-certificates",
        ] {
            fs::create_dir_all(inputs.join("rootfs-tree").join(path)).unwrap();
        }
        fs::write(
            inputs.join("rootfs-tree/usr/local/share/ca-certificates/safeyolo.crt"),
            "",
        )
        .unwrap();
        fs::write(
            inputs.join("cache-paths.txt"),
            format!("/var/cache/{version}\n"),
        )
        .unwrap();
        // Synthetic staging inputs use the selected host mapping.
        // Archive ownership is checked separately.
        let tree = inputs.join("rootfs-tree");
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            std::process::Command::new("sudo")
                .args(["-n", "chown"])
                .arg(format!("{}:{}", mapping.uid_base, mapping.gid_base))
                .arg(&tree)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::create_dir(root.join("share")).unwrap();
    std::os::unix::fs::symlink(root.join("g1/rootfs-tree"), root.join("share/rootfs-tree"))
        .unwrap();
    fs::copy(
        root.join("g1/cache-paths.txt"),
        root.join("share/cache-paths.txt"),
    )
    .unwrap();
    let selection = |version: &str, hex: &str| {
        json!({
            "version":"guest-2026-10-12.1", "repository":guest_oci::REPOSITORY,
            "compatibility":"v1", "platform":format!("linux/{platform}"),
            "index":{"digest":format!("sha256:{}", hex.repeat(64)),"size":1},
            "manifest":{"digest":format!("sha256:{}", hex.repeat(64)),"size":1},
            "archive":{"digest":format!("sha256:{}", hex.repeat(64)),"size":1},
            "assets":root.join(version),
        })
    };
    let g1 = selection("g1", "a");
    let mut g2 = selection("g2", "b");
    g2["installed_assets"] = json!(root.join("g2"));
    g2["previous"] = g1.clone();
    let path = root.join("share/guest-selection.json");
    safeyolo_proxy::coord_supervisor::atomic_write(&path, &serde_json::to_vec(&g1).unwrap(), 0o600)
        .unwrap();
    let agent = Agent {
        name: "alice".into(),
        id: uuid::Uuid::new_v4().to_string(),
        folder: Some(root.display().to_string()),
        launcher: None,
        host_script: None,
        authentication: None,
        memory_mb: None,
        kfence_sample_interval_ms: None,
        vmcore: false,
        vmcore_directory: None,
        vmcore_memory_mb: None,
        rootfs_overlay: None,
        nested_docker: false,
        user_default_args: vec![],
        mounts: vec![],
        dangerously_allow_unowned: false,
        lifecycle: None,
    };
    native_config::in_instance(root.to_owned(), async {
        let old_context = stage(&agent, "10.200.0.1", &"1".repeat(32)).await.unwrap();
        let config = root.join("agents/alice/config.json");
        let old_spec: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        safeyolo_proxy::coord_supervisor::atomic_write(
            &path,
            &serde_json::to_vec(&g2).unwrap(),
            0o600,
        )
        .unwrap();
        assert_eq!(old_context["guest_inputs"], json!(root.join("share")));
        assert_eq!(old_spec["root"]["path"], json!(root.join("g1/rootfs-tree")));
        let new_context = stage(&agent, "10.200.0.1", &"2".repeat(32)).await.unwrap();
        let new_spec: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        assert_eq!(new_context["guest_inputs"], json!(root.join("g2")));
        assert_eq!(new_spec["root"]["path"], json!(root.join("g2/rootfs-tree")));
        for (spec, expected, rejected) in [
            (&old_spec, "/var/cache/g1", "/var/cache/g2"),
            (&new_spec, "/var/cache/g2", "/var/cache/g1"),
        ] {
            let mounts = spec["mounts"].as_array().unwrap();
            assert!(mounts.iter().any(|mount| mount["destination"] == expected));
            assert!(mounts.iter().all(|mount| mount["destination"] != rejected));
        }
        // A custom profile with explicit inputs does not consume the default.
        let directory = root.join("agents/alice");
        std::os::unix::fs::symlink(root.join("g1/rootfs-tree"), directory.join("rootfs")).unwrap();
        fs::write(directory.join("cache-paths.txt"), "/var/cache/custom\n").unwrap();
        fs::rename(root.join("g2"), root.join("unused-g2")).unwrap();
        stage(&agent, "10.200.0.1", &"4".repeat(32)).await.unwrap();
        let custom: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        assert_eq!(custom["root"]["path"], json!(root.join("g1/rootfs-tree")));
        assert!(
            custom["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|mount| mount["destination"] == "/var/cache/custom")
        );
        fs::rename(root.join("unused-g2"), root.join("g2")).unwrap();
        fs::remove_file(directory.join("rootfs")).unwrap();
        fs::remove_file(directory.join("cache-paths.txt")).unwrap();
        safeyolo_proxy::coord_supervisor::atomic_write(
            &path,
            &serde_json::to_vec(&g1).unwrap(),
            0o600,
        )
        .unwrap();
        stage(&agent, "10.200.0.1", &"3".repeat(32)).await.unwrap();
        let restored: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        assert_eq!(restored["root"]["path"], old_spec["root"]["path"]);

        // A complete host/guest switch must capture both from the same
        // retained pair, even when the old top-level receipt differs.
        for (name, compatibility, guest) in [("one", "v1", &g1), ("two", "v2", &g2)] {
            let pair = root.join("versions").join(name);
            fs::create_dir_all(pair.join("host/assets/guest")).unwrap();
            fs::create_dir(pair.join("share")).unwrap();
            fs::write(
                pair.join("host/package-info"),
                fs::read_to_string(root.join("package-info"))
                    .unwrap()
                    .replace("v1", compatibility),
            )
            .unwrap();
            for entry in fs::read_dir(root.join("assets/guest")).unwrap() {
                let entry = entry.unwrap();
                fs::copy(
                    entry.path(),
                    pair.join("host/assets/guest").join(entry.file_name()),
                )
                .unwrap();
            }
            fs::write(pair.join("host/assets/guest/guest-init"), compatibility).unwrap();
            std::os::unix::fs::symlink(root.join("assets/skills"), pair.join("host/assets/skills"))
                .unwrap();
            std::os::unix::fs::symlink(root.join("g1/rootfs-tree"), pair.join("share/rootfs-tree"))
                .unwrap();
            fs::copy(
                root.join("g1/cache-paths.txt"),
                pair.join("share/cache-paths.txt"),
            )
            .unwrap();
            let mut guest = guest.clone();
            guest["compatibility"] = json!(compatibility);
            fs::write(
                pair.join("share/guest-selection.json"),
                serde_json::to_vec(&guest).unwrap(),
            )
            .unwrap();
        }
        let one = root.join("versions/one");
        let two = root.join("versions/two");
        std::os::unix::fs::symlink(&one, root.join("current")).unwrap();
        let first = stage(&agent, "10.200.0.1", &"5".repeat(32)).await.unwrap();
        assert_eq!(first["host_package"], json!(one.join("host")));
        assert_eq!(first["guest_inputs"], json!(one.join("share")));
        assert_eq!(
            fs::read_to_string(root.join("agents/alice/config-share/guest-init")).unwrap(),
            "v1"
        );
        std::os::unix::fs::symlink(&two, root.join("next")).unwrap();
        fs::rename(root.join("next"), root.join("current")).unwrap();
        let second = stage(&agent, "10.200.0.1", &"6".repeat(32)).await.unwrap();
        assert_eq!(second["host_package"], json!(two.join("host")));
        assert_eq!(second["guest_inputs"], json!(root.join("g2")));
        assert_eq!(
            fs::read_to_string(root.join("agents/alice/config-share/guest-init")).unwrap(),
            "v2"
        );
        assert_eq!(first["host_package"], json!(one.join("host")));
    })
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn guest_staging_copies_installed_skills_before_boot_and_preserves_failed_preparation() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("instance");
    let workspace = temp.path().join("repository");
    fs::create_dir(&workspace).unwrap();
    fs::create_dir_all(root.join("assets/guest")).unwrap();
    fs::create_dir_all(root.join("assets/skills/safeyolo")).unwrap();
    fs::create_dir_all(root.join("certs")).unwrap();
    fs::write(root.join("config.toml"), "data_dir='data'\n").unwrap();
    fs::write(
        root.join("certs/mitmproxy-ca-cert.pem"),
        "fixture public certificate",
    )
    .unwrap();
    fs::write(
        root.join("assets/skills/safeyolo/SKILL.md"),
        "Installed source fixture\n",
    )
    .unwrap();
    for name in [
        "guest-init",
        "guest-init-static",
        "guest-init-per-run",
        "guest-proxy-forwarder",
        "guest-shell-bridge",
        "guest-desktop",
    ] {
        fs::write(root.join("assets/guest").join(name), "#!/bin/sh\n").unwrap();
    }
    let mut header = [0u8; 20];
    header[..4].copy_from_slice(b"\x7fELF");
    fs::write(root.join("assets/guest/safeyolo-guest"), header).unwrap();
    native_config::in_instance(root.clone(), async {
        let agent = configure_agent(
            "fixture",
            &[("folder".into(), workspace.to_str().unwrap().into())],
            true,
            None,
        )
        .await
        .unwrap();
        let directory = root.join("agents/fixture");
        let home = directory.join("home");
        let share = directory.join("config-share");
        let context_path = share.join("host-launch-context.json");
        let names = [".safeyolo-command", ".safeyolo-interactive-command"];
        let command = b"#!/bin/sh\nexec marker \"$@\"\n";
        fs::create_dir_all(&home).unwrap();
        for name in names {
            fs::write(home.join(name), command).unwrap();
            fs::set_permissions(home.join(name), fs::Permissions::from_mode(0o555)).unwrap();
        }
        for previous_run in [false, true] {
            let previous = previous_run.then(|| {
                guest_commands::stage(
                    &home,
                    &share,
                    &root.join("assets/guest"),
                    json!({"generation":"previous-run","agent_id":agent.id}),
                )
                .unwrap()
            });
            let saved_context = previous_run.then(|| fs::read(&context_path).unwrap());
            let command_identities =
                names.map(|name| guest_commands::payload_identity(&home.join(name)).unwrap());
            let error = stage(&agent, "10.0.0.2", "fixture-run")
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("installed rootfs tree is missing"),
                "{error}"
            );
            assert_eq!(
                fs::read_to_string(share.join("skills/safeyolo/SKILL.md")).unwrap(),
                "Installed source fixture\n"
            );
            if let Some(saved) = saved_context {
                assert_eq!(fs::read(&context_path).unwrap(), saved);
            } else {
                assert!(!context_path.exists());
            }
            for (name, identity) in names.into_iter().zip(command_identities) {
                assert_eq!(
                    fs::read(home.join(name)).unwrap(),
                    if previous_run {
                        guest_commands::WRAPPER
                    } else {
                        command
                    }
                );
                assert_eq!(
                    guest_commands::payload_identity(&home.join(name)).unwrap(),
                    identity
                );
                let payload = home.join(format!("{name}.payload"));
                if let Some(context) = &previous {
                    assert_eq!(fs::read(&payload).unwrap(), command);
                    assert_eq!(
                        guest_commands::payload_identity(&payload).unwrap(),
                        context["command_payloads"][name]
                    );
                    assert_eq!(
                        fs::metadata(&payload).unwrap().permissions().mode() & 0o777,
                        0o555
                    );
                } else {
                    assert!(!payload.exists());
                }
            }
            assert!(!directory.join("runtime.json").exists());
            assert!(!directory.join("config.json").exists());
        }
    })
    .await;
}

#[tokio::test]
async fn preboot_rollback_preserves_changed_runtime_and_generation() {
    let temp = tempfile::tempdir().unwrap();
    native_config::in_instance(temp.path().to_owned(), async {
            let agent = configure_agent(
                "marker",
                &[("folder".into(), temp.path().to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let run_id = "0123456789abcdef0123456789abcdef";
            let run = json!({"name":agent.name,"agent_id":agent.id,"run_id":run_id,"ip":"10.200.0.1","state":"starting"});
            let context = agent_dir(&agent.name).join("config-share/host-launch-context.json");
            let config_path = native_config::config_path();
            let peer = json!({"agent_id":"peer","socket_path":temp.path().join("peer.sock")});
            std::fs::write(&config_path, toml::to_string(&json!({"listeners":[
                native_config::agent_proxy_listener(&agent.name, "10.200.0.1"),
                peer.clone(),
            ]})).unwrap()).unwrap();
            let saved_config = std::fs::read(&config_path).unwrap();
            let map = temp.path().join("data/agent_map.json");
            write_json(&map, &json!({"marker":{"ip":"10.200.0.1"},"peer":{"ip":"10.200.0.2"}})).unwrap();
            let saved_map = std::fs::read(&map).unwrap();
            let pid = std::process::id();
            for (field, replacement) in [
                ("run_id", json!("fedcba9876543210fedcba9876543210")),
                ("agent_id", json!("foreign-agent")),
                ("backend_pid", json!(pid)),
                ("backend_token", json!(process_token(i64::from(pid)).unwrap())),
                ("holder_pid", json!(pid)),
                ("state", json!("running")),
                ("context", json!("fedcba9876543210fedcba9876543210")),
                ("corrupt", Value::Null),
            ] {
                write_json(&context, &json!({"generation":run_id})).unwrap();
                let mut changed = run.clone();
                if field == "context" {
                    write_json(&context, &json!({"generation":replacement})).unwrap();
                } else {
                    changed[field] = replacement;
                }
                save_run(&agent.name, &changed).unwrap();
                if field == "corrupt" {
                    std::fs::write(runtime_path(&agent.name), b"corrupt").unwrap();
                }
                let saved = std::fs::read(runtime_path(&agent.name)).unwrap();
                assert!(rollback_preboot_start(&agent, &run).await.is_err(), "{field}");
                assert_eq!(std::fs::read(runtime_path(&agent.name)).unwrap(), saved, "{field}");
                assert_eq!(std::fs::read(&config_path).unwrap(), saved_config, "{field}");
                assert_eq!(std::fs::read(&map).unwrap(), saved_map, "{field}");
            }
            #[cfg(target_os = "linux")]
            for path in [
                agent_dir(&agent.name).join("userns.pid"),
                agent_dir(&agent.name).join("container.pid"),
                native_config::runsc_root().join(format!("safeyolo-{run_id}_sandbox:safeyolo-{run_id}.state")),
                native_config::runsc_root().join(format!("safeyolo-{run_id}_sandbox:safeyolo-{run_id}.lock")),
            ] {
                write_json(&context, &json!({"generation":run_id})).unwrap();
                save_run(&agent.name, &run).unwrap();
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                for dangling in [false, true] {
                    if dangling {
                        std::os::unix::fs::symlink("absent", &path).unwrap();
                    } else {
                        std::fs::write(&path, pid.to_string()).unwrap();
                    }
                    assert!(rollback_preboot_start(&agent, &run).await.is_err(), "{}", path.display());
                    assert_eq!(read_run(&agent.name).unwrap(), Some(run.clone()));
                    assert_eq!(std::fs::read(&config_path).unwrap(), saved_config);
                    assert_eq!(std::fs::read(&map).unwrap(), saved_map);
                    assert!(std::fs::symlink_metadata(&path).is_ok());
                    std::fs::remove_file(&path).unwrap();
                }
            }
            write_json(&context, &json!({"generation":run_id})).unwrap();
            save_run(&agent.name, &run).unwrap();
            // A failed listener update must report failure, but must not leave
            // this known preboot record holding status/retry indefinitely.
            let listener_lock = temp.path().join("data/native-listeners.lock");
            std::fs::create_dir(&listener_lock).unwrap();
            assert!(rollback_preboot_start(&agent, &run).await.is_err());
            assert!(!runtime_path(&agent.name).exists());
            assert_eq!(host_commands::observe_guest(&agent.name).await["runtime_state"], "stopped");
            assert_eq!(std::fs::read(&config_path).unwrap(), saved_config);
            assert_eq!(std::fs::read(&map).unwrap(), saved_map);
            std::fs::remove_dir(&listener_lock).unwrap();
            // Even an unusable retired map must not prevent listener rollback.
            std::fs::remove_file(&map).unwrap();
            std::fs::create_dir(&map).unwrap();
            save_run(&agent.name, &run).unwrap();
            rollback_preboot_start(&agent, &run).await.unwrap();
            assert!(!runtime_path(&agent.name).exists());
            assert_eq!(host_commands::observe_guest(&agent.name).await["runtime_state"], "stopped");
            let listeners = native_config::read(&config_path).unwrap().listeners;
            assert_eq!(serde_json::to_value(listeners).unwrap(), json!([peer]));
            assert!(map.is_dir());
        })
        .await;
}
