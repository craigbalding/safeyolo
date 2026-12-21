//! KFENCE selection and a bounded observation of the selected running guest.

use serde_json::{Value, json};

#[cfg(any(target_os = "macos", test))]
pub(crate) fn vz_kernel_command_line(context: &Value, ephemeral: bool) -> String {
    let mut line = "console=hvc0 root=/dev/vda rw quiet".to_owned();
    if let Some(interval) = context["kfence_sample_interval_ms"].as_u64() {
        line.push_str(&format!(" kfence.sample_interval={interval}"));
    }
    if context["vmcore"]["enabled"] == true
        && let Some(memory) = context["vmcore"]["reserved_memory_mb"].as_u64()
    {
        line.push_str(&format!(" crashkernel={memory}M"));
    }
    if ephemeral {
        line.push_str(" safeyolo.ephemeral_upper=1");
    }
    line
}

// Read the actual kernel, not the currently installed Image or its config.
// A missing stats read must not turn a requested interval into active detection.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const PROBE: &str = r#"set -eu
cat /proc/sys/kernel/osrelease
cat /proc/sys/kernel/random/boot_id
if [ -r /sys/module/kfence/parameters/sample_interval ]; then
    cat /sys/module/kfence/parameters/sample_interval
else
    echo unknown
fi
if [ -r /sys/kernel/debug/kfence/stats ]; then
    cat /sys/kernel/debug/kfence/stats
fi
"#;

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_running_kfence(output: &str) -> Result<Value, &'static str> {
    let mut lines = output.lines();
    let release = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or("missing kernel release")?;
    let boot_id = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or("missing kernel boot ID")?;
    let interval = lines.next().ok_or("missing sampling observation")?;
    let interval = if interval == "unknown" {
        None
    } else {
        Some(
            interval
                .parse::<u64>()
                .map_err(|_| "invalid sampling observation")?,
        )
    };
    let stats = lines.collect::<Vec<_>>().join("\n");
    let enabled = stats.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if !key.trim().eq_ignore_ascii_case("enabled") {
            return None;
        }
        match value.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    });
    let state = match (interval, enabled) {
        (Some(0), _) => "disabled",
        (Some(_), Some(true)) => "active",
        (Some(_), Some(false)) => "inactive",
        _ => "unknown",
    };
    let reason = match (interval, enabled) {
        (None, _) => Some(
            "The running kernel did not expose KFENCE support or state; inspect its matching build configuration.",
        ),
        (Some(interval), None) if interval > 0 => {
            Some("KFENCE enabled statistics are unavailable; check this guest's debugfs mount.")
        }
        _ => None,
    };
    Ok(
        json!({"state":state,"running_build_support":interval.map(|_| true),
        "kernel_release":release,"boot_id":boot_id,"sample_interval_ms":interval,
        "enabled":enabled,"stats":stats,"reason":reason,
        "source":"current guest /proc, KFENCE sysfs parameter and debugfs statistics"}),
    )
}

pub(crate) async fn observe_guest_kfence(agent: &crate::host_agents::Agent) -> Value {
    let mut result = json!({"selected_sample_interval_ms":agent.kfence_sample_interval_ms,
        "selection_scope":"next managed VZ guest boot; unset uses the kernel build default; stop/start required after a changed selection",
        "state":"not_applicable","reason":"Linux gVisor uses the host kernel; managed VZ kernel selection does not apply"});
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if cfg!(target_os = "macos") {
        use crate::{host_platform, host_runs};
        use std::time::Duration;
        result["state"] = json!("unknown");
        result.as_object_mut().unwrap().remove("reason");
        let probe = async {
            let before = host_runs::read(&agent.name)?.ok_or("no recorded running guest")?;
            let run_id = before["run_id"]
                .as_str()
                .ok_or("missing guest run identity")?;
            let command = format!(
                "sudo -n /bin/sh -c {}",
                crate::host_lifecycle::shell_quote(PROBE)
            );
            let child =
                host_platform::spawn_guest_command_with_output(&agent.name, &command, true, false)
                    .await?;
            let output = host_platform::wait_guest_command_output_bounded(
                child,
                Duration::from_secs(4),
                4096,
            )
            .await?;
            if output["state"] != "completed"
                || output["exit_code"] != 0
                || output["stdout_truncated"] != false
            {
                return Err(format!(
                    "running kernel read incomplete (transport={}, exit_code={}, truncated={}); inspect this agent's guest shell",
                    output["state"], output["exit_code"], output["stdout_truncated"]
                ).into());
            }
            let after =
                host_runs::read(&agent.name)?.ok_or("guest run disappeared during observation")?;
            if after["run_id"] != run_id {
                return Err(
                    "guest run changed during observation; repeat diagnostics for the current run"
                        .into(),
                );
            }
            let mut observed =
                parse_running_kfence(output["stdout"].as_str().ok_or("missing kernel output")?)?;
            observed["run_id"] = json!(run_id);
            observed["observed_at_unix_ms"] = json!(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_millis()
            );
            Ok::<_, crate::Error>(observed)
        };
        match tokio::time::timeout(Duration::from_secs(6), probe).await {
            Ok(Ok(observed)) => result
                .as_object_mut()
                .unwrap()
                .extend(observed.as_object().unwrap().clone()),
            Ok(Err(error)) => result["reason"] = json!(error.to_string()),
            Err(_) => {
                result["reason"] = json!("running kernel read timed out; active state is unknown")
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        result["reason"] = json!("managed VZ kernel selection is unavailable on this platform");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_overrides_kernel_default_only_when_saved() {
        assert_eq!(
            vz_kernel_command_line(&json!({}), false),
            "console=hvc0 root=/dev/vda rw quiet"
        );
        assert!(
            vz_kernel_command_line(&json!({"kfence_sample_interval_ms":0}), false)
                .ends_with("kfence.sample_interval=0")
        );
        assert!(
            vz_kernel_command_line(&json!({"kfence_sample_interval_ms":100}), true)
                .ends_with("kfence.sample_interval=100 safeyolo.ephemeral_upper=1")
        );
    }

    #[test]
    fn capture_reserves_memory_only_for_the_selected_boot() {
        assert!(
            !vz_kernel_command_line(
                &json!({"vmcore":{"enabled":false,"reserved_memory_mb":128}}),
                false
            )
            .contains("crashkernel=")
        );
        assert!(
            vz_kernel_command_line(
                &json!({"vmcore":{"enabled":true,"reserved_memory_mb":128}}),
                false
            )
            .ends_with("crashkernel=128M")
        );
    }

    #[test]
    fn active_requires_running_statistics_not_a_saved_setting() {
        for (interval, stats, state) in [
            ("100", "enabled: 1", "active"),
            ("0", "enabled: 0", "disabled"),
            ("100", "enabled: 0", "inactive"),
            ("100", "", "unknown"),
            ("unknown", "", "unknown"),
        ] {
            let observed = parse_running_kfence(&format!(
                "test-kernel\nboot-identity\n{interval}\n{stats}\n"
            ))
            .unwrap();
            assert_eq!(observed["state"], state);
            assert_eq!(observed["kernel_release"], "test-kernel");
            assert_eq!(observed["reason"].is_string(), state == "unknown");
        }
        assert!(parse_running_kfence("unavailable").is_err());
        assert!(parse_running_kfence("kernel\nboot\ninvalid\n").is_err());
        assert!(PROBE.contains("/sys/kernel/debug/kfence/stats"));
    }
}
