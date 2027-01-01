//! Core VZ kernel command-line helper retained in `safeyolo-proxy-runtime` for
//! `host_platform`. Running-guest KFENCE probes live in `safeyolo-host-lifecycle`.

#[cfg(any(target_os = "macos", test, feature = "runtime-tests"))]
use serde_json::Value;

#[cfg(any(target_os = "macos", test, feature = "runtime-tests"))]
pub fn vz_kernel_command_line(context: &Value, ephemeral: bool) -> String {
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
