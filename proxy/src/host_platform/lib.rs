//! Pure host paths, task-local instance context, name checks, state locks,
//! OS process inspection, bounded guest command output, and guest boot state.
//!
//! VM identity, namespace control, sandbox lifecycle, guest transport, and
//! guest-command authorization remain in `safeyolo-proxy-runtime`.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod command_output;
pub mod guest_commands;
pub mod paths;
pub mod process;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use command_output::wait_guest_command_output_bounded;
#[cfg(target_os = "linux")]
pub use paths::runsc_root;
pub use paths::{
    HostStateLock, agent_proxy_dir, config_dir, config_path, in_config, in_instance,
    lock_host_state, lock_host_state_async, try_lock_host_state, valid_agent_name, with_config,
};
#[cfg(target_os = "macos")]
pub use process::{macos_process_arguments_detail, vz_diagnostic_path};
pub use process::{process_has_config_path, process_has_path_argument};
