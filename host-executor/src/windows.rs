//! Windows uses a separate ordinary workload account, protected named pipes and
//! kill-on-close Job Objects. The account's filesystem, registry, network and
//! delegated service permissions are explicitly broader, not Job confinement.
use crate::*;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

mod host_process;
mod local_pipe;
mod process;
pub(crate) mod security;
pub(crate) mod service;
mod state;
pub(crate) mod transport;
mod vm_pipe;

pub use host_process::{HostProcess, process_cpu};
pub use local_pipe::socket_disconnected;
pub use local_pipe::{
    create_private_byte_pipe, pipe_disconnected, pipe_peer_is_current_user, pipe_peer_process,
    pipe_writer_disconnected,
};
pub use state::{
    append_private_state_file, create_private_state_directory, create_private_state_file,
    disk_space, file_change_time, file_identity, open_metadata, open_regular_file,
    path_owned_by_current_user, read_private_state_file, replace_state_file,
    set_private_state_permissions, validate_owned_path,
};

/// Open host state with a private creation DACL and validate the actual handle.
/// Existing files retain their ACL and must pass the same ownership, reparse,
/// single-link and private-access checks as the executor ledger.
pub fn open_private_state_file(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    state::open_private_state_file(path)
}

/// Close the sole file handle and preserve the native close result.
pub fn close_file(file: std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    // SAFETY: File transfers its sole handle owner; close exactly once.
    if unsafe { windows_sys::Win32::Foundation::CloseHandle(file.into_raw_handle()) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsRuntime {
    /// Generic Windows Credential Manager entry owned by the executor account.
    /// Its username/password select the separate, non-administrative workload.
    pub credential: String,
    pub executable_bytes: u64,
}

impl WindowsRuntime {
    pub fn validate(&self, target: &Target, protected: &[PathBuf]) -> Result<(), Refusal> {
        target.validate().map_err(native::unavailable)?;
        require(
            self.executable_bytes > 0 && self.executable_bytes <= isize::MAX as u64,
            RefusalCode::Budget,
            "Windows executable ceiling must be finite and positive",
        )?;
        let token = security::workload(&self.credential)?;
        let identity = security::identity(&token)?;
        for path in protected {
            security::deny_workload_write(path, &token)?;
        }
        for operation in target.package.operations.values() {
            require(
                operation.execution.network.listener_handoff.is_none(),
                RefusalCode::Unavailable,
                "native listener descriptor handoff is currently supported on Unix targets",
            )?;
            require(
                operation.execution.broader
                    == [
                        BroaderBound::Filesystem,
                        BroaderBound::Registry,
                        BroaderBound::NetworkIpc,
                        BroaderBound::DelegatedServices,
                    ]
                    .into_iter()
                    .collect(),
                RefusalCode::Unavailable,
                "Windows requires explicit broader filesystem, registry, network_ipc and delegated_services authority; Job Objects do not enforce these scopes",
            )?;
            require(
                operation.execution.identity.principal == identity.principal
                    && operation
                        .execution
                        .identity
                        .groups
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        == identity.groups.iter().collect(),
                RefusalCode::Unavailable,
                "adopted Windows SID and stable token groups differ from the workload account",
            )?;
            let execution = &operation.execution;
            let _pin = security::executable(
                &execution.executable,
                &execution.executable_sha256,
                self.executable_bytes,
                &token,
            )?;
            security::absolute_local(&PathBuf::from(&execution.working_directory))?;
            require(
                execution
                    .environment
                    .keys()
                    .map(|s| s.to_uppercase())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == execution.environment.len(),
                RefusalCode::Arguments,
                "Windows environment names are case insensitive; duplicate aliases are ambiguous",
            )?;
            if operation.arguments.is_empty() {
                process::validate_command(&operation.command(&Default::default())?)?;
            }
        }
        Ok(())
    }
    pub(crate) fn validate_command(&self, command: &Command) -> Result<(), Refusal> {
        process::validate_command(command)
    }
    pub fn reconcile(&self, ledger: &mut Ledger) -> Result<(), Refusal> {
        process::reconcile(ledger)
    }
    pub fn execute(
        &self,
        target: &Target,
        ledger: Arc<Mutex<Ledger>>,
        id: &str,
    ) -> Result<(), Refusal> {
        native::execute_job(target, ledger, id, |operation, receipt, ledger| {
            process::run(self, operation, receipt, ledger)
        })
    }
}

/// Windows-only setup commands are explicit. Password input is stdin, never an
/// argument, configuration field, diagnostic or receipt.
pub fn command(args: Vec<String>) -> Option<Result<(), Refusal>> {
    match args.first().map(String::as_str) {
        Some("credential-store") => Some(security::store_credential(&args[1..])),
        Some("identity") => Some((|| {
            require(
                args.len() == 3 && args[1] == "--credential",
                RefusalCode::Arguments,
                "identity --credential NAME",
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&security::identity(&security::workload(&args[2])?)?)
                    .map_err(native::unavailable)?
            );
            Ok(())
        })()),
        Some("service") => Some(service::dispatch(args[1..].to_vec())),
        Some("vm-service") => Some(service::dispatch_vm(args[1..].to_vec())),
        Some("vm-request") => Some(vm_pipe::request(&args[1..])),
        Some("service-install") => Some(service::install(&args[1..])),
        Some("vm-service-install") => Some(service::install_vm(&args[1..])),
        Some("service-remove") => Some(service::remove(&args[1..])),
        Some("credential-remove") => Some(security::remove_credential(&args[1..])),
        _ => None,
    }
}
