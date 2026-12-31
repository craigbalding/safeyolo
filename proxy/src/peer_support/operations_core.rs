//! Pure support-operation validation and permission checks shared by policy
//! capabilities, approvals, and `safeyolo-coord-runtime`.

use std::time::Duration;

use crate::{Error, policy::support::Grant};

pub use safeyolo_coord_client::capability_inputs::{
    SupportAction as Action, SupportRequest as Request,
};

pub trait SupportActionChecks {
    fn validate(&self) -> Result<(), Error>;
    fn permitted(&self, grant: &Grant) -> bool;
    fn permission(&self) -> Self;
    fn name(&self) -> &'static str;
}

impl SupportActionChecks for Action {
    fn validate(&self) -> Result<(), Error> {
        if let Action::FactoryDirection { text, .. } = self
            && (text.trim().is_empty() || text.len() > 256 * 1024)
        {
            return Err(super::refuse(
                400,
                "factory direction needs nonempty text within the Coord message bound",
            ));
        }
        if let Action::GuestCommand {
            command,
            timeout_seconds,
        } = self
            && (command.is_empty() || command.contains('\0') || *timeout_seconds == 0)
        {
            return Err(super::refuse(
                400,
                "guest command needs a command without NUL and a positive timeout_seconds",
            ));
        }
        if matches!(self, Action::GuestProbe { timeout_seconds: 0 }) {
            return Err(super::refuse(
                400,
                "guest probe needs a positive timeout_seconds",
            ));
        }
        if let Action::GuestLog { path } = self
            && (!path.starts_with('/') || path.contains('\0') || path.len() >= 4096)
        {
            return Err(super::refuse(
                400,
                "select an absolute guest log path that fits the Linux guest's 4096-byte path limit including NUL",
            ));
        }
        if let Action::GuestCommand {
            timeout_seconds, ..
        }
        | Action::GuestProbe { timeout_seconds } = self
            && std::time::Instant::now()
                .checked_add(Duration::from_secs(*timeout_seconds))
                .is_none()
        {
            return Err(super::refuse(
                400,
                "timeout exceeds the host clock's representable interval",
            ));
        }
        Ok(())
    }

    fn permitted(&self, grant: &Grant) -> bool {
        if grant.diagnostics.is_some() {
            return false;
        }
        match self {
            Self::Inspect => true,
            Self::FactoryState {
                factory,
                snapshot_id,
            } => grant.factory_directions.iter().any(|selected| {
                &selected.factory == factory && &selected.snapshot_id == snapshot_id
            }),
            Self::FactoryDirection {
                factory,
                snapshot_id,
                kind,
                ..
            } => grant.factory_directions.iter().any(|selected| {
                &selected.factory == factory
                    && &selected.snapshot_id == snapshot_id
                    && selected.types.contains(kind)
            }),
            Self::GuestCommand { .. } | Self::GuestProbe { .. } => grant.guest_admin,
            Self::GuestLog { path } => grant.guest_admin || grant.guest_logs.contains(path),
            Self::Lifecycle { operation } => grant.lifecycle.contains(operation),
        }
    }

    // Commands never enter ordinary events or receipts. Only their digest is
    // retained for retry comparison. Selected log paths remain private too.
    fn permission(&self) -> Self {
        match self {
            Self::GuestCommand {
                timeout_seconds, ..
            } => Self::GuestCommand {
                command: String::new(),
                timeout_seconds: *timeout_seconds,
            },
            Self::FactoryDirection {
                factory,
                snapshot_id,
                kind,
                ..
            } => Self::FactoryDirection {
                factory: factory.clone(),
                snapshot_id: snapshot_id.clone(),
                kind: kind.clone(),
                text: String::new(),
            },
            other => other.clone(),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::FactoryState { .. } => "factory_state",
            Self::FactoryDirection { .. } => "factory_direction",
            Self::GuestCommand { .. } => "guest_command",
            Self::GuestLog { .. } => "guest_log",
            Self::GuestProbe { .. } => "guest_probe",
            Self::Lifecycle { .. } => "lifecycle",
        }
    }
}

pub fn valid_operation_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024
}
