//! The Windows VM prototype accepts identities only from its local transport.
//! An operator-owned config binds immutable Hyper-V IDs to Windows user SIDs.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VmOwner {
    pub vm_id: String,
    pub owner_sid: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VmConfig {
    pub vms: Vec<VmOwner>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VmOperation {
    Status,
    PowerOff,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VmRequest {
    pub vm_id: String,
    pub operation: VmOperation,
}

pub(crate) fn vm_id(value: &str) -> Result<String, &'static str> {
    if value.len() != 36
        || !value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return Err("vm_id must be a Hyper-V GUID; display names are not VM identities");
    }
    Ok(value.to_ascii_lowercase())
}

impl VmConfig {
    pub fn validate(&mut self) -> Result<(), &'static str> {
        let mut ids = std::collections::BTreeSet::new();
        for owner in &mut self.vms {
            owner.vm_id = vm_id(&owner.vm_id)?;
            if owner.owner_sid.is_empty() || !ids.insert(owner.vm_id.clone()) {
                return Err("VM ownership requires a nonempty SID and one owner per GUID");
            }
        }
        Ok(())
    }

    /// The caller SID comes from the pipe token. Requests contain no owner,
    /// disk, project, display name, host, or command that could expand authority.
    pub fn execute<T>(
        &self,
        caller_sid: &str,
        request: &VmRequest,
        operation: impl FnOnce(&VmRequest) -> T,
    ) -> Result<T, &'static str> {
        let id = vm_id(&request.vm_id)?;
        if !self
            .vms
            .iter()
            .any(|owner| owner.vm_id == id && owner.owner_sid == caller_sid)
        {
            return Err("VM is not enrolled for the connected Windows user");
        }
        Ok(operation(&VmRequest {
            vm_id: id,
            operation: request.operation,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const OTHER_ID: &str = "00112233-4455-6677-8899-aabbccddeef0";
    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const OTHER: &str = "S-1-5-21-1-2-3-1002";

    fn config() -> VmConfig {
        let mut config = VmConfig {
            vms: vec![VmOwner {
                vm_id: ID.to_uppercase(),
                owner_sid: OWNER.into(),
            }],
        };
        config.validate().unwrap();
        config
    }

    #[test]
    fn owner_reaches_each_operation_with_the_canonical_guid() {
        for operation in [VmOperation::Status, VmOperation::PowerOff] {
            let request = VmRequest {
                vm_id: ID.to_uppercase(),
                operation,
            };
            config()
                .execute(OWNER, &request, |actual| {
                    assert_eq!(actual.vm_id, ID);
                    assert_eq!(actual.operation, operation);
                })
                .unwrap();
        }
    }

    #[test]
    fn another_user_and_an_unenrolled_recreated_vm_have_no_effect() {
        let calls = Cell::new(0);
        for (caller, id) in [(OTHER, ID), (OWNER, OTHER_ID), (OTHER, OTHER_ID)] {
            for operation in [VmOperation::Status, VmOperation::PowerOff] {
                let request = VmRequest {
                    vm_id: id.into(),
                    operation,
                };
                assert!(
                    config()
                        .execute(caller, &request, |_| calls.set(calls.get() + 1))
                        .is_err()
                );
            }
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn supplied_owner_paths_commands_names_and_remote_hosts_are_not_requests() {
        let base = serde_json::json!({"vm_id": ID, "operation": "power_off"});
        for (field, value) in [
            ("owner_sid", OWNER),
            ("disk", "C:\\other.vhdx"),
            ("project", "C:\\other"),
            ("name", "same-display-name"),
            ("command", "Remove-VM"),
            ("computer_name", "other-host"),
        ] {
            let mut request = base.clone();
            request[field] = value.into();
            assert!(
                serde_json::from_value::<VmRequest>(request).is_err(),
                "{field}"
            );
        }
        assert!(
            serde_json::from_value::<VmRequest>(serde_json::json!({
                "vm_id": ID, "operation": "attach_disk"
            }))
            .is_err()
        );
    }

    #[test]
    fn names_wildcards_scripts_and_ambiguous_enrolment_are_refused() {
        for id in [
            "vm-name",
            "*",
            "",
            "00112233-4455-6677-8899-aabbccddeeff;whoami",
        ] {
            assert!(vm_id(id).is_err());
        }
        let mut duplicate = config();
        duplicate.vms.push(VmOwner {
            vm_id: ID.to_uppercase(),
            owner_sid: OTHER.into(),
        });
        assert!(duplicate.validate().is_err());
    }
}
