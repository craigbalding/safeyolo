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
    AttachDisk,
    ListProject,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VmRequest {
    pub vm_id: String,
    pub operation: VmOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl VmRequest {
    fn validate(&self) -> Result<(), &'static str> {
        let valid = match self.operation {
            VmOperation::Status | VmOperation::PowerOff => {
                self.disk.is_none() && self.project.is_none() && self.after.is_none()
            }
            VmOperation::AttachDisk => {
                self.disk.as_ref().is_some_and(|path| !path.is_empty())
                    && self.project.is_none()
                    && self.after.is_none()
            }
            VmOperation::ListProject => {
                self.project.as_ref().is_some_and(|path| !path.is_empty()) && self.disk.is_none()
            }
        };
        if valid {
            Ok(())
        } else {
            Err("VM operation has missing or unrelated path operands")
        }
    }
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

    /// The caller SID comes from the pipe token. Path operations also require
    /// that token's access to the actual selected filesystem objects.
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
        request.validate()?;
        Ok(operation(&VmRequest {
            vm_id: id,
            operation: request.operation,
            disk: request.disk.clone(),
            project: request.project.clone(),
            after: request.after.clone(),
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
                disk: None,
                project: None,
                after: None,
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
                    disk: None,
                    project: None,
                    after: None,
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
    fn supplied_owners_commands_names_and_remote_hosts_are_not_requests() {
        let base = serde_json::json!({"vm_id": ID, "operation": "power_off"});
        for (field, value) in [
            ("owner_sid", OWNER),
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
    }

    #[test]
    fn path_operations_require_vm_ownership_and_their_exact_operands() {
        for (operation, paths) in [
            (
                "attach_disk",
                serde_json::json!({"disk":"C:\\owner\\disk.vhdx"}),
            ),
            (
                "list_project",
                serde_json::json!({"project":"C:\\owner\\project"}),
            ),
        ] {
            let mut value = serde_json::json!({"vm_id":ID,"operation":operation});
            value
                .as_object_mut()
                .unwrap()
                .extend(paths.as_object().unwrap().clone());
            let request: VmRequest = serde_json::from_value(value.clone()).unwrap();
            assert!(config().execute(OWNER, &request, |_| ()).is_ok());
            assert!(
                config()
                    .execute(OTHER, &request, |_| panic!("unauthorized path operation"))
                    .is_err()
            );
            value["operation"] = "status".into();
            let request: VmRequest = serde_json::from_value(value).unwrap();
            assert!(
                config()
                    .execute(OWNER, &request, |_| panic!("unrelated paths"))
                    .is_err()
            );
            let missing: VmRequest =
                serde_json::from_value(serde_json::json!({"vm_id":ID,"operation":operation}))
                    .unwrap();
            assert!(
                config()
                    .execute(OWNER, &missing, |_| panic!("missing path"))
                    .is_err()
            );
        }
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
