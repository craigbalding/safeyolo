//! Room-owned adapter for shared records. Current membership is the writer
//! capability; a Work claim neither grants nor removes record custody.
use super::{
    work::{self, Actor, WorkError},
    *,
};
use safeyolo_records::{
    Acquisition, Collector, Export, ExportOptions, Principal, Query, RecordRef, Store, View,
};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_REQUEST_BYTES: usize = COLLABORATION_MAX_ENVELOPE_BYTES;

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Retain {
        record_set_base64: String,
        operation_id: String,
    },
    Import {
        export: Export,
        operation_id: String,
    },
    ReadSet {
        owner: String,
        set: String,
    },
    ReadRecord {
        reference: RecordRef,
    },
    ReadReceipt {
        receipt_id: String,
    },
    ReadOperation {
        operation_id: String,
    },
    Query {
        #[serde(default)]
        query: Query,
    },
    Export {
        roots: Vec<RecordRef>,
        #[serde(default)]
        limits: ExportOptions,
    },
    Rebuild {
        operation_id: String,
    },
}

impl From<safeyolo_records::Error> for WorkError {
    fn from(error: safeyolo_records::Error) -> Self {
        Self(error.0, error.1)
    }
}

pub(crate) fn view(conn: &Connection, actor: Actor<'_>) -> Result<View, WorkError> {
    view_with_policy(conn, actor, None)
}

pub(crate) fn view_with_policy(
    conn: &Connection,
    actor: Actor<'_>,
    policy: Option<&crate::policy::Policy>,
) -> Result<View, WorkError> {
    let rooms = conn
        .prepare("SELECT name,room_id FROM rooms ORDER BY room_id")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut owners = std::collections::BTreeSet::new();
    let mut basis = Vec::new();
    for (name, id) in rooms {
        match work::authorize_with_policy(conn, &name, actor, false, policy) {
            Ok(_) => {}
            Err(WorkError(403 | 404, _)) => continue,
            Err(error) => return Err(error),
        }
        owners.insert(id.clone());
        if !matches!(actor, Actor::Operator) {
            let member = work::members(conn, &id, policy)?
                .into_iter()
                .find(|m| {
                    m.participant.principal_kind == actor.kind()
                        && m.participant.principal_id == actor.id()
                })
                .ok_or_else(|| WorkError(403, "record view changed".into()))?;
            basis.push(
                json!({"owner":id,"permissions":member.participant.permissions,
                "granted_at":member.granted_at,"receive_generations":member.receive_generations}),
            );
        }
    }
    Ok(View {
        principal: Principal {
            kind: actor.kind().into(),
            id: actor.id().into(),
        },
        owners,
        basis: hash(json!(basis).to_string().as_bytes()),
    })
}

fn authorize_owner(
    conn: &Connection,
    owner: &str,
    actor: Actor<'_>,
    write: bool,
) -> Result<(), WorkError> {
    let room: String = conn
        .query_row("SELECT name FROM rooms WHERE room_id=?1", [owner], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| WorkError(404, "record not found or not accessible".into()))?;
    work::authorize(conn, &room, actor, write)?;
    Ok(())
}

pub(crate) fn execute(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    request: Request,
) -> Result<Value, WorkError> {
    let input = serde_json::to_value(&request)?;
    if input.to_string().len() > MAX_REQUEST_BYTES {
        return Err(WorkError(
            413,
            "record request exceeds 8388608 bytes".into(),
        ));
    }
    let operation = match &request {
        Request::Retain { operation_id, .. }
        | Request::Import { operation_id, .. }
        | Request::Rebuild { operation_id } => Some(operation_id.clone()),
        _ => None,
    };
    if operation
        .as_ref()
        .is_some_and(|id| id.trim().is_empty() || id.len() > 1024)
    {
        return Err(WorkError(
            400,
            "record writes require operation_id of 1..1024 bytes".into(),
        ));
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let owner = work::authorize(&tx, room, actor, operation.is_some())?;
    if let Request::Import { export, .. } = &request {
        for entry in &export.sets {
            authorize_owner(&tx, &entry.owner, actor, true)?;
        }
    }
    let view = view(&tx, actor)?;
    let request_hash = hash(
        json!({"room_id":owner,"request":input})
            .to_string()
            .as_bytes(),
    );
    if let Some(operation) = &operation {
        // Authorization precedes replay. A receipt is never a revocation bypass.
        let prior: Option<(String,String)> = tx.query_row(
            "SELECT request_hash,outcome_json FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type='coord.records' AND operation_id=?3",
            params![actor.kind(),actor.id(),operation],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((hash, outcome)) = prior {
            if hash != request_hash {
                return Err(WorkError(
                    409,
                    "operation ID conflicts with original record request".into(),
                ));
            }
            return Ok(serde_json::from_str(&outcome)?);
        }
    }
    let store = Store::new(&tx);
    let collector = || -> Result<Collector, WorkError> {
        Ok(Collector {
            service: "safeyolo-coord".into(),
            instance: tx.query_row("SELECT id FROM instance", [], |r| r.get(0))?,
            principal: view.principal.clone(),
        })
    };
    let result = match request {
        Request::Retain {
            record_set_base64,
            operation_id,
        } => {
            let (bytes, _) = safeyolo_records::decode_set(&record_set_base64, None)?;
            let receipt = Acquisition::new(
                owner.clone(),
                safeyolo_records::digest(&bytes),
                collector()?,
                operation_id,
                now(),
                Vec::new(),
            );
            store.retain(&view, &bytes, &receipt)?;
            json!({"receipt":receipt,"publication":"unpublished"})
        }
        Request::Import {
            export,
            operation_id,
        } => {
            if export.schema != "safeyolo.record-export/v1"
                || export.sets.len() > safeyolo_records::MAX_PAGE
            {
                return Err(WorkError(
                    400,
                    "import requires a bounded safeyolo.record-export/v1 manifest".into(),
                ));
            }
            let mut receipts = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for entry in export.sets {
                if !seen.insert((entry.owner.clone(), entry.set.clone())) {
                    return Err(WorkError(400, "import contains duplicate sets".into()));
                }
                let (bytes, _) =
                    safeyolo_records::decode_set(&entry.record_set_base64, Some(&entry.set))?;
                for original in &entry.receipts {
                    if original.owner != entry.owner || original.set != entry.set {
                        return Err(WorkError(
                            400,
                            "import receipt is bound to another owner or set".into(),
                        ));
                    }
                }
                // Original receipts remain exact reported source material. Only
                // this local import's submitting principal/collector is verified.
                let receipt = Acquisition::new(
                    entry.owner,
                    entry.set,
                    collector()?,
                    operation_id.clone(),
                    now(),
                    entry
                        .receipts
                        .into_iter()
                        .map(serde_json::to_value)
                        .collect::<Result<_, _>>()?,
                );
                store.retain(&view, &bytes, &receipt)?;
                receipts.push(receipt);
            }
            json!({"receipts":receipts,"source_complete":export.complete,"source_gaps":export.gaps,
                "source_attribution":"reported","publication":"unpublished"})
        }
        Request::ReadSet { owner, set } => store.set(&view, &owner, &set)?,
        Request::ReadRecord { reference } => store.record(&view, &reference)?,
        Request::ReadReceipt { receipt_id } => json!({"receipt":store.receipt(&view,&receipt_id)?}),
        Request::ReadOperation { operation_id } => {
            let document: String = tx.query_row(
                "SELECT outcome_json FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type='coord.records' AND operation_id=?3",
                params![actor.kind(),actor.id(),operation_id],|r|r.get(0)).optional()?
                .ok_or_else(|| WorkError(404,"record operation not found".into()))?;
            let value: Value = serde_json::from_str(&document)?;
            // A principal may submit to several rooms. Readback checks every
            // retained owner rather than treating an operation ID as access.
            if let Some(receipt) = value.get("receipt") {
                authorize_owner(
                    &tx,
                    receipt["owner"]
                        .as_str()
                        .ok_or_else(|| WorkError(503, "invalid retained receipt owner".into()))?,
                    actor,
                    false,
                )?;
            }
            if let Some(receipts) = value.get("receipts").and_then(Value::as_array) {
                for receipt in receipts {
                    authorize_owner(
                        &tx,
                        receipt["owner"].as_str().ok_or_else(|| {
                            WorkError(503, "invalid retained receipt owner".into())
                        })?,
                        actor,
                        false,
                    )?;
                }
            }
            value
        }
        Request::Query { query } => store.query(&view, &owner, &query)?,
        Request::Export { roots, limits } => {
            serde_json::to_value(store.export(&view, roots, &limits)?)?
        }
        Request::Rebuild { .. } => {
            if !matches!(actor, Actor::Operator) {
                return Err(WorkError(
                    403,
                    "record index rebuild requires the owning operator".into(),
                ));
            }
            json!({"rebuilt_sets":store.rebuild()?})
        }
    };
    let mut result = result;
    if input["action"] != "read_operation" && input["action"] != "export" {
        result["record_action"] = input["action"].clone();
        result["room_id"] = json!(owner);
        result["room_name"] = json!(room);
    }
    if let Some(operation) = &operation {
        result["operation_id"] = json!(operation);
        tx.execute(
            "INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES(?1,?2,'coord.records',?3,?4,'success',?5,?6)",
            params![actor.kind(),actor.id(),operation,request_hash,result.to_string(),now()])?;
    }
    tx.commit()?;
    Ok(result)
}

/// Work is a consumer, not a second generic record parser or resolver.
pub(crate) fn resolve_context(
    conn: &Connection,
    actor: Actor<'_>,
    input: &mut work::context::Input,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    if !input.record_set_base64.is_empty() {
        return Ok(());
    }
    let bytes = Store::new(conn).bytes(
        &view_with_policy(conn, actor, policy)?,
        &input.reference.owner,
        &input.reference.set,
    )?;
    input.record_set_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
    Ok(())
}

pub(crate) fn record_publication(
    conn: &Connection,
    actor: Actor<'_>,
    owner: &str,
    set: &str,
    publication: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    // Inline Work inputs may use other namespaces without shared custody.
    let retained: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM record_sets WHERE owner=?1 AND digest=?2)",
        params![owner, set],
        |r| r.get(0),
    )?;
    if retained && view_with_policy(conn, actor, policy)?.allows(owner) {
        Store::new(conn).published(owner, set, publication)?;
    }
    Ok(())
}
