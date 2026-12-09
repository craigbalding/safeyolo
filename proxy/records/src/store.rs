use super::*;
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub kind: String,
    pub id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collector {
    pub service: String,
    pub instance: String,
    pub principal: Principal,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acquisition {
    pub receipt_id: String,
    pub owner: String,
    pub set: String,
    pub submitter: Principal,
    pub collector: Collector,
    pub operation_id: String,
    pub captured_at: i64,
    /// Preserved claims from import. The local collector does not verify them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported_acquisitions: Vec<Value>,
}

impl Acquisition {
    pub fn new(
        owner: String,
        set: String,
        collector: Collector,
        operation_id: String,
        captured_at: i64,
        reported_acquisitions: Vec<Value>,
    ) -> Self {
        let mut receipt = Self {
            receipt_id: String::new(),
            owner,
            set,
            submitter: collector.principal.clone(),
            collector,
            operation_id,
            captured_at,
            reported_acquisitions,
        };
        receipt.receipt_id = digest(
            serde_json::to_string(&receipt)
                .expect("serializable receipt")
                .as_bytes(),
        );
        receipt
    }
}

/// Trusted adapter input. The adapter rechecks current access on every operation.
/// basis includes effective access generations; cursor reuse after access changes fails.
pub struct View {
    pub principal: Principal,
    pub owners: BTreeSet<String>,
    pub basis: String,
}
impl View {
    pub fn allows(&self, owner: &str) -> bool {
        self.owners.contains(owner)
    }
    pub(crate) fn require(&self, owner: &str) -> Result<(), Error> {
        if !self.allows(owner) {
            return Err(Error(404, "record not found or not accessible".into()));
        }
        Ok(())
    }
    pub(crate) fn key(&self) -> String {
        digest(
            json!({"principal":self.principal,"owners":self.owners,"basis":self.basis})
                .to_string()
                .as_bytes(),
        )
    }
}

/// SQLite adapter. Mutating methods run inside the caller's owning transaction,
/// together with its authenticated operation receipt. No Work claim is needed.
pub struct Store<'a> {
    pub(crate) conn: &'a Connection,
}
impl<'a> Store<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
    pub fn retain(&self, view: &View, bytes: &[u8], receipt: &Acquisition) -> Result<(), Error> {
        view.require(&receipt.owner)?;
        if receipt.submitter != view.principal || receipt.collector.principal != view.principal {
            return Err(invalid(
                "collector and submitter must be bound by the authenticated adapter",
            ));
        }
        let set = RecordSet::parse(bytes)?;
        if receipt.set != digest(bytes) {
            return Err(invalid("acquisition set differs from exact bytes"));
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO record_sets(owner,digest,bytes) VALUES(?1,?2,?3)",
            params![receipt.owner, receipt.set, bytes],
        )?;
        // Detect corruption rather than trusting a cached digest collision.
        let stored: Vec<u8> = self.conn.query_row(
            "SELECT bytes FROM record_sets WHERE owner=?1 AND digest=?2",
            params![receipt.owner, receipt.set],
            |r| r.get(0),
        )?;
        if stored != bytes {
            return Err(conflict("retained digest has different exact bytes"));
        }
        let document = serde_json::to_string(receipt)?;
        self.conn.execute("INSERT OR IGNORE INTO record_acquisitions(receipt_id,owner,digest,document) VALUES(?1,?2,?3,?4)",
            params![receipt.receipt_id,receipt.owner,receipt.set,document])?;
        let prior: String = self.conn.query_row(
            "SELECT document FROM record_acquisitions WHERE receipt_id=?1",
            [&receipt.receipt_id],
            |r| r.get(0),
        )?;
        if prior != document {
            return Err(conflict(
                "acquisition identity differs from retained receipt",
            ));
        }
        self.index(&receipt.owner, &receipt.set, &set)?;
        Ok(())
    }
    fn index(&self, owner: &str, digest: &str, set: &RecordSet) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM record_nodes WHERE owner=?1 AND digest=?2",
            params![owner, digest],
        )?;
        self.conn.execute(
            "DELETE FROM record_edges WHERE owner=?1 AND digest=?2",
            params![owner, digest],
        )?;
        for node in set.index(owner, digest)? {
            self.conn.execute(
                "INSERT INTO record_nodes(owner,digest,id,type,complete) VALUES(?1,?2,?3,?4,?5)",
                params![owner, digest, node.id, node.record_type, node.complete],
            )?;
            for edge in node.edges {
                self.conn.execute("INSERT INTO record_edges(owner,digest,id,relation,target_owner,target_digest,target_id) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![owner,digest,node.id,edge.relation,edge.target.owner,edge.target.set,edge.target.id])?;
            }
        }
        Ok(())
    }
    pub fn rebuild(&self) -> Result<usize, Error> {
        let sets = self
            .conn
            .prepare("SELECT owner,digest,bytes FROM record_sets ORDER BY owner,digest")?
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        self.conn.execute("DELETE FROM record_nodes", [])?;
        self.conn.execute("DELETE FROM record_edges", [])?;
        for (owner, digest, bytes) in &sets {
            if &super::digest(bytes) != digest {
                return Err(conflict(
                    "retained bytes failed integrity validation during index rebuild",
                ));
            }
            self.index(owner, digest, &RecordSet::parse(bytes)?)?;
        }
        Ok(sets.len())
    }
    pub fn bytes(&self, view: &View, owner: &str, set: &str) -> Result<Vec<u8>, Error> {
        view.require(owner)?;
        let bytes: Vec<u8> = self
            .conn
            .query_row(
                "SELECT bytes FROM record_sets WHERE owner=?1 AND digest=?2",
                params![owner, set],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| Error(404, "record not found or not accessible".into()))?;
        if digest(&bytes) != set {
            return Err(conflict("retained bytes failed integrity validation"));
        }
        Ok(bytes)
    }
    pub fn set(&self, view: &View, owner: &str, set: &str) -> Result<Value, Error> {
        let bytes = self.bytes(view, owner, set)?;
        let parsed = RecordSet::parse(&bytes)?;
        Ok(json!({
            "owner":owner,"set":set,"record_set_base64":STANDARD.encode(bytes),
            "reference_index_complete":parsed.index(owner,set)?.iter().all(|n| n.complete),
        }))
    }
    pub fn record(&self, view: &View, reference: &RecordRef) -> Result<Value, Error> {
        reference.validate()?;
        let bytes = self.bytes(view, &reference.owner, &reference.set)?;
        let set = RecordSet::parse(&bytes)?;
        let record = set
            .records
            .iter()
            .find(|r| r.id == reference.id)
            .ok_or_else(|| Error(404, "record not found or not accessible".into()))?;
        let complete = set
            .index(&reference.owner, &reference.set)?
            .iter()
            .find(|n| n.id == reference.id)
            .is_some_and(|n| n.complete);
        Ok(json!({"reference":reference, "record":record, "reference_index_complete":complete}))
    }

    /// Current authorized custody, for consequential structural evaluation.
    /// Supersession is a possible change, never a universal truth decision.
    pub fn assessment_record(
        &self,
        view: &View,
        reference: &RecordRef,
    ) -> Result<assessment::Resolved, Error> {
        let value = self.record(view, reference)?;
        let edges = self.conn.prepare(
            "SELECT relation,target_owner,target_digest,target_id FROM record_edges WHERE owner=?1 AND digest=?2 AND id=?3")?
            .query_map(params![reference.owner,reference.set,reference.id], |r| Ok(Edge {
                source: reference.clone(), relation: r.get(0)?,
                target: RecordRef {owner:r.get(1)?,set:r.get(2)?,id:r.get(3)?},
            }))?.collect::<Result<Vec<_>,_>>()?;
        let submitters = self.conn.prepare(
            "SELECT DISTINCT json_extract(document,'$.submitter.kind'),json_extract(document,'$.submitter.id') FROM record_acquisitions WHERE owner=?1 AND digest=?2 LIMIT 200")?
            .query_map(params![reference.owner,reference.set], |r| Ok(Principal {kind:r.get(0)?,id:r.get(1)?}))?
            .collect::<Result<Vec<_>,_>>()?;
        let mut superseded = false;
        for owner in &view.owners {
            superseded |= self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM record_edges WHERE owner=?1 AND relation='supersedes' AND target_owner=?2 AND target_digest=?3 AND target_id=?4)",
                params![owner,reference.owner,reference.set,reference.id], |r|r.get::<_,bool>(0))?;
        }
        Ok(assessment::Resolved {
            record_type: value["record"]["type"].as_str().unwrap().into(),
            data: value["record"]["data"].clone(),
            reference_index_complete: value["reference_index_complete"].as_bool().unwrap(),
            edges,
            submitters,
            superseded,
        })
    }
    pub fn receipt(&self, view: &View, receipt: &str) -> Result<Acquisition, Error> {
        let (owner, document): (String, String) = self
            .conn
            .query_row(
                "SELECT owner,document FROM record_acquisitions WHERE receipt_id=?1",
                [receipt],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| Error(404, "receipt not found or not accessible".into()))?;
        view.require(&owner)?;
        Ok(serde_json::from_str(&document)?)
    }
    pub fn receipts(&self, view: &View, owner: &str, set: &str) -> Result<Vec<Acquisition>, Error> {
        view.require(owner)?;
        self.conn.prepare("SELECT document FROM record_acquisitions WHERE owner=?1 AND digest=?2 ORDER BY receipt_id")?
            .query_map(params![owner,set], |r| r.get::<_,String>(0))?
            .map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }
    pub fn published(&self, owner: &str, set: &str, publication: &str) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO record_publications(owner,digest,publication) VALUES(?1,?2,?3)",
            params![owner, set, publication],
        )?;
        self.conn.execute(
            "INSERT OR IGNORE INTO record_published_acquisitions(receipt_id,publication)
             SELECT receipt_id,?3 FROM record_acquisitions WHERE owner=?1 AND digest=?2",
            params![owner, set, publication],
        )?;
        Ok(())
    }
}
