use super::*;
use rusqlite::{OptionalExtension, params};
use std::collections::VecDeque;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    /// sets, records, receipts, references, dependents, supersedes, or revisions.
    pub kind: String,
    pub reference: Option<RecordRef>,
    pub record_type: Option<String>,
    pub relation: Option<String>,
    /// Only for affected: changed RFC 6901 source parts; empty means whole source.
    pub changed_parts: Vec<String>,
    pub unpublished: bool,
    pub after: String,
    pub limit: usize,
}
impl Default for Query {
    fn default() -> Self {
        Self {
            kind: "sets".into(),
            reference: None,
            record_type: None,
            relation: None,
            changed_parts: Vec::new(),
            unpublished: false,
            after: String::new(),
            limit: 50,
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Cursor {
    snapshot: String,
    last: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExportOptions {
    pub max_sets: usize,
    pub max_bytes: usize,
    pub max_receipts: usize,
}
impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            max_sets: 50,
            max_bytes: 1024 * 1024,
            max_receipts: 200,
        }
    }
}

impl Store<'_> {
    fn snapshot(&self, view: &View, owner: &str, query: &Query) -> Result<(Cursor, i64), Error> {
        let mut scope = query.clone();
        scope.after.clear();
        scope.limit = 0;
        let key = digest(
            json!({"view":view.key(),"owner":owner,"query":scope})
                .to_string()
                .as_bytes(),
        );
        if !query.after.is_empty() {
            let bytes = STANDARD
                .decode(&query.after)
                .map_err(|_| invalid("invalid record cursor"))?;
            let cursor: Cursor = serde_json::from_slice(&bytes)?;
            let (stored, cutoff): (String, i64) = self
                .conn
                .query_row(
                    "SELECT view_key,cutoff FROM record_snapshots WHERE snapshot_id=?1",
                    [&cursor.snapshot],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or_else(|| conflict("record snapshot is unavailable; start a fresh query"))?;
            if stored != key {
                return Err(conflict(
                    "record cursor scope or effective access changed; start a fresh query",
                ));
            }
            return Ok((cursor, cutoff));
        }
        let cursor = Cursor {
            snapshot: uuid::Uuid::new_v4().simple().to_string(),
            last: String::new(),
        };
        let cutoff: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(sequence),0) FROM record_acquisitions",
            [],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO record_snapshots(snapshot_id,view_key,cutoff) VALUES(?1,?2,?3)",
            params![cursor.snapshot, key, cutoff],
        )?;
        for visible in &view.owners {
            if matches!(query.kind.as_str(), "sets" | "records" | "receipts") && visible != owner {
                continue;
            }
            self.conn.execute(
                "INSERT INTO record_snapshot_sets(snapshot_id,owner,digest)
                 SELECT ?1,s.owner,s.digest FROM record_sets s
                 WHERE s.owner=?2 AND EXISTS(SELECT 1 FROM record_acquisitions a WHERE a.owner=s.owner AND a.digest=s.digest AND a.sequence<=?3)
                 AND (?4=0 OR EXISTS(SELECT 1 FROM record_acquisitions a
                   WHERE a.owner=s.owner AND a.digest=s.digest AND a.sequence<=?3
                   AND NOT EXISTS(SELECT 1 FROM record_published_acquisitions p WHERE p.receipt_id=a.receipt_id)))",
                params![cursor.snapshot,visible,cutoff,query.unpublished])?;
            if query.kind == "receipts" {
                self.conn.execute(
                    "INSERT INTO record_snapshot_receipts(snapshot_id,receipt_id)
                     SELECT ?1,a.receipt_id FROM record_acquisitions a WHERE a.owner=?2 AND a.sequence<=?3
                     AND (?4=0 OR NOT EXISTS(SELECT 1 FROM record_published_acquisitions p WHERE p.receipt_id=a.receipt_id))",
                    params![cursor.snapshot,visible,cutoff,query.unpublished])?;
            }
        }
        Ok((cursor, cutoff))
    }

    pub fn query(&self, view: &View, owner: &str, query: &Query) -> Result<Value, Error> {
        view.require(owner)?;
        if !(1..=MAX_PAGE).contains(&query.limit) || query.after.len() > MAX_EXPORT_BYTES {
            return Err(invalid(
                "record pages require limit 1..200 and a bounded cursor",
            ));
        }
        let graph = matches!(
            query.kind.as_str(),
            "references" | "dependents" | "supersedes" | "revisions" | "affected"
        );
        if !graph && !matches!(query.kind.as_str(), "sets" | "records" | "receipts") {
            return Err(invalid("unknown record query kind"));
        }
        if query.record_type.is_some() && query.kind != "records" {
            return Err(invalid("record_type only applies to record enumeration"));
        }
        if query.changed_parts.iter().any(|part| !valid_pointer(part))
            || (!query.changed_parts.is_empty() && query.kind != "affected")
        {
            return Err(invalid(
                "changed_parts requires an affected query and valid JSON pointers",
            ));
        }
        if query.relation.is_some() && matches!(query.kind.as_str(), "supersedes" | "revisions") {
            return Err(invalid(
                "supersedes and revisions already select the supersedes relation",
            ));
        }
        if graph {
            let reference = query
                .reference
                .as_ref()
                .ok_or_else(|| invalid("graph queries require an exact reference"))?;
            self.record(view, reference)?;
        } else if query.reference.is_some() || query.relation.is_some() {
            return Err(invalid(
                "reference and relation are only valid for graph queries",
            ));
        }
        if query.unpublished && graph {
            return Err(invalid(
                "unpublished applies to set, record and receipt enumeration",
            ));
        }
        let (mut cursor, _cutoff) = self.snapshot(view, owner, query)?;
        let mut items: Vec<(String,Value)> = match query.kind.as_str() {
            "sets" => self.conn.prepare(
                "SELECT s.owner,s.digest,NOT EXISTS(SELECT 1 FROM record_nodes n WHERE n.owner=s.owner AND n.digest=s.digest AND n.complete=0)
                 FROM record_snapshot_sets s WHERE s.snapshot_id=?1 AND s.digest>?2 ORDER BY s.digest LIMIT ?3")?
                .query_map(params![cursor.snapshot,cursor.last,(query.limit+1) as i64], |r| {
                    let owner: String = r.get(0)?;
                    let set: String = r.get(1)?;
                    Ok((set.clone(),set_summary(&owner,&set,r.get(2)?)))
                })?.collect::<Result<_,_>>()?,
            "receipts" => self.conn.prepare(
                "SELECT a.receipt_id,a.document FROM record_acquisitions a
                 JOIN record_snapshot_receipts s ON s.receipt_id=a.receipt_id
                 WHERE s.snapshot_id=?1 AND a.receipt_id>?2 ORDER BY a.receipt_id LIMIT ?3")?
                .query_map(params![cursor.snapshot,cursor.last,(query.limit+1) as i64],
                    |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?
                .map(|r| { let (key,document) = r?; Ok((key,serde_json::from_str(&document)?)) }).collect::<Result<_,Error>>()?,
            "records" => self.conn.prepare(
                "SELECT n.owner,n.digest,n.id,n.type,n.complete FROM record_nodes n
                 JOIN record_snapshot_sets s ON s.owner=n.owner AND s.digest=n.digest
                 WHERE s.snapshot_id=?1 AND (?2 IS NULL OR n.type=?2)
                 AND (hex(n.digest) || ':' || hex(n.id))>?3 ORDER BY hex(n.digest) || ':' || hex(n.id) LIMIT ?4")?
                .query_map(params![cursor.snapshot,query.record_type,cursor.last,(query.limit+1) as i64], |r| {
                    let reference = RecordRef { owner:r.get(0)?,set:r.get(1)?,id:r.get(2)? };
                    let hex = |s: &str| s.as_bytes().iter().map(|b|format!("{b:02X}")).collect::<String>();
                    Ok((format!("{}:{}",hex(&reference.set),hex(&reference.id)),
                        json!({"reference":reference,"type":r.get::<_,String>(3)?,"reference_index_complete":r.get::<_,bool>(4)?})))
                })?.collect::<Result<_,_>>()?,
            _ => self.graph_page(view,query,&cursor)?,
        };
        let has_more = items.len() > query.limit;
        items.truncate(query.limit);
        let next = if has_more {
            cursor.last = items.last().expect("nonempty bounded page").0.clone();
            Some(STANDARD.encode(serde_json::to_vec(&cursor)?))
        } else {
            None
        };
        let unknown: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM record_nodes n JOIN record_snapshot_sets s ON s.owner=n.owner AND s.digest=n.digest WHERE s.snapshot_id=?1 AND n.complete=0)",
            [&cursor.snapshot], |r| r.get(0))?;
        let unresolved: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM record_edges e
             JOIN record_snapshot_sets s ON s.owner=e.owner AND s.digest=e.digest
             WHERE s.snapshot_id=?1 AND NOT EXISTS(SELECT 1 FROM record_nodes n
               JOIN record_snapshot_sets t ON t.owner=n.owner AND t.digest=n.digest AND t.snapshot_id=?1
               WHERE n.owner=e.target_owner AND n.digest=e.target_digest AND n.id=e.target_id))",
            [&cursor.snapshot],|r|r.get(0))?;
        // Coverage is against this caller's view, never a count of hidden owners.
        let values = items
            .into_iter()
            .map(|(_, value)| value)
            .filter_map(|mut value| {
                if query.kind == "affected" {
                    let relation = value["relation"].as_str().unwrap_or("");
                    // This is the declared revision to compare, not another
                    // consumption of every part of that record.
                    if relation == "selected_revision" {
                        return None;
                    }
                    if let Some(part) = relation.strip_prefix("uses:") {
                        if !query.changed_parts.is_empty()
                            && !query
                                .changed_parts
                                .iter()
                                .any(|changed| assessment::parts_overlap(changed, part))
                        {
                            return None;
                        }
                    }
                    value["applicability"] = json!("potentially_affected");
                }
                Some(value)
            })
            .collect::<Vec<_>>();
        Ok(json!({"items":values,
            "next_after":next,"snapshot":cursor.snapshot,"enumeration_complete":!has_more,
            "reference_index_complete":!unknown,"resolution_complete":!unresolved,
            "coverage":"authorized_snapshot", "source_update_coverage":"unknown"}))
    }

    fn graph_page(
        &self,
        view: &View,
        query: &Query,
        cursor: &Cursor,
    ) -> Result<Vec<(String, Value)>, Error> {
        let reference = query.reference.as_ref().expect("validated graph reference");
        let reverse = matches!(query.kind.as_str(), "dependents" | "revisions" | "affected");
        let relation = if matches!(query.kind.as_str(), "supersedes" | "revisions") {
            Some("supersedes")
        } else {
            query.relation.as_deref()
        };
        let (filter, order) = if reverse {
            (
                "e.target_owner=?2 AND e.target_digest=?3 AND e.target_id=?4",
                "hex(e.owner) || ':' || hex(e.digest) || ':' || hex(e.id) || ':' || hex(e.relation) || ':' || hex(e.target_owner) || ':' || hex(e.target_digest) || ':' || hex(e.target_id)",
            )
        } else {
            (
                "e.owner=?2 AND e.digest=?3 AND e.id=?4",
                "hex(e.owner) || ':' || hex(e.digest) || ':' || hex(e.id) || ':' || hex(e.relation) || ':' || hex(e.target_owner) || ':' || hex(e.target_digest) || ':' || hex(e.target_id)",
            )
        };
        // Both endpoints must be in the authorized snapshot. Missing/hidden
        // targets are omitted; exact-byte reads still show declared references.
        let sql = format!(
            "SELECT {order},e.owner,e.digest,e.id,e.relation,e.target_owner,e.target_digest,e.target_id
             FROM record_edges e
             JOIN record_snapshot_sets s ON s.owner=e.owner AND s.digest=e.digest
             JOIN record_snapshot_sets t ON t.owner=e.target_owner AND t.digest=e.target_digest AND t.snapshot_id=s.snapshot_id
             JOIN record_nodes n ON n.owner=e.target_owner AND n.digest=e.target_digest AND n.id=e.target_id
             WHERE s.snapshot_id=?1 AND {filter} AND (?5 IS NULL OR e.relation=?5)
             AND {order}>?6 ORDER BY {order} LIMIT ?7");
        let items = self
            .conn
            .prepare(&sql)?
            .query_map(
                params![
                    cursor.snapshot,
                    reference.owner,
                    reference.set,
                    reference.id,
                    relation,
                    cursor.last,
                    (query.limit + 1) as i64
                ],
                |r| {
                    let edge = Edge {
                        source: RecordRef {
                            owner: r.get(1)?,
                            set: r.get(2)?,
                            id: r.get(3)?,
                        },
                        relation: r.get(4)?,
                        target: RecordRef {
                            owner: r.get(5)?,
                            set: r.get(6)?,
                            id: r.get(7)?,
                        },
                    };
                    Ok((r.get(0)?, json!(edge)))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        // The authorization input is also checked by snapshot() on each page.
        debug_assert!(
            items
                .iter()
                .all(|(_, v)| view.allows(v["source"]["owner"].as_str().unwrap()))
        );
        Ok(items)
    }

    pub fn export(
        &self,
        view: &View,
        roots: Vec<RecordRef>,
        options: &ExportOptions,
    ) -> Result<Export, Error> {
        if roots.is_empty()
            || roots.len() > MAX_PAGE
            || !(1..=MAX_PAGE).contains(&options.max_sets)
            || !(1024..=MAX_EXPORT_BYTES).contains(&options.max_bytes)
            || !(1..=MAX_PAGE).contains(&options.max_receipts)
        {
            return Err(invalid(
                "export requires 1..200 roots/sets/receipts and 1024..4194304 bytes",
            ));
        }
        // Do not turn a guessed inaccessible root into an existence oracle.
        for root in &roots {
            self.record(view, root)?;
        }
        let mut result = Export {
            schema: "safeyolo.record-export/v1".into(),
            roots: roots.clone(),
            sets: Vec::new(),
            complete: true,
            gaps: Vec::new(),
        };
        let mut pending: VecDeque<_> = roots.into();
        let mut visited = BTreeSet::new();
        let mut receipt_count = 0;
        while let Some(reference) = pending.pop_front() {
            if !view.allows(&reference.owner) {
                result
                    .gaps
                    .push(json!({"reference":reference,"reason":"unavailable"}));
                continue;
            }
            let record = match self.record(view, &reference) {
                Ok(record) => record,
                Err(Error(404, _)) => {
                    result
                        .gaps
                        .push(json!({"reference":reference,"reason":"missing"}));
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !record["reference_index_complete"]
                .as_bool()
                .unwrap_or(false)
            {
                result
                    .gaps
                    .push(json!({"reference":reference,"reason":"unindexed_type"}));
            }
            if !visited.insert((reference.owner.clone(), reference.set.clone())) {
                continue;
            }
            if result.sets.len() == options.max_sets {
                result
                    .gaps
                    .push(json!({"reference":reference,"reason":"set_limit"}));
                continue;
            }
            let receipts = self.conn.prepare(
                "SELECT document FROM record_acquisitions WHERE owner=?1 AND digest=?2 ORDER BY receipt_id LIMIT ?3")?
                .query_map(params![reference.owner,reference.set,(options.max_receipts-receipt_count+1) as i64], |r| r.get::<_,String>(0))?
                .map(|r| Ok(serde_json::from_str::<Acquisition>(&r?)?)).collect::<Result<Vec<_>,Error>>()?;
            if receipt_count + receipts.len() > options.max_receipts {
                result
                    .gaps
                    .push(json!({"reference":reference,"reason":"receipt_limit"}));
                continue;
            }
            let bytes = self.bytes(view, &reference.owner, &reference.set)?;
            let set = RecordSet::parse(&bytes)?;
            result.sets.push(ExportSet {
                owner: reference.owner.clone(),
                set: reference.set.clone(),
                record_set_base64: STANDARD.encode(&bytes),
                receipts,
            });
            if serde_json::to_vec(&result)?.len() > options.max_bytes {
                result.sets.pop();
                result
                    .gaps
                    .push(json!({"reference":reference,"reason":"byte_limit"}));
                continue;
            }
            receipt_count += result
                .sets
                .last()
                .expect("just included set")
                .receipts
                .len();
            for record in set.index(&reference.owner, &reference.set)? {
                if !record.complete {
                    let reference = RecordRef {
                        owner: reference.owner.clone(),
                        set: reference.set.clone(),
                        id: record.id,
                    };
                    let gap = json!({"reference":reference,"reason":"unindexed_type"});
                    if !result.gaps.contains(&gap) {
                        result.gaps.push(gap);
                    }
                }
                pending.extend(record.edges.into_iter().map(|e| e.target));
            }
        }
        result.complete = result.gaps.is_empty();
        if serde_json::to_vec(&result)?.len() > options.max_bytes {
            return Err(Error(
                413,
                "export manifest exceeds max_bytes; reduce roots or increase the explicit bound"
                    .into(),
            ));
        }
        Ok(result)
    }
}
