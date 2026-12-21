//! Bounded reads of attestations held in canonical immutable work revisions.
use super::*;

pub(crate) const MAX_RECORD_BYTES: usize = 32 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Approve,
    Reject,
    Abstain,
}

pub(crate) fn list(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    after: &str,
    limit: usize,
) -> Result<Value, WorkError> {
    list_with_policy(conn, room, actor, work_id, after, limit, None)
}

pub(crate) fn list_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    after: &str,
    limit: usize,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    let work = current(&tx, &room_id, work_id)?;
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(invalid("limit must be 1..200"));
    }
    let rows = items(&tx, &room_id, work_id, after, limit + 1, false)?;
    let mut selected = Vec::new();
    let mut bytes = 2;
    let mut more = false;
    for item in rows {
        bytes += item.to_string().len() + 1;
        if selected.len() == limit || bytes > MAX_PAGE_BYTES {
            more = true;
            break;
        }
        selected.push(item);
    }
    let next = more.then(|| selected.last().unwrap()["attestation"]["attestation_id"].clone());
    Ok(
        json!({"room_id":room_id,"work_id":work_id,"target_generation":work.target_generation,
        "items":selected,"next_after":next}),
    )
}

pub(crate) fn items(
    conn: &Connection,
    room_id: &str,
    work_id: &str,
    after: &str,
    limit: usize,
    current_first: bool,
) -> Result<Vec<Value>, WorkError> {
    let mut query = conn.prepare("SELECT json_extract(r.document_json,'$.attestation'), a.target_generation=json_extract(w.document_json,'$.target_generation')
        FROM coord_work_attestations AS a JOIN coord_work_revisions AS r ON r.work_id=a.work_id AND r.version=a.work_version
        JOIN coord_work AS w ON w.work_id=a.work_id
        WHERE a.room_id=?1 AND a.work_id=?2 AND a.attestation_id>?3
        ORDER BY CASE WHEN ?5 THEN a.target_generation=json_extract(w.document_json,'$.target_generation') ELSE 0 END DESC,a.attestation_id LIMIT ?4")?;
    query
        .query_map(
            params![room_id, work_id, after, limit as i64, current_first],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
        )?
        .map(|row| {
            let (document, current) = row?;
            let attestation: Value = serde_json::from_str(&document)?;
            Ok(json!({"attestation":attestation,"current":current}))
        })
        .collect()
}

/// Retain the same bounded excerpt for each work shown in a room section.
pub(crate) fn for_room_page(
    conn: &Connection,
    room: &str,
    works: &[Value],
) -> Result<std::collections::BTreeMap<String, (Value, Vec<Value>)>, WorkError> {
    let ids: Vec<_> = works.iter().filter_map(|w| w["work_id"].as_str()).collect();
    let empty = json!({"current_total":0,"stale_total":0,"current_acceptance":{"approve":0,"reject":0,"abstain":0}});
    let mut result: std::collections::BTreeMap<_, _> = ids
        .iter()
        .map(|id| (id.to_string(), (empty.clone(), Vec::new())))
        .collect();
    if ids.is_empty() {
        return Ok(result);
    }
    let ids = serde_json::to_string(&ids)?;
    let selection = "FROM json_each(?2) selected
        CROSS JOIN coord_work w ON w.work_id=selected.value AND w.room_id=?1
        CROSS JOIN coord_work_attestations a ON a.room_id=?1 AND a.work_id=w.work_id";
    let current = "a.target_generation=json_extract(w.document_json,'$.target_generation')";
    let mut counts = conn.prepare(&format!(
        "SELECT a.work_id,{current} AS current,a.kind,a.verdict,count(*) {selection}
        GROUP BY a.work_id,current,a.kind,a.verdict"
    ))?;
    let mut rows = counts.query(params![room, ids])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let current: bool = row.get(1)?;
        let counts = &mut result.get_mut(&id).expect("selected work").0;
        let field = if current {
            "current_total"
        } else {
            "stale_total"
        };
        let count: i64 = row.get(4)?;
        counts[field] = json!(counts[field].as_i64().unwrap() + count);
        if current && row.get::<_, String>(2)? == "acceptance" {
            counts["current_acceptance"][row.get::<_, String>(3)?] = json!(count);
        }
    }
    // Rank the small index rows first so only the eight selected revision
    // documents for each work item are joined and decoded.
    let mut excerpts = conn.prepare(&format!("WITH ranked AS (
        SELECT a.work_id,a.work_version,{current} AS current,
               row_number() OVER (PARTITION BY a.work_id ORDER BY ({current}) DESC,a.attestation_id) AS position
        {selection})
        SELECT ranked.work_id,ranked.current,json_extract(r.document_json,'$.attestation')
        FROM ranked JOIN coord_work_revisions r ON r.work_id=ranked.work_id AND r.version=ranked.work_version
        WHERE position<=8 ORDER BY ranked.work_id,position"))?;
    let mut rows = excerpts.query(params![room, ids])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let attestation: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
        result
            .get_mut(&id)
            .expect("selected work")
            .1
            .push(json!({"attestation":attestation,"current":row.get::<_, bool>(1)?}));
    }
    Ok(result)
}
