//! Payload-free measurements from the retention owner. Deep equality work runs
//! after releasing the view lock and borrows shared bodies rather than copying.
use super::*;
use std::collections::{BTreeMap, HashSet};

const MAX_GROUPS: usize = 128;
const DUPLICATE_BUDGET: usize = 64 * 1024 * 1024;
const MAX_DUPLICATE_BODIES: usize = 4096;
const MAX_EXAMINED_FLOWS: usize = 20_000;
const MAX_EXAMINED_MESSAGES: usize = 20_000;

pub(crate) struct ResourceSubject {
    pub(crate) agent_id: String,
    pub(crate) runs: Vec<String>,
}

#[derive(Default, Clone, Copy)]
struct Counts {
    flows: u64,
    active: u64,
    http_logical: u64,
    http_capacity: u64,
    websocket_messages: u64,
    websocket_logical: u64,
    websocket_capacity: u64,
    websocket_disk: u64,
    omitted_websocket_messages: u64,
    websocket_record_capacity: u64,
    trimmed_websocket_messages: u64,
}
impl Counts {
    fn document(&self) -> Value {
        json!({"flows":self.flows,"active_flows":self.active,"completed_retained_flows":self.flows-self.active,
            "http_logical_bytes":self.http_logical,"http_owned_capacity_bytes":self.http_capacity,
            "websocket_messages":self.websocket_messages,"websocket_logical_bytes":self.websocket_logical,
            "websocket_owned_capacity_bytes":self.websocket_capacity,"websocket_disk_bytes":self.websocket_disk,"omitted_websocket_messages":self.omitted_websocket_messages,
            "websocket_message_record_capacity_bytes":self.websocket_record_capacity,"trimmed_websocket_messages":self.trimmed_websocket_messages,
            "flow_record_storage_bytes_estimate":self.flows * std::mem::size_of::<Row>() as u64})
    }
    fn add(
        &mut self,
        row: &Row,
        seen: &mut HashSet<usize>,
        ws_seen: &mut HashSet<usize>,
        messages_left: &mut usize,
    ) {
        self.flows += 1;
        self.active += u64::from(!row.terminal());
        for body in [&row.request_body, &row.response_body] {
            self.http_logical += body.size() as u64;
            if let Body::Bytes(bytes) = body
                && seen.insert(Arc::as_ptr(bytes) as usize)
            {
                self.http_capacity += bytes.capacity() as u64;
            }
        }
        if let Some(ws) = &row.websocket {
            let (messages, logical, capacity, disk, omitted, records, trimmed) =
                ws.resource_bytes(ws_seen, messages_left);
            self.websocket_messages += messages;
            self.websocket_logical += logical;
            self.websocket_capacity += capacity;
            self.websocket_disk += disk;
            self.omitted_websocket_messages += omitted;
            self.websocket_record_capacity += records;
            self.trimmed_websocket_messages += trimmed;
        }
    }
}

fn endpoint(url: &str) -> String {
    // Exclude queries, fragments and userinfo. A path is disclosed only with
    // selected subject detail or explicit instance-wide detail authority.
    let uri = url.parse::<hyper::Uri>().ok();
    let Some(uri) = uri else {
        return "unavailable".into();
    };
    let host = uri
        .authority()
        .map(|a| a.as_str().rsplit('@').next().unwrap_or(""))
        .unwrap_or("");
    format!("{}{}", host, uri.path())
        .chars()
        .take(256)
        .collect()
}

impl TrafficView {
    pub(crate) fn resource_totals(&self) -> Value {
        self.resource_measurements(None, false, false)
    }
    /// None is an explicit instance-wide read. Some selects only named subjects.
    /// Busy sampling is a gap, never a zero measurement.
    pub(crate) fn resources(&self, subjects: Option<&[ResourceSubject]>, deep: bool) -> Value {
        self.resource_measurements(subjects, deep, true)
    }
    fn resource_measurements(
        &self,
        subjects: Option<&[ResourceSubject]>,
        deep: bool,
        detail: bool,
    ) -> Value {
        let Ok(state) = self.state.try_lock() else {
            return json!({"status":"unavailable","reason":"retention owner busy"});
        };
        let mut total = Counts::default();
        let mut seen = HashSet::new();
        let mut ws_seen = HashSet::new();
        let mut messages_left = MAX_EXAMINED_MESSAGES;
        let mut groups: BTreeMap<(String, String, String), Counts> = BTreeMap::new();
        let mut bodies = Vec::new();
        let mut selected_bytes = 0;
        let mut omitted_bodies = 0;
        for row in state.rows.values().take(MAX_EXAMINED_FLOWS).filter(|row| {
            subjects.is_none_or(|subjects| {
                row.resource_subject.as_ref().is_some_and(|run| {
                    subjects.iter().any(|s| {
                        s.agent_id == run.agent_id
                            && (s.runs.is_empty() || s.runs.contains(&run.run_id))
                    })
                })
            })
        }) {
            // Assign shared capacity once, to the first retained reference.
            let before = total;
            total.add(row, &mut seen, &mut ws_seen, &mut messages_left);
            if detail {
                let key = (
                    row.request
                        .agent
                        .clone()
                        .unwrap_or_else(|| "unattributed".into()),
                    endpoint(&row.request.url),
                    row.resource_subject
                        .as_ref()
                        .map(|s| s.agent_id.clone())
                        .unwrap_or_default(),
                );
                let counts = groups.entry(key).or_default();
                counts.flows += 1;
                counts.active += u64::from(!row.terminal());
                counts.http_logical += (row.request_body.size() + row.response_body.size()) as u64;
                counts.http_capacity += total.http_capacity - before.http_capacity;
                counts.websocket_capacity += total.websocket_capacity - before.websocket_capacity;
                counts.websocket_disk += total.websocket_disk - before.websocket_disk;
                counts.websocket_messages += total.websocket_messages - before.websocket_messages;
                counts.websocket_logical += total.websocket_logical - before.websocket_logical;
                counts.omitted_websocket_messages +=
                    total.omitted_websocket_messages - before.omitted_websocket_messages;
                counts.websocket_record_capacity +=
                    total.websocket_record_capacity - before.websocket_record_capacity;
                counts.trimmed_websocket_messages +=
                    total.trimmed_websocket_messages - before.trimmed_websocket_messages;
            }
            for body in [&row.request_body, &row.response_body] {
                if let Body::Bytes(bytes) = body
                    && deep
                {
                    if bodies.len() < MAX_DUPLICATE_BODIES
                        && selected_bytes + bytes.len() <= DUPLICATE_BUDGET
                    {
                        selected_bytes += bytes.len();
                        bodies.push(bytes.clone());
                    } else {
                        omitted_bodies += 1;
                    }
                }
            }
        }
        let settings = json!({"max_flows":state.max_flows,"max_body_bytes":state.max_body_bytes,"pruned_flows":state.pruned_flows,
            "retention":"soft target while observation handles remain alive"});
        let partial = state.rows.len() > MAX_EXAMINED_FLOWS || total.omitted_websocket_messages > 0;
        let flow_records = if subjects.is_none() {
            state.rows.capacity()
        } else {
            total.flows as usize
        };
        drop(state);
        let mut ranked: Vec<_> = groups
            .into_iter()
            .map(|((agent, endpoint, agent_id), counts)| {
                let mut v = counts.document();
                v["agent"] = json!(agent);
                v["endpoint"] = json!(endpoint);
                v["agent_id"] = if agent_id.is_empty() {
                    Value::Null
                } else {
                    json!(agent_id)
                };
                v
            })
            .collect();
        ranked.sort_by_key(|v| {
            std::cmp::Reverse(
                v["http_owned_capacity_bytes"].as_u64().unwrap_or(0)
                    + v["websocket_owned_capacity_bytes"].as_u64().unwrap_or(0)
                    + v["websocket_message_record_capacity_bytes"]
                        .as_u64()
                        .unwrap_or(0)
                    + v["flow_record_storage_bytes_estimate"]
                        .as_u64()
                        .unwrap_or(0),
            )
        });
        let omitted_groups = ranked.len().saturating_sub(MAX_GROUPS);
        ranked.truncate(MAX_GROUPS);
        let mut report = total.document();
        report["flow_record_storage_bytes_estimate"] =
            json!(flow_records * std::mem::size_of::<(String, Row)>());
        report["status"] = json!(if partial { "partial" } else { "observed" });
        report["flow_scan_limit"] = json!(MAX_EXAMINED_FLOWS);
        report["websocket_message_scan_limit"] = json!(MAX_EXAMINED_MESSAGES);
        report["omitted_contributor_groups"] = json!(omitted_groups);
        report["settings"] = settings;
        report["contributors"] = json!(ranked);
        report["limits"] = json!([
            "Logical bytes count references; owned capacity counts each shared payload allocation once, attributed to its first retained reference. Flow-record storage is a container/inline estimate; WebSocket record capacity measures the message vector. These exclude heap strings, hash indexes, allocator metadata and uninstrumented owners.",
            "WebSocket spool length is disk storage, not resident memory. Sampled process residency can overlap mapped spool pages.",
            "The largest 128 contributor groups are returned. Collection examines at most 20000 retained flow rows and 20000 WebSocket messages; partial totals are lower bounds."
        ]);
        if deep {
            type RetainedBody = Arc<Zeroizing<Vec<u8>>>;
            let mut variants: BTreeMap<Vec<u8>, Vec<RetainedBody>> = BTreeMap::new();
            let mut pointers = HashSet::new();
            let mut shared = 0;
            let mut duplicates = 0;
            let mut savings = 0_u64;
            for body in bodies {
                if !pointers.insert(Arc::as_ptr(&body) as usize) {
                    shared += 1;
                    continue;
                }
                let hash = ring::digest::digest(&ring::digest::SHA256, &body);
                let bucket = variants.entry(hash.as_ref().to_vec()).or_default();
                if bucket
                    .iter()
                    .any(|prior| prior.as_slice() == body.as_slice())
                {
                    duplicates += 1;
                    savings += body.len() as u64;
                } else {
                    bucket.push(body);
                }
            }
            report["duplicates"] = json!({"examined_reference_bytes":selected_bytes,"byte_budget":DUPLICATE_BUDGET,
                "distinct_variants":variants.values().map(Vec::len).sum::<usize>(),"identical_separate_allocations":duplicates,
                "shared_references":shared,"hypothetical_logical_savings_bytes":savings,"omitted_bodies":omitted_bodies,
                "meaning":"Bounded exact byte comparisons after hashing. No deduplication was performed; savings are not currently free memory."});
        }
        report
    }
}
