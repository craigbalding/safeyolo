//! Queue completed flow records for compression and SQLite work off the HTTP
//! worker. The recorder counts submissions separately from these writer drops.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use serde_json::{Map, Value};

use crate::{
    flow_store::{BodyInput, FlowRecord, FlowStore},
    http_content::DecodedContent,
};

/// Owned data waiting for the existing flow-store write operation. Private
/// headers and body content must never be included in diagnostic formatting.
pub(crate) struct QueuedRecord {
    pub metadata: Map<String, Value>,
    /// A source surrogateescape Host or Content-Type cannot encode for SQLite.
    /// Preserve queue admission and count the failure in the writer, after the
    /// recorder has decoded both bodies. No replacement scalar is persisted.
    pub metadata_encoding_error: bool,
    pub request_body: DecodedContent,
    pub response_body: DecodedContent,
}

impl Drop for QueuedRecord {
    fn drop(&mut self) {
        crate::credentials::wipe_json(&mut Value::Object(std::mem::take(&mut self.metadata)));
    }
}

#[derive(Default)]
struct Pending {
    records: VecDeque<(QueuedRecord, Instant, u64, u64)>,
    bytes: u64,
    metadata_bytes: u64,
    peak_owned_bytes: u64,
    peak_records: usize,
    peak_bytes: u64,
    closed: bool,
}

/// Python's queue grows with pending records, even when its configured maximum
/// is enormous. A preallocated synchronous channel would panic or exhaust
/// memory before the first record at otherwise valid source capacities.
struct RecordQueue {
    pending: Mutex<Pending>,
    ready: Condvar,
    capacity: usize,
}

impl RecordQueue {
    fn close(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.ready.notify_one();
    }

    fn next(&self) -> Option<QueuedRecord> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some((record, _, bytes, metadata)) = pending.records.pop_front() {
                pending.bytes -= bytes;
                pending.metadata_bytes -= metadata;
                return Some(record);
            }
            if pending.closed {
                return None;
            }
            pending = self.ready.wait(pending).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct Sender(Arc<RecordQueue>);

impl Sender {
    fn send(&self, record: QueuedRecord) -> Submission {
        let mut pending = self.0.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.closed {
            return Submission::Stopped;
        }
        if self.0.capacity != 0 && pending.records.len() >= self.0.capacity {
            return Submission::QueueFull;
        }
        let bytes = (record.request_body.content.capacity()
            + record.response_body.content.capacity()) as u64;
        let metadata = record
            .metadata
            .iter()
            .map(|(key, value)| {
                key.capacity() + crate::operator_stats::resources::json_owned_bytes(value)
            })
            .sum::<usize>() as u64;
        pending.bytes += bytes;
        pending.metadata_bytes += metadata;
        pending
            .records
            .push_back((record, Instant::now(), bytes, metadata));
        pending.peak_records = pending.peak_records.max(pending.records.len());
        pending.peak_bytes = pending.peak_bytes.max(pending.bytes);
        pending.peak_owned_bytes = pending
            .peak_owned_bytes
            .max(pending.bytes + pending.metadata_bytes);
        self.0.ready.notify_one();
        Submission::Queued
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct Receiver(Arc<RecordQueue>);

impl Drop for Receiver {
    fn drop(&mut self) {
        // A panicking worker must not leave a producer admitting more records.
        self.0.close();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Submission {
    Queued,
    QueueFull,
    Stopped,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Stats {
    pub queue_dropped: u64,
    pub write_errors: u64,
}

#[derive(Default)]
struct Counters {
    queue_dropped: AtomicU64,
    write_errors: AtomicU64,
}

#[derive(Default)]
struct Worker {
    queue: Option<Arc<RecordQueue>>,
    sender: Option<Sender>,
    task: Option<JoinHandle<()>>,
    done: Option<mpsc::Receiver<()>>,
    stopped: bool,
}

pub(crate) struct FlowWriter {
    store: Arc<FlowStore>,
    capacity: usize,
    worker: Mutex<Worker>,
    counters: Arc<Counters>,
}

impl FlowWriter {
    /// Zero selects the source queue's unbounded mode. The configuration owner
    /// supplies 500 by default and maps source nonpositive limits to zero.
    pub(crate) fn new(store: Arc<FlowStore>, capacity: usize) -> Self {
        Self {
            store,
            capacity,
            worker: Mutex::new(Worker::default()),
            counters: Arc::new(Counters::default()),
        }
    }

    /// Enqueue without waiting for compression, database locks or disk writes.
    /// A queued result acknowledges ownership transfer, not persisted evidence.
    pub(crate) fn submit(&self, record: QueuedRecord) -> io::Result<Submission> {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if worker.stopped {
            return Ok(Submission::Stopped);
        }
        if worker.sender.is_none() {
            let queue = Arc::new(RecordQueue {
                pending: Mutex::new(Pending::default()),
                ready: Condvar::new(),
                capacity: self.capacity,
            });
            let sender = Sender(queue.clone());
            let receiver = Receiver(queue.clone());
            let (done_send, done) = mpsc::channel();
            let store = self.store.clone();
            let counters = self.counters.clone();
            let task = std::thread::Builder::new()
                .name("safeyolo-flow-writer".into())
                .spawn(move || {
                    write_records(&store, &receiver, &counters);
                    let _ = done_send.send(());
                })?;
            worker.sender = Some(sender);
            worker.queue = Some(queue);
            worker.done = Some(done);
            worker.task = Some(task);
        }
        let result = worker.sender.as_ref().unwrap().send(record);
        if result == Submission::QueueFull {
            self.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(result)
    }

    pub(crate) fn stats(&self) -> Stats {
        Stats {
            queue_dropped: self.counters.queue_dropped.load(Ordering::Relaxed),
            write_errors: self.counters.write_errors.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn resources(&self) -> serde_json::Value {
        let Ok(worker) = self.worker.try_lock() else {
            return serde_json::json!({"status":"unavailable","reason":"capture writer busy"});
        };
        let queue = match worker.queue.as_ref().map(|queue| queue.pending.try_lock()) {
            Some(Ok(queue)) => Some(queue),
            Some(Err(_)) => {
                return serde_json::json!({"status":"unavailable","reason":"capture queue busy"});
            }
            None => None,
        };
        serde_json::json!({"status":"observed","queued_records":queue.as_ref().map_or(0, |q| q.records.len()),
            "queued_body_capacity_bytes":queue.as_ref().map_or(0, |q| q.bytes),
            "queued_owned_bytes_estimate":queue.as_ref().map_or(0, |q|q.bytes+q.metadata_bytes),
            "peak_queued_owned_bytes_estimate":queue.as_ref().map_or(0, |q|q.peak_owned_bytes),
            "peak_queued_records":queue.as_ref().map_or(0, |q| q.peak_records),
            "peak_queued_body_capacity_bytes":queue.as_ref().map_or(0, |q| q.peak_bytes),
            "oldest_age_ms":queue.as_ref().and_then(|q|q.records.front().map(|(_,at,_,_)| at.elapsed().as_millis() as u64)),
            "record_limit":self.capacity,"queue_dropped":self.stats().queue_dropped,"write_errors":self.stats().write_errors,
            "limit_units":"records; zero means unbounded, no byte quota",
            "limits":"Body capacities exclude metadata, compression/SQLite working memory and the record currently being written."})
    }

    /// Stop admission and drain already accepted records. Call after request
    /// owners stop, outside async workers. False reports a timeout or failed
    /// worker; it never claims that queued evidence was persisted.
    pub(crate) fn shutdown(&self, timeout: Duration) -> bool {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        worker.stopped = true;
        drop(worker.sender.take());
        let Some(done) = worker.done.as_ref() else {
            return true;
        };
        if done.recv_timeout(timeout).is_err() {
            return false;
        }
        worker.done = None;
        worker.task.take().is_none_or(|task| task.join().is_ok())
    }
}

impl Drop for FlowWriter {
    fn drop(&mut self) {
        // Closing the sender lets the worker drain. Its Arc retains the store
        // until it exits; an unawaited drop cannot close a live SQLite handle.
        let worker = self.worker.get_mut().unwrap_or_else(|e| e.into_inner());
        drop(worker.sender.take());
    }
}

fn write_records(store: &FlowStore, records: &Receiver, counters: &Counters) {
    while let Some(record) = records.0.next() {
        if record.metadata_encoding_error {
            counters.write_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!("flow writer failed to record: metadata encoding");
            continue;
        }
        let result = store.record(
            FlowRecord {
                metadata: &record.metadata,
                request_body: Some(BodyInput::decoded_prefix(
                    &record.request_body.content,
                    record.request_body.total_bytes,
                )),
                response_body: Some(BodyInput::decoded_prefix(
                    &record.response_body.content,
                    record.response_body.total_bytes,
                )),
            },
            (crate::circuit_runtime::now() * 1000.).trunc() as i64,
        );
        match result {
            Ok(recorded) => {
                if recorded.response_fts_failed || recorded.request_fts_failed {
                    eprintln!("flow body search index write failed");
                }
            }
            Err(error) => {
                counters.write_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("flow writer failed to record: {:?}", error.kind());
            }
        }
    }
}

#[cfg(test)]
mod tests;
