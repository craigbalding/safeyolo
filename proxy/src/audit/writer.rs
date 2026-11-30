use num_bigint::{BigInt, Sign};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{Error, ErrorKind, Event, Result, envelope::Record};
use crate::circuits::CircuitValue;

mod durability;
use durability::sync_coord_append;

#[derive(Clone)]
pub struct Settings {
    pub max_queue: BigInt,
    pub max_bytes: BigInt,
    pub backups: BigInt,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            max_queue: 10000.into(),
            max_bytes: 50_000_000.into(),
            backups: 5.into(),
        }
    }
}
impl Settings {
    /// Read source settings only when explicitly requested by the startup owner.
    /// This reads no log path and performs no I/O to a destination.
    pub fn from_env() -> Result<Self> {
        let value = |name| std::env::var_os(name).map(|value| value.to_str().map(str::to_owned));
        let queue = value("SAFEYOLO_AUDIT_QUEUE_MAX");
        let maximum = value("SAFEYOLO_LOG_MAX_MB");
        let backups = value("SAFEYOLO_LOG_BACKUPS");
        if maximum.as_ref().is_some_and(Option::is_none)
            || backups.as_ref().is_some_and(Option::is_none)
        {
            return Err(Error(ErrorKind::Configuration));
        }
        Self::from_environment_values(
            queue.flatten().as_deref(),
            maximum.flatten().as_deref(),
            backups.flatten().as_deref(),
        )
    }
    /// Pure constructor for injected environment values, including Python's
    /// decimal digits/underscores and the shipped integer conversion limit.
    pub fn from_environment_values(
        queue: Option<&str>,
        maximum_mb: Option<&str>,
        backups: Option<&str>,
    ) -> Result<Self> {
        let integer = |value: &str| {
            crate::flow_store::integer(&CircuitValue::Other(Value::String(value.into())))
        };
        Ok(Self {
            max_queue: queue.and_then(integer).unwrap_or_else(|| 10000.into()),
            max_bytes: integer(maximum_mb.unwrap_or("50"))
                .ok_or(Error(ErrorKind::Configuration))?
                * 1_000_000,
            backups: integer(backups.unwrap_or("5")).ok_or(Error(ErrorKind::Configuration))?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Submission {
    Queued,
    QueueFull,
    Stopped,
}

enum Item {
    Record(Record, Option<Receipt>),
    Stop,
}
struct Receipt {
    send: oneshot::Sender<bool>,
    durable: bool,
}
#[derive(Default)]
struct Pending {
    items: VecDeque<Item>,
    inflight: usize,
    dropped: BigInt,
    closed: bool,
    bytes: u64,
    peak_bytes: u64,
    peak_records: usize,
    oldest: Option<Instant>,
}
struct Queue {
    pending: Mutex<Pending>,
    changed: Condvar,
    capacity: BigInt,
}
struct ActiveBatch<'a>(&'a Queue, usize);
impl Drop for ActiveBatch<'_> {
    fn drop(&mut self) {
        self.0.release(self.1);
    }
}
impl Queue {
    fn full(&self, pending: &Pending) -> bool {
        self.capacity.sign() == Sign::Plus && BigInt::from(pending.items.len()) >= self.capacity
    }
    fn release(&self, count: usize) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        pending.inflight -= count;
        self.changed.notify_all();
    }
    fn next(&self) -> Option<(Vec<Record>, Vec<Receipt>, bool)> {
        let mut pending = self.pending.lock().ok()?;
        while pending.items.is_empty() {
            if pending.closed {
                return None;
            }
            pending = self.changed.wait(pending).ok()?;
        }
        let mut records = Vec::new();
        let mut receipts = Vec::new();
        let mut stop = false;
        while let Some(item) = pending.items.pop_front() {
            match item {
                Item::Record(record, receipt) => {
                    records.push(record);
                    if let Some(receipt) = receipt {
                        receipts.push(receipt);
                    }
                }
                Item::Stop => {
                    stop = true;
                    break;
                }
            }
        }
        self.changed.notify_all();
        pending.bytes = 0;
        pending.oldest = None;
        Some((records, receipts, stop))
    }
}

#[derive(Default)]
struct Worker {
    task: Option<JoinHandle<()>>,
    done: Option<mpsc::Receiver<bool>>,
    stopped: bool,
    outcome: Option<bool>,
}

/// One process owner should retain this writer across Runtime reloads. Creation
/// is inert; file access and the worker start on the first emission only.
pub struct Writer {
    approvals: crate::approvals::pending::Store,
    approvals_enabled: bool,
    named_controls: bool,
    path: PathBuf,
    instance_directory: Option<PathBuf>,
    settings: Settings,
    queue: Arc<Queue>,
    worker: Mutex<Worker>,
}
impl Writer {
    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn approval_events(
        &self,
        request_id: &str,
    ) -> std::result::Result<CircuitValue, super::ExplainError> {
        super::explain::approval(self, &self.path, &self.settings.backups, request_id)
    }
    /// Read retained events for an already validated request ID and trusted
    /// agent. This performs blocking file I/O and a best-effort freshness wait;
    /// async callers must use their blocking executor. The returned document
    /// can contain private event details. The authenticated Agent API filters
    /// them to the requester. Do not copy them into generic logs or unscoped
    /// diagnostics.
    pub fn explain(
        &self,
        request_id: &str,
        agent: &str,
    ) -> std::result::Result<CircuitValue, super::ExplainError> {
        super::explain::explain(self, &self.path, &self.settings.backups, request_id, agent)
    }

    pub fn new(path: PathBuf, settings: Settings) -> Self {
        Self {
            approvals: crate::approvals::pending::Store::new(
                path.with_extension("approvals.sqlite3"),
            ),
            approvals_enabled: false,
            named_controls: false,
            path,
            instance_directory: None,
            queue: Arc::new(Queue {
                pending: Mutex::new(Pending::default()),
                changed: Condvar::new(),
                capacity: settings.max_queue.clone(),
            }),
            settings,
            worker: Mutex::new(Worker::default()),
        }
    }

    pub(crate) fn log_source(&self) -> (PathBuf, Settings) {
        (self.path.clone(), self.settings.clone())
    }

    pub(crate) fn with_instance_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.instance_directory = directory;
        self
    }

    pub(crate) fn with_named_controls(mut self, enabled: bool) -> Self {
        self.named_controls = enabled;
        self
    }
    pub(crate) fn with_approvals(mut self, path: PathBuf) -> Self {
        self.approvals = crate::approvals::pending::Store::new(path);
        // An unavailable approval store must block new decisions, without
        // changing requests already permitted by the existing policy.
        if self.approvals.initialize().is_err() {
            eprintln!(
                "Pending approval state unavailable; new approval requests and decisions will fail closed."
            );
        }
        self.approvals_enabled = true;
        self
    }

    pub(crate) fn approvals(&self) -> &crate::approvals::pending::Store {
        &self.approvals
    }
    pub(crate) fn approvals_enabled(&self) -> bool {
        self.approvals_enabled
    }
    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _worker = self.worker.lock().unwrap();
            panic!("synthetic audit writer poison");
        }));
    }

    pub fn emit(&self, event: Event) -> Result<Submission> {
        self.emit_at(event, OffsetDateTime::now_utc())
    }
    pub fn emit_at(&self, event: Event, at: OffsetDateTime) -> Result<Submission> {
        self.enqueue(event, at, None)
    }
    /// Approval responses may claim operator-visible submission only after the
    /// specific event has been written and closed at the configured audit path.
    /// This does not promise fsync or make unrelated emissions synchronous.
    pub async fn emit_confirmed(&self, event: Event) -> Result<()> {
        let (send, receipt) = oneshot::channel();
        match self.enqueue(
            event,
            OffsetDateTime::now_utc(),
            Some(Receipt {
                send,
                durable: false,
            }),
        )? {
            Submission::Queued => {}
            Submission::QueueFull | Submission::Stopped => return Err(Error(ErrorKind::Io)),
        }
        match tokio::time::timeout(Duration::from_secs(5), receipt).await {
            Ok(Ok(true)) => Ok(()),
            _ => Err(Error(ErrorKind::Io)),
        }
    }
    /// Deliver a staged current-format record without changing its ID or time.
    /// A receipt follows file and directory sync, including rotated names.
    pub(crate) async fn deliver_coord(&self, line: &str) -> Result<()> {
        let record = Record::from_json(line)?;
        let (send, receipt) = oneshot::channel();
        match self.enqueue_record(
            record,
            Some(Receipt {
                send,
                durable: true,
            }),
        )? {
            Submission::Queued => {}
            _ => return Err(Error(ErrorKind::Io)),
        }
        match tokio::time::timeout(Duration::from_secs(5), receipt).await {
            Ok(Ok(true)) => Ok(()),
            _ => Err(Error(ErrorKind::Io)),
        }
    }
    fn enqueue(
        &self,
        event: Event,
        at: OffsetDateTime,
        receipt: Option<Receipt>,
    ) -> Result<Submission> {
        self.enqueue_record(event.record(at), receipt)
    }
    fn enqueue_record(&self, mut record: Record, receipt: Option<Receipt>) -> Result<Submission> {
        if self.named_controls {
            record.name_control();
        }
        let mut worker = self.worker.lock().map_err(|_| Error(ErrorKind::Poisoned))?;
        if worker.stopped {
            return Ok(Submission::Stopped);
        }
        if worker.task.is_none() {
            let queue = self.queue.clone();
            let path = self.path.clone();
            let settings = self.settings.clone();
            let instance_directory = self.instance_directory.clone();
            let (send, done) = mpsc::channel();
            let task = std::thread::Builder::new()
                .name("safeyolo-audit-writer".into())
                .spawn(move || {
                    let mut healthy = true;
                    while let Some((batch, receipts, stop)) = queue.next() {
                        let reservation = ActiveBatch(&queue, batch.len());
                        let durable = receipts.iter().any(|receipt| receipt.durable);
                        let write = flush_batch(
                            &path,
                            &settings,
                            &batch,
                            durable,
                            instance_directory.as_deref(),
                        );
                        for receipt in receipts {
                            let _ = receipt.send.send(matches!(write, Ok(true)));
                        }
                        drop(reservation);
                        healthy &= write.is_ok();
                        // A failed sink and stderr fallback fail this batch's
                        // receipts, but must not strand later events in a
                        // queue whose worker has exited. Do not replay it.
                        if stop {
                            break;
                        }
                    }
                    let _ = send.send(healthy);
                })
                .map_err(|_| Error(ErrorKind::ThreadStart))?;
            worker.task = Some(task);
            worker.done = Some(done);
        }
        let owned_bytes = record.owned_bytes();
        let mut pending = self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?;
        // The same lock covers reservation/admission/observation, so a drain
        // cannot mistake an in-progress enqueue for an empty writer.
        if self.queue.full(&pending) {
            pending.dropped += 1;
            drop(pending);
            drop(worker);
            // The idle resource sampler coalesces drop observations. A slow
            // stderr reader must not block an already failed queue admission.
            return Ok(Submission::QueueFull);
        }
        pending.inflight += 1;
        if pending.items.is_empty() {
            pending.oldest = Some(Instant::now());
        }
        pending.bytes = pending.bytes.saturating_add(owned_bytes);
        pending.peak_bytes = pending.peak_bytes.max(pending.bytes);
        pending.items.push_back(Item::Record(record, receipt));
        pending.peak_records = pending.peak_records.max(pending.items.len());
        self.queue.changed.notify_one();
        Ok(Submission::Queued)
    }
    pub fn pending_count(&self) -> Result<usize> {
        Ok(self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?
            .inflight)
    }
    pub(crate) fn resources(&self) -> serde_json::Value {
        let file_bytes = std::fs::metadata(&self.path).ok().map(|m| m.len());
        let Ok(pending) = self.queue.pending.try_lock() else {
            return serde_json::json!({"status":"unavailable"});
        };
        serde_json::json!({"status":"observed","queued_records":pending.items.len(),"queued_owned_bytes_estimate":pending.bytes,"current_log_file_bytes":file_bytes,
            "inflight_records_including_batch":pending.inflight,"peak_queued_records":pending.peak_records,"peak_queued_owned_bytes_estimate":pending.peak_bytes,
            "oldest_age_ms":pending.oldest.map(|at|at.elapsed().as_millis() as u64),"dropped":pending.dropped.to_string(),"record_limit":self.settings.max_queue.to_string(),
            "limits":"Owned byte estimate covers queued scalar/string/container storage, excluding allocator overhead, temporal operands and the active write batch. No byte limit is imposed."})
    }
    pub fn dropped_count(&self) -> Result<BigInt> {
        Ok(self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?
            .dropped
            .clone())
    }
    /// True means all admitted events finished a write/fallback attempt. It
    /// does not mean they reached disk or survived a process/filesystem crash.
    pub fn wait_for_drain(&self, timeout: Duration) -> Result<bool> {
        let started = Instant::now();
        let mut pending = self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?;
        while pending.inflight != 0 {
            let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                return Ok(false);
            };
            let (next, wait) = self
                .queue
                .changed
                .wait_timeout(pending, remaining)
                .map_err(|_| Error(ErrorKind::Poisoned))?;
            pending = next;
            if wait.timed_out() && pending.inflight != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Stop producers, enqueue the source shutdown marker, and join. Each wait
    /// may use timeout; this is not a durability promise or a single time cap.
    /// The owner calls this only after stopping request/event producers.
    pub fn shutdown(&self, timeout: Duration) -> Result<bool> {
        let mut worker = self.worker.lock().map_err(|_| Error(ErrorKind::Poisoned))?;
        if worker.stopped && worker.task.is_none() {
            return Ok(worker.outcome.unwrap_or(true));
        }
        worker.stopped = true;
        if worker.task.is_none() {
            return Ok(true);
        }
        let started = Instant::now();
        let mut pending = self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?;
        while self.queue.full(&pending) {
            let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                let records: Vec<_> = pending
                    .items
                    .drain(..)
                    .filter_map(|item| match item {
                        Item::Record(record, _) => Some(record),
                        Item::Stop => None,
                    })
                    .collect();
                pending.bytes = 0;
                pending.oldest = None;
                drop(pending);
                let echoed = records
                    .iter()
                    .try_for_each(|record| fallback(record, "Event (shutdown)"));
                // Source timeout fallback removes entries but leaves its
                // in-flight reservations stranded. Release removed entries.
                self.queue.release(records.len());
                echoed?;
                return Ok(false);
            };
            let (next, _) = self
                .queue
                .changed
                .wait_timeout(pending, remaining)
                .map_err(|_| Error(ErrorKind::Poisoned))?;
            pending = next;
        }
        pending.items.push_back(Item::Stop);
        self.queue.changed.notify_one();
        drop(pending);
        let healthy = match worker.done.as_ref().map(|done| done.recv_timeout(timeout)) {
            Some(Ok(healthy)) => healthy,
            Some(Err(_)) => return Ok(false),
            None => true,
        };
        worker.done = None;
        let joined = worker.task.take().is_none_or(|task| task.join().is_ok());
        let outcome = healthy && joined && self.pending_count()? == 0;
        worker.outcome = Some(outcome);
        Ok(outcome)
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        // An unawaited owner drop stops admission and lets admitted records
        // drain; no detached owner task or blocked drop is introduced.
        let mut pending = self
            .queue
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        pending.closed = true;
        self.queue.changed.notify_one();
    }
}

fn rotate(path: &Path, settings: &Settings) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    match path.metadata() {
        Ok(metadata) if BigInt::from(metadata.len()) < settings.max_bytes => return Ok(()),
        Err(_) => return Ok(()),
        _ => {}
    }
    let mut index = settings.backups.clone();
    while index.sign() == Sign::Plus {
        let old = backup(path, &index);
        if old.exists() {
            if index == settings.backups {
                fs::remove_file(old)?;
            } else {
                fs::rename(old, backup(path, &(&index + 1)))?;
            }
        }
        index -= 1;
    }
    if path.exists() {
        fs::rename(path, backup(path, &1.into()))?;
    }
    Ok(())
}
pub(crate) fn backup(path: &Path, index: &BigInt) -> PathBuf {
    // Python 3.12 treats a terminal dot as no suffix; Rust treats it as an
    // empty extension. Preserve the original filename bytes in that case.
    if path
        .extension()
        .is_some_and(|extension| extension.is_empty())
    {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".jsonl.{index}"));
        PathBuf::from(name)
    } else {
        path.with_extension(format!("jsonl.{index}"))
    }
}
#[cfg(test)]
fn append(path: &Path, settings: &Settings, batch: &[Record]) -> Result<()> {
    append_batch(path, settings, batch, false, None)
}
fn append_batch(
    path: &Path,
    settings: &Settings,
    batch: &[Record],
    durable: bool,
    instance_directory: Option<&Path>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|_| Error(ErrorKind::Io))?;
    }
    // Host commands share this sink with the proxy. Serialize tail recovery,
    // rotation and append through the existing host file-lock primitive.
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let _lock = crate::host_platform::lock_host_state(Path::new(&lock_path))
        .map_err(|_| Error(ErrorKind::Io))?;
    recover_incomplete_tail(path)?;
    rotate(path, settings).map_err(|_| Error(ErrorKind::Io))?;
    let mut lines = Zeroizing::new(String::new());
    for record in batch {
        lines.push_str(&record.encode()?);
        lines.push('\n');
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| Error(ErrorKind::Io))?;
    let written = file
        .write_all(lines.as_bytes())
        .map_err(|_| Error(ErrorKind::Io));
    let synced = if durable {
        sync_coord_append(&file, path, instance_directory, fs::File::sync_all)
            .map_err(|_| Error(ErrorKind::Io))
    } else {
        Ok(())
    };
    // Python's context manager explicitly closes, with close failure taking
    // precedence over a write failure. Closing does not imply fsync.
    close(file)?;
    written.and(synced)
}

fn recover_incomplete_tail(path: &Path) -> Result<()> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Error(ErrorKind::Io)),
    };
    let recovered = (|| -> io::Result<()> {
        let length = file.metadata()?.len();
        if length == 0 {
            return Ok(());
        }
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last[0] == b'\n' {
            return Ok(());
        }
        let mut end = length;
        let mut buffer = [0; 8192];
        let complete = loop {
            let start = end.saturating_sub(buffer.len() as u64);
            let used = (end - start) as usize;
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut buffer[..used])?;
            if let Some(index) = buffer[..used].iter().rposition(|byte| *byte == b'\n') {
                break start + index as u64 + 1;
            }
            if start == 0 {
                break 0;
            }
            end = start;
        };
        // The writer always emits a final newline. A trailing fragment was
        // never a completed record; pending Coord rows reproduce their bytes.
        file.set_len(complete)?;
        file.sync_all()
    })();
    close(file)?;
    recovered.map_err(|_| Error(ErrorKind::Io))
}

#[cfg(unix)]
pub(super) fn close(file: std::fs::File) -> Result<()> {
    use std::os::fd::IntoRawFd;
    // Ownership transfers exactly once; POSIX close is never retried on EINTR.
    if unsafe { libc::close(file.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(Error(ErrorKind::Io))
    }
}
fn flush_batch(
    path: &Path,
    settings: &Settings,
    batch: &[Record],
    durable: bool,
    instance_directory: Option<&Path>,
) -> Result<bool> {
    if let Err(error) = append_batch(path, settings, batch, durable, instance_directory) {
        writeln!(
            io::stderr().lock(),
            "[safeyolo] audit writer flush failed ({} entries): {error}",
            batch.len()
        )
        .map_err(|_| Error(ErrorKind::Io))?;
        for record in batch {
            fallback(record, "Event")?;
        }
        return Ok(false);
    }
    Ok(true)
}
fn fallback(record: &Record, label: &str) -> Result<()> {
    let encoded = record.encode()?;
    writeln!(
        io::stderr().lock(),
        "[safeyolo] {label}: {}",
        encoded.as_str()
    )
    .map_err(|_| Error(ErrorKind::Io))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod explain_tests;
