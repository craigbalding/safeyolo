use num_bigint::{BigInt, Sign};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{Error, ErrorKind, Event, Result, envelope::Record};
use safeyolo_python_json::circuit_value::CircuitValue;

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
            safeyolo_python_json::circuit_value::integer(&CircuitValue::Other(Value::String(
                value.into(),
            )))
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
pub struct Worker {
    task: Option<JoinHandle<()>>,
    done: Option<mpsc::Receiver<bool>>,
    stopped: bool,
    outcome: Option<bool>,
}

/// One process owner should retain this writer across Runtime reloads. Creation
/// is inert; file access and the worker start on the first emission only.
pub struct Writer {
    named_controls: bool,
    path: PathBuf,
    instance_directory: Option<PathBuf>,
    settings: Settings,
    queue: Arc<Queue>,
    worker: Arc<Mutex<Worker>>,
    worker_started: AtomicBool,
}
impl Writer {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn approval_events(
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
        super::explain::explain(
            self,
            &self.path,
            &self.settings.backups,
            request_id,
            agent,
            None,
        )
    }

    /// Look up only local send observations for this authenticated caller and run.
    pub fn explain_attempt(
        &self,
        id: &str,
        agent: &str,
        scope: &super::RequestScope,
    ) -> std::result::Result<CircuitValue, super::ExplainError> {
        super::explain::explain(
            self,
            &self.path,
            &self.settings.backups,
            id,
            agent,
            Some(scope),
        )
    }

    pub fn new(path: PathBuf, settings: Settings) -> Self {
        Self::with_worker(path, settings, Arc::new(Mutex::new(Worker::default())))
    }
    pub fn with_worker(path: PathBuf, settings: Settings, worker: Arc<Mutex<Worker>>) -> Self {
        Self {
            named_controls: false,
            path,
            instance_directory: None,
            queue: Arc::new(Queue {
                pending: Mutex::new(Pending::default()),
                changed: Condvar::new(),
                capacity: settings.max_queue.clone(),
            }),
            settings,
            worker,
            worker_started: AtomicBool::new(false),
        }
    }

    pub fn log_source(&self) -> (PathBuf, Settings) {
        (self.path.clone(), self.settings.clone())
    }

    pub fn with_instance_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.instance_directory = directory;
        self
    }

    pub fn with_named_controls(mut self, enabled: bool) -> Self {
        self.named_controls = enabled;
        self
    }
    #[cfg(test)]
    pub fn poison_for_test(&self) {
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
        self.emit_with_receipt(event, false).await
    }

    /// Retain the event and sync the file and containing directories before
    /// returning. Failed admission, fallback and timeouts are not durability.
    pub async fn emit_durable(&self, event: Event) -> Result<()> {
        self.emit_with_receipt(event, true).await
    }

    async fn emit_with_receipt(&self, event: Event, durable: bool) -> Result<()> {
        let (send, receipt) = oneshot::channel();
        match self.enqueue(
            event,
            OffsetDateTime::now_utc(),
            Some(Receipt { send, durable }),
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
    pub async fn deliver_coord(&self, line: &str) -> Result<()> {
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
        self.enqueue_record(event.record_with_controls(at, self.named_controls), receipt)
    }
    fn enqueue_record(&self, mut record: Record, receipt: Option<Receipt>) -> Result<Submission> {
        if self.named_controls {
            record.name_control();
        }
        if self.worker.is_poisoned() {
            return Err(Error(ErrorKind::Poisoned));
        }
        if !self.worker_started.load(Ordering::Acquire) {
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
                        let mut sink = OpenSink::new(path, settings, instance_directory);
                        while let Some((batch, receipts, stop)) = queue.next() {
                            let reservation = ActiveBatch(&queue, batch.len());
                            let durable = receipts.iter().any(|receipt| receipt.durable);
                            let write = sink.flush_batch(&batch, durable, !receipts.is_empty());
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
                        healthy &= sink.finish();
                        let _ = send.send(healthy);
                    })
                    .map_err(|_| Error(ErrorKind::ThreadStart))?;
                worker.task = Some(task);
                worker.done = Some(done);
            }
            self.worker_started.store(true, Ordering::Release);
        }
        let owned_bytes = record.owned_bytes();
        let mut pending = self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?;
        if pending.closed {
            return Ok(Submission::Stopped);
        }
        // The same lock covers reservation/admission/observation, so a drain
        // cannot mistake an in-progress enqueue for an empty writer.
        if self.queue.full(&pending) {
            pending.dropped += 1;
            drop(pending);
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
    pub fn resources(&self) -> serde_json::Value {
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
        self.worker_started.store(false, Ordering::Release);
        let started = Instant::now();
        let mut pending = self
            .queue
            .pending
            .lock()
            .map_err(|_| Error(ErrorKind::Poisoned))?;
        pending.closed = true;
        if worker.task.is_none() {
            return Ok(true);
        }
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
pub fn backup(path: &Path, index: &BigInt) -> PathBuf {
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
struct OpenSink {
    path: PathBuf,
    settings: Settings,
    instance_directory: Option<PathBuf>,
    file: Option<fs::File>,
    close_failed: bool,
    #[cfg(test)]
    close_file: fn(fs::File) -> Result<()>,
    #[cfg(unix)]
    file_inode: Option<(u64, u64)>,
    bytes_written: u64,
    buf: Zeroizing<String>,
}

impl OpenSink {
    fn new(path: PathBuf, settings: Settings, instance_directory: Option<PathBuf>) -> Self {
        Self {
            path,
            settings,
            instance_directory,
            file: None,
            close_failed: false,
            #[cfg(test)]
            close_file: close,
            #[cfg(unix)]
            file_inode: None,
            bytes_written: 0,
            buf: Zeroizing::new(String::with_capacity(8192)),
        }
    }

    fn close_file(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            self.file_inode = None;
        }
        #[cfg(not(test))]
        let close_file = close;
        #[cfg(test)]
        let close_file = self.close_file;
        let result = self.file.take().map_or(Ok(()), close_file);
        self.close_failed |= result.is_err();
        result
    }

    fn finish(&mut self) -> bool {
        self.close_file().is_ok() && !self.close_failed
    }

    fn current_file(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Some(expected) = self.file_inode else {
                return false;
            };
            match fs::metadata(&self.path) {
                Ok(meta) => {
                    (meta.dev(), meta.ino()) == expected && meta.len() == self.bytes_written
                }
                Err(_) => false,
            }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn flush_batch(&mut self, batch: &[Record], durable: bool, confirmed: bool) -> Result<bool> {
        if batch.is_empty() {
            return Ok(true);
        }
        if let Err(error) = self.write_batch(batch, durable, confirmed) {
            // A failed append must reopen and recover on its next batch.
            // Preserve a close failure even if stderr fallback succeeds.
            let closed = self.close_file();
            writeln!(
                io::stderr().lock(),
                "[safeyolo] audit writer flush failed ({} entries): {error}",
                batch.len()
            )
            .map_err(|_| Error(ErrorKind::Io))?;
            for record in batch {
                fallback(record, "Event")?;
            }
            closed?;
            return Ok(false);
        }
        Ok(true)
    }

    fn write_batch(&mut self, batch: &[Record], durable: bool, confirmed: bool) -> Result<()> {
        self.buf.clear();
        for record in batch {
            record.write_line(&mut self.buf)?;
        }
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|_| Error(ErrorKind::Io))?;
        }
        // Host commands and other proxy writers use this same lock. Validate
        // the cached descriptor and the shared size while holding it.
        let mut lock_path = self.path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _lock = crate::host_state_lock(Path::new(&lock_path), false)
            .map_err(|_| Error(ErrorKind::Io))?;
        if self.file.is_some()
            && (!self.current_file() || BigInt::from(self.bytes_written) >= self.settings.max_bytes)
        {
            self.close_file()?;
        }
        if self.file.is_none() {
            recover_incomplete_tail(&self.path)?;
            rotate(&self.path, &self.settings).map_err(|_| Error(ErrorKind::Io))?;
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .map_err(|_| Error(ErrorKind::Io))?;
            let meta = file.metadata().ok();
            let is_regular = meta.as_ref().is_some_and(fs::Metadata::is_file);
            let initial_len = meta.as_ref().map_or(0, fs::Metadata::len);
            #[cfg(unix)]
            if is_regular {
                use std::os::unix::fs::MetadataExt;
                self.file_inode = meta.map(|m| (m.dev(), m.ino()));
            }
            self.bytes_written = initial_len;
            self.file = Some(file);
        }
        let file = self.file.as_mut().expect("open audit log handle");
        let written = file
            .write_all(self.buf.as_bytes())
            .map_err(|_| Error(ErrorKind::Io));
        let synced = if durable && written.is_ok() {
            sync_coord_append(
                file,
                &self.path,
                self.instance_directory.as_deref(),
                fs::File::sync_all,
            )
            .map_err(|_| Error(ErrorKind::Io))
        } else {
            Ok(())
        };
        self.bytes_written = self.bytes_written.saturating_add(self.buf.len() as u64);
        // Confirmations retain their existing write-and-close contract. Pipes
        // close for EOF; only ordinary regular-file batches retain a handle.
        if confirmed
            || !self.current_file()
            || self.settings.max_bytes <= BigInt::from(0)
            || written.is_err()
            || synced.is_err()
        {
            self.close_file()?;
        }
        written.and(synced)
    }
}

#[cfg(test)]
fn append(path: &Path, settings: &Settings, batch: &[Record]) -> Result<()> {
    append_batch(path, settings, batch, false, None)
}
#[cfg(test)]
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
    let _lock =
        crate::host_state_lock(Path::new(&lock_path), false).map_err(|_| Error(ErrorKind::Io))?;
    recover_incomplete_tail(path)?;
    rotate(path, settings).map_err(|_| Error(ErrorKind::Io))?;
    let mut lines = Zeroizing::new(String::new());
    for record in batch {
        record.write_line(&mut lines)?;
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
#[path = "../../component-tests/audit/writer.rs"]
mod tests;

#[cfg(test)]
#[path = "../../component-tests/audit/writer_explain.rs"]
mod explain_tests;
