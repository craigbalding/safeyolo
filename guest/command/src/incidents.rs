//! Supplemental guest observations. The VZ host console is the primary recorder.
use crate::{Error, Paths, generation, now, read_json, write_json};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const STATUS: &str = "/safeyolo-status";
const RING_BYTES: usize = 128 * 1024;
const PROCESS_BYTES: usize = 64 * 1024;

fn keep_process(processes: &mut Vec<Value>, bytes: &mut usize, record: Value) -> bool {
    let size = record.to_string().len();
    if bytes.saturating_add(size) > PROCESS_BYTES {
        return false;
    }
    *bytes += size;
    processes.push(record);
    true
}

fn text(path: &str, limit: u64) -> Result<Value, Error> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    let truncated = bytes.len() as u64 > limit;
    bytes.truncate(limit as usize);
    Ok(json!({"text":String::from_utf8_lossy(&bytes),"truncated":truncated}))
}
fn process_context() -> Value {
    let mut processes = Vec::new();
    let mut scanned = 0;
    let mut bytes = 0;
    let mut truncated = false;
    let result = (|| -> Result<(), Error> {
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            scanned += 1;
            if scanned > 256 {
                truncated = true;
                break;
            }
            let path = format!("/proc/{pid}/stat");
            let record = match text(&path, 4096) {
                Ok(stat) => json!({"pid":pid,"stat":stat}),
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(e) => json!({"pid":pid,"unavailable":e.to_string()}),
            };
            if !keep_process(&mut processes, &mut bytes, record) {
                truncated = true;
                break;
            }
        }
        Ok(())
    })();
    json!({"collected_at":now(),"processes":processes,"process_scan_truncated":truncated,"process_bytes":bytes,"process_byte_limit":PROCESS_BYTES,"process_error":result.err().map(|e|e.to_string()),
        "mountinfo":text("/proc/self/mountinfo",16*1024).unwrap_or_else(|e|json!({"error":e.to_string()})),
        "kernel_release":text("/proc/sys/kernel/osrelease",1024).unwrap_or(Value::Null),
        "cmdline":text("/proc/cmdline",4096).unwrap_or(Value::Null),
        "panic_on_oops":text("/proc/sys/kernel/panic_on_oops",32).unwrap_or(Value::Null),
        "panic_on_warn":text("/proc/sys/kernel/panic_on_warn",32).unwrap_or(Value::Null),
        "panic_print":text("/proc/sys/kernel/panic_print",32).unwrap_or(Value::Null)})
}

#[derive(Default)]
struct Ring {
    records: VecDeque<Value>,
    bytes: usize,
    truncated: u64,
    overwrite_errors: u64,
    last: Option<u64>,
    gaps: u64,
    first: Option<u64>,
}
impl Ring {
    fn push(&mut self, raw: &[u8]) {
        let display = String::from_utf8_lossy(raw);
        let header = display
            .split_once(';')
            .map(|(header, _)| header)
            .unwrap_or("")
            .split(',')
            .collect::<Vec<_>>();
        let sequence = header.get(1).and_then(|s| s.parse::<u64>().ok());
        if let Some(sequence) = sequence {
            self.first.get_or_insert(sequence);
            if let Some(previous) = self.last {
                self.gaps += sequence.saturating_sub(previous + 1);
            }
            self.last = Some(sequence);
        }
        let record = json!({"raw_base64":data_encoding::BASE64.encode(raw),"display":display,"sequence":sequence,
            "priority":header.first().and_then(|s|s.parse::<u32>().ok()),"monotonic_microseconds":header.get(2).and_then(|s|s.parse::<u64>().ok()),
            "parse_error":if header.len()<4 {Some("kernel record header unavailable")} else {None}});
        self.bytes += record.to_string().len();
        self.records.push_back(record);
        while self.bytes > RING_BYTES {
            if let Some(old) = self.records.pop_front() {
                self.bytes -= old.to_string().len();
                self.truncated += 1;
            }
        }
    }
    fn snapshot(&self, run: &str, started: f64, error: Option<&str>) -> Value {
        json!({"run_id":run,"source":"guest-authored /dev/kmsg","collection_started_at":started,"collected_at":now(),
            "records":self.records,"first_record_sequence":self.first,"last_sequence":self.last,"sequence_gaps":self.gaps,
            "ring_overwrite_errors":self.overwrite_errors,"snapshot_records_overwritten":self.truncated,"collection_error":error,
            "coverage":"Collection starts in per-run userspace, after boot console capture. raw_base64 preserves exact record bytes; display is a lossy UTF-8 view. Missing early sequences and EPIPE mean incomplete coverage."})
    }
}

fn kernel(run: String) -> Result<(), Error> {
    let path = Path::new(STATUS).join("incident-kernel.json");
    let mut ring = Ring::default();
    let started = now();
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/kmsg");
    let mut file = match file {
        Ok(file) => file,
        Err(error) => {
            write_json(
                &path,
                &ring.snapshot(&run, started, Some(&error.to_string())),
            )?;
            return Ok(());
        }
    };
    let mut bytes = [0_u8; 8192];
    let mut flushed = Instant::now() - Duration::from_secs(1);
    let mut changed = true;
    loop {
        for _ in 0..128 {
            match file.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => {
                    ring.push(&bytes[..count]);
                    changed = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EPIPE) => {
                    ring.overwrite_errors += 1;
                    changed = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    write_json(
                        &path,
                        &ring.snapshot(&run, started, Some(&error.to_string())),
                    )?;
                    return Ok(());
                }
            }
        }
        if changed && flushed.elapsed() >= Duration::from_secs(1) {
            write_json(&path, &ring.snapshot(&run, started, None))?;
            flushed = Instant::now();
            changed = false;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

pub(super) fn run(paths: &Paths) -> Result<i32, Error> {
    let run = generation(paths)?;
    let kernel_run = run.clone();
    // A pathname lookup can get stuck inside the kernel. Keep ring observation
    // on its own thread and never replace the occupied probe with a new child.
    thread::Builder::new()
        .name("kernel-observation".into())
        .spawn(move || {
            if let Err(error) = kernel(kernel_run) {
                eprintln!("kernel observation stopped: {error}");
            }
        })?;
    let mut last = String::new();
    let mut context = None;
    let mut context_at = Instant::now() - Duration::from_secs(60);
    loop {
        if let Ok(request) = read_json(Path::new("/safeyolo/incident-probe.json"), 4096)
            && request["run_id"] == run
            && let Some(id) = request["probe_id"]
                .as_str()
                .filter(|id| id.len() <= 64 && !id.is_empty())
            && id != last
        {
            let lookup = fs::metadata("/proc/self/status");
            if context_at.elapsed() >= Duration::from_secs(60) {
                context = Some(process_context());
                context_at = Instant::now();
            }
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
            let monotonic = crate::live_token(std::process::id() as i32).ok().flatten();
            let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
            let clock =
                if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } == 0 {
                    let t = unsafe { time.assume_init() };
                    Some(t.tv_sec as f64 + t.tv_nsec as f64 / 1e9)
                } else {
                    None
                };
            write_json(
                &Path::new(STATUS).join("incident-progress.json"),
                &json!({"run_id":run,"probe_id":id,"boot_id":boot.as_deref().map(str::trim),
                "guest_wall_time":now(),"guest_monotonic_seconds":clock,"observer_pid":std::process::id(),"observer_start":monotonic,
                "lookup_completed":lookup.is_ok(),"lookup_error":lookup.err().map(|e|e.to_string()),
                "fresh_work":"pathname lookup /proc/self/status followed by this correlated response","context":context}),
            ).unwrap_or_else(|error|eprintln!("incident progress response could not be published: {error}"));
            last = id.into();
        }
        thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_context_fits_the_host_progress_response_budget() {
        let mut processes = Vec::new();
        let mut bytes = 0;
        for pid in 1..=256 {
            let record = json!({"pid":pid,"stat":{"text":"x".repeat(4096),"truncated":true}});
            if !keep_process(&mut processes, &mut bytes, record) {
                break;
            }
        }
        assert!(
            processes.len() < 256,
            "per-process limits alone overflow the host response budget"
        );
        let response = json!({"run_id":"1".repeat(32),"probe_id":"2".repeat(36),
            "lookup_completed":true,"context":{"processes":processes,
            "mountinfo":{"text":"m".repeat(16*1024)},"cmdline":{"text":"c".repeat(4096)}}});
        assert!(response.to_string().len() < 128 * 1024);
        assert!(bytes <= PROCESS_BYTES);
    }
    #[test]
    fn raw_ring_keeps_priority_sequence_time_and_reports_bounded_history() {
        let mut ring = Ring::default();
        ring.push(b"4,7,18000,-;first warning\n");
        ring.push(b"3,10,19000,-;Oops: controlled fault\n");
        assert_eq!(ring.gaps, 2);
        assert_eq!(
            ring.snapshot("run", 1.0, None)["records"][0]["display"],
            "4,7,18000,-;first warning\n"
        );
        for i in 11..3000 {
            ring.push(format!("4,{i},20000,-;{}\n", "x".repeat(512)).as_bytes());
        }
        assert!(ring.bytes <= RING_BYTES);
        assert!(ring.truncated > 0);
        assert_eq!(ring.first, Some(7));
        let raw = b"4,3001,20001,-;invalid utf8 \xff\n";
        ring.push(raw);
        assert_eq!(
            data_encoding::BASE64
                .decode(
                    ring.records.back().unwrap()["raw_base64"]
                        .as_str()
                        .unwrap()
                        .as_bytes()
                )
                .unwrap(),
            raw
        );
    }
}
