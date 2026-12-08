//! Observe the actual guest connect before handing both connected sockets to socat.
mod transfers;

use super::{Error, Paths, generation, now, write_json};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const RETRIES: u32 = 20;
const INTERVAL: Duration = Duration::from_millis(250);

struct Relay {
    generation: Option<String>,
    status: PathBuf,
    socket: PathBuf,
    pump: PathBuf,
    port: u16,
    statistics: bool,
    transfers: Mutex<transfers::History>,
    pending: Mutex<BTreeMap<&'static str, Value>>,
    wake: Condvar,
}

impl Relay {
    fn record(&self, slot: &'static str, mut fields: Value) {
        let Some(generation) = &self.generation else {
            return;
        };
        let mut pending = self.pending.lock().unwrap();
        fields["generation"] = json!(generation);
        fields["observed_at"] = json!(now());
        fields["pid"] = json!(std::process::id());
        fields["euid"] = json!(unsafe { libc::geteuid() });
        fields["port"] = json!(self.port);
        pending.insert(slot, fields);
        self.wake.notify_one();
    }

    // Only the writer touches disk. During an outage, retain the newest
    // occurrence in each slot, including its original observation time.
    fn publish(&self) -> bool {
        let batch = std::mem::take(&mut *self.pending.lock().unwrap());
        let mut complete = true;
        for (slot, fields) in batch {
            if write_json(
                &self.status.join(format!("guest-proxy-{slot}.json")),
                &fields,
            )
            .is_err()
            {
                self.pending.lock().unwrap().entry(slot).or_insert(fields);
                complete = false;
            }
        }
        complete
    }

    fn writer(&self) {
        let mut previous = None;
        loop {
            let pending = self.pending.lock().unwrap();
            drop(
                self.wake
                    .wait_while(pending, |slots| slots.is_empty())
                    .unwrap(),
            );
            let failed = !self.publish();
            if previous != Some(failed) {
                self.health(if failed {
                    "impaired"
                } else if previous.is_none() {
                    "ready"
                } else {
                    "restored"
                });
                previous = Some(failed);
            }
            if failed {
                thread::sleep(Duration::from_secs(1));
            }
        }
    }

    fn health(&self, state: &str) {
        // Only fixed metadata reaches the retained boot log.
        let _ = writeln!(
            io::stderr().lock(),
            "guest-proxy-recording {} {state}",
            self.generation.as_deref().unwrap_or("unknown")
        );
    }

    fn forward(&self, client: TcpStream) {
        let start = Instant::now();
        let mut first_errno = None;
        let mut last_errno = None;
        for retries in 0..=RETRIES {
            match UnixStream::connect(&self.socket) {
                Ok(upstream) => {
                    // FD addresses preserve both directions, including delayed replies
                    // after client EOF. No retry or replay after connection succeeds.
                    let observation = client
                        .peer_addr()
                        .ok()
                        .and_then(|peer| self.open_transfer(peer.port()));
                    let mut pump = Command::new(&self.pump);
                    let monitor = observation.map(|(id, reader, writer)| {
                        pump.args(["-d2", "--statistics"])
                            .env("LC_ALL", "C")
                            .stderr(Stdio::from(OwnedFd::from(writer)));
                        (id, reader)
                    });
                    let result = pump
                        .args(["-t", "600", "FD:0,shut-down", "FD:1,shut-down"])
                        .stdin(Stdio::from(OwnedFd::from(client)))
                        .stdout(Stdio::from(OwnedFd::from(upstream)))
                        .spawn();
                    drop(pump);
                    let elapsed_ms = start.elapsed().as_millis();
                    if let Err(ref error) = result {
                        self.record("failure", json!({
                            "stage":"start_pump", "outcome":"failed", "errno":error.raw_os_error(),
                            "retries":retries, "elapsed_ms":elapsed_ms
                        }));
                    } else if retries != 0 {
                        self.record(
                            "recovery",
                            json!({
                                "stage":"connect", "outcome":"recovered", "first_errno":first_errno,
                                "errno":last_errno, "retries":retries, "elapsed_ms":elapsed_ms
                            }),
                        );
                    }
                    if let Some((id, reader)) = monitor {
                        match result {
                            Ok(child) => self.monitor_transfer(id, reader, child.id()),
                            Err(_) => self.finish_transfer(id, "error"),
                        }
                    }
                    return;
                }
                Err(error) => {
                    last_errno = error.raw_os_error();
                    if retries == 0 {
                        first_errno = last_errno;
                    }
                    if retries == RETRIES {
                        self.record("failure", json!({
                            "stage":"connect", "outcome":"exhausted", "first_errno":first_errno,
                            "errno":last_errno, "retries":retries, "elapsed_ms":start.elapsed().as_millis()
                        }));
                    } else {
                        thread::sleep(INTERVAL);
                    }
                }
            }
        }
    }
}

pub(super) fn run(paths: &Paths, port: u16, socket: &Path, pump: &Path) -> Result<i32, Error> {
    let relay = Arc::new(Relay {
        generation: std::env::var("SAFEYOLO_RELAY_RUN_ID")
            .ok()
            .or_else(|| generation(paths).ok())
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())),
        status: paths
            .records
            .parent()
            .ok_or("missing guest status directory")?
            .into(),
        socket: socket.into(),
        pump: pump.into(),
        statistics: transfers::supported(pump),
        transfers: Mutex::default(),
        pending: Mutex::default(),
        wake: Condvar::new(),
        port,
    });
    // The listener has no child status to collect. Reap completed socat pumps in
    // the kernel, including when a long-lived stream ends during idle periods.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_NAME, c"sy-proxy-relay".as_ptr(), 0, 0, 0)
    };
    if relay.generation.is_none() {
        relay.health("missing-run-id");
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).inspect_err(|error| {
        relay.record(
            "listener",
            json!({"stage":"listen","outcome":"failed","errno":error.raw_os_error()}),
        );
        if !relay.publish() {
            relay.health("impaired");
        }
    })?;
    let recorder = Arc::clone(&relay);
    if thread::Builder::new()
        .name("proxy-records".into())
        .spawn(move || recorder.writer())
        .is_err()
    {
        relay.health("impaired");
    }
    relay.record("listener", json!({"stage":"listen","outcome":"listening"}));
    for connection in listener.incoming() {
        let client = match connection {
            Ok(client) => client,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                relay.record(
                    "failure",
                    json!({"stage":"accept","outcome":"failed","errno":error.raw_os_error()}),
                );
                thread::sleep(INTERVAL);
                continue;
            }
        };
        let worker = Arc::clone(&relay);
        if let Err(error) = thread::Builder::new().spawn(move || worker.forward(client)) {
            relay.record(
                "failure",
                json!({"stage":"start_worker","outcome":"failed","errno":error.raw_os_error()}),
            );
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::net::UnixListener};

    #[test]
    fn bounded_observation_never_evicts_an_active_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay {
            generation: Some("example".into()),
            status: dir.path().into(),
            socket: "unused".into(),
            pump: "unused".into(),
            statistics: true,
            transfers: Mutex::default(),
            port: 8080,
            pending: Mutex::default(),
            wake: Condvar::new(),
        };
        for port in 1..=32 {
            assert!(relay.open_transfer(port).is_some());
        }
        assert!(relay.open_transfer(33).is_none());
        relay.finish_transfer(2, "closed");
        assert!(relay.open_transfer(34).is_some());
        assert!(relay.publish());
        let history =
            super::super::read_json(&dir.path().join("guest-proxy-transfers.json"), 32768).unwrap();
        let flows = history["connections"].as_array().unwrap();
        assert_eq!(flows.len(), 32);
        assert!(flows.iter().any(|f| f["id"] == 1));
        assert!(!flows.iter().any(|f| f["id"] == 2));
        assert_eq!(history["evicted"], 1);
        assert_eq!(history["unobserved"], 1);
    }

    #[test]
    fn actual_refusal_survives_a_recovered_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay {
            generation: Some("example".into()),
            status: dir.path().into(),
            socket: dir.path().join("proxy.sock"),
            pump: "/bin/true".into(),
            statistics: false,
            transfers: Mutex::default(),
            port: 8080,
            pending: Mutex::default(),
            wake: Condvar::new(),
        };
        // Drop the listener but leave its inode. This produces ECONNREFUSED.
        drop(UnixListener::bind(&relay.socket).unwrap());
        let clients = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let connect = || {
            let client = TcpStream::connect(clients.local_addr().unwrap()).unwrap();
            let peer = clients.accept().unwrap().0;
            (client, peer)
        };
        let (_client, peer) = connect();
        relay.forward(peer);
        assert!(relay.publish());
        let failure = dir.path().join("guest-proxy-failure.json");
        let failure_bytes = fs::read(&failure).unwrap();
        let record: Value = serde_json::from_slice(&failure_bytes).unwrap();
        assert_eq!(record["errno"], libc::ECONNREFUSED);
        assert_eq!(record["retries"], 20);
        assert_eq!(record["outcome"], "exhausted");
        fs::remove_file(&relay.socket).unwrap();
        let (_client, peer) = connect();
        thread::scope(|scope| {
            let worker = scope.spawn(|| relay.forward(peer));
            thread::sleep(INTERVAL * 2);
            let _upstream = UnixListener::bind(&relay.socket).unwrap();
            worker.join().unwrap();
        });
        assert!(relay.publish());
        let recovered =
            super::super::read_json(&dir.path().join("guest-proxy-recovery.json"), 2048).unwrap();
        assert_eq!(recovered["outcome"], "recovered");
        assert_eq!(recovered["first_errno"], libc::ENOENT);
        assert!(recovered["retries"].as_u64().unwrap() > 0);
        assert_eq!(fs::read(&failure).unwrap(), failure_bytes);
    }
}
