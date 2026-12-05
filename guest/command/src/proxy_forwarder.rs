//! Observe the actual guest connect before handing both connected sockets to socat.
use super::{Error, Paths, generation, now, write_json};
use serde_json::{Value, json};
use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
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
    retention_error: Mutex<bool>,
}

impl Relay {
    fn record(&self, slot: &str, mut fields: Value) {
        let Some(generation) = &self.generation else {
            return;
        };
        // Serialize publication so concurrent attempts cannot reorder the slot
        // timestamps or allocate more than one temporary observation at a time.
        let mut warned = self
            .retention_error
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        fields["generation"] = json!(generation);
        fields["observed_at"] = json!(now());
        fields["pid"] = json!(std::process::id());
        fields["euid"] = json!(unsafe { libc::geteuid() });
        fields["port"] = json!(self.port);
        // Keep only the most recent record in each slot. A healthy request never
        // clears a failure. Reporting is independent of the proxy and its audit.
        let path = self.status.join(format!("guest-proxy-{slot}.json"));
        if let Err(error) = write_json(&path, &fields) {
            if !*warned {
                eprintln!("could not retain guest relay {slot} observation: {error}");
                *warned = true;
            }
        } else {
            *warned = false;
        }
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
                    let result = Command::new(&self.pump)
                        .args(["-t", "600", "FD:0,shut-down", "FD:1,shut-down"])
                        .stdin(Stdio::from(OwnedFd::from(client)))
                        .stdout(Stdio::from(OwnedFd::from(upstream)))
                        .spawn();
                    let elapsed_ms = start.elapsed().as_millis();
                    if let Err(error) = result {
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
        generation: generation(paths).ok(),
        status: paths
            .records
            .parent()
            .ok_or("missing guest status directory")?
            .into(),
        socket: socket.into(),
        pump: pump.into(),
        retention_error: Mutex::new(false),
        port,
    });
    // The listener has no child status to collect. Reap completed socat pumps in
    // the kernel, including when a long-lived stream ends during idle periods.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_NAME, c"sy-proxy-relay".as_ptr(), 0, 0, 0)
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).inspect_err(|error| {
        relay.record(
            "listener",
            json!({"stage":"listen","outcome":"failed","errno":error.raw_os_error()}),
        );
    })?;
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
    fn actual_refusal_survives_a_recovered_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Relay {
            generation: Some("example".into()),
            status: dir.path().into(),
            socket: dir.path().join("proxy.sock"),
            pump: "/bin/true".into(),
            port: 8080,
            retention_error: Mutex::new(false),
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
        let recovered =
            super::super::read_json(&dir.path().join("guest-proxy-recovery.json"), 2048).unwrap();
        assert_eq!(recovered["outcome"], "recovered");
        assert_eq!(recovered["first_errno"], libc::ENOENT);
        assert!(recovered["retries"].as_u64().unwrap() > 0);
        assert_eq!(fs::read(&failure).unwrap(), failure_bytes);
    }
}
