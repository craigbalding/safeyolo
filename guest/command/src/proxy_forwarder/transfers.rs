//! socat counts bytes after it writes them. Keep these observations on the whole TCP connection.
use super::{Relay, now};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::{Duration, Instant};

const LIMIT: usize = 32;
const INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct History {
    next: u64,
    active: usize,
    evicted: u64,
    unobserved: u64,
    flows: VecDeque<Value>,
}

pub(super) fn supported(pump: &std::path::Path) -> bool {
    Command::new(pump).arg("-h").output().is_ok_and(|help| {
        help.status.success() && String::from_utf8_lossy(&help.stdout).contains("--statistics")
    })
}

impl Relay {
    fn publish_transfers(&self, h: &History) {
        self.record(
            "transfers",
            json!({"connections":h.flows, "evicted":h.evicted,
            "unobserved":h.unobserved, "statistics_supported": self.statistics}),
        );
    }

    pub(super) fn open_transfer(&self, port: u16) -> Option<(u64, UnixStream, UnixStream)> {
        let mut h = self.transfers.lock().unwrap();
        if self.statistics
            && h.active < LIMIT
            && let Ok((read, write)) = UnixStream::pair()
            && write.set_nonblocking(true).is_ok()
            && read.set_read_timeout(Some(INTERVAL)).is_ok()
        {
            if h.flows.len() == LIMIT {
                // Active observations keep their slot until their pump closes.
                let retired = h.flows.iter().position(|v| v["phase"] != "active").unwrap();
                h.flows.remove(retired);
                h.evicted += 1;
            }
            h.next += 1;
            let id = h.next;
            h.active += 1;
            h.flows.push_back(
                json!({"id":id, "client_port":port, "opened_at":now(), "phase":"active"}),
            );
            self.publish_transfers(&h);
            return Some((id, read, write));
        }
        // Diagnostic saturation or an older socat must never refuse guest traffic.
        h.unobserved += 1;
        self.publish_transfers(&h);
        None
    }

    fn update_transfer(&self, id: u64, change: impl FnOnce(&mut Value), closed: bool) {
        let mut h = self.transfers.lock().unwrap();
        let flow = h.flows.iter_mut().find(|f| f["id"] == id).unwrap();
        change(flow);
        if closed {
            h.active -= 1;
        }
        self.publish_transfers(&h);
    }

    pub(super) fn finish_transfer(&self, id: u64, outcome: &str) {
        self.update_transfer(
            id,
            |flow| {
                flow["phase"] = outcome.into();
                flow["closed_at"] = now().into();
            },
            true,
        );
    }

    pub(super) fn monitor_transfer(&self, id: u64, socket: UnixStream, pid: u32) {
        // A pidfd stays bound to this pump after SIGCHLD auto-reaping. Without
        // pidfd support, close and EOF observations still work without signals.
        #[cfg(target_os = "linux")]
        let mut handle = pump_handle(pid, &socket);
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
        let mut ready = false;
        let mut exit = "unknown";
        let mut exiting = false;
        let mut next = Instant::now() + INTERVAL;
        let mut reader = BufReader::new(socket);
        let mut line = Vec::new();
        let mut discard = false;
        let mut latest = [None; 2];
        loop {
            if ready && !exiting && Instant::now() >= next {
                #[cfg(target_os = "linux")]
                if let Some(fd) = &handle {
                    let result = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd.as_raw_fd(),
                            libc::SIGUSR1,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        )
                    };
                    if result < 0 {
                        handle = None;
                    }
                }
                next = Instant::now() + INTERVAL;
            }
            // Only the fixed, known socat executable writes this socket. Never
            // copy its text (which may include an OS-provided path) to the host.
            let space = 2048 - line.len();
            match reader
                .by_ref()
                .take(space as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
                Ok(_) => {}
            }
            if !line.ends_with(b"\n") {
                discard = true;
                line.clear();
                continue;
            }
            if discard {
                discard = false;
                line.clear();
                continue;
            }
            let message = std::str::from_utf8(&line).unwrap_or("").trim_end();
            if message.contains(" N starting data transfer loop with FDs ") {
                ready = true;
            } else if message.ends_with(" N socket 1 (fd 0) is at EOF") {
                self.update_transfer(id, |f| f["guest_read_eof_at"] = now().into(), false);
            } else if message.ends_with(" N socket 2 (fd 1) is at EOF") {
                self.update_transfer(id, |f| f["proxy_read_eof_at"] = now().into(), false);
            } else if message.contains(" E ") {
                exit = "error";
            } else if let Some((_, status)) = message.rsplit_once(" N exiting with status ") {
                exiting = true;
                if exit != "error" {
                    exit = if status == "0" { "closed" } else { "error" };
                }
            } else if let Some((field, bytes)) = statistic(message) {
                let last = &mut latest[usize::from(field == "to_guest_bytes")];
                if *last == Some((bytes, exiting)) {
                    line.clear();
                    continue;
                }
                *last = Some((bytes, exiting));
                let progress = if field == "to_guest_bytes" {
                    "to_guest_progress_at"
                } else {
                    "to_proxy_progress_at"
                };
                self.update_transfer(
                    id,
                    |f| {
                        if bytes > f[field].as_u64().unwrap_or(0) {
                            f[progress] = now().into();
                        }
                        f[field] = bytes.into();
                        let final_count = if field == "to_guest_bytes" {
                            "to_guest_final"
                        } else {
                            "to_proxy_final"
                        };
                        f[final_count] = exiting.into();
                    },
                    false,
                );
            }
            line.clear();
        }
        self.finish_transfer(id, exit);
    }
}

#[cfg(target_os = "linux")]
fn pump_handle(pid: u32, socket: &UnixStream) -> Option<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return None;
    }
    let handle = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    // Only the spawned child holds the peer after dropping Command. If the
    // kernel could already have reused its PID, its stderr peer has hung up.
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    (unsafe { libc::poll(&mut poll, 1, 0) } == 0).then_some(handle)
}

fn statistic(line: &str) -> Option<(&'static str, u64)> {
    let (_, stats) = line.split_once(" I STATISTICS: ")?;
    let (direction, totals) = stats.split_once(": ")?;
    let (_, bytes) = totals.split_once(" packets(s), ")?;
    let bytes = bytes.strip_suffix(" byte(s)")?.trim_start().parse().ok()?;
    match direction {
        "left to right" => Some(("to_proxy_bytes", bytes)),
        "right to left" => Some(("to_guest_bytes", bytes)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::statistic;

    #[test]
    fn final_totals_keep_the_smaller_padded_direction() {
        // socat right-aligns both counts to the width of the larger one.
        let left = "socat[42] I STATISTICS: left to right: 1 packets(s),  4 byte(s)";
        let right = "socat[42] I STATISTICS: right to left: 2 packets(s), 10 byte(s)";
        assert_eq!(statistic(left), Some(("to_proxy_bytes", 4)));
        assert_eq!(statistic(right), Some(("to_guest_bytes", 10)));
    }
}
