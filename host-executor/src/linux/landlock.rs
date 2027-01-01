//! Linux Landlock ABI v4+ exact TCP bind port enforcement.
//!
//! Uses direct Linux kernel UAPI syscalls (`landlock_create_ruleset`,
//! `landlock_add_rule`, `landlock_restrict_self`) without external crates.
//!
//! Landlock ABI v4 (`LANDLOCK_ACCESS_NET_BIND_TCP` / `CONNECT_TCP`, Linux 6.7+)
//! filters TCP port numbers in host byte order. It does **not** filter local
//! bind IP addresses or network interfaces; exact IP+port pinning continues to
//! use `listener_handoff`.
//!
//! When exact TCP bind port enforcement is enabled or approved, every failure
//! path fails closed (`RefusalCode::Unavailable`) and never downgrades silently
//! to unrestricted TCP binding.

use crate::{NetworkListener, NetworkTransport, Refusal, RefusalCode};
use std::{
    collections::BTreeSet,
    fs::File,
    os::fd::{AsRawFd, FromRawFd},
};

// Linux UAPI syscall numbers (identical on x86_64 and aarch64).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("Linux Landlock enforcement requires a qualified syscall architecture");

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_NET_PORT: u32 = 2;
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Minimum Landlock ABI version that supports TCP network port rules
/// (`LANDLOCK_ACCESS_NET_BIND_TCP` and `LANDLOCK_ACCESS_NET_CONNECT_TCP`).
pub const MIN_TCP_PORT_ABI: u32 = 4;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Canonical set of declared TCP bind ports for one Linux listener operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpBindPorts {
    /// Nonzero TCP bind ports explicitly allowed.
    pub explicit_ports: BTreeSet<u16>,
    /// True iff a declared TCP listener explicitly selected `port == 0`
    /// (kernel-allocated ephemeral port from `ip_local_port_range`).
    ///
    /// Per Linux `<linux/landlock.h>`, adding a `LANDLOCK_RULE_NET_PORT` rule
    /// for `port == 0` with `LANDLOCK_ACCESS_NET_BIND_TCP` allows `bind(0)`
    /// while still denying explicit binds to unapproved nonzero ports.
    /// When `false`, `bind(0)` is also denied with `EACCES`.
    pub allow_ephemeral_port_zero: bool,
}

impl TcpBindPorts {
    pub fn from_listeners(listeners: &[NetworkListener]) -> Self {
        let mut ports = Self::default();
        for listener in listeners {
            if matches!(listener.transport, NetworkTransport::Tcp) {
                if listener.port == 0 {
                    ports.allow_ephemeral_port_zero = true;
                } else {
                    ports.explicit_ports.insert(listener.port);
                }
            }
        }
        ports
    }

    pub fn is_empty(&self) -> bool {
        self.explicit_ports.is_empty() && !self.allow_ephemeral_port_zero
    }

    /// Human-readable description of the exact ports enforced by Landlock v4.
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = self.explicit_ports.iter().map(u16::to_string).collect();
        if self.allow_ephemeral_port_zero {
            parts.push("0 (kernel-allocated ephemeral port range)".into());
        }
        parts.join(", ")
    }
}

fn unavailable(message: impl std::fmt::Display) -> Refusal {
    Refusal {
        code: RefusalCode::Unavailable,
        message: format!("Linux Landlock TCP port enforcement: {message}"),
    }
}

/// Probe the kernel's highest supported Landlock ABI version.
pub fn probe_abi() -> Result<u32, String> {
    // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`
    // takes no pointers when size is 0 and returns the ABI version or -1/errno.
    let raw = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ENOSYS) => "kernel does not support Landlock (ENOSYS)".into(),
            Some(libc::EOPNOTSUPP) => "Landlock LSM is disabled at boot (EOPNOTSUPP)".into(),
            _ => format!("Landlock ABI probe failed: {err}"),
        });
    }
    u32::try_from(raw).map_err(|_| format!("invalid Landlock ABI version {raw}"))
}

fn require_min_tcp_abi(abi: u32) -> Result<u32, String> {
    if abi < MIN_TCP_PORT_ABI {
        return Err(format!(
            "kernel Landlock ABI v{abi} is older than required ABI v{MIN_TCP_PORT_ABI} (Linux 6.7+ required for TCP port filtering)"
        ));
    }
    Ok(abi)
}

fn create_net_ruleset_fd() -> Result<File, String> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: 0,
        handled_access_net: LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
    };
    // SAFETY: `attr` is a valid `#[repr(C)]` struct matching Linux UAPI
    // `struct landlock_ruleset_attr` (16 bytes for ABI v4+). The kernel returns
    // an `O_CLOEXEC` file descriptor on success or -1 with errno on failure.
    let fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("landlock_create_ruleset failed: {err}"));
    }
    let raw_fd = i32::try_from(fd).map_err(|_| format!("invalid ruleset fd {fd}"))?;
    // SAFETY: `raw_fd` is a newly created, uniquely owned Landlock ruleset fd.
    Ok(unsafe { File::from_raw_fd(raw_fd) })
}

/// Probe and attest live kernel support for Landlock ABI v4+ TCP port
/// enforcement. Verifies both `abi >= 4` and that creating a TCP network
/// ruleset succeeds in the current execution context.
pub fn probe_tcp_port_enforcement() -> Result<u32, String> {
    let abi = require_min_tcp_abi(probe_abi()?)?;
    let probe_fd = create_net_ruleset_fd()?;
    drop(probe_fd);
    Ok(abi)
}

/// Build an `O_CLOEXEC` Landlock ABI v4+ ruleset fd permitting `BIND_TCP` only
/// on the declared `ports` and denying all other TCP binds and all TCP connects.
///
/// Always fails closed if Landlock ABI v4+ is unavailable or rule installation
/// fails.
pub fn create_tcp_bind_ruleset(ports: &TcpBindPorts) -> Result<File, Refusal> {
    if ports.is_empty() {
        return Err(unavailable(
            "no declared TCP listener ports to enforce in Landlock ruleset",
        ));
    }
    probe_tcp_port_enforcement().map_err(unavailable)?;
    let ruleset = create_net_ruleset_fd().map_err(unavailable)?;
    let add_port = |port: u16| -> Result<(), Refusal> {
        let rule = LandlockNetPortAttr {
            allowed_access: LANDLOCK_ACCESS_NET_BIND_TCP,
            port: u64::from(port),
        };
        // SAFETY: `ruleset` is an open Landlock ruleset fd and `rule` is a
        // valid `#[repr(C)]` `struct landlock_net_port_attr` living through the call.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset.as_raw_fd(),
                LANDLOCK_RULE_NET_PORT,
                (&raw const rule).cast::<libc::c_void>(),
                0u32,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(unavailable(format!(
                "landlock_add_rule(BIND_TCP, port={port}) failed: {err}"
            )));
        }
        Ok(())
    };
    for &port in &ports.explicit_ports {
        add_port(port)?;
    }
    if ports.allow_ephemeral_port_zero {
        add_port(0)?;
    }
    Ok(ruleset)
}

/// Enforce a prepared Landlock ruleset on the calling thread and all future
/// descendants.
///
/// # Safety
/// Must be called with a valid open Landlock ruleset file descriptor. Uses only
/// async-signal-safe syscalls (`prctl`, `landlock_restrict_self`) so it is safe
/// to call inside `CommandExt::pre_exec`.
pub unsafe fn restrict_self(ruleset_fd: i32) -> std::io::Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments only and is
    // required by `landlock_restrict_self` for unprivileged processes.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd opened by the parent.
    if unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};

    #[test]
    fn tcp_bind_ports_extracts_nonzero_ports_and_tracks_port_zero_explicitly() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let explicit = TcpBindPorts::from_listeners(&[
            NetworkListener {
                address: v4,
                port: 18448,
                transport: NetworkTransport::Tcp,
            },
            NetworkListener {
                address: v4,
                port: 18446,
                transport: NetworkTransport::Tcp,
            },
            NetworkListener {
                address: v4,
                port: 18446,
                transport: NetworkTransport::Tcp,
            },
        ]);
        assert_eq!(explicit.explicit_ports, BTreeSet::from([18446, 18448]));
        assert!(!explicit.allow_ephemeral_port_zero);
        assert_eq!(explicit.describe(), "18446, 18448");

        let ephemeral = TcpBindPorts::from_listeners(&[NetworkListener {
            address: v4,
            port: 0,
            transport: NetworkTransport::Tcp,
        }]);
        assert!(ephemeral.explicit_ports.is_empty());
        assert!(ephemeral.allow_ephemeral_port_zero);
        assert_eq!(
            ephemeral.describe(),
            "0 (kernel-allocated ephemeral port range)"
        );

        let mixed = TcpBindPorts::from_listeners(&[
            NetworkListener {
                address: v4,
                port: 8080,
                transport: NetworkTransport::Tcp,
            },
            NetworkListener {
                address: v4,
                port: 0,
                transport: NetworkTransport::Tcp,
            },
        ]);
        assert_eq!(mixed.explicit_ports, BTreeSet::from([8080]));
        assert!(mixed.allow_ephemeral_port_zero);
        assert_eq!(
            mixed.describe(),
            "8080, 0 (kernel-allocated ephemeral port range)"
        );
    }

    #[test]
    fn abi_check_and_empty_ruleset_fail_closed() {
        for old_abi in 0..MIN_TCP_PORT_ABI {
            let err = require_min_tcp_abi(old_abi).unwrap_err();
            assert!(err.contains("older than required ABI v4"), "{err}");
        }
        assert_eq!(require_min_tcp_abi(4).unwrap(), 4);
        assert_eq!(require_min_tcp_abi(6).unwrap(), 6);

        let empty_err = create_tcp_bind_ruleset(&TcpBindPorts::default()).unwrap_err();
        assert_eq!(empty_err.code, RefusalCode::Unavailable);

        // If this kernel lacks Landlock ABI v4+, creating a real ruleset must
        // fail closed rather than succeeding or silently downgrading.
        if probe_tcp_port_enforcement().is_err() {
            let ports = TcpBindPorts {
                explicit_ports: BTreeSet::from([18446]),
                allow_ephemeral_port_zero: false,
            };
            let err = create_tcp_bind_ruleset(&ports).unwrap_err();
            assert_eq!(err.code, RefusalCode::Unavailable);
            assert!(
                err.message.contains("Landlock"),
                "expected Landlock refusal: {}",
                err.message
            );
        }
    }

    /// Reserve two distinct currently-free localhost TCP ports for child bind tests.
    fn pick_two_free_ports() -> (u16, u16) {
        let a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p1 = a.local_addr().unwrap().port();
        let p2 = b.local_addr().unwrap().port();
        assert_ne!(p1, p2);
        drop((a, b));
        (p1, p2)
    }

    unsafe fn try_bind_localhost(port: u16) -> Result<i32, i32> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(unsafe { *libc::__errno_location() });
        }
        let one: libc::c_int = 1;
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
            },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            libc::bind(
                fd,
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(fd)
        } else {
            let err = unsafe { *libc::__errno_location() };
            unsafe { libc::close(fd) };
            Err(err)
        }
    }

    #[test]
    fn landlock_v4_allows_approved_bind_port_denies_unapproved_with_eacces_and_handles_port_zero() {
        let require_kernel = std::env::var_os("SAFEYOLO_REQUIRE_LANDLOCK_TEST").is_some();
        match probe_tcp_port_enforcement() {
            Ok(abi) => assert!(abi >= MIN_TCP_PORT_ABI),
            Err(reason) if require_kernel => {
                panic!("SAFEYOLO_REQUIRE_LANDLOCK_TEST set but Landlock v4 unavailable: {reason}");
            }
            Err(reason) => {
                // On kernels without Landlock LSM enabled, verify fail-closed refusal.
                let err = create_tcp_bind_ruleset(&TcpBindPorts {
                    explicit_ports: BTreeSet::from([18446]),
                    allow_ephemeral_port_zero: false,
                })
                .unwrap_err();
                assert_eq!(err.code, RefusalCode::Unavailable, "{reason}");
                return;
            }
        }

        // Case 1: Explicit nonzero port allowed; unapproved port and port 0 denied with EACCES.
        let (approved_port, denied_port) = pick_two_free_ports();
        let ruleset = create_tcp_bind_ruleset(&TcpBindPorts {
            explicit_ports: BTreeSet::from([approved_port]),
            allow_ephemeral_port_zero: false,
        })
        .unwrap();
        let ruleset_fd = ruleset.as_raw_fd();
        // SAFETY: child executes only raw syscalls and _exit.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                if restrict_self(ruleset_fd).is_err() {
                    libc::_exit(1);
                }
                match try_bind_localhost(approved_port) {
                    Ok(fd) => {
                        libc::close(fd);
                    }
                    Err(_) => libc::_exit(2),
                }
                match try_bind_localhost(denied_port) {
                    Err(libc::EACCES) => {}
                    _ => libc::_exit(3),
                }
                match try_bind_localhost(0) {
                    Err(libc::EACCES) => {}
                    _ => libc::_exit(4),
                }
                libc::_exit(0);
            }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "explicit-port Landlock child failed with exit {}",
            libc::WEXITSTATUS(status)
        );
        drop(ruleset);

        // Case 2: Explicit port 0 rule allows bind(0) ephemeral allocation while still
        // denying explicit binds to unapproved nonzero ports with EACCES.
        let (_, denied_nonzero) = pick_two_free_ports();
        let ephemeral_ruleset = create_tcp_bind_ruleset(&TcpBindPorts {
            explicit_ports: BTreeSet::new(),
            allow_ephemeral_port_zero: true,
        })
        .unwrap();
        let ephemeral_fd = ephemeral_ruleset.as_raw_fd();
        // SAFETY: child executes only raw syscalls and _exit.
        let child2 = unsafe { libc::fork() };
        assert!(child2 >= 0);
        if child2 == 0 {
            unsafe {
                if restrict_self(ephemeral_fd).is_err() {
                    libc::_exit(1);
                }
                match try_bind_localhost(0) {
                    Ok(fd) => {
                        libc::close(fd);
                    }
                    Err(_) => libc::_exit(2),
                }
                match try_bind_localhost(denied_nonzero) {
                    Err(libc::EACCES) => {}
                    _ => libc::_exit(3),
                }
                libc::_exit(0);
            }
        }
        let mut status2 = 0;
        assert_eq!(unsafe { libc::waitpid(child2, &mut status2, 0) }, child2);
        assert!(libc::WIFEXITED(status2));
        assert_eq!(
            libc::WEXITSTATUS(status2),
            0,
            "port-0 Landlock child failed with exit {}",
            libc::WEXITSTATUS(status2)
        );
    }
}
