//! Winsock option scope and current unicast addresses for the same containment
//! rules used on Unix. An unavailable interface table remains a failed lookup.
use std::{io, net::IpAddr, os::windows::io::AsRawSocket, ptr::null};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::*,
};

pub(super) fn ipv6_only(listener: &tokio::net::TcpListener) -> io::Result<bool> {
    let mut value = 0i32;
    let mut length = size_of::<i32>() as i32;
    // SAFETY: this live Winsock socket and aligned output buffer remain valid.
    if unsafe {
        getsockopt(
            listener.as_raw_socket() as SOCKET,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&mut value as *mut i32).cast(),
            &mut length,
        )
    } == SOCKET_ERROR
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(value != 0)
}

pub(super) fn local_addresses() -> io::Result<Vec<IpAddr>> {
    let mut bytes = 15_000u32;
    for _ in 0..3 {
        // u64 supplies the alignment of IP_ADAPTER_ADDRESSES and all linked
        // sockaddr records. Windows retains no buffer pointers after return.
        let mut buffer = vec![0u64; (bytes as usize).div_ceil(size_of::<u64>())];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                null(),
                first,
                &mut bytes,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let mut addresses = Vec::new();
        let mut adapter = first;
        // SAFETY: a successful call owns these linked records inside buffer.
        // Family and length select each sockaddr layout before its fields are read.
        while !adapter.is_null() {
            let mut unicast = unsafe { (*adapter).FirstUnicastAddress };
            while !unicast.is_null() {
                let socket = unsafe { &(*unicast).Address };
                if !socket.lpSockaddr.is_null() {
                    match unsafe { (*socket.lpSockaddr).sa_family } {
                        AF_INET if socket.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32 => {
                            let address = unsafe { &*socket.lpSockaddr.cast::<SOCKADDR_IN>() };
                            addresses.push(IpAddr::V4(
                                unsafe { address.sin_addr.S_un.S_addr }.to_ne_bytes().into(),
                            ));
                        }
                        AF_INET6 if socket.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32 => {
                            let address = unsafe { &*socket.lpSockaddr.cast::<SOCKADDR_IN6>() };
                            addresses.push(IpAddr::V6(unsafe { address.sin6_addr.u.Byte }.into()));
                        }
                        _ => {}
                    }
                }
                unicast = unsafe { (*unicast).Next };
            }
            adapter = unsafe { (*adapter).Next };
        }
        return Ok(addresses);
    }
    Err(io::Error::other(
        "host interfaces changed during address lookup",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdminShield, BoundTcpEndpoint};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[tokio::test]
    async fn winsock_ipv6_scope_controls_ipv4_alias_admission() {
        for only in [false, true] {
            let socket = tokio::net::TcpSocket::new_v6().unwrap();
            let value = i32::from(only);
            assert_ne!(
                unsafe {
                    setsockopt(
                        socket.as_raw_socket() as SOCKET,
                        IPPROTO_IPV6,
                        IPV6_V6ONLY,
                        (&value as *const i32).cast(),
                        size_of_val(&value) as i32,
                    )
                },
                SOCKET_ERROR
            );
            socket
                .bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0))
                .unwrap();
            let listener = socket.listen(1).unwrap();
            let bound = BoundTcpEndpoint::new(&listener).unwrap();
            assert_eq!(bound.ipv6_only, only);
            let mut shield = AdminShield::new(0, "").unwrap();
            shield.protect_ingress_endpoints(vec![bound]);
            assert_eq!(
                shield.blocks_address(SocketAddr::new(
                    Ipv4Addr::LOCALHOST.into(),
                    bound.address.port()
                )),
                !only
            );
        }
    }

    #[tokio::test]
    async fn wildcard_ingress_protects_real_adapter_addresses_and_preserves_remote_egress() {
        let addresses = local_addresses().unwrap();
        let local = addresses
            .into_iter()
            .find(|address| {
                address.is_ipv4() && !address.is_loopback() && !address.is_unspecified()
            })
            .expect("native Windows runner has no non-loopback IPv4 adapter");
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .unwrap();
        let bound = BoundTcpEndpoint::new(&listener).unwrap();
        let target = SocketAddr::new(local, bound.address.port());
        let connection = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(target),
        )
        .await
        .unwrap()
        .unwrap();
        let (accepted, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(accepted.local_addr().unwrap(), target);
        drop((accepted, connection));
        let mut shield = AdminShield::new(0, "").unwrap();
        shield.protect_ingress_endpoints(vec![bound]);
        assert!(shield.blocks_address(target));
        assert!(!shield.blocks_address(SocketAddr::from(([203, 0, 113, 9], target.port()))));
    }
}
