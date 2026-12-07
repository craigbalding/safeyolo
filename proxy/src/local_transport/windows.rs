use safeyolo_host_executor::windows::{
    create_private_byte_pipe, pipe_disconnected, pipe_peer_is_current_user,
};
use std::{
    ffi::OsString,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    },
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer},
};

fn name(path: &Path) -> io::Result<OsString> {
    let path = std::path::absolute(path)?;
    let bytes: Vec<_> = path
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    let hash: String = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!(r"\\.\pipe\safeyolo-local-{hash}").into())
}
fn server(name: &OsString, first: bool) -> io::Result<NamedPipeServer> {
    let handle = create_private_byte_pipe(name, first)?;
    // Tokio takes sole ownership of the new overlapped kernel handle.
    unsafe { NamedPipeServer::from_raw_handle(handle.into_raw_handle()) }
}

pub struct Listener {
    name: OsString,
    pending: tokio::sync::Mutex<NamedPipeServer>,
    live: Arc<Mutex<bool>>,
}
pub struct SocketPath(Arc<Mutex<bool>>);
impl SocketPath {
    pub fn is_current(&self) -> io::Result<bool> {
        self.0
            .lock()
            .map(|v| *v)
            .map_err(|_| io::Error::other("listener state poisoned"))
    }
}
pub fn bind_owned(path: &Path) -> io::Result<(Listener, SocketPath)> {
    let name = name(path)?;
    let pending = server(&name, true)?;
    let live = Arc::new(Mutex::new(true));
    Ok((
        Listener {
            name,
            pending: tokio::sync::Mutex::new(pending),
            live: live.clone(),
        },
        SocketPath(live),
    ))
}
impl Listener {
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        bind_owned(path.as_ref()).map(|(listener, _)| listener)
    }
    pub async fn accept(&self) -> io::Result<(Stream, ())> {
        let mut pending = self.pending.lock().await;
        loop {
            match pending.connect().await {
                Ok(()) => break,
                // A client can leave before accept completes. Reuse this
                // pending native instance without dropping the pipe name.
                Err(error) if matches!(error.raw_os_error(), Some(109 | 232)) => {
                    match pending.disconnect() {
                        Ok(()) => {}
                        Err(error) if error.raw_os_error() == Some(233) => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        // Keep a pending instance alive before handing out the accepted one.
        // FIRST_PIPE_INSTANCE ownership therefore has no replacement gap.
        let next = server(&self.name, false)?;
        Ok((Stream::Server(std::mem::replace(&mut *pending, next)), ()))
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(mut live) = self.live.lock() {
            *live = false;
        }
    }
}

pub enum Stream {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
}
impl Stream {
    pub async fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        let name = name(path.as_ref())?;
        loop {
            match ClientOptions::new().open(&name) {
                Ok(client) => {
                    if !pipe_peer_is_current_user(client.as_handle(), false)? {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "local pipe server belongs to another account",
                        ));
                    }
                    return Ok(Self::Client(client));
                }
                // Every instance is connected; the accepting owner will create
                // another. This cancellable wait consumes no application bytes.
                Err(error) if error.raw_os_error() == Some(231) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        match self {
            Self::Server(p) => p.as_handle(),
            Self::Client(p) => p.as_handle(),
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(p) => Pin::new(p).poll_read(cx, bytes),
            Self::Client(p) => Pin::new(p).poll_read(cx, bytes),
        }
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Server(p) => Pin::new(p).poll_write(cx, bytes),
            Self::Client(p) => Pin::new(p).poll_write(cx, bytes),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(p) => Pin::new(p).poll_flush(cx),
            Self::Client(p) => Pin::new(p).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Server(p) => Pin::new(p).poll_shutdown(cx),
            Self::Client(p) => Pin::new(p).poll_shutdown(cx),
        }
    }
}
pub enum DisconnectProbe {
    Pipe(OwnedHandle),
    Tcp(std::os::windows::io::OwnedSocket),
}
impl crate::DisconnectSource for Stream {
    fn disconnect_probe(&self) -> io::Result<DisconnectProbe> {
        self.handle()
            .try_clone_to_owned()
            .map(DisconnectProbe::Pipe)
    }
}
impl crate::DisconnectSource for tokio::net::TcpStream {
    fn disconnect_probe(&self) -> io::Result<DisconnectProbe> {
        use std::os::windows::io::AsSocket;
        self.as_socket()
            .try_clone_to_owned()
            .map(DisconnectProbe::Tcp)
    }
}
impl DisconnectProbe {
    pub fn closed(&self) -> io::Result<bool> {
        use std::os::windows::io::AsSocket;
        match self {
            Self::Pipe(handle) => pipe_disconnected(handle.as_handle()),
            Self::Tcp(socket) => {
                safeyolo_host_executor::windows::socket_disconnected(socket.as_socket())
            }
        }
    }
}
