//! Runtime configuration and token inputs for bounded packet capture.
pub use safeyolo_observations::packet_capture::Settings;
pub(crate) use safeyolo_observations::packet_capture::{
    BoundTcp, BoundTcpEndpoint, Receiver, Sink, compat, wire,
};
#[cfg(test)]
use safeyolo_observations::packet_capture::{Delivery, write_stream};
#[cfg(test)]
pub(crate) use safeyolo_observations::packet_capture::{Packet, Profile, SecretOutput, Tcp};

pub(crate) async fn bind_tcp(config: &mut crate::Config) -> Option<Result<BoundTcp, ()>> {
    let settings = &mut config.native_settings.as_mut()?.packet_capture;
    if settings.unavailable().is_some() {
        return None;
    }
    let tcp = settings.tcp.as_mut()?;
    match tokio::net::TcpListener::bind(tcp.bind)
        .await
        .and_then(BoundTcp::new)
    {
        Ok(listener) => {
            tcp.bind = listener.endpoint.address;
            Some(Ok(listener))
        }
        Err(_) => Some(Err(())),
    }
}

pub(crate) struct Running(safeyolo_observations::packet_capture::Running);

impl std::ops::Deref for Running {
    type Target = safeyolo_observations::packet_capture::Running;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Running {
    pub(crate) fn start(
        runtime: &std::sync::Arc<crate::Runtime>,
        tcp_listener: Option<Result<BoundTcp, ()>>,
    ) -> Option<Self> {
        let settings = runtime
            .config
            .native_settings
            .as_ref()?
            .packet_capture
            .clone();
        let bus = &runtime.connection_events.as_ref()?.observations;
        safeyolo_observations::packet_capture::Running::start(settings, bus, tcp_listener, |path| {
            (
                crate::admin_listener::read_token(Some(path)),
                crate::admin_listener::read_token(runtime.config.admin_api_token_file.as_deref()),
            )
        })
        .map(Self)
    }

    pub(crate) async fn stop(self) {
        self.0.stop().await;
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pcapng {
    pub(super) use safeyolo_observations::packet_capture::pcapng::*;
    mod tests;
}
