//! Full-proxy in-process runtime tests using the real `safeyolo-proxy-app`
//! composition root (HTTP data plane and `safeyolo-admin-api` routes) without
//! re-compiling those crates inside `safeyolo-proxy-runtime --lib --test`.

#![allow(unused_imports)]

pub(crate) use safeyolo_proxy::listener_test_support::*;
pub(crate) use safeyolo_proxy::*;
pub(crate) use serde_json::{Value, json};
pub(crate) use std::{
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        io::AsRawFd,
    },
    path::Path,
    sync::Arc,
    time::Duration,
};
pub(crate) use tokio::{net::UnixStream, sync::watch};

pub(crate) async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_proxy_app::start_proxy(config).await
}

#[path = "../http-proxy.rs"]
mod test_proxy;
pub(crate) use test_proxy::Proxy;

mod admin_api {
    pub(crate) use safeyolo_admin_api::route;
}

#[path = "."]
mod admin_listener {
    pub(super) use safeyolo_proxy::Config;
    pub(super) use safeyolo_proxy::admin_listener::*;
    pub(super) use std::{net::Ipv4Addr, path::Path, time::Duration};
    pub(super) use tokio::net::TcpStream;

    #[path = "../../src/admin_listener/commander_tests.rs"]
    mod commander_tests;
    #[path = "../../src/admin_listener/mutation_tests.rs"]
    mod mutation_tests;
    #[path = "../../src/admin_listener/stats_tests.rs"]
    mod stats_tests;
}

#[path = "../../src/audit_runtime_tests.rs"]
mod audit_runtime_tests;

#[path = "."]
mod connection_events {
    pub(super) use safeyolo_proxy::connection_events::*;
    pub(super) use safeyolo_proxy::{ConnectionIdentity, audit};
    pub(super) use serde_json::json;
    pub(super) use std::sync::Arc;

    #[path = "../../src/connection_events/tests.rs"]
    pub(crate) mod tests;

    #[path = "."]
    mod novelty {
        pub(super) use safeyolo_proxy::connection_events::novelty::test_support::*;
        pub(super) use safeyolo_proxy::connection_events::novelty::*;
        pub(super) use safeyolo_tls_identity::{ClientHello, TlsSession};
        pub(super) use std::net::IpAddr;

        #[path = "../../src/connection_events/novelty/tests.rs"]
        mod tests;
    }
}

#[path = "../../src/listener_reload_tests.rs"]
mod listener_reload_tests;

#[path = "."]
mod observations {
    pub(super) use safeyolo_proxy::observations::*;

    #[path = "../../src/observations/tests.rs"]
    pub(crate) mod tests;
}

#[path = "."]
mod packet_capture {
    pub(super) use safeyolo_observations::packet_capture::{
        BoundTcp, Delivery, Profile, Receiver, SecretOutput, Settings, Sink, Tcp, compat, wire,
        write_stream,
    };

    #[path = "../../src/packet_capture/tests.rs"]
    pub(crate) mod tests;

    #[path = "."]
    mod pcapng {
        pub(super) use safeyolo_observations::packet_capture::pcapng::*;

        #[path = "../../src/packet_capture/pcapng/tests.rs"]
        mod tests;
    }
}

#[path = "."]
mod prompt_injection {
    pub(super) use hyper::{HeaderMap, header};
    pub(super) use safeyolo_proxy::http_support::security_indicators::{self, Indicator};
    pub(super) use safeyolo_proxy::prompt_injection::test_support::*;
    pub(super) use safeyolo_proxy::prompt_injection::*;
    pub(super) use safeyolo_proxy::{ConnectionIdentity, audit};

    #[path = "../../src/prompt_injection/tests.rs"]
    mod tests;

    #[path = "."]
    mod exposure {
        pub(super) use safeyolo_proxy::ConnectionIdentity;
        pub(super) use safeyolo_proxy::http_support::security_indicators::SourceEvidence;
        pub(super) use safeyolo_proxy::prompt_injection::test_support::exposure::*;
        pub(super) use safeyolo_proxy::prompt_injection::{Exposure, is_claude_messages};
        pub(super) use std::time::{Duration, Instant};

        #[path = "../../src/prompt_injection/exposure/tests.rs"]
        mod tests;
    }
}

#[path = "."]
mod tls_identity {
    pub(super) use safeyolo_proxy::http_support::tls_identity::*;
    pub(super) use safeyolo_tls_identity::{
        ALPN_LIMIT, Certificate, ClientCapture as Capture, LIST_LIMIT, NAME_LIMIT, alpn_code,
        certificate, client_hello, sha256, short_hash,
    };

    #[path = "../../src/tls_identity/tests.rs"]
    mod tests;

    #[path = "."]
    pub(super) mod server {
        pub(super) use safeyolo_proxy::http_support::tls_identity::observe_server;
        pub(super) use safeyolo_tls_identity::alpn_display;
        pub(super) use safeyolo_tls_identity::server::{
            HELLO_LIMIT, RETRY_RANDOM, ServerCapture as Capture, Status, parse,
        };
        pub(super) use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        pub(super) use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        #[path = "../../src/tls_identity/server/tests.rs"]
        pub(super) mod tests;
    }
}

#[path = "../../src/traffic_view_runtime_tests.rs"]
mod traffic_view_runtime_tests;
