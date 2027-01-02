//! HTTP forwarding above the shared proxy runtime.
use http_support::{security_indicators, tls_identity, websocket_relay};
#[cfg(feature = "agent-api")]
pub(crate) use safeyolo_coord_runtime::agent_api;
pub(crate) use safeyolo_proxy::*;
mod http;
pub mod ignored_host_logger;
#[doc(hidden)]
pub mod provider_stream;
#[doc(hidden)]
pub mod request_headers;

/// Return the HTTP data-plane request handler for composition in `safeyolo-proxy-app`.
pub fn handler() -> std::sync::Arc<dyn http_support::HttpHandler> {
    http::handler()
}

/// Temporary test-only proxy starter avoiding a dev-dependency cycle with
/// `safeyolo-proxy-app` until `http_proxy`'s full-stack tests move out in Wave 4.
#[cfg(test)]
pub(crate) async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    let coord = safeyolo_coord_runtime::coord(&config);
    let lifecycle = Box::new(safeyolo_proxy::proxy_lifecycle::CompositeLifecycle::new(
        vec![
            safeyolo_coord_runtime::default_lifecycle(),
            safeyolo_host_lifecycle::default_lifecycle(),
            safeyolo_jobs_signals::default_lifecycle(),
        ],
    ));
    let outcomes = Arc::new(
        safeyolo_proxy::approvals::outcome_port::CompositeApprovalOutcomes::new()
            .with_signals(safeyolo_jobs_signals::default_outcomes())
            .with_operator_actions(safeyolo_host_lifecycle::default_outcomes()),
    );
    safeyolo_proxy::Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        http::handler(),
        coord,
        lifecycle,
        outcomes,
        safeyolo_jobs_signals::default_jobs(),
    )
    .await
}

#[cfg(test)]
#[path = "../../component-tests/http-proxy.rs"]
mod test_proxy;
#[cfg(test)]
use test_proxy::Proxy;

#[cfg(test)]
#[path = "../test_owned_endpoint.rs"]
mod test_owned_endpoint;

#[cfg(test)]
use safeyolo_admin_api as admin_api;
#[cfg(test)]
use serde_json::{Value, json};
#[cfg(test)]
use std::{path::Path, sync::Arc, time::Duration};
#[cfg(test)]
use tokio::net::UnixStream;

#[cfg(test)]
#[path = "admin_listener_tests.rs"]
mod admin_listener;

#[cfg(test)]
#[path = "../flow_runtime_tests.rs"]
mod flow_runtime_tests;

#[cfg(test)]
#[path = "../service_catalog_tests.rs"]
mod service_catalog_tests;

#[cfg(test)]
#[path = "external_ingress_tests.rs"]
mod external_ingress;

#[cfg(all(test, target_os = "linux"))]
#[path = "host_execution_tests.rs"]
mod host_execution;

#[cfg(all(test, target_os = "macos"))]
#[path = "vz_stop_tests.rs"]
mod vz_stop_tests;

#[cfg(all(test, feature = "agent-api"))]
mod delegated_agent_api_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn health_request(socket: &Path, agent_header: Option<&str>) -> String {
        let mut stream = UnixStream::connect(socket).await.unwrap();
        let mut request = String::from(
            "GET http://_safeyolo.proxy.internal/health HTTP/1.1\r\n\
             Host: _safeyolo.proxy.internal\r\n\
             Authorization: Bearer test-agent-token\r\n",
        );
        if let Some(agent) = agent_header {
            request.push_str(&format!("X-SafeYolo-Agent: {agent}\r\n"));
        }
        request.push_str("Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    }

    #[tokio::test]
    async fn delegated_job_socket_cannot_reach_agent_api() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["data", "builtin-services", "services"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join("data/admin_token"), "test-host-token").unwrap();
        std::fs::write(root.path().join("data/agent_token"), "test-agent-token").unwrap();
        std::fs::write(
            root.path().join("policy.toml"),
            "[hosts.\"*\"]\negress = \"deny\"\n",
        )
        .unwrap();
        let agent_socket = root.path().join("alice.sock");
        let config_path = root.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "admin_port = 0\nflow_store_enabled = false\n\n[[listeners]]\nagent_id = \"alice\"\nsocket_path = {}\n",
                serde_json::to_string(&agent_socket).unwrap()
            ),
        )
        .unwrap();
        let proxy = Proxy::start(safeyolo_proxy::native_config::read(&config_path).unwrap())
            .await
            .unwrap();
        // Positive control: a normal agent listener reaches the enabled Agent API.
        let normal = health_request(&agent_socket, None).await;
        assert!(normal.starts_with("HTTP/1.1 200"), "{normal}");

        // Negative control: a delegated job socket has an authorization_principal and must be refused.
        let job_socket = root.path().join("job.sock");
        let delegation = safeyolo_jobs_signals::jobs::network::TestDelegation::open(
            &config_path,
            "proof",
            &"0".repeat(32),
            job_socket.clone(),
        )
        .await
        .unwrap();
        let delegated = health_request(&job_socket, Some("gate:proof")).await;
        assert!(delegated.starts_with("HTTP/1.1 503"), "{delegated}");
        delegation.close().await.unwrap();
        proxy.shutdown().await;
    }
}
