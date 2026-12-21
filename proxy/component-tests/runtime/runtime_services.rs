//! In-process integration tests owned by safeyolo-proxy-runtime.

#[path = "../../tests/dispatch.rs"]
mod dispatch;
#[path = "../../tests/docker_real_daemon.rs"]
mod docker_real_daemon;
#[path = "../../tests/docker_transport.rs"]
mod docker_transport;
#[path = "../../tests/gateway_snapshot.rs"]
mod gateway_snapshot;
#[path = "../../tests/github_app.rs"]
mod github_app;
#[path = "../../tests/github_check_contracts.rs"]
mod github_check_contracts;
#[path = "../../tests/github_git.rs"]
mod github_git;
#[path = "../../tests/service_authoring.rs"]
mod service_authoring;
#[path = "../../tests/service_effects.rs"]
mod service_effects;
#[path = "../../tests/services.rs"]
mod services;
