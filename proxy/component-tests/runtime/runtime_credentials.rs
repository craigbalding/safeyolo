//! In-process integration tests owned by safeyolo-proxy-runtime.

#[path = "../../tests/approvals.rs"]
mod approvals;
#[path = "../../tests/credential_guard.rs"]
mod credential_guard;
#[path = "../../tests/credential_injection.rs"]
mod credential_injection;
#[path = "../../tests/credential_text.rs"]
mod credential_text;
#[path = "../../tests/credentials.rs"]
mod credentials;
#[path = "../../tests/oauth.rs"]
mod oauth;
#[path = "../../tests/subscription_login.rs"]
mod subscription_login;
