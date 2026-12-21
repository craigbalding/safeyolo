//! Shared HTTP fixtures retain their original module relationships.
#![allow(dead_code, unused_imports)]

include!("support/credential_http.rs");
mod test_owned_endpoint;

#[path = "credential_http/codex.rs"]
mod codex;

mod boundary {
    include!("support/credential_http_boundary.rs");
}

mod ghcr {
    include!("support/credential_http_ghcr.rs");
}
