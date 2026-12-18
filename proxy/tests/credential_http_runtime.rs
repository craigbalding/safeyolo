//! Shared HTTP fixtures retain their original module relationships.
#![allow(dead_code, unused_imports)]

include!("support/credential_http.rs");
mod test_owned_endpoint;

include!("credential_http/runtime.rs");

#[path = "credential_http/boundary.rs"]
mod boundary;

#[path = "credential_http/ghcr.rs"]
mod ghcr;
