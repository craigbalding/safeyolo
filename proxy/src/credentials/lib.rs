//! Native encrypted credentials store and caller-owned HMAC key loading,
//! independent of the proxy runtime.

pub mod hmac;
pub mod store;

pub use store::*;
