//! Native boundary tests use the executables already selected by their caller.
use std::ffi::OsString;

pub fn cli() -> OsString {
    std::env::var_os("SAFEYOLO_NATIVE_CLI").expect(
        "set SAFEYOLO_NATIVE_CLI to the matching built CLI before running native boundary tests",
    )
}

#[allow(dead_code)] // Only host-entry tests launch the separate proxy process.
pub fn proxy() -> OsString {
    std::env::var_os("SAFEYOLO_RUST_PROXY").expect(
        "set SAFEYOLO_RUST_PROXY to the matching built proxy before running native boundary tests",
    )
}
