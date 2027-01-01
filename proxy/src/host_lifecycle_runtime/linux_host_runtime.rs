//! Linux host preparation CLI, ownership remapping, and scheduler-spool
//! cleanup layered above `safeyolo_proxy::linux_host`.

use std::path::Path;

use crate::Error;

pub use safeyolo_proxy::linux_host::*;

#[cfg(target_os = "linux")]
#[path = "../linux_host/ownership.rs"]
mod ownership;
#[cfg(target_os = "linux")]
#[path = "../linux_host/prepare.rs"]
mod prepare;

pub const HELP: &str = crate::cli_spec::usage::HOST;

#[cfg(target_os = "linux")]
pub fn run(root: &Path, args: &[String]) -> Result<(), Error> {
    prepare::run(root, args)
}

#[cfg(not(target_os = "linux"))]
pub fn run(_root: &Path, _args: &[String]) -> Result<(), Error> {
    Err("host preparation is for supported Ubuntu and Alpine Linux hosts".into())
}
