use sha2::{Digest, Sha256};
use std::path::Path;

#[path = "../scripts/rust_build_identity.rs"]
mod build_identity;

mod definition_inputs;

fn main() {
    let root = Path::new(".");
    let paths = definition_inputs::paths(root);
    let mut hash = Sha256::new();
    // Track definition inputs below. Watching all of src would also watch the
    // separate operator executable and re-run this script for CLI-only edits.
    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=data/inspection");
    println!("cargo:rerun-if-changed=../host-executor/src");
    println!("cargo:rerun-if-changed=project/src");
    println!("cargo:rerun-if-changed=python-json/src");
    println!("cargo:rerun-if-changed=github-checks/src");
    for path in paths {
        println!("cargo:rerun-if-changed={}", path.display());
        hash.update(path.to_string_lossy().as_bytes());
        hash.update([0]);
        hash.update(std::fs::read(root.join(&path)).expect("read definition source"));
        hash.update([0]);
    }
    let version: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("cargo:rustc-env=SAFEYOLO_DEFINITION_VERSION={version}");
    build_identity::emit(true);
}
