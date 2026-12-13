use sha2::{Digest, Sha256};
use std::path::Path;

mod build_identity {
    // Cargo resolves rerun paths from this crate, while file!() normally uses
    // the workspace root. An absolute include keeps the shared helper tracked.
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/rust_build_identity.rs"
    ));
}

#[path = "../definition_inputs.rs"]
mod definition_inputs;

fn main() {
    let root = Path::new("..");
    let paths = definition_inputs::paths(root);
    let mut hash = Sha256::new();
    // Track runtime inputs below. Watching all of src would also watch the
    // separate operator executable and rebuild this library for CLI-only edits.
    println!("cargo:rerun-if-changed=../vendor");
    println!("cargo:rerun-if-changed=../data/inspection");
    println!("cargo:rerun-if-changed=../../host-executor/src");
    println!("cargo:rerun-if-changed=../project/src");
    println!("cargo:rerun-if-changed=../python-json/src");
    println!("cargo:rerun-if-changed=../github-checks/src");
    for path in paths {
        println!("cargo:rerun-if-changed=../{}", path.display());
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
    build_identity::emit(false);
}
