mod build_identity {
    // Cargo resolves rerun paths from this crate, while file!() normally uses
    // the workspace root. An absolute include keeps the shared helper tracked.
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/rust_build_identity.rs"
    ));
}

fn main() {
    build_identity::emit(false);
}
