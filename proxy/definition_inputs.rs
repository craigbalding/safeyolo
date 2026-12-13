use std::path::{Path, PathBuf};

fn sources(root: &Path, directory: &Path, paths: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(root.join(directory)).expect("read implementation sources") {
        let entry = entry.expect("source entry");
        let path = directory.join(entry.file_name());
        // Only the operator executable compiles these command adapters.
        if path == Path::new("src/bin/safeyolo.rs") || path == Path::new("src/bin/safeyolo") {
            continue;
        }
        if entry.path().is_dir() {
            sources(root, &path, paths);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            || path.file_name().is_some_and(|name| name == "Cargo.toml")
        {
            paths.push(path);
        }
    }
}

pub fn paths(root: &Path) -> Vec<PathBuf> {
    // The policy capability response embeds the shared Coord definitions.
    // The standalone guest/agent command consumes those definitions separately.
    let mut paths: Vec<_> = [
        "Cargo.toml",
        "runtime/Cargo.toml",
        "runtime/build.rs",
        "Cargo.lock",
        "build.rs",
        "definition_inputs.rs",
        "operator-cli.json",
        "data/host_names/nameprep.json",
        "data/credential_guard/catalogue.json",
        "operator_cli_codegen.rs",
        "../scripts/rust_build_identity.rs",
        "../host-executor/Cargo.toml",
        "../host-executor/run-identity/Cargo.toml",
        "coord-client/Cargo.toml",
        "project/Cargo.toml",
        "python-json/Cargo.toml",
        "github-checks/Cargo.toml",
        "coord-timeline/Cargo.toml",
        "coord-timeline/src/schema.sql",
        "data/inspection/names.txt",
        "data/inspection/unicode.json",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    // Host package types and their validators also back capability discovery.
    for directory in [
        "src",
        "coord-client/src",
        "vendor",
        "../host-executor/src",
        "../host-executor/run-identity/src",
        "project/src",
        "coord-timeline/src",
        "python-json/src",
        "github-checks/src",
    ] {
        sources(root, Path::new(directory), &mut paths);
    }
    paths.sort();
    paths
}
