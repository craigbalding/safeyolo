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
        "src/audit/diagnostic/access.json",
        "src/audit/diagnostic/http429.json",
        "src/audit/diagnostic/server.json",
        "src/audit/diagnostic/progress.json",
        "data/host_names/nameprep.json",
        "data/credential_guard/catalogue.json",
        "data/network_guard/unicode.json",
        "data/agent_api/unicode.json",
        "config/native/policy.toml",
        "config/policy-feeds/hagezi.toml",
        "config/policy-feeds/stevenblack.toml",
        "src/desktop_page.html",
        "src/desktop_page.js",
        "src/coord_schema.sql",
        "src/coord_work_upgrade_6.sql",
        "src/coord_work_schema.sql",
        "src/coord_signal_schema.sql",
        "src/coord_operational_schema.sql",
        "src/coord_lifecycle_schema.sql",
        "src/coord_federation_schema.sql",
        "src/coord_membership_grants.sql",
        "src/jobs/vz-exec.sh",
        "src/jobs/vz-guest-init.sh",
        "operator_cli_codegen.rs",
        "../scripts/rust_build_identity.rs",
        "../scripts/native_package.sh",
        "../install.sh",
        "../docs/AGENTS.md",
        "../contrib/codex-command.sh",
        "../contrib/safeyolo-coord-mcp-launcher.sh",
        "../contrib/docker/request-shapes.yaml",
        "../cli/src/safeyolo/guest-desktop.sh",
        "../host-executor/Cargo.toml",
        "../host-executor/run-identity/Cargo.toml",
        "../host-executor/examples/windows-starter.json",
        "coord-client/Cargo.toml",
        "project/Cargo.toml",
        "python-json/Cargo.toml",
        "github-checks/Cargo.toml",
        "coord-timeline/Cargo.toml",
        "coord-timeline/src/schema.sql",
        "coord-timeline/src/scope.sql",
        "coord-timeline/src/monitor.css",
        "coord-timeline/src/monitor.js",
        "records/Cargo.toml",
        "records/src/schema.sql",
        // The vendored crate compiles these with #[doc = include_str!(...)].
        "vendor/fancy-regex/docs/main.md",
        "vendor/fancy-regex/docs/features.md",
        "vendor/fancy-regex/docs/syntax.md",
        "vendor/fancy-regex/docs/subroutines/1_intro.md",
        "vendor/fancy-regex/docs/subroutines/2_flags.md",
        "vendor/fancy-regex/docs/subroutines/3_left_recursion.md",
        "vendor/fancy-regex/docs/subroutines/4_recursion.md",
        "vendor/fancy-regex/docs/absent.md",
        "data/inspection/names.txt",
        "data/inspection/unicode.json",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    // Host package types and their validators also back capability discovery.
    for directory in [
        "src",
        "http-proxy",
        "coord-client/src",
        "vendor",
        "../host-executor/src",
        "../host-executor/run-identity/src",
        "project/src",
        "coord-timeline/src",
        "python-json/src",
        "github-checks/src",
        "records/src",
    ] {
        sources(root, Path::new(directory), &mut paths);
    }
    paths.sort();
    paths
}
