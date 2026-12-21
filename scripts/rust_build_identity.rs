pub fn revision(value: Option<&str>) -> String {
    let revision = value.unwrap_or("unknown").to_ascii_lowercase();
    assert!(
        revision == "unknown"
            || ((revision.len() == 40 || revision.len() == 64)
                && revision.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "SAFEYOLO_BUILD_REVISION must be a full Git object ID"
    );
    revision
}

pub fn emit(include_revision: bool) {
    println!("cargo:rerun-if-changed={}", file!());
    if include_revision {
        println!("cargo:rerun-if-env-changed=SAFEYOLO_BUILD_REVISION");
        let revision = revision(std::env::var("SAFEYOLO_BUILD_REVISION").ok().as_deref());
        println!("cargo:rustc-env=SAFEYOLO_BUILD_REVISION={revision}");
    }
    let profile = std::env::var("PROFILE").expect("Cargo supplies the build profile");
    let profile = if profile == "release" {
        "production"
    } else {
        "debug"
    };
    println!("cargo:rustc-env=SAFEYOLO_BUILD_PROFILE={profile}");
}
