//! Explicit matching native Coord input for retained wire journeys.
use std::path::PathBuf;

pub fn coord_binary() -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os("SAFEYOLO_COORD_TEST_BINARY")
            .expect("set SAFEYOLO_COORD_TEST_BINARY to the matching built safeyolo-coord"),
    );
    let output = std::process::Command::new(&path)
        .arg("--version")
        .output()
        .expect("run the selected Coord binary");
    assert!(output.status.success());
    let version = String::from_utf8(output.stdout).unwrap();
    assert!(
        version.contains(&format!("commit={}", env!("SAFEYOLO_BUILD_REVISION"))),
        "Coord input revision differs from this test: {version}"
    );
    assert!(
        version.contains(&format!("profile={}", env!("SAFEYOLO_BUILD_PROFILE"))),
        "Coord input profile differs from this test: {version}"
    );
    path
}
