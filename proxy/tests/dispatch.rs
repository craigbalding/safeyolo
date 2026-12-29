use safeyolo_proxy::dispatch::*;
use serde_json::{Value, json};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{fs, path::PathBuf};

fn source() -> Value {
    json!({"version":1,"period":{"kind":"daily","start":"2026-08-29","end":"2026-08-29"},
        "sections":[{"kind":"shipped","items":[{"theme":"Evidence boundaries","title":"Structured completion notes",
            "body":["Bounded nominations retain canonical attribution."],"attribution":"forge_implementation_discovery",
            "evidence":[{"kind":"issue","label":"Issue #437","url":"https://github.com/craigbalding/safeyolo/issues/437"}]}]}]})
}

fn files(value: &Value) -> Vec<GeneratedFile> {
    generate_files(&parse_manifest(&value.to_string()).unwrap()).unwrap()
}

#[test]
fn writer_is_atomic_idempotent_contained_and_truthful() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("site");
    let absent = directory.path().join("absent");
    assert!(
        write_generated_files(&absent, &[], false)
            .unwrap()
            .is_empty()
    );
    assert!(!absent.exists());
    let generated = files(&source());
    assert!(write_generated_files(&root, &generated, true).is_err());
    assert!(!root.exists());
    assert_eq!(
        write_generated_files(&root, &generated, false).unwrap(),
        vec![PathBuf::from("dispatch/2026-08-29.md")]
    );
    assert!(
        write_generated_files(&root, &generated, false)
            .unwrap()
            .is_empty()
    );
    assert!(
        write_generated_files(&root, &generated, true)
            .unwrap()
            .is_empty()
    );
    let target = root.join(&generated[0].relative_path);
    let original = fs::read(&target).unwrap();
    let changed = vec![GeneratedFile {
        relative_path: generated[0].relative_path.clone(),
        content: "corrected\n".into(),
    }];
    assert!(write_generated_files(&root, &changed, true).is_err());
    assert_eq!(fs::read(&target).unwrap(), original);
    for path in [
        "../outside.md",
        "topics/nested/out.md",
        "dispatch/out.json",
        "/topics/out.md",
    ] {
        assert!(
            write_generated_files(
                &root,
                &[GeneratedFile {
                    relative_path: path.into(),
                    content: "safe\n".into()
                }],
                false
            )
            .is_err()
        );
    }
    let link = directory.path().join("linked-site");
    symlink(&root, &link).unwrap();
    assert!(write_generated_files(&link, &generated, false).is_err());
    let outside = directory.path().join("outside.md");
    fs::write(&outside, b"outside\n").unwrap();
    fs::remove_file(&target).unwrap();
    symlink(&outside, &target).unwrap();
    assert!(write_generated_files(&root, &generated, false).is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"outside\n");
    fs::remove_file(&target).unwrap();
    fs::write(&target, &original).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        let parent = target.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o555)).unwrap();
        let result = write_generated_files(&root, &changed, false);
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), original);
        assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    }
    let source_file = directory.path().join("manifest.json");
    fs::write(&source_file, source().to_string()).unwrap();
    let link = directory.path().join("source-link.json");
    symlink(&source_file, &link).unwrap();
    assert!(load_manifest(&link).is_err());
}
