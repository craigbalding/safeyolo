use super::*;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(windows)]
fn symlink(source: impl AsRef<Path>, destination: impl AsRef<Path>) -> std::io::Result<()> {
    let source = source.as_ref();
    let destination = destination.as_ref();
    let selected = if source.is_absolute() {
        source.to_owned()
    } else {
        destination.parent().unwrap().join(source)
    };
    if selected.is_dir() {
        std::os::windows::fs::symlink_dir(source, destination)
    } else {
        std::os::windows::fs::symlink_file(source, destination)
    }
}

struct Text;
impl Definitions for Text {
    fn inspect(&self, _kind: Kind, _bytes: &[u8]) -> Result<Inspection, String> {
        Ok(Inspection::default())
    }
    fn validate(
        &self,
        _kind: Kind,
        _bytes: &[u8],
        _inputs: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        Ok(())
    }
}

fn manifest(directory: &Path, source: &str) -> PathBuf {
    let path = directory.join("project.toml");
    fs::write(&path, format!("schema = '{SCHEMA}'\n{source}")).unwrap();
    path
}

#[test]
fn minimal_and_application_edits_need_neither_git_nor_deployment() {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("policy.toml"), "version='2.0'\n").unwrap();
    let path = manifest(
        project.path(),
        "[[definitions]]\nname='policy'\nkind='policy'\npath='policy.toml'\n",
    );
    let before = check(&path, Bindings::default(), &Text);
    assert_eq!(before.status(), "resolved", "{:?}", before.diagnostics);
    fs::write(project.path().join("application.py"), "print('changed')").unwrap();
    fs::create_dir(project.path().join(".git")).unwrap();
    fs::write(project.path().join(".git/HEAD"), "changed branch").unwrap();
    let after = check(&path, Bindings::default(), &Text);
    assert_eq!(before.definition_id, after.definition_id);
    assert_eq!(before.candidate_id, after.candidate_id);
    assert_eq!(before.files.len(), 2);
}

#[test]
fn shared_pinned_content_reproduces_without_copying_and_refuses_substitution() {
    let shared = tempfile::tempdir().unwrap();
    let bytes = b"Reviewed fixed definition\n";
    fs::write(shared.path().join("role.md"), bytes).unwrap();
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let source = format!(
        "[[definitions]]\nname='role'\nkind='contract'\nsource='central'\npath='role.md'\nsha256='{}'\n",
        digest(bytes)
    );
    let bindings = || Bindings {
        sources: BTreeMap::from([("central".into(), shared.path().to_owned())]),
        ..Bindings::default()
    };
    let a = check(&manifest(first.path(), &source), bindings(), &Text);
    let b = check(&manifest(second.path(), &source), bindings(), &Text);
    assert_eq!(a.status(), "resolved");
    assert_eq!(a.definition_id, b.definition_id);
    fs::write(shared.path().join("role.md"), "changed").unwrap();
    let changed = check(&first.path().join("project.toml"), bindings(), &Text);
    assert_eq!(changed.status(), "invalid");
    assert!(
        changed
            .diagnostics
            .iter()
            .any(|d| d.message.contains("identity mismatch"))
    );
    fs::remove_file(shared.path().join("role.md")).unwrap();
    assert_eq!(
        check(&first.path().join("project.toml"), bindings(), &Text).status(),
        "unresolved"
    );
}

#[test]
fn unpinned_external_input_is_retained_and_explicitly_needs_a_source_pin() {
    let shared = tempfile::tempdir().unwrap();
    fs::write(shared.path().join("role.md"), "role").unwrap();
    let project = tempfile::tempdir().unwrap();
    let path = manifest(
        project.path(),
        "[[definitions]]\nname='role'\nkind='contract'\nsource='central'\npath='role.md'\n",
    );
    let result = check(
        &path,
        Bindings {
            sources: BTreeMap::from([("central".into(), shared.path().to_owned())]),
            ..Bindings::default()
        },
        &Text,
    );
    assert_eq!(result.status(), "unresolved");
    assert_eq!(result.files["fixed:central:role.md"].bytes, b"role");
    assert!(result.diagnostics[0].message.contains(&digest(b"role")));
}

#[test]
fn imports_detect_cycles_duplicate_names_and_unknown_versions() {
    let project = tempfile::tempdir().unwrap();
    let path = manifest(
        project.path(),
        "[[definitions]]\nname='self'\nkind='project'\npath='project.toml'\n",
    );
    assert!(
        check(&path, Bindings::default(), &Text)
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cycle"))
    );
    manifest(
        project.path(),
        "[[definitions]]\nname='same'\nkind='contract'\npath='missing'\n[[definitions]]\nname='same'\nkind='contract'\npath='missing'\n",
    );
    assert_eq!(check(&path, Bindings::default(), &Text).status(), "invalid");
    fs::write(&path, "schema='safeyolo.project/v2'").unwrap();
    assert_eq!(check(&path, Bindings::default(), &Text).status(), "invalid");
}

#[test]
fn private_bindings_change_candidate_but_keep_portable_identity() {
    let project = tempfile::tempdir().unwrap();
    let path = manifest(
        project.path(),
        "[requirements.checkout]\nkind='workspace'\n[requirements.memory]\nkind='memory_mb'\nchoice='default'\nvalue_type='integer'\nvalue=512\n[requirements.model]\nkind='parameter'\nchoice='fixed'\nvalue='required-model'\n",
    );
    assert_eq!(
        check(&path, Bindings::default(), &Text).status(),
        "unresolved"
    );
    let local = |workspace: &str, memory: i64| Bindings {
        values: BTreeMap::from([
            ("checkout".into(), json!(workspace)),
            ("memory".into(), json!(memory)),
        ]),
        ..Bindings::default()
    };
    let a = check(&path, local("/work/first", 1024), &Text);
    let b = check(&path, local("/work/second", 2048), &Text);
    assert_eq!(a.status(), "resolved");
    assert_eq!(a.definition_id, b.definition_id);
    assert_ne!(a.candidate_id, b.candidate_id);
    assert_eq!(a.selections["memory"].origin, "local_binding");
    let mut invalid = local("/work/first", 1024);
    invalid
        .values
        .insert("model".into(), json!("cheaper-model"));
    assert!(
        check(&path, invalid, &Text)
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cannot change a fixed"))
    );
}

#[test]
fn symlinks_are_allowed_within_selected_roots_and_never_grant_a_new_root() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(project.path().join("original.md"), "reviewed").unwrap();
    fs::write(outside.path().join("outside.md"), "outside").unwrap();
    symlink("original.md", project.path().join("role.md")).unwrap();
    let path = manifest(
        project.path(),
        "[[definitions]]\nname='role'\nkind='contract'\npath='role.md'\n",
    );
    assert_eq!(
        check(&path, Bindings::default(), &Text).status(),
        "resolved"
    );
    fs::remove_file(project.path().join("role.md")).unwrap();
    symlink(
        outside.path().join("outside.md"),
        project.path().join("role.md"),
    )
    .unwrap();
    assert_eq!(
        check(&path, Bindings::default(), &Text).status(),
        "unresolved"
    );
    let bindings = Bindings {
        sources: BTreeMap::from([("selected-outside".into(), outside.path().to_owned())]),
        ..Bindings::default()
    };
    manifest(
        project.path(),
        &format!(
            "[[definitions]]\nname='role'\nkind='contract'\npath='role.md'\nsha256='{}'\n",
            digest(b"outside")
        ),
    );
    assert_eq!(check(&path, bindings, &Text).status(), "resolved");
}

#[test]
fn schema_rejects_hooks_private_source_values_and_wrong_binding_types() {
    let project = tempfile::tempdir().unwrap();
    let path = manifest(project.path(), "hooks=['touch /host']");
    assert_eq!(check(&path, Bindings::default(), &Text).status(), "invalid");
    manifest(
        project.path(),
        "[requirements.secret]\nkind='credential'\nchoice='fixed'\nvalue='provider-location'\n",
    );
    assert_eq!(check(&path, Bindings::default(), &Text).status(), "invalid");
    manifest(
        project.path(),
        "[requirements.memory]\nkind='memory_mb'\nvalue_type='integer'\n",
    );
    let bindings = Bindings {
        values: BTreeMap::from([("memory".into(), json!("1024"))]),
        ..Bindings::default()
    };
    assert_eq!(check(&path, bindings, &Text).status(), "invalid");
}

#[test]
fn parent_after_a_symlink_preserves_selected_filesystem_semantics() {
    let project = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::create_dir(shared.path().join("child")).unwrap();
    fs::write(project.path().join("role.md"), "selected local target").unwrap();
    fs::write(shared.path().join("role.md"), "selected shared target").unwrap();
    symlink(shared.path().join("child"), project.path().join("link")).unwrap();
    #[cfg(unix)]
    let (expected, selected, other) = (
        b"selected shared target".as_slice(),
        "fixed:central:role.md",
        "fixed:project:role.md",
    );
    #[cfg(windows)]
    let (expected, selected, other) = (
        b"selected local target".as_slice(),
        "fixed:project:role.md",
        "fixed:central:role.md",
    );
    // The Windows filesystem resolves `..` before following this link; Unix
    // traverses the link first. Check the fixture against native file access.
    assert_eq!(
        fs::read(project.path().join("link/../role.md")).unwrap(),
        expected
    );
    let path = manifest(
        project.path(),
        &format!(
            "[[definitions]]\nname='role'\nkind='contract'\npath='link/../role.md'\nsha256='{}'\n",
            digest(expected)
        ),
    );
    let bindings = Bindings {
        sources: BTreeMap::from([("central".into(), shared.path().to_owned())]),
        ..Bindings::default()
    };
    let result = check(&path, bindings, &Text);
    assert_eq!(result.status(), "resolved", "{:?}", result.diagnostics);
    assert_eq!(result.files[selected].bytes, expected);
    assert!(!result.files.contains_key(other));
}

#[test]
fn symlinked_project_imports_resolve_their_own_nested_source_and_detect_alias_cycles() {
    let project = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    let nested = "schema='safeyolo.project/v1'\n[[definitions]]\nname='role'\nkind='contract'\npath='role.md'\n";
    fs::write(shared.path().join("shared.toml"), nested).unwrap();
    fs::write(shared.path().join("role.md"), "shared role").unwrap();
    fs::write(project.path().join("role.md"), "wrong caller role").unwrap();
    symlink(
        shared.path().join("shared.toml"),
        project.path().join("shared.toml"),
    )
    .unwrap();
    let path = manifest(
        project.path(),
        &format!(
            "[[definitions]]\nname='shared'\nkind='project'\npath='shared.toml'\nsha256='{}'\n[pins]\n'central:role.md'='{}'\n",
            digest(nested.as_bytes()),
            digest(b"shared role")
        ),
    );
    let bindings = || Bindings {
        sources: BTreeMap::from([("central".into(), shared.path().to_owned())]),
        ..Bindings::default()
    };
    let result = check(&path, bindings(), &Text);
    assert_eq!(result.status(), "resolved", "{:?}", result.diagnostics);
    assert_eq!(result.files["fixed:central:role.md"].bytes, b"shared role");
    symlink("shared.toml", shared.path().join("alias.toml")).unwrap();
    fs::write(shared.path().join("shared.toml"), "schema='safeyolo.project/v1'\n[[definitions]]\nname='again'\nkind='project'\npath='alias.toml'\n").unwrap();
    manifest(
        project.path(),
        "[[definitions]]\nname='shared'\nkind='project'\npath='shared.toml'\n",
    );
    assert!(
        check(&path, bindings(), &Text)
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cycle"))
    );
}

#[test]
#[cfg(target_os = "linux")]
fn file_identities_preserve_non_unicode_bytes_and_literal_percent_names() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let project = tempfile::tempdir().unwrap();
    let mut entries = String::new();
    for (name, filename, content) in [
        ("first", b"role\xff.md".to_vec(), b"first".as_slice()),
        ("second", b"role\xfe.md".to_vec(), b"second".as_slice()),
        ("literal", b"role%FF.md".to_vec(), b"literal".as_slice()),
    ] {
        let filename = OsString::from_vec(filename);
        fs::write(project.path().join(&filename), content).unwrap();
        symlink(filename, project.path().join(format!("{name}.md"))).unwrap();
        entries.push_str(&format!(
            "[[definitions]]\nname='{name}'\nkind='contract'\npath='{name}.md'\n"
        ));
    }
    let result = check(
        &manifest(project.path(), &entries),
        Bindings::default(),
        &Text,
    );
    assert_eq!(result.status(), "resolved", "{:?}", result.diagnostics);
    assert_eq!(result.files["fixed:project:role%FF.md"].bytes, b"first");
    assert_eq!(result.files["fixed:project:role%FE.md"].bytes, b"second");
    assert_eq!(result.files["fixed:project:role%25FF.md"].bytes, b"literal");
}

#[test]
fn fixed_and_local_definitions_have_distinct_file_identity_scopes() {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("local:service.yaml"), "fixed").unwrap();
    fs::write(project.path().join("service.yaml"), "local").unwrap();
    let path = manifest(
        project.path(),
        &format!(
            "[[definitions]]\nname='fixed'\nkind='service'\nsource='local'\npath='local:service.yaml'\nsha256='{}'\n[requirements.reports]\nkind='service'\n",
            digest(b"fixed")
        ),
    );
    let bindings = Bindings {
        sources: BTreeMap::from([("local".into(), project.path().to_owned())]),
        services: BTreeMap::from([(
            "reports".into(),
            LocalFile {
                source: "local".into(),
                path: "service.yaml".into(),
            },
        )]),
        ..Bindings::default()
    };
    let result = check(&path, bindings, &Text);
    assert_eq!(result.status(), "resolved", "{:?}", result.diagnostics);
    assert_eq!(
        result.files["fixed:local:local:service.yaml"].bytes,
        b"fixed"
    );
    assert_eq!(result.files["local:local:service.yaml"].bytes, b"local");
}
