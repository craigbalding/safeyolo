// Fixed synthetic inputs only. The command runs once in a disposable guest.
// No path in the request can name an input on the machine running the probe.
use hyperlight_unikraft::{Mount, SandboxBuilder};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SERVICE: &str = "# café\n[reports]\ntimeout=30\nretries=2\n[other]\ntimeout=30\n";
const PROXY: &str = "location /reports {\n    proxy_read_timeout 30s;\n}\n";
const INPUTS: &[(&str, &str)] = &[
    ("service.conf", SERVICE),
    ("proxy.conf", PROXY),
    ("labels.txt", "beta\nalpha\nbeta"),
];

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// Escape each line before diffing, including CR, terminal escapes and literal
// backslashes. Keep LF framing so the diff knows when the last LF is missing.
fn display(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\n' | '\'' | '"' => out.push(c),
            _ => out.extend(c.escape_debug()),
        }
    }
    out
}

struct Change {
    name: &'static str,
    before: String,
    after: String,
    diff: String,
}

fn collect(input: &Path, stage: &Path) -> Result<Vec<Change>> {
    let entries = fs::read_dir(stage)?.collect::<std::io::Result<Vec<_>>>()?;
    if entries.len() != INPUTS.len() {
        return Err("unexpected staged file set".into());
    }
    let mut changes = Vec::new();
    for &(name, original) in INPUTS {
        if fs::read(input.join(name))? != original.as_bytes() {
            return Err("snapshot changed".into());
        }
        let path = stage.join(name);
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err("expected independent regular files".into());
        }
        let candidate = fs::read_to_string(path)?;
        if candidate.contains('\0') {
            return Err("binary candidate".into());
        }
        if original == candidate {
            continue;
        }
        let diff = TextDiff::from_lines(&display(original), &display(&candidate))
            .unified_diff()
            .header(&format!("a/{name}"), &format!("b/{name}"))
            .to_string();
        changes.push(Change {
            name,
            before: digest(original.as_bytes()),
            after: digest(candidate.as_bytes()),
            diff,
        });
    }
    Ok(changes)
}

fn execute(image: &str, script: &str) -> Result<Vec<Change>> {
    let tmp = tempfile::tempdir()?;
    let input = tmp.path().join("input");
    let stage = tmp.path().join("stage");
    fs::create_dir(&input)?;
    fs::create_dir(&stage)?;
    for &(name, data) in INPUTS {
        fs::write(input.join(name), data)?;
        fs::write(stage.join(name), data)?;
    }
    fs::write(
        input.join("run.sh"),
        format!("set -e\nset -o pipefail\n{script}\n"),
    )?;
    let mut guest = SandboxBuilder::from_initrd(image)
        .scratch_mb(64)
        .env("PATH", "/bin")
        .mount(Mount::ro(&input, "/input"))
        .mount(Mount::rw(&stage, "/stage"))
        .echo_output(false)
        .output_limit(0)
        .entry("/bin/busybox sh /input/run.sh")
        .boot()?;
    let status = guest.join()?;
    let stderr = guest.take_stderr();
    drop(guest);
    if status != 0 {
        return Err(format!("guest exit {status}, discarded stage").into());
    }
    if stderr.truncated() || !stderr.text.is_empty() {
        return Err("guest diagnostics, discarded stage".into());
    }
    collect(&input, &stage)
}

fn review(intent: &str, script: &str, changes: &[Change]) {
    println!("PREVIEW ONLY   synthetic files   {} changed", changes.len());
    println!("Intent {:?}", intent);
    if changes.is_empty() {
        println!("No byte changes. No proposal.");
        return;
    }
    let mut files = Vec::new();
    for change in changes {
        print!("{}", change.diff);
        files.push(serde_json::json!({
            "path":change.name, "original_sha256":change.before,"candidate_sha256":change.after
        }));
    }
    let manifest = serde_json::json!({
        "intent":intent, "script_sha256":digest(script.as_bytes()), "files":files,
    });
    println!("Manifest {manifest}");
}

pub fn main(args: &[String]) -> Result<()> {
    match args {
        [image, intent, path] => {
            let script = fs::read_to_string(path)?;
            let changes = execute(image, &script)?;
            review(intent, &script, &changes);
            Ok(())
        }
        [image] => cases(image),
        _ => Err("preview IMAGE [INTENT SCRIPT_FILE]".into()),
    }
}

fn cases(image: &str) -> Result<()> {
    let script = include_str!("../reports.sh");
    let changes = execute(image, script)?;
    review("Raise report timeouts and retries", script, &changes);
    assert_eq!(changes.len(), 2);
    assert_eq!(
        changes[0].after,
        digest(
            SERVICE
                .replacen("timeout=30\nretries=2", "timeout=120\nretries=5", 1)
                .as_bytes()
        )
    );
    assert_eq!(
        changes[1].after,
        digest(PROXY.replace("30s", "120s").as_bytes())
    );
    let cases = [
        (
            "toolkit",
            include_str!("../toolkit.sh"),
            "alpha\n\tindent\n",
        ),
        (
            "sort",
            "sort /input/labels.txt | uniq | tr a-z A-Z > /stage/labels.txt",
            "ALPHA\nBETA\n",
        ),
        (
            "quote",
            r#"printf '%s' 'café $HOME "ok"' > /stage/labels.txt"#,
            r#"café $HOME "ok""#,
        ),
        (
            "crlf",
            r#"printf 'one\r\ntwo\r\n' > /stage/labels.txt"#,
            "one\r\ntwo\r\n",
        ),
        (
            "fields",
            r#"grep -E '^(timeout|retries)=[0-9]+$' /input/service.conf | head -n 2 | cut -d= -f2 | xargs printf '%s +' > /stage/labels.txt"#,
            "30 +2 +",
        ),
    ];
    for (name, script, expected) in cases {
        println!("testing {name}");
        let changes = execute(image, script)?;
        assert_eq!(changes.len(), 1, "{name}");
        assert_eq!(changes[0].name, "labels.txt");
        assert_eq!(
            changes[0].after,
            digest(expected.as_bytes()),
            "{name}: {}",
            changes[0].diff
        );
        println!("verified {name}");
    }
    assert!(execute(image, "sed -i 's/absent/none/' /stage/service.conf")?.is_empty());
    println!("verified no-op");
    for (name, script, reason) in [
        (
            "GNU grep -P",
            "grep -P timeout /input/service.conf > /stage/service.conf",
            "guest exit",
        ),
        ("diagnostic", "echo warning >&2", "guest diagnostics"),
        (
            "partial",
            "grep timeout /input/service.conf /input/missing | sed s/30/50/ > /stage/service.conf",
            "guest exit 2",
        ),
        (
            "extra",
            "cp /input/service.conf /stage/extra",
            "unexpected staged file set",
        ),
        (
            "deleted",
            "rm /stage/service.conf",
            "unexpected staged file set",
        ),
        (
            "invalid",
            "sed -i 's/abc' /stage/service.conf",
            "guest exit",
        ),
    ] {
        let error = execute(image, script).err().ok_or("unexpected proposal")?;
        assert!(error.to_string().contains(reason), "{name}: {error}");
        println!("rejected {name}: {error}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixtures() -> (tempfile::TempDir, tempfile::TempDir) {
        let input = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        for &(name, data) in INPUTS {
            for dir in [&input, &stage] {
                fs::write(dir.path().join(name), data).unwrap();
            }
        }
        (input, stage)
    }

    #[test]
    fn exact_bytes_and_display() {
        let (input, stage) = fixtures();
        let bytes = b"\x1b[31mred\r\n";
        fs::write(stage.path().join("labels.txt"), bytes).unwrap();
        let changes = collect(input.path(), stage.path()).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].before, digest(b"beta\nalpha\nbeta"));
        assert_eq!(changes[0].after, digest(bytes));
        assert!(changes[0].diff.contains("No newline at end of file"));
        assert!(!changes[0].diff.contains(['\x1b', '\r']));
        assert_ne!(display("\r"), display("\\r"));
    }

    #[test]
    fn reject_invalid_outputs_even_after_valid_edit() {
        let (input, stage) = fixtures();
        fs::write(stage.path().join("service.conf"), "valid").unwrap();
        let path = stage.path().join("labels.txt");
        for bad in [b"\x00", b"\xff"] {
            fs::write(&path, bad).unwrap();
            assert!(collect(input.path(), stage.path()).is_err());
        }
        fs::remove_file(&path).unwrap();
        symlink(input.path().join("labels.txt"), &path).unwrap();
        assert!(collect(input.path(), stage.path()).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(input.path().join("labels.txt"), &path).unwrap();
        assert!(collect(input.path(), stage.path()).is_err());
    }

    #[test]
    fn renamed_or_stale() {
        let (input, stage) = fixtures();
        fs::write(input.path().join("service.conf"), "different").unwrap();
        assert!(collect(input.path(), stage.path()).is_err());
        let (input, stage) = fixtures();
        fs::rename(stage.path().join("proxy.conf"), stage.path().join("new")).unwrap();
        assert!(collect(input.path(), stage.path()).is_err());
    }
}
