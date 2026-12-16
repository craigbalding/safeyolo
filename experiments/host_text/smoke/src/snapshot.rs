// Fixed fixtures only. A single in-memory snapshot, no mounts or request data at capture.
use hyperlight_unikraft::{AppSandbox, Error, Mount, SandboxBuilder};
use std::{fs, time::Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn fresh(image: &str) -> SandboxBuilder {
    SandboxBuilder::from_initrd(image)
        .scratch_mb(64)
        .entry("/usr/local/bin/hl_bashdriver")
        .env("PATH", "/bin")
        .echo_output(false)
}

fn check(g: &mut AppSandbox, script: &str, expected: &str, stderr: &str, fail: bool) -> Result<()> {
    let result = g.run(script);
    // take_output also clears stderr.
    let err = g.take_stderr();
    let out = g.take_output();
    if !(matches!(result, Err(Error::CallFailed { .. })) && fail || result.is_ok() && !fail)
        || out.truncated()
        || err.truncated()
        || out.text != expected
        || err.text != stderr
    {
        return Err(format!(
            "unexpected {result:?} console={:?} stderr={:?}",
            out.text, err.text
        )
        .into());
    }
    Ok(())
}

pub(super) fn clean_snapshot(
    image: &str,
) -> Result<std::sync::Arc<hyperlight_host::sandbox::snapshot::Snapshot>> {
    let mut guest = fresh(image).boot()?;
    if !guest.has_driver() {
        return Err("BusyBox command driver is unavailable".into());
    }
    let snapshot = guest.snapshot()?;
    drop(guest);
    Ok(snapshot)
}

pub fn suite(image: &str) -> Result<()> {
    let start = Instant::now();
    let mut template = fresh(image).boot()?;
    assert!(template.has_driver());
    let boot = start.elapsed();
    let snapshot = template.snapshot()?;
    drop(template);
    println!(
        "template boot_us={} ready_and_dropped_us={}",
        boot.as_micros(),
        start.elapsed().as_micros()
    );
    let restore = || SandboxBuilder::from_snapshot(snapshot.clone()).echo_output(false);
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("marker"), "private\n")?;
    let mut dirty = restore().mount(Mount::rw(dir.path(), "/stage")).boot()?;
    check(
        &mut dirty,
        "export MARKER=dirty && cd /tmp && echo dirty > /tmp/marker && cat /stage/marker",
        "private\n",
        "",
        false,
    )?;
    check(
        &mut dirty,
        r#"test "$MARKER" = dirty && test "$PWD" = /tmp && cat marker"#,
        "dirty\n",
        "",
        false,
    )?;
    check(
        &mut dirty,
        "echo failure >&2; false",
        "failure\n",
        "failure\n",
        true,
    )?;
    // Intentionally leave both output buffers populated when discarding the guest.
    assert!(matches!(
        dirty.run("echo stale; echo stale-error >&2; false"),
        Err(Error::CallFailed { .. })
    ));
    drop(dirty);
    let mut clean = restore().boot()?;
    check(
        &mut clean,
        r#"test -z "$MARKER" && test "$PWD" != /tmp && test ! -e /tmp/marker && test ! -e /stage/marker && echo clean"#,
        "clean\n",
        "",
        false,
    )?;
    drop(clean);
    let mut readonly = restore().mount(Mount::ro(dir.path(), "/input")).boot()?;
    assert!(matches!(
        readonly.run("echo changed > /input/marker"),
        Err(Error::CallFailed { .. })
    ));
    drop(readonly);
    assert_eq!(fs::read_to_string(dir.path().join("marker"))?, "private\n");
    println!("isolation verified after failed call and read-only input verified");
    println!("round,mode,case,ready_us,total_us");
    for round in 0..=8 {
        for case in ["snippet", "edit"] {
            for warm in [round % 2 == 1, round % 2 == 0] {
                let mode = if warm { "restore" } else { "fresh" };
                let input = tempfile::tempdir()?;
                let stage = tempfile::tempdir()?;
                let tag = format!("{mode}-{case}-{round}");
                let data = format!("name={tag}\ntimeout=30\n");
                fs::write(input.path().join("conf"), &data)?;
                let begin = Instant::now();
                let mut builder = if warm { restore() } else { fresh(image) };
                builder = builder.mount(Mount::ro(input.path(), "/input"));
                if case == "edit" {
                    builder = builder.mount(Mount::rw(stage.path(), "/stage"));
                }
                let mut guest = builder.boot()?;
                let ready = begin.elapsed();
                let (cmd, expected) = if case == "snippet" {
                    (
                        "test ! -e /stage/conf && grep '^name=' /input/conf | awk -F= '{print $2}'",
                        format!("{tag}\n"),
                    )
                } else {
                    (
                        "sed 's/^timeout=30$/timeout=120/' /input/conf > /stage/conf",
                        String::new(),
                    )
                };
                check(&mut guest, cmd, &expected, "", false)?;
                let total = begin.elapsed();
                drop(guest);
                assert_eq!(fs::read_to_string(input.path().join("conf"))?, data);
                if case == "edit" {
                    assert_eq!(
                        fs::read_to_string(stage.path().join("conf"))?,
                        data.replace("timeout=30", "timeout=120")
                    );
                }
                println!(
                    "{round},{mode},{case},{},{}",
                    ready.as_micros(),
                    total.as_micros()
                );
            }
        }
    }
    Ok(())
}
