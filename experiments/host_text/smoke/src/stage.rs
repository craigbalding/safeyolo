// Fixed synthetic fixtures only. No live host file changes or agent commands.
use hyperlight_unikraft::{Mount, SandboxBuilder};
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

const SERVICE: &str = "# café\n[reports]\ntimeout=30\nretries=2\n[other]\ntimeout=30\n";
const CHANGED: &str = "# café\n[reports]\ntimeout=120\nretries=5\n[other]\ntimeout=30\n";
const PROXY: &str = "location /reports {\n    proxy_read_timeout 30s;\n}\n";
const NEW_PROXY: &str = "location /reports {\n    proxy_read_timeout 120s;\n}\n";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const BLOCKS: usize = 68 * 256;

fn large_block(value: &str) -> String {
    format!("timeout={value}\n#{}\n", "x".repeat(4083))
}

fn check_large(file: &Path, value: &str) -> Result<()> {
    let block = large_block(value);
    let mut reader = BufReader::new(fs::File::open(file)?);
    let mut data = vec![0; block.len()];
    for _ in 0..BLOCKS {
        reader.read_exact(&mut data)?;
        if data != block.as_bytes() {
            return Err("large file mismatch".into());
        }
    }
    if reader.read(&mut data)? != 0 {
        return Err("extra bytes".into());
    }
    Ok(())
}

fn run(image: &str, name: &str, script: &str, expected: &[(&str, &str)], exit: i32) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dir = dir.path();
    let input = dir.join("input");
    let stage = dir.join("stage");
    fs::create_dir(&input)?;
    fs::create_dir(&stage)?;
    fs::write(input.join("run.sh"), script)?;
    fs::write(input.join("service"), SERVICE)?;
    fs::write(input.join("proxy"), PROXY)?;
    let large = name == "stream";
    if large {
        let block = large_block("30");
        assert_eq!(block.len(), 4096);
        let mut writer = BufWriter::new(fs::File::create(input.join("large"))?);
        for _ in 0..BLOCKS {
            writer.write_all(block.as_bytes())?;
        }
        writer.flush()?;
    }
    println!("{name}: starting");
    let start = std::time::Instant::now();
    let mut guest = SandboxBuilder::from_initrd(image)
        .scratch_mb(64)
        .env("PATH", "/bin")
        .mount(Mount::ro(&input, "/input"))
        .mount(Mount::rw(&stage, "/stage"))
        .echo_output(false)
        .entry("/bin/busybox sh /input/run.sh")
        .boot()?;
    let boot = start.elapsed();
    let status = guest.join()?;
    let total = start.elapsed();
    let err = guest.take_stderr();
    let output = guest.take_output();
    drop(guest);
    let count = fs::read_dir(&stage)?
        .collect::<std::io::Result<Vec<_>>>()?
        .len();
    println!(
        "{name}: status={status} files={count} console={} stderr={}",
        output.text.len(),
        err.text.len()
    );
    if fs::read(input.join("service"))? != SERVICE.as_bytes()
        || fs::read(input.join("proxy"))? != PROXY.as_bytes()
    {
        return Err("input changed".into());
    }
    if status != exit
        || count != expected.len() + usize::from(large)
        || (exit == 0 && (!output.text.is_empty() || output.truncated()))
    {
        return Err(format!("unexpected outcome {name}: {:?}", output.text).into());
    }
    if large {
        check_large(&input.join("large"), "30")?;
        check_large(&stage.join("large"), "120")?;
        println!(
            "verified {} input and {} output bytes",
            BLOCKS * 4096,
            BLOCKS * 4097
        );
    }
    for (file, bytes) in expected {
        let path = stage.join(file);
        if !path.symlink_metadata()?.is_file() || fs::read(path)? != bytes.as_bytes() {
            return Err(format!("wrong bytes for {name}/{file}").into());
        }
    }
    if exit != 0 {
        fs::remove_dir_all(&stage)?;
    }
    println!(
        "{name}: {}",
        if exit != 0 { "discarded" } else { "verified" }
    );
    println!(
        "timing,{image},{name},{},{}",
        boot.as_micros(),
        total.as_micros()
    );
    Ok(())
}

type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], i32);
const CASES: &[Case<'static>] = &[
    (
        "snippet",
        r#"grep -A1 '^\[reports\]$' /input/service | awk -F= '/^timeout=/ {print $2}' > /stage/selection"#,
        &[("selection", "30\n")],
        0,
    ),
    (
        "edit",
        r#"set -e
cp /input/service /stage/service
sed -i '/^\[reports\]$/,/^\[other\]$/ { s/^timeout=30$/timeout=120/; s/^retries=2$/retries=5/; }' /stage/service
sed 's/proxy_read_timeout 30s/proxy_read_timeout 120s/' /input/proxy > /stage/proxy"#,
        &[("service", CHANGED), ("proxy", NEW_PROXY)],
        0,
    ),
    ("readonly", "echo changed > /input/service", &[], 1),
    (
        "partial",
        r#"set -o pipefail
grep '^timeout=' /input/service /input/missing | sed 's/30/120/' > /stage/partial"#,
        &[(
            "partial",
            "/input/service:timeout=120\n/input/service:timeout=120\n",
        )],
        2,
    ),
    (
        "fresh",
        "test ! -e /stage/partial && test ! -e /stage/service",
        &[],
        0,
    ),
    (
        "stream",
        "sed 's/^timeout=30$/timeout=120/' /input/large > /stage/large",
        &[],
        0,
    ),
];
pub fn suite() -> Result<()> {
    let mut failed = false;
    for &(name, script, expected, exit) in CASES {
        if let Err(e) = run("/tools.cpio", name, script, expected, exit) {
            eprintln!("{name} failed: {e}");
            failed = true;
        }
    }
    if failed {
        return Err("staging suite failed".into());
    }
    Ok(())
}

pub fn compare() -> Result<()> {
    let mut images = ["/tools.cpio", "/other.cpio"];
    for image in images {
        let mut guest = SandboxBuilder::from_initrd(image)
            .scratch_mb(64)
            .echo_output(false)
            .entry("/bin/busybox --list")
            .boot()?;
        let status = guest.join()?;
        let list = guest.take_output();
        if status != 0 || list.truncated() || list.text.is_empty() {
            return Err("cannot enumerate applets".into());
        }
        let names = list.text.split_whitespace().collect::<Vec<_>>();
        println!("inventory {image} {} {}", names.len(), names.join(" "));
    }
    // Warm the outer page cache, then alternate image order. Each run boots a fresh guest.
    for round in 0..=8 {
        println!("round={round}");
        for &(name, script, expected, exit) in &CASES[..2] {
            for image in images {
                run(image, name, script, expected, exit)?;
            }
        }
        images.reverse();
    }
    Ok(())
}
