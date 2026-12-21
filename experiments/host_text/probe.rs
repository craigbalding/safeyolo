// Compile the checkout's exact file verifier with a small error-type adapter.
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
type Result<T> = std::result::Result<T, String>;
#[macro_export]
macro_rules! new_error { ($($arg:tt)*) => { format!($($arg)*) }; }
#[allow(dead_code)]
#[path = "../../jobs/hyperlight-host/vendor/hyperlight-host/src/sandbox/snapshot/file/digest.rs"]
mod digest;

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let mut file = File::open(&args[2])?;
    if args[1] == "verify" || args[1] == "read" {
        let start = std::time::Instant::now();
        if args[1] == "verify" {
            digest::verify_blob_file("fixture", &mut file, &args[3])
                .map_err(std::io::Error::other)?;
        } else {
            let mut buf = [0; 65536];
            while file.read(&mut buf)? != 0 {
                std::hint::black_box(&buf);
            }
        }
        println!("{}", start.elapsed().as_nanos());
        return Ok(());
    }
    // Fixed-workload baseline only. No shell, regex engine or guest ABI.
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut line = Vec::new();
    let mut input = BufReader::new(file);
    while input.read_until(b'\n', &mut line)? > 0 {
        match args[1].as_str() {
            "grep" if !line.starts_with(b"timeout=") => (),
            "sed" | "batch" if line == b"timeout=30\n" => out.write_all(b"timeout=120\n")?,
            "batch" if line == b"retries=2\n" => out.write_all(b"retries=5\n")?,
            "grep" | "sed" | "batch" => out.write_all(&line)?,
            _ => panic!("unknown operation"),
        }
        line.clear();
    }
    out.flush()
}
