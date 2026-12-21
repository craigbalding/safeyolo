use serde_json::Value;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Forwarder(Child);
impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait<T>(mut observe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(result) = observe() {
            return result;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for relay evidence"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn missing_context_and_unwritable_slot_recover_on_the_original_run_while_idle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let id = "0102030405060708090a0b0c0d0e0f10";
    let context = path.join("context.json");
    let listener = path.join("guest-proxy-listener.json");
    let failure = path.join("guest-proxy-failure.json");
    let boot = path.join("boot.log");
    fs::create_dir(&failure).unwrap(); // Atomic replacement will fail even under root.
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(env!("CARGO_BIN_EXE_safeyolo-guest"))
        .env("SAFEYOLO_RELAY_RUN_ID", id)
        .arg("--context")
        .arg(&context)
        .arg("--records")
        .arg(path.join("commands"))
        .arg("proxy-forwarder")
        .arg(port.to_string())
        .arg(path.join("absent.sock"))
        .arg("/bin/true")
        .stderr(Stdio::from(fs::File::create(&boot).unwrap()))
        .spawn()
        .unwrap();
    let _forwarder = Forwarder(child);
    let bind: Value = wait(|| serde_json::from_slice(&fs::read(&listener).ok()?).ok());
    assert_eq!(bind["generation"], id);
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    // Publishing a later host context must never relabel the first run's records.
    fs::write(
        &context,
        br#"{"generation":"20202020202020202020202020202020"}"#,
    )
    .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    let impaired = format!("guest-proxy-recording {id} impaired");
    wait(|| {
        fs::read_to_string(&boot)
            .ok()?
            .contains(&impaired)
            .then_some(())
    });
    thread::sleep(Duration::from_millis(1100));
    fs::remove_dir(&failure).unwrap();
    let recovered: Value = wait(|| serde_json::from_slice(&fs::read(&failure).ok()?).ok());
    assert_eq!(recovered["generation"], id);
    assert_eq!(recovered["errno"], libc::ENOENT);
    assert_eq!(recovered["retries"], 20);
    assert!(recovered["observed_at"].as_f64() > bind["observed_at"].as_f64());
    wait(|| {
        fs::read_to_string(&boot)
            .ok()?
            .contains(&format!("guest-proxy-recording {id} restored"))
            .then_some(())
    });
    assert_eq!(
        fs::read_to_string(&boot)
            .unwrap()
            .matches(&impaired)
            .count(),
        1
    );
}
