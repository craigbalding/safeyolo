use safeyolo_operator_cli::process_signals;
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn process_event_child() {
    let Ok(scenario) = std::env::var("SAFEYOLO_TEST_PROCESS_EVENT") else {
        return;
    };
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::*;
        let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        assert_ne!(unsafe { AllocConsole() }, 0);
        assert_ne!(unsafe { SetStdHandle(STD_OUTPUT_HANDLE, stdout) }, 0);
        assert_ne!(unsafe { SetStdHandle(STD_ERROR_HANDLE, stderr) }, 0);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut interrupt = process_signals::interrupt().unwrap();
            let mut terminate = process_signals::terminate().unwrap();
            let mut reload = process_signals::reload().unwrap();
            let mut second = match scenario.as_str() {
                "interrupt" => process_signals::interrupt().unwrap(),
                "terminate" => process_signals::terminate().unwrap(),
                "reload" => process_signals::reload().unwrap(),
                _ => panic!("unknown process event"),
            };
            #[cfg(unix)]
            {
                let event = match scenario.as_str() {
                    "interrupt" => libc::SIGINT,
                    "terminate" => libc::SIGTERM,
                    "reload" => libc::SIGHUP,
                    _ => unreachable!(),
                };
                assert_eq!(unsafe { libc::kill(std::process::id() as i32, event) }, 0);
            }
            #[cfg(windows)]
            {
                use windows_sys::Win32::System::Console::*;
                let event = match scenario.as_str() {
                    "interrupt" => CTRL_C_EVENT,
                    "reload" => CTRL_BREAK_EVENT,
                    _ => unreachable!(),
                };
                assert_ne!(unsafe { GenerateConsoleCtrlEvent(event, 0) }, 0);
            }
            let selected = match scenario.as_str() {
                "interrupt" => &mut interrupt,
                "terminate" => &mut terminate,
                "reload" => &mut reload,
                _ => unreachable!(),
            };
            let received = tokio::time::timeout(Duration::from_secs(3), async {
                assert_eq!(selected.recv().await, Some(()));
                assert_eq!(second.recv().await, Some(()));
            })
            .await;
            assert!(received.is_ok(), "registered subscribers missed {scenario}");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), async {
                    tokio::select! {
                        _ = interrupt.recv() => (),
                        _ = terminate.recv() => (),
                        _ = reload.recv() => (),
                    }
                })
                .await
                .is_err(),
                "event was repeated or delivered to an unrelated receiver"
            );
            eprintln!("observed {scenario} in both registered receivers");
        });
}

#[test]
fn native_events_reach_registered_receivers() {
    #[cfg(unix)]
    let scenarios = ["interrupt", "terminate", "reload"];
    #[cfg(windows)]
    let scenarios = ["interrupt", "reload"];
    for scenario in scenarios {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "process_event_child", "--nocapture"])
            .env("SAFEYOLO_TEST_PROCESS_EVENT", scenario)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::DETACHED_PROCESS;
            command.creation_flags(DETACHED_PROCESS);
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{scenario}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("observed {scenario} in both registered receivers"))
        );
    }
}
