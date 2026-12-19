//! Test-only hooks copied into a disposable source tree by policy_accounting.py.
//! This module is never part of a normal proxy build.

use std::{
    fs::OpenOptions,
    io::Write,
    path::Path,
    sync::{Mutex, OnceLock},
};

tokio::task_local! { static SCHEDULER: &'static str; }

pub(crate) async fn scheduler_scope<T>(
    site: &'static str,
    action: impl std::future::Future<Output = T>,
) -> T {
    SCHEDULER
        .scope(site, async {
            event("scheduler_check", "enter");
            action.await
        })
        .await
}

thread_local! { static WATCHER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static ISSUED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static COORD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static APPROVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static DESKTOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }

pub(crate) struct DesktopScope(Option<&'static str>);
pub(crate) fn desktop_scope(site: &'static str) -> DesktopScope {
    let scope = DesktopScope(DESKTOP.with(|scope| scope.replace(Some(site))));
    event("desktop_check", "enter");
    scope
}
impl Drop for DesktopScope {
    fn drop(&mut self) {
        DESKTOP.with(|scope| scope.set(self.0));
    }
}

pub(crate) struct ApprovalScope(bool);
pub(crate) fn approval_scope() -> ApprovalScope {
    let scope = ApprovalScope(APPROVAL.with(|scope| scope.replace(true)));
    event("approval_check", "enter");
    scope
}
impl Drop for ApprovalScope {
    fn drop(&mut self) {
        APPROVAL.with(|scope| scope.set(self.0));
    }
}

thread_local! { static GATEWAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

pub(crate) struct GatewayScope(bool);
pub(crate) fn gateway_scope() -> GatewayScope {
    let scope = GatewayScope(GATEWAY.with(|scope| scope.replace(true)));
    event("gateway_check", "enter");
    scope
}
impl Drop for GatewayScope {
    fn drop(&mut self) {
        GATEWAY.with(|scope| scope.set(self.0));
    }
}

pub(crate) struct CoordScope(bool);
pub(crate) fn coord_scope() -> CoordScope {
    let scope = CoordScope(COORD.with(|scope| scope.replace(true)));
    event("coord_check", "enter");
    scope
}
impl Drop for CoordScope {
    fn drop(&mut self) {
        COORD.with(|scope| scope.set(self.0));
    }
}

// Set the scope on each executing poll. A suspended task must not leave
// thread-local authority accounting on an unrelated task's executor thread.
pub(crate) async fn coord_future<F: std::future::Future>(site: &'static str, future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        let _scope = coord_scope();
        event("coord_handler", site);
        let result = future.as_mut().poll(context);
        if result.is_ready() {
            event("coord_cycle_complete", site);
        }
        result
    })
    .await
}

// Sensitivity controls run only in the disposable instrumented fixture. The
// indirect case reconstructs a real Policy during the live caller recheck.
pub(crate) fn coord_regression(site: &str) {
    if !COORD.with(|scope| scope.get()) {
        return;
    }
    let Ok(regression) = std::env::var("SAFEYOLO_POLICY_ACCOUNTING_REGRESSION") else {
        return;
    };
    let path = std::env::var_os("SAFEYOLO_POLICY_ACCOUNTING_SOURCE").unwrap();
    match (site, regression.as_str()) {
        ("work", "direct_read") => {
            let _ = read_to_string(path).expect("intentional authorization read");
        }
        ("run_check", "indirect_compile") => {
            let _ = crate::policy::Policy::from_native_path(Path::new(&path))
                .expect("intentional authorization reconstruction");
        }
        _ => {}
    }
}

pub(crate) struct WatcherScope(bool);
pub(crate) fn watcher_scope() -> WatcherScope {
    WatcherScope(WATCHER.with(|scope| scope.replace(true)))
}
impl Drop for WatcherScope {
    fn drop(&mut self) {
        WATCHER.with(|scope| scope.set(self.0));
    }
}

pub(crate) struct IssuedScope(bool);
pub(crate) fn issued_scope() -> IssuedScope {
    IssuedScope(ISSUED.with(|scope| scope.replace(true)))
}
impl Drop for IssuedScope {
    fn drop(&mut self) {
        ISSUED.with(|scope| scope.set(self.0));
    }
}

pub(crate) fn event(kind: &str, site: &str) {
    static OUTPUT: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();
    let output = OUTPUT.get_or_init(|| {
        std::env::var_os("SAFEYOLO_POLICY_ACCOUNTING_LOG").map(|path| {
            Mutex::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .expect("open test policy accounting log"),
            )
        })
    });
    if let Some(output) = output {
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) },
            0
        );
        let ns = u128::try_from(clock.tv_sec).unwrap() * 1_000_000_000
            + u128::try_from(clock.tv_nsec).unwrap();
        let scope = if let Ok(scope) = SCHEDULER.try_with(|scope| *scope) {
            scope
        } else if let Some(scope) = DESKTOP.with(|scope| scope.get()) {
            scope
        } else if APPROVAL.with(|scope| scope.get()) {
            "approval"
        } else if COORD.with(|scope| scope.get()) {
            "coord"
        } else if GATEWAY.with(|scope| scope.get()) {
            "gateway"
        } else if ISSUED.with(|scope| scope.get()) {
            "issued"
        } else if WATCHER.with(|scope| scope.get()) {
            "watcher"
        } else {
            "other"
        };
        // Fixture processes share this append-only log. Format the complete
        // row before writing so their individual formatting writes cannot mix.
        let row = format!("{ns}\t{}\t{kind}\t{scope}:{site}\n", std::process::id());
        output
            .lock()
            .unwrap()
            .write_all(row.as_bytes())
            .expect("write test policy accounting event");
    }
}

#[track_caller]
pub(crate) fn read_to_string(path: impl AsRef<Path>) -> std::io::Result<String> {
    let path = path.as_ref();
    read_event(path, std::panic::Location::caller().file());
    std::fs::read_to_string(path)
}

#[track_caller]
pub(crate) fn read(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    let path = path.as_ref();
    read_event(path, std::panic::Location::caller().file());
    std::fs::read(path)
}

pub(crate) fn read_event(path: &Path, site: &str) {
    if std::env::var_os("SAFEYOLO_POLICY_ACCOUNTING_SOURCE").as_deref() == Some(path.as_os_str())
        || (std::env::var_os("SAFEYOLO_POLICY_ACCOUNTING_SCHEDULER").is_some()
            && path.file_name().is_some_and(|name| name == "policy.toml"))
    {
        event("read", site);
    }
}

#[track_caller]
pub(crate) fn parse_document(source: &str) -> Result<toml_edit::DocumentMut, toml_edit::TomlError> {
    event("parse", std::panic::Location::caller().file());
    source.parse()
}

pub(crate) fn deserialize_grant<T: serde::de::DeserializeOwned>(
    source: &str,
) -> Result<T, serde_json::Error> {
    let start = std::time::Instant::now();
    let result = serde_json::from_str(source);
    // Measure decoding only. Event output and live validation are outside it.
    event(
        "grant_deserialize_ns",
        &start.elapsed().as_nanos().to_string(),
    );
    result
}
