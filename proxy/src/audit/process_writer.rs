use super::Settings;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// The process retains approval state and its existing worker lock across reloads.
pub struct Writer {
    log: safeyolo_audit_log::Writer,
    #[cfg(any(test, feature = "runtime-tests"))]
    worker: Arc<Mutex<safeyolo_audit_log::Worker>>,
    approvals: crate::approvals::pending::Store,
    approvals_enabled: bool,
}
impl std::ops::Deref for Writer {
    type Target = safeyolo_audit_log::Writer;
    fn deref(&self) -> &Self::Target {
        &self.log
    }
}
impl Writer {
    pub fn new(path: PathBuf, settings: Settings) -> Self {
        let worker = Arc::new(Mutex::new(safeyolo_audit_log::Worker::default()));
        Self {
            log: safeyolo_audit_log::Writer::with_worker(path.clone(), settings, worker.clone()),
            #[cfg(any(test, feature = "runtime-tests"))]
            worker,
            approvals: crate::approvals::pending::Store::new(
                path.with_extension("approvals.sqlite3"),
            ),
            approvals_enabled: false,
        }
    }
    pub(crate) fn with_instance_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.log = self.log.with_instance_directory(directory);
        self
    }
    pub(crate) fn with_named_controls(mut self, enabled: bool) -> Self {
        self.log = self.log.with_named_controls(enabled);
        self
    }
    pub(crate) fn with_approvals(mut self, path: PathBuf) -> Self {
        self.approvals = crate::approvals::pending::Store::new(path);
        if self.approvals.initialize().is_err() {
            eprintln!(
                "Pending approval state unavailable; new approval requests and decisions will fail closed."
            );
        }
        self.approvals_enabled = true;
        self
    }
    pub fn approvals(&self) -> &crate::approvals::pending::Store {
        &self.approvals
    }
    pub fn approvals_enabled(&self) -> bool {
        self.approvals_enabled
    }
    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _worker = self.worker.lock().unwrap();
            panic!("synthetic audit writer poison");
        }));
    }
}
