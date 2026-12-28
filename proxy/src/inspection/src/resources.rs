use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide temporary work counters, not a payload archive. Returned buffers
/// stop belonging to the decoder when ownership transfers to its caller.
#[derive(Default)]
pub struct Temporary {
    current: AtomicU64,
    peak: AtomicU64,
    active: AtomicU64,
    completed: AtomicU64,
}
pub static DECODE: Temporary = Temporary::new();
pub static EXPORT: Temporary = Temporary::new();
pub static HTTP_BUFFER: Temporary = Temporary::new();
impl Temporary {
    pub const fn new() -> Self {
        Self {
            current: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            active: AtomicU64::new(0),
            completed: AtomicU64::new(0),
        }
    }
    pub fn begin(&'static self) -> Work {
        self.active.fetch_add(1, Ordering::Relaxed);
        Work {
            owner: self,
            bytes: 0,
        }
    }
    pub fn report(&self) -> Value {
        json!({"active":self.active.load(Ordering::Relaxed),"owned_capacity_bytes":self.current.load(Ordering::Relaxed),"observed_peak_capacity_bytes":self.peak.load(Ordering::Relaxed),"completed":self.completed.load(Ordering::Relaxed)})
    }
}
pub struct Work {
    owner: &'static Temporary,
    bytes: u64,
}
impl Work {
    pub fn capacity(&mut self, bytes: usize) {
        let bytes = bytes as u64;
        let current = if bytes >= self.bytes {
            self.owner
                .current
                .fetch_add(bytes - self.bytes, Ordering::Relaxed)
                + bytes
                - self.bytes
        } else {
            self.owner
                .current
                .fetch_sub(self.bytes - bytes, Ordering::Relaxed)
                - (self.bytes - bytes)
        };
        self.bytes = bytes;
        self.owner.peak.fetch_max(current, Ordering::Relaxed);
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        self.owner.current.fetch_sub(self.bytes, Ordering::Relaxed);
        self.owner.active.fetch_sub(1, Ordering::Relaxed);
        self.owner.completed.fetch_add(1, Ordering::Relaxed);
    }
}
