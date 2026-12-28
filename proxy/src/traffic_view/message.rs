//! Immutable decoded WebSocket payloads shared by transport and traffic viewing.

use std::{
    fs::File,
    io::{Cursor, Error},
    os::unix::fs::FileExt,
};
use tokio::io::{AsyncRead, AsyncSeekExt};
use zeroize::{Zeroize, Zeroizing};

/// Contents are deliberately absent from Debug and serialization.
pub enum StoredBytes {
    Memory(Vec<u8>),
    File { file: File, len: u64 },
}
impl StoredBytes {
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::Memory(bytes) => bytes.len() as u64,
            Self::File { len, .. } => *len,
        }
    }
    pub async fn reader(&self) -> Result<Box<dyn AsyncRead + Unpin + Send + '_>, Error> {
        match self {
            Self::Memory(bytes) => Ok(Box::new(Cursor::new(bytes))),
            Self::File { file, .. } => {
                let mut reader = tokio::fs::File::from_std(file.try_clone()?);
                reader.seek(std::io::SeekFrom::Start(0)).await?;
                Ok(Box::new(reader))
            }
        }
    }
    // The caller runs inspection on a blocking worker. File mappings allow
    // borrowed complete text without a second allocation proportional to size.
    // Resident mapped pages are managed by the OS; this is not a hard RSS cap.
    pub fn with_bytes<T>(&self, inspect: impl FnOnce(&[u8]) -> T) -> Result<T, Error> {
        match self {
            Self::Memory(bytes) => Ok(inspect(bytes)),
            Self::File { file, len } => {
                if *len == 0 {
                    return Ok(inspect(&[]));
                }
                // SAFETY: the anonymous file is owned exclusively by this
                // module, never published, and cannot be mutated after finish.
                // The borrowed mapping cannot escape this function.
                let mapping = unsafe { memmap2::MmapOptions::new().map(file)? };
                #[cfg(unix)]
                mapping.advise(memmap2::Advice::Sequential)?;
                Ok(inspect(&mapping))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    Text,
    Binary,
}

/// Complete decoded payload shared by forwarding and retained observation.
/// The anonymous spill file remains immutable; range reads never move the
/// forwarding reader's file offset. Contents have no Debug/serialization form.
pub struct MessageContent {
    bytes: StoredBytes,
}

impl MessageContent {
    pub fn new(bytes: StoredBytes) -> Self {
        Self { bytes }
    }

    pub fn spilled(&self) -> bool {
        matches!(self.bytes, StoredBytes::File { .. })
    }

    pub async fn reader(&self) -> Result<Box<dyn AsyncRead + Unpin + Send + '_>, Error> {
        self.bytes.reader().await
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow a complete retained message on a blocking display worker. The
    /// immutable mapping does not copy the spool or change the writer offset.
    pub fn with_bytes<T>(&self, inspect: impl FnOnce(&[u8]) -> T) -> Result<T, Error> {
        self.bytes.with_bytes(inspect)
    }

    pub fn len(&self) -> u64 {
        self.bytes.len()
    }

    pub fn storage_bytes(&self) -> (u64, u64) {
        match &self.bytes {
            StoredBytes::Memory(bytes) => (bytes.capacity() as u64, 0),
            StoredBytes::File { len, .. } => (0, *len),
        }
    }

    /// Call on a blocking worker. Allocation is bounded by the requested range
    /// and actual remaining bytes; no complete spilled payload is materialized.
    pub fn read_range(&self, offset: u64, length: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let count = self.len().saturating_sub(offset).min(length as u64) as usize;
        let mut bytes = Zeroizing::new(vec![0; count]);
        match &self.bytes {
            StoredBytes::Memory(content) => {
                if count != 0 {
                    bytes.copy_from_slice(&content[offset as usize..offset as usize + count]);
                }
            }
            StoredBytes::File { file, .. } => {
                let mut read = 0;
                while read < count {
                    match file.read_at(&mut bytes[read..], offset + read as u64) {
                        Ok(0) => {
                            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                        }
                        Ok(count) => read += count,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Ok(bytes)
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn from_bytes_for_test(bytes: Vec<u8>) -> Self {
        Self {
            bytes: StoredBytes::Memory(bytes),
        }
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn from_file_for_test(bytes: &[u8], declared_len: u64) -> Self {
        use std::io::Write;
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        Self {
            bytes: StoredBytes::File {
                file,
                len: declared_len,
            },
        }
    }
}

impl Drop for MessageContent {
    fn drop(&mut self) {
        if let StoredBytes::Memory(bytes) = &mut self.bytes {
            bytes.zeroize();
        }
    }
}
