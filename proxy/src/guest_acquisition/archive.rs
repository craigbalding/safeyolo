//! Decode verified download bytes without interpreting paths or using host privilege.

use crate::Error;
use bytes::Bytes;
use std::{
    fs,
    io::{BufWriter, Seek, Write},
};
use tokio::{sync::mpsc, task::JoinHandle};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{Commands, DirectCommands, prepare, validate_assets};

#[derive(Debug)]
pub struct StageCleanupError(String);

impl std::fmt::Display for StageCleanupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for StageCleanupError {}

/// Decode download chunks without interpreting archive paths or using privilege.
/// The anonymous tar file is usable only after the compressed blob verifies.
pub struct DownloadDecoder {
    input: mpsc::Sender<Option<Bytes>>,
    worker: JoinHandle<Result<fs::File, Error>>,
}

impl DownloadDecoder {
    pub fn new(output: fs::File) -> Result<Self, Error> {
        let mut decoder = zstd::stream::raw::Decoder::new()?;
        // Retain at most two queued network chunks. Moving Bytes shares the
        // existing allocation instead of copying the compressed payload.
        let (input, mut chunks) = mpsc::channel::<Option<Bytes>>(2);
        let worker = tokio::task::spawn_blocking(move || {
            use zstd::stream::raw::Operation;

            // Decode and write on one blocking worker. This avoids Tokio's
            // filesystem-buffer copy and a pool round trip for each output batch.
            let mut output = BufWriter::with_capacity(1024 * 1024, output);
            let mut buffer = vec![0; 128 * 1024];
            let mut finished_frame = false;
            while let Some(chunk) = chunks.blocking_recv() {
                let Some(chunk) = chunk else { break };
                let mut bytes = chunk.as_ref();
                if bytes.is_empty() {
                    continue;
                }
                loop {
                    // Dropping the sender cancels queued work, including when
                    // compressed verification fails. No extraction child exists.
                    if chunks.is_closed() {
                        return Err("guest download decoding cancelled".into());
                    }
                    let status = decoder.run_on_buffers(bytes, &mut buffer)?;
                    finished_frame = status.remaining == 0;
                    output.write_all(&buffer[..status.bytes_written])?;
                    bytes = &bytes[status.bytes_read..];
                    // Drain a full output buffer even after consuming the last
                    // input byte. A short output or frame end needs more input.
                    if bytes.is_empty() && (status.bytes_written < buffer.len() || finished_frame) {
                        break;
                    }
                }
            }
            if chunks.is_closed() {
                return Err("guest download decoding cancelled".into());
            }
            if !finished_frame {
                return Err("incomplete guest zstd frame".into());
            }
            output.flush()?;
            let mut output = output.into_inner().map_err(|error| error.into_error())?;
            output.rewind()?;
            Ok(output)
        });
        Ok(Self { input, worker })
    }

    pub async fn write(&mut self, bytes: Bytes) -> Result<(), Error> {
        if self.input.send(Some(bytes)).await.is_err() {
            // Preserve the decoder or filesystem error when the worker exits.
            (&mut self.worker).await??;
            return Err("guest download decoder stopped".into());
        }
        Ok(())
    }

    pub async fn finish(self) -> Result<fs::File, Error> {
        // An explicit end distinguishes completion from a dropped download.
        // Keep the sender open until the worker drains and flushes its output.
        let _ = self.input.send(None).await;
        let result = self.worker.await?;
        drop(self.input);
        result
    }
}
