use crate::{Error, guest_oci::ConsumerPlatform, linux_host::Mapping};
#[cfg(unix)]
use safeyolo_guest_archive::Commands;
#[cfg(unix)]
pub(super) use safeyolo_guest_archive::validate_assets;
pub(super) use safeyolo_guest_archive::{DownloadDecoder, StageCleanupError};
use std::{fs, path::Path, process::Command, sync::atomic::AtomicBool};
#[cfg(unix)]
struct ExtractionCommands {
    #[cfg(target_os = "linux")]
    namespace: Option<super::namespace::ImportNamespace>,
}

#[cfg(unix)]
impl ExtractionCommands {
    fn new(root: &Path, platform: ConsumerPlatform, mapping: Mapping) -> Result<Self, Error> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                namespace: if platform == ConsumerPlatform::DarwinArm64 {
                    None
                } else {
                    Some(super::namespace::ImportNamespace::start(root, mapping)?)
                },
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (root, mapping);
            if platform != ConsumerPlatform::DarwinArm64 {
                return Err("Linux guest import requires a Linux host".into());
            }
            Ok(Self {})
        }
    }
}
#[cfg(unix)]
impl Commands for ExtractionCommands {
    fn command(&mut self, program: impl AsRef<std::ffi::OsStr>) -> Result<Command, Error> {
        #[cfg(target_os = "linux")]
        if let Some(namespace) = &mut self.namespace {
            return namespace.command(program);
        }
        Ok(Command::new(program))
    }
}
#[cfg(unix)]
pub(super) fn prepare(
    input: fs::File,
    decoded: Option<fs::File>,
    destination: &Path,
    platform: ConsumerPlatform,
    mapping: Mapping,
    namespace_root: &Path,
    cancellation: Option<&AtomicBool>,
) -> Result<(), Error> {
    // Authorize once before any stage allocation; retain the holder through cleanup.
    let mut commands = ExtractionCommands::new(namespace_root, platform, mapping)?;
    safeyolo_guest_archive::prepare(
        input,
        decoded,
        destination,
        platform,
        mapping,
        &mut commands,
        cancellation,
    )
}

#[cfg(windows)]
pub(super) fn validate_assets(
    _path: &Path,
    _platform: ConsumerPlatform,
    _mapping: Mapping,
) -> Result<(), Error> {
    Err("guest image validation is not implemented on native Windows".into())
}

#[cfg(windows)]
pub(super) fn prepare(
    _input: fs::File,
    _decoded: Option<fs::File>,
    _destination: &Path,
    _platform: ConsumerPlatform,
    _mapping: Mapping,
    _namespace_root: &Path,
    _cancellation: Option<&AtomicBool>,
) -> Result<(), Error> {
    Err("guest image import is not implemented on native Windows; no image was extracted".into())
}
