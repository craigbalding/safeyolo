//! Persist audit appends through the existing instance directory.
use std::{fs, io, path::Path};

pub(super) fn sync_coord_append(
    file: &fs::File,
    path: &Path,
    instance_directory: Option<&Path>,
    mut sync: impl FnMut(&fs::File) -> io::Result<()>,
) -> io::Result<()> {
    sync(file)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)?;
    let instance = instance_directory.map(fs::canonicalize).transpose()?;
    // The loaded configuration establishes an existing instance directory.
    // The writer can create entries below it, but not the instance itself.
    // Resolve symlinks before choosing this boundary: an external destination
    // still needs its complete containing-directory durability path.
    let boundary = instance.as_deref().filter(|root| parent.starts_with(root));
    for directory in parent.ancestors() {
        sync(&fs::File::open(directory)?)?;
        if Some(directory) == boundary {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../component-tests/audit/durability.rs"]
mod tests;
