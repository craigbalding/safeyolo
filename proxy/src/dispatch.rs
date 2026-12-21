//! Dispatch file publication and the operator-owned Coord request.
use crate::Error;
pub use safeyolo_dispatch::*;
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
};
pub mod request;

fn validate_output_path(path: &Path) -> Result<(), Error> {
    let parts: Vec<_> = path.components().collect();
    if parts.len() != 2
        || !matches!(parts[0], Component::Normal(_))
        || !matches!(parts[1], Component::Normal(_))
        || !["dispatch", "snapshots", "topics"]
            .iter()
            .any(|root| parts[0].as_os_str() == *root)
        || path.extension().is_none_or(|ext| ext != "md")
    {
        return Err("generated output path is outside the publication tree".into());
    }
    Ok(())
}

pub fn write_generated_files(
    output_root: &Path,
    files: &[GeneratedFile],
    check: bool,
) -> Result<Vec<PathBuf>, Error> {
    let mut seen = BTreeSet::new();
    for file in files {
        validate_output_path(&file.relative_path)?;
        if !seen.insert(&file.relative_path) || file.content.len() > MAX_OUTPUT_BYTES {
            return Err("duplicate or oversized generated output".into());
        }
    }
    if files.is_empty() {
        return Ok(Vec::new());
    }
    if fs::symlink_metadata(output_root).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("output root cannot be a symlink".into());
    }
    if !output_root.exists() && !check {
        fs::create_dir_all(output_root)?;
    }
    let root = fs::canonicalize(output_root)
        .map_err(|_| "generated output root or directory is missing")?;
    if !root.is_dir() {
        return Err("output root must be a real directory".into());
    }
    let mut changed = Vec::new();
    for file in files {
        let parent = root.join(file.relative_path.parent().ok_or("output parent missing")?);
        if !parent.exists() && !check {
            fs::create_dir(&parent)?;
        }
        let parent = fs::canonicalize(&parent)
            .map_err(|_| "generated output root or directory is missing")?;
        if !parent.starts_with(&root) || !parent.is_dir() {
            return Err("generated output escapes through a symlink".into());
        }
        let target = parent.join(
            file.relative_path
                .file_name()
                .ok_or("output name missing")?,
        );
        let existing = match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_file() => Some(read_regular(&target, MAX_OUTPUT_BYTES)?),
            Ok(_) => return Err("generated output must be a regular non-symlink file".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if existing.as_deref() == Some(file.content.as_str()) {
            continue;
        }
        if check {
            return Err(format!(
                "generated output is missing or stale: {}",
                file.relative_path.display()
            )
            .into());
        }
        crate::coord_supervisor::atomic_write(&target, file.content.as_bytes(), 0o644)?;
        changed.push(file.relative_path.clone());
    }
    Ok(changed)
}

pub const HELP: &str = crate::cli_spec::usage::DISPATCH;

pub fn run(arguments: &[String]) -> Result<(), Error> {
    if arguments.is_empty() || arguments.iter().any(|a| a == "--help") {
        println!("{HELP}");
        return Ok(());
    }
    match arguments[0].as_str() {
        "generate" => {
            let source = arguments
                .get(1)
                .filter(|a| !a.starts_with('-'))
                .ok_or("a source manifest is required")?;
            let mut root = PathBuf::from("site");
            let mut check = false;
            let mut args = arguments[2..].iter();
            let mut seen = BTreeSet::new();
            while let Some(arg) = args.next() {
                if !seen.insert(arg) {
                    return Err(format!("duplicate {arg} option").into());
                }
                match arg.as_str() {
                    "--output-root" => {
                        root = PathBuf::from(args.next().ok_or("--output-root requires a path")?)
                    }
                    "--check" => check = true,
                    _ => return Err(format!("unknown Dispatch generation option: {arg}").into()),
                }
            }
            let files = generate_files(&load_manifest(Path::new(source))?)?;
            let changed = write_generated_files(&root, &files, check)?;
            if files.is_empty() {
                println!("No substantive Dispatch or material topic update; wrote nothing.");
            } else if check {
                println!("Dispatch output is current ({} files).", files.len());
            } else if changed.is_empty() {
                println!("Dispatch output already current; wrote nothing.");
            } else {
                println!(
                    "Generated: {}",
                    changed
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Ok(())
        }
        "check-site" => check_site(&arguments[1..]),
        _ => Err("unknown Dispatch command; use dispatch --help".into()),
    }
}
