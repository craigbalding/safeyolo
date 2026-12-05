use safeyolo_proxy::Error;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

fn take_global_flags(arguments: &mut Vec<OsString>, json: &mut bool) {
    // Stop at the command or an option with a value. Its arguments, including
    // literal flag names and everything after `--`, belong to that parser.
    while let Some(argument) = arguments.first() {
        if argument == safeyolo_proxy::host_root::FLAG {
            safeyolo_proxy::host_root::allow_by_flag();
        } else if argument == "--json" {
            *json = true;
        } else {
            break;
        }
        arguments.remove(0);
    }
}

fn installed_instance(executable: &Path) -> Option<PathBuf> {
    executable
        .ancestors()
        .skip(1)
        .find(|directory| {
            (directory.join("bin/safeyolo").is_file()
                || directory.join("bin/safeyolo-troubleshoot").is_file())
                && (directory.join("config.toml").is_file()
                    || directory.join("data/instance_id").is_file()
                    || directory.join("data").is_dir() && directory.join("package-info").is_file())
        })
        .map(Path::to_path_buf)
}

pub fn selection(
    arguments: &mut Vec<OsString>,
    json: &mut bool,
) -> Result<(Option<PathBuf>, bool), Error> {
    take_global_flags(arguments, json);
    let explicit_config = arguments.first().is_some_and(|value| value == "--config");
    let explicit_root = arguments
        .first()
        .is_some_and(|value| value == "--instance-dir");
    let selected = if explicit_config || explicit_root {
        if arguments.len() < 2 {
            return Err(
                "--instance-dir requires a directory; --config requires a TOML file".into(),
            );
        }
        let selected = PathBuf::from(arguments.remove(1));
        arguments.remove(0);
        Some(selected)
    } else {
        std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH")
            .map(PathBuf::from)
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "toml")
            })
    };
    take_global_flags(arguments, json);
    Ok((selected, explicit_root))
}

pub fn paths(
    selected: Option<PathBuf>,
    explicit_root: bool,
    upgrade_command: bool,
) -> (PathBuf, PathBuf) {
    let root = if explicit_root {
        selected.clone().unwrap()
    } else if selected.is_some() {
        selected
            .as_ref()
            .unwrap()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_owned()
    } else {
        std::env::var_os("SAFEYOLO_CONFIG_DIR")
            .or_else(|| std::env::var_os("SAFEYOLO_HOME"))
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|path| installed_instance(&path))
            })
            .or_else(|| {
                upgrade_command
                    .then(|| {
                        std::env::current_exe()
                            .ok()?
                            .canonicalize()
                            .ok()?
                            .ancestors()
                            .nth(3)
                            .map(Path::to_path_buf)
                    })
                    .flatten()
            })
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".safeyolo")
            })
    };
    let config = if let Some(selected) = selected.filter(|_| !explicit_root) {
        selected
    } else {
        root.join("config.toml")
    };
    (root, config)
}
