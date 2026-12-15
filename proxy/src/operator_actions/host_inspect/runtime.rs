#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use serde_json::{Value, json};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub(super) enum Component {
    Package { name: String },
    Executable { name: String },
    Library { name: String },
    Module { name: String },
}

impl Component {
    pub fn name(&self) -> &str {
        match self {
            Self::Package { name }
            | Self::Executable { name }
            | Self::Library { name }
            | Self::Module { name } => name,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Package { .. } => "package",
            Self::Executable { .. } => "executable",
            Self::Library { .. } => "library",
            Self::Module { .. } => "module",
        }
    }

    pub fn valid(&self) -> bool {
        let name = self.name();
        !name.is_empty()
            && name.len() <= 128
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name.bytes().all(|c| {
                c.is_ascii_alphanumeric()
                    || b"_.+-".contains(&c)
                    || (c == b':' && matches!(self, Self::Package { .. }))
            })
    }
}

#[cfg(target_os = "linux")]
mod elf;

#[cfg(target_os = "linux")]
pub(super) async fn observe(components: Vec<Component>) -> Result<Value, &'static str> {
    let checks = async move {
        let mut results = Vec::with_capacity(components.len());
        for component in components {
            let observed = match &component {
                Component::Package { name } => package_with_dependencies(name).await,
                Component::Executable { name } => executable(name).await,
                Component::Library { name } => library(name).await,
                Component::Module { name } => module_info(name).await,
            };
            results.push(
                json!({"kind":component.kind(),"name":component.name(),"observation":observed}),
            );
        }
        results
    };
    let results = tokio::time::timeout(std::time::Duration::from_secs(20), checks)
        .await
        .map_err(|_| "Runtime readiness observation timed out")?;
    Ok(json!({"host_architecture":std::env::consts::ARCH,"components":results}))
}

#[cfg(target_os = "linux")]
fn command_path(paths: &[&'static str]) -> Option<&'static str> {
    paths.iter().copied().find(|path| Path::new(path).is_file())
}

#[cfg(target_os = "linux")]
async fn package(name: &str, include_dependencies: bool) -> Option<Value> {
    use crate::operator_actions::service_triage::linux::command;
    let format = "--showformat=${binary:Package}\t${db:Status-Status}\t${Version}\t${Architecture}\t${Pre-Depends}\t${Depends}\n";
    let output = command("/usr/bin/dpkg-query", &["--show", format, "--", name])
        .await
        .ok()?;
    let mut entries = Vec::new();
    for line in output.lines().take(8) {
        let fields: Vec<_> = line.splitn(6, '\t').collect();
        let [package, status, version, architecture, pre_depends, depends] = fields.as_slice()
        else {
            return None;
        };
        if package.split(':').next() != name.split(':').next()
            || (name.contains(':') && *package != name && name.rsplit_once(':')?.1 != *architecture)
        {
            continue;
        }
        let dependencies = if include_dependencies {
            [*pre_depends, *depends]
                .into_iter()
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            String::new()
        };
        entries.push(
            json!({"name":package,"status":status,"version":version,"architecture":architecture,
            "declared_dependencies":dependencies}),
        );
    }
    (!entries.is_empty()).then_some(json!({"source":"dpkg","packages":entries}))
}

#[cfg(target_os = "linux")]
async fn package_with_dependencies(name: &str) -> Value {
    let Some(mut observed) = package(name, true).await else {
        return json!({"status":"unavailable_or_missing"});
    };
    let names = observed["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|package| package["declared_dependencies"].as_str())
        .flat_map(|dependencies| dependencies.split([',', '|']))
        .filter_map(|term| term.split_whitespace().next())
        .map(|term| {
            term.strip_suffix(":any")
                .or_else(|| term.strip_suffix(":native"))
                .unwrap_or(term)
        })
        .filter(|name| {
            Component::Package {
                name: (*name).to_owned(),
            }
            .valid()
        })
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>();
    let mut candidates = Vec::new();
    for candidate in names.iter().take(6) {
        candidates.push(json!({"name":candidate,"observation":package(candidate,false).await}));
    }
    let truncated = names.len() > 6;
    observed["dependency_candidates"] = json!(candidates);
    observed["dependency_candidates_truncated"] = json!(truncated);
    observed
}

#[cfg(target_os = "linux")]
async fn package_owner(path: &Path) -> Option<Value> {
    use crate::operator_actions::service_triage::linux::command;
    // dpkg-query --search accepts patterns. Only literal conventional binary
    // locations may flow into that selector.
    let path = path.to_str()?;
    if !path.starts_with("/usr/bin/")
        && !path.starts_with("/usr/sbin/")
        && !path.starts_with("/bin/")
        && !path.starts_with("/sbin/")
    {
        return None;
    }
    if !path
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/_.+-".contains(&c))
    {
        return None;
    }
    let output = command("/usr/bin/dpkg-query", &["--search", "--", path])
        .await
        .ok()?;
    let owner = output.lines().find_map(|line| {
        let (owner, owned_path) = line.split_once(": ")?;
        if owned_path != path
            && owned_path.trim_start_matches("/usr") != path.trim_start_matches("/usr")
        {
            return None;
        }
        let component = Component::Package {
            name: owner.to_owned(),
        };
        component.valid().then_some(owner)
    })?;
    package(owner, false).await
}

#[cfg(target_os = "linux")]
async fn executable(name: &str) -> Value {
    use std::os::unix::fs::PermissionsExt;

    let Some(path) = [
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
    ]
    .into_iter()
    .map(|directory| Path::new(directory).join(name))
    .find(|path| {
        path.metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }) else {
        return json!({"status":"missing_in_standard_paths"});
    };
    let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let owner = package_owner(&canonical).await;
    let format = elf::metadata(&canonical);
    let mut candidates = None;
    if let Some(declared) = format["declared_libraries"].as_array()
        && !declared.is_empty()
        && let Some(cache) = loader_cache().await
    {
        candidates = Some(
            declared
                .iter()
                .filter_map(Value::as_str)
                .map(|name| {
                    let entries: Vec<_> = cache_entries(&cache, name)
                        .take(4)
                        .map(|(abi, path)| json!({"cache_abi":abi,"path":path}))
                        .collect();
                    json!({"soname":name,"cache_candidates":entries})
                })
                .collect::<Vec<_>>(),
        );
    }
    json!({"path":path,"resolved_path":canonical.to_string_lossy(),"package_owner":owner,"format":format,
        "declared_library_cache_candidates":candidates})
}

#[cfg(target_os = "linux")]
async fn loader_cache() -> Option<String> {
    use crate::operator_actions::service_triage::linux::command;
    let path = command_path(&["/usr/sbin/ldconfig", "/sbin/ldconfig"])?;
    command(path, &["-p"]).await.ok()
}

#[cfg(target_os = "linux")]
fn cache_entries<'a>(cache: &'a str, name: &'a str) -> impl Iterator<Item = (&'a str, PathBuf)> {
    cache.lines().filter_map(move |line| {
        let (description, file) = line.split_once(" => ")?;
        let (soname, abi) = description.trim().split_once(' ')?;
        (soname == name).then_some((abi, PathBuf::from(file)))
    })
}

#[cfg(target_os = "linux")]
async fn library(name: &str) -> Value {
    let Some(cache) = loader_cache().await else {
        return json!({"status":"loader_cache_unavailable"});
    };
    let found: Vec<_> = cache_entries(&cache, name)
        .take(8)
        .map(|(abi, file)| {
            let canonical = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
            json!({"path":file,"cache_abi":abi,"format":elf::metadata(&canonical)})
        })
        .collect();
    json!({"source":"dynamic loader cache","entries":found})
}

#[cfg(target_os = "linux")]
async fn module_info(name: &str) -> Value {
    use crate::operator_actions::service_triage::linux::command;
    let sysfs_name = name.replace('-', "_");
    let loaded = Path::new("/sys/module").join(sysfs_name).is_dir();
    let Some(path) = command_path(&["/usr/sbin/modinfo", "/sbin/modinfo"]) else {
        return json!({"loaded":loaded,"status":"module_metadata_unavailable"});
    };
    let Ok(output) = command(path, &["--", name]).await else {
        return json!({"loaded":loaded,"status":"module_metadata_unavailable_or_missing"});
    };
    let field = |key| {
        output.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == key).then_some(value.trim())
        })
    };
    json!({"loaded":loaded,"version":field("version"),"kernel_abi":field("vermagic"),"declared_dependencies":field("depends")})
}
