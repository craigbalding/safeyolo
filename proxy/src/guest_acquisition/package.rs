use crate::{
    Error,
    guest_oci::{self, ConsumerPlatform},
};
use std::{collections::BTreeMap, fs, path::Path};
#[derive(Debug)]
pub struct PackageGuest {
    pub compatibility: String,
    pub repository: String,
    pub discovery_tag: String,
    pub platform: ConsumerPlatform,
    pub current_only_runtime: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PackageUse {
    NewTarget,
    Installed,
    CurrentHost,
}

impl PackageGuest {
    pub fn read(path: &Path, usage: PackageUse) -> Result<Self, Error> {
        let text = fs::read_to_string(path)?;
        let mut fields = BTreeMap::new();
        for line in text.split_terminator('\n') {
            let (key, value) = line.split_once('=').ok_or("invalid package-info field")?;
            if !matches!(
                key,
                "source_commit"
                    | "profile"
                    | "platform"
                    | "minimum_runtime"
                    | "libc"
                    | "guest_compatibility"
                    | "guest_repository"
                    | "guest_discovery_tag"
                    | "runsc_version"
                    | "runsc_source"
                    | "runsc_origin"
            ) {
                return Err(format!("unknown package field: {key}").into());
            }
            if fields.insert(key, value).is_some() {
                return Err(format!("duplicate package field: {key}").into());
            }
        }
        let field = |key| {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| format!("missing package field: {key}"))
        };
        let source = field("source_commit")?;
        if source.len() != 40
            || !source
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !matches!(field("profile")?, "debug" | "production")
        {
            return Err("invalid source/profile metadata".into());
        }
        let minimum = field("minimum_runtime")?;
        if fields
            .get("libc")
            .is_some_and(|value| !matches!(*value, "glibc" | "musl"))
        {
            return Err("invalid package libc".into());
        }
        let parts: Vec<_> = minimum.split('.').collect();
        if !(2..=3).contains(&parts.len())
            || parts
                .iter()
                .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("invalid minimum runtime".into());
        }
        let platform = match field("platform")? {
            "darwin-arm64" => ConsumerPlatform::DarwinArm64,
            "linux-amd64" => ConsumerPlatform::LinuxAmd64,
            "linux-arm64" => ConsumerPlatform::LinuxArm64,
            _ => return Err("unsupported guest consumer platform".into()),
        };
        if fields.get("libc") == Some(&"musl") && platform == ConsumerPlatform::DarwinArm64 {
            return Err("musl requires a Linux package platform".into());
        }
        let mut current_only_runtime = false;
        if ["runsc_version", "runsc_source", "runsc_origin"]
            .iter()
            .any(|key| fields.contains_key(key))
        {
            let runtime = (field("runsc_version")?, field("runsc_source")?);
            // This pin can be verified only as the selected host for forward
            // replacement. It remains inadmissible as a new or rollback target.
            current_only_runtime = usage == PackageUse::CurrentHost
                && runtime
                    == (
                        "release-20261005.0-safeyolo.1",
                        "https://github.com/google/gvisor/commit/97e8e896904cb364319cd9758241d3f0bd27a6f4",
                    );
            // Upgrade and rollback can read the preceding bundled runtime.
            // New targets must use the current build with its exact source.
            let known_runtime = runtime
                == (
                    "release-20261222.0-safeyolo.1",
                    "https://github.com/google/gvisor/commit/ad09b3fb59c2dfa9574bed3ca29a35f730816a5e",
                )
                || (usage != PackageUse::NewTarget
                    && runtime
                        == (
                            "release-20261005.0-safeyolo.2",
                            "https://github.com/google/gvisor/commit/97e8e896904cb364319cd9758241d3f0bd27a6f4",
                        ))
                || (usage != PackageUse::NewTarget
                    && runtime
                        == (
                            "release-20261109.0-safeyolo.1",
                            "https://github.com/google/gvisor/commit/a0e6be6fb5e03d8ebea13592f36a097c7e9a41b9",
                        ))
                || current_only_runtime;
            if platform == ConsumerPlatform::DarwinArm64
                || !known_runtime
                || field("runsc_origin")? != "bundled"
            {
                return Err("invalid gVisor package metadata".into());
            }
        }
        if platform != consumer_platform()? {
            return Err("package platform differs from this host".into());
        }
        let compatibility = field("guest_compatibility")?;
        let discovery_tag = field("guest_discovery_tag")?;
        if compatibility.is_empty()
            || compatibility.len() > 121
            || !compatibility
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || discovery_tag != format!("compat-{compatibility}")
        {
            return Err("invalid guest compatibility/discovery metadata".into());
        }
        let repository = field("guest_repository")?;
        if repository != guest_oci::REPOSITORY {
            return Err("untrusted guest repository".into());
        }
        Ok(Self {
            compatibility: compatibility.into(),
            repository: repository.into(),
            discovery_tag: discovery_tag.into(),
            platform,
            current_only_runtime,
        })
    }
}
pub fn consumer_platform() -> Result<ConsumerPlatform, Error> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok(ConsumerPlatform::DarwinArm64),
        ("linux", "x86_64") => Ok(ConsumerPlatform::LinuxAmd64),
        ("linux", "aarch64") => Ok(ConsumerPlatform::LinuxArm64),
        _ => Err("unsupported guest consumer platform".into()),
    }
}
