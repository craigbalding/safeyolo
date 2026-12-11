//! Shared OCI guest source contract. Registry transport and installation are separate.

use std::{collections::BTreeMap, io::Read};

use ring::digest::{Context, SHA256};
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde_json::value::RawValue;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub const REPOSITORY: &str = "ghcr.io/craigbalding/safeyolo-guest";
pub const SOURCE: &str = "https://github.com/craigbalding/safeyolo";
pub const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const ARTIFACT_TYPE: &str = "application/vnd.safeyolo.guest.v1";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.safeyolo.guest.platform.v1+json";
pub const ARCHIVE_MEDIA_TYPE: &str = "application/vnd.safeyolo.guest.v1.tar+zstd";
pub const KERNEL_MEDIA_TYPE: &str = "application/vnd.safeyolo.kernel-analysis.v1.tar+zstd";
pub const KERNEL_IMAGE: &str = "dev.safeyolo.guest.kernel-image";
pub const VERSION: &str = "org.opencontainers.image.version";
pub const SOURCE_ANNOTATION: &str = "org.opencontainers.image.source";
pub const REVISION: &str = "org.opencontainers.image.revision";
pub const COMPATIBILITY: &str = "dev.safeyolo.guest.compatibility";
pub const BUILD_BASE: &str = "dev.safeyolo.guest.build-base";
pub const PROFILE: &str = "dev.safeyolo.guest.profile";
pub const BUILD_INPUTS: &str = "dev.safeyolo.guest.build-inputs";

// Decode containers directly from the wire. Capturing a whole object as RawValue
// rejects otherwise valid private-token-named annotation and extension keys.
// Only scalar fields need raw tokens (notably int64 sizes, including -0).
type JsonObject = BTreeMap<String, OciField>;
type AnnotationMap = BTreeMap<String, String>;

enum OciField {
    Scalar(Box<RawValue>),
    Annotations(AnnotationMap),
    Object(JsonObject),
    Objects(Vec<JsonObject>),
    Ignored,
}

#[derive(Clone, Copy)]
enum OciFields {
    Index,
    Child,
    Manifest,
    Descriptor,
    Platform,
}

impl<'de> DeserializeSeed<'de> for OciFields {
    type Value = JsonObject;

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<JsonObject, D::Error> {
        decoder.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for OciFields {
    type Value = JsonObject;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an OCI guest object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonObject, A::Error> {
        let mut fields = JsonObject::new();
        while let Some(key) = map.next_key::<String>()? {
            let field = match (self, key.as_str()) {
                (Self::Index | Self::Child, "schemaVersion" | "mediaType" | "artifactType")
                | (Self::Manifest | Self::Descriptor, "mediaType" | "digest" | "size")
                | (Self::Platform, "os" | "architecture") => OciField::Scalar(map.next_value()?),
                (Self::Index | Self::Child | Self::Manifest | Self::Descriptor, "annotations") => {
                    OciField::Annotations(map.next_value_seed(Annotations)?)
                }
                (Self::Index, "manifests") => {
                    OciField::Objects(map.next_value_seed(OciObjects(Self::Manifest))?)
                }
                (Self::Child, "layers") => {
                    OciField::Objects(map.next_value_seed(OciObjects(Self::Descriptor))?)
                }
                (Self::Child, "config") => OciField::Object(map.next_value_seed(Self::Descriptor)?),
                (Self::Manifest, "platform") => {
                    OciField::Object(map.next_value_seed(Self::Platform)?)
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    OciField::Ignored
                }
            };
            fields.insert(key, field);
        }
        Ok(fields)
    }
}

struct OciObjects(OciFields);

impl<'de> DeserializeSeed<'de> for OciObjects {
    type Value = Vec<JsonObject>;

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
        decoder.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for OciObjects {
    type Value = Vec<JsonObject>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("an array of OCI guest descriptors")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut objects = Vec::new();
        while let Some(object) = seq.next_element_seed(self.0)? {
            objects.push(object);
        }
        Ok(objects)
    }
}

fn parse_oci_object(bytes: &[u8], fields: OciFields) -> Result<JsonObject, Error> {
    // IgnoredAny skips string bytes; it does not validate their UTF-8.
    let mut decoder = serde_json::Deserializer::from_str(std::str::from_utf8(bytes)?);
    let value = fields.deserialize(&mut decoder)?;
    decoder.end()?;
    Ok(value)
}

fn required_field<'a>(value: &'a JsonObject, key: &str) -> Result<&'a OciField, Error> {
    value
        .get(key)
        .ok_or_else(|| format!("missing guest {key}").into())
}

fn object_field<'a>(value: &'a JsonObject, key: &str) -> Result<&'a JsonObject, Error> {
    match required_field(value, key)? {
        OciField::Object(object) => Ok(object),
        _ => Err(format!("guest {key} must be an object").into()),
    }
}

fn objects_field<'a>(value: &'a JsonObject, key: &str) -> Result<&'a [JsonObject], Error> {
    match required_field(value, key)? {
        OciField::Objects(objects) => Ok(objects),
        _ => Err(format!("guest {key} must be an array").into()),
    }
}

/// The archive's consumer host, including the distinction between both arm64 payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumerPlatform {
    DarwinArm64,
    LinuxAmd64,
    LinuxArm64,
}

impl ConsumerPlatform {
    /// Complete release order, also used by `GuestIndex::validate_children`.
    pub const ALL: [Self; 3] = [Self::DarwinArm64, Self::LinuxAmd64, Self::LinuxArm64];

    pub fn from_oci(os: &str, architecture: &str) -> Result<Self, Error> {
        match (os, architecture) {
            ("darwin", "arm64") => Ok(Self::DarwinArm64),
            ("linux", "amd64") => Ok(Self::LinuxAmd64),
            ("linux", "arm64") => Ok(Self::LinuxArm64),
            _ => Err("unsupported guest consumer platform".into()),
        }
    }

    pub fn os_architecture(self) -> (&'static str, &'static str) {
        match self {
            Self::DarwinArm64 => ("darwin", "arm64"),
            Self::LinuxAmd64 => ("linux", "amd64"),
            Self::LinuxArm64 => ("linux", "arm64"),
        }
    }

    fn position(self) -> usize {
        match self {
            Self::DarwinArm64 => 0,
            Self::LinuxAmd64 => 1,
            Self::LinuxArm64 => 2,
        }
    }
}

/// Standard OCI content identity and raw byte size, not a separate checksum record.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub digest: String,
    pub size: u64,
}

impl Descriptor {
    fn parse(value: &JsonObject, media_type: &str) -> Result<Self, Error> {
        if read_field::<String>(value, "mediaType")? != media_type {
            return Err("wrong guest descriptor mediaType".into());
        }
        let digest: String = read_field(value, "digest")?;
        sha256_hex(&digest)?;
        let size = integer_field(value, "size")?;
        if size < 0 {
            return Err("guest descriptor size must be a nonnegative int64".into());
        }
        Ok(Self {
            digest,
            size: size as u64,
        })
    }

    /// Check streamed content through EOF. No complete archive buffer is needed.
    /// The native OCI client can instead use its own hash check plus `check_size`.
    pub fn verify(&self, mut content: impl Read) -> Result<(), Error> {
        sha256_hex(&self.digest)?;
        let mut context = Context::new(&SHA256);
        let mut actual_size = 0_u64;
        let mut buffer = [0; 64 * 1024];
        loop {
            let read = match content.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if read == 0 {
                break;
            }
            actual_size = actual_size
                .checked_add(read as u64)
                .ok_or("guest content size overflow")?;
            if actual_size > self.size {
                return Err("guest descriptor size mismatch".into());
            }
            context.update(&buffer[..read]);
        }
        self.check_size(actual_size)?;
        if sha256_string(context.finish().as_ref()) != self.digest {
            return Err("guest descriptor SHA-256 mismatch".into());
        }
        Ok(())
    }

    pub fn check_size(&self, actual_size: u64) -> Result<(), Error> {
        if actual_size != self.size {
            return Err("guest descriptor size mismatch".into());
        }
        Ok(())
    }
}

/// Return the standard lowercase SHA-256 hexadecimal component of a digest.
pub fn sha256_hex(digest: &str) -> Result<&str, Error> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or("guest digest must use SHA-256")?;
    if hex.len() != 64 || !lower_hex(hex) {
        return Err("guest SHA-256 digest must have 64 lowercase hexadecimal characters".into());
    }
    Ok(hex)
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256_string(bytes: &[u8]) -> String {
    let mut hex = String::from("sha256:");
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn raw_field<'a>(value: &'a JsonObject, key: &str) -> Result<&'a RawValue, Error> {
    match required_field(value, key)? {
        OciField::Scalar(raw) => Ok(raw),
        _ => Err(format!("guest {key} must be a scalar").into()),
    }
}

fn read_field<T: DeserializeOwned>(value: &JsonObject, key: &str) -> Result<T, Error> {
    serde_json::from_str(raw_field(value, key)?.get())
        .map_err(|error| format!("guest {key}: {error}").into())
}

fn integer_field(value: &JsonObject, key: &str) -> Result<i64, Error> {
    // The enclosing JSON decoder has already checked token syntax. Parse the
    // actual integer token, including -0, without Value's object coercion.
    raw_field(value, key)?
        .get()
        .trim()
        .parse()
        .map_err(|_| format!("guest {key} must be an int64 integer").into())
}

struct Annotations;

impl<'de> DeserializeSeed<'de> for Annotations {
    type Value = AnnotationMap;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        decoder: D,
    ) -> Result<AnnotationMap, D::Error> {
        decoder.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Annotations {
    type Value = AnnotationMap;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("guest annotations with unique string keys and string values")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<AnnotationMap, A::Error> {
        let mut annotations = AnnotationMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if annotations.contains_key(&key) {
                return Err(de::Error::custom("duplicate guest annotation key"));
            }
            annotations.insert(key, map.next_value::<String>()?);
        }
        Ok(annotations)
    }
}

fn annotation<'a>(annotations: &'a AnnotationMap, key: &str) -> Result<&'a str, Error> {
    annotations
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing guest annotation {key}").into())
}

fn document(bytes: &[u8], media_type: &str) -> Result<(JsonObject, AnnotationMap), Error> {
    let fields = if media_type == INDEX_MEDIA_TYPE {
        OciFields::Index
    } else {
        OciFields::Child
    };
    let mut value = parse_oci_object(bytes, fields)?;
    if integer_field(&value, "schemaVersion")? != 2
        || read_field::<String>(&value, "mediaType")? != media_type
    {
        return Err(
            "guest OCI document must have schemaVersion 2 and the required mediaType".into(),
        );
    }
    if read_field::<String>(&value, "artifactType")? != ARTIFACT_TYPE {
        return Err("wrong guest artifactType".into());
    }
    let annotations = match value.remove("annotations") {
        Some(OciField::Annotations(annotations)) => annotations,
        _ => return Err("missing guest annotations".into()),
    };
    Ok((value, annotations))
}

/// Independent guest release identity shared by the index and children.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestAnnotations {
    pub version: String,
    pub revision: String,
    pub compatibility: String,
    pub profile: Option<String>,
}

impl GuestAnnotations {
    fn parse(value: &AnnotationMap) -> Result<Self, Error> {
        let version = annotation(value, VERSION)?;
        let (date, number) = version
            .strip_prefix("guest-")
            .and_then(|v| v.split_once('.'))
            .ok_or("guest version must use guest-YYYY-MM-DD.N")?;
        if date.len() != 10
            || date.as_bytes()[4] != b'-'
            || date.as_bytes()[7] != b'-'
            || !date
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
            || number.is_empty()
            || !number.bytes().all(|b| b.is_ascii_digit())
            || version.len() > 128
        {
            return Err("guest version must use guest-YYYY-MM-DD.N".into());
        }
        time::Date::from_calendar_date(
            date[..4].parse()?,
            time::Month::try_from(date[5..7].parse::<u8>()?)?,
            date[8..].parse()?,
        )?;
        if annotation(value, SOURCE_ANNOTATION)? != SOURCE {
            return Err("wrong guest source repository".into());
        }
        let revision = annotation(value, REVISION)?;
        if !matches!(revision.len(), 40 | 64) || !lower_hex(revision) {
            return Err("guest revision must be a full lowercase Git object ID".into());
        }
        let compatibility = annotation(value, COMPATIBILITY)?;
        // compat- plus this identifier must be a standard OCI distribution tag.
        if compatibility.is_empty()
            || compatibility.len() > 121
            || !compatibility
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(
                "guest compatibility must be a nonempty OCI tag suffix of at most 121 characters"
                    .into(),
            );
        }
        Ok(Self {
            version: version.into(),
            revision: revision.into(),
            compatibility: compatibility.into(),
            profile: value
                .get(PROFILE)
                .map(|profile| {
                    if profile.is_empty() {
                        Err("guest profile must not be empty")
                    } else {
                        Ok(profile.clone())
                    }
                })
                .transpose()?,
        })
    }
}

/// A verified, complete index. All later content follows its digest descriptors.
#[derive(Debug)]
pub struct GuestIndex {
    pub identity: Descriptor,
    pub annotations: GuestAnnotations,
    children: [Option<Descriptor>; 3],
}

impl GuestIndex {
    /// `digest` is the identity resolved once from discovery, or an explicit release.
    /// The root index has no parent descriptor; its size records the observed bytes.
    pub fn parse(bytes: &[u8], digest: &str, host_compatibility: &str) -> Result<Self, Error> {
        let identity = Descriptor {
            digest: digest.into(),
            size: bytes.len() as u64,
        };
        identity.verify(bytes)?;
        let (value, annotation_values) = document(bytes, INDEX_MEDIA_TYPE)?;
        let annotations = GuestAnnotations::parse(&annotation_values)?;
        if annotations.compatibility != host_compatibility {
            return Err("guest compatibility does not match the host".into());
        }
        let manifests = objects_field(&value, "manifests")?;
        let mut children = [None, None, None];
        for manifest in manifests {
            let consumer = object_field(manifest, "platform")?;
            let platform = ConsumerPlatform::from_oci(
                &read_field::<String>(consumer, "os")?,
                &read_field::<String>(consumer, "architecture")?,
            )?;
            let slot = &mut children[platform.position()];
            if slot.is_some() {
                return Err("duplicate guest consumer platform".into());
            }
            *slot = Some(Descriptor::parse(manifest, MANIFEST_MEDIA_TYPE)?);
        }
        if annotations.profile.is_none() {
            for (slot, name) in children
                .iter()
                .zip(["darwin/arm64", "linux/amd64", "linux/arm64"])
            {
                if slot.is_none() {
                    return Err(format!("missing {name} guest").into());
                }
            }
        } else if children.iter().all(Option::is_none) {
            return Err("custom guest profile has no consumer platforms".into());
        }
        Ok(Self {
            identity,
            annotations,
            children,
        })
    }

    pub fn platforms(&self) -> impl Iterator<Item = ConsumerPlatform> + '_ {
        ConsumerPlatform::ALL
            .into_iter()
            .filter(|platform| self.children[platform.position()].is_some())
    }

    pub fn manifest(&self, platform: ConsumerPlatform) -> Result<&Descriptor, Error> {
        self.children[platform.position()].as_ref().ok_or_else(|| {
            let (os, architecture) = platform.os_architecture();
            format!("guest profile does not supply {os}/{architecture}").into()
        })
    }

    /// Validate the selected child's raw bytes before following its config/archive.
    pub fn validate_child(
        &self,
        platform: ConsumerPlatform,
        bytes: &[u8],
    ) -> Result<GuestChild, Error> {
        self.manifest(platform)?.verify(bytes)?;
        let (value, annotations) = document(bytes, MANIFEST_MEDIA_TYPE)?;
        if GuestAnnotations::parse(&annotations)? != self.annotations {
            return Err("guest child annotations do not agree with the index".into());
        }
        let build_base = annotation(&annotations, BUILD_BASE)?;
        let (name, digest) = build_base
            .split_once('@')
            .ok_or("guest build-base must be pinned by SHA-256")?;
        sha256_hex(digest)?;
        let (registry, repository) = name
            .split_once('/')
            .ok_or("guest build-base must be fully qualified")?;
        let reference_syntax = regex::Regex::new(concat!(
            r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:]+\])",
            r"(?::[0-9]+)?/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*",
            r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*",
            r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?$"
        ))?;
        if registry.is_empty()
            || !(registry.contains('.') || registry.contains(':') || registry == "localhost")
            || repository.is_empty()
            || !reference_syntax.is_match(name)
        {
            return Err("guest build-base must name a fully qualified pinned build input".into());
        }
        let layers = objects_field(&value, "layers")?;
        let kernel = kernel_layer(platform, layers, &annotations)?;
        let build_inputs = if self.annotations.profile.is_some() {
            let digest = annotation(&annotations, BUILD_INPUTS)?;
            sha256_hex(digest)?;
            Some(digest.into())
        } else {
            None
        };
        Ok(GuestChild {
            platform,
            config: Descriptor::parse(object_field(&value, "config")?, CONFIG_MEDIA_TYPE)?,
            archive: Descriptor::parse(&layers[0], ARCHIVE_MEDIA_TYPE)?,
            kernel,
            build_base: build_base.into(),
            build_inputs,
        })
    }

    /// Publisher check of all declared children in `ConsumerPlatform::ALL` order.
    /// A consumer can validate just its selected chain with `validate_child`.
    pub fn validate_children<'a>(
        &self,
        bytes: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Vec<GuestChild>, Error> {
        let bytes: Vec<_> = bytes.into_iter().collect();
        let platforms: Vec<_> = self.platforms().collect();
        if bytes.len() != platforms.len() {
            return Err("guest child count differs from its index".into());
        }
        let children: Vec<_> = platforms
            .into_iter()
            .zip(bytes)
            .map(|(platform, bytes)| self.validate_child(platform, bytes))
            .collect::<Result<_, _>>()?;
        let darwin = children
            .iter()
            .find(|child| child.platform == ConsumerPlatform::DarwinArm64);
        let linux = children
            .iter()
            .find(|child| child.platform == ConsumerPlatform::LinuxArm64);
        if let (Some(darwin), Some(linux)) = (darwin, linux)
            && darwin.archive.digest == linux.archive.digest
        {
            return Err("darwin/arm64 and linux/arm64 must have distinct guest archives".into());
        }
        Ok(children)
    }
}

#[derive(Debug)]
pub struct GuestChild {
    pub platform: ConsumerPlatform,
    pub config: Descriptor,
    pub archive: Descriptor,
    pub kernel: Option<KernelAssets>,
    pub build_base: String,
    pub build_inputs: Option<String>,
}

/// A separate analysis archive bound to the exact boot Image, in the guest repository.
#[derive(Clone, Debug)]
pub struct KernelAssets {
    pub image_sha256: String,
    pub archive: Descriptor,
}

fn kernel_layer(
    platform: ConsumerPlatform,
    layers: &[JsonObject],
    annotations: &AnnotationMap,
) -> Result<Option<KernelAssets>, Error> {
    if layers.len() == 1 && !annotations.contains_key(KERNEL_IMAGE) {
        return Ok(None);
    }
    if layers.len() != 2 || platform != ConsumerPlatform::DarwinArm64 {
        return Err(
            "guest child requires one boot archive and an optional darwin/arm64 analysis archive"
                .into(),
        );
    }
    let image_sha256 = annotation(annotations, KERNEL_IMAGE)?;
    sha256_hex(image_sha256)?;
    Ok(Some(KernelAssets {
        image_sha256: image_sha256.into(),
        archive: Descriptor::parse(&layers[1], KERNEL_MEDIA_TYPE)?,
    }))
}

impl KernelAssets {
    /// Read an Image-addressed child without selecting today's guest index.
    pub fn parse(bytes: &[u8], image_sha256: &str) -> Result<(Self, Descriptor), Error> {
        sha256_hex(image_sha256)?;
        let (value, annotations) = document(bytes, MANIFEST_MEDIA_TYPE)?;
        GuestAnnotations::parse(&annotations)?;
        let layers = objects_field(&value, "layers")?;
        let assets = kernel_layer(ConsumerPlatform::DarwinArm64, layers, &annotations)?
            .ok_or("matching kernel analysis assets are unavailable")?;
        Descriptor::parse(&layers[0], ARCHIVE_MEDIA_TYPE)?;
        if assets.image_sha256 != image_sha256 {
            return Err("kernel analysis Image differs from the recorded subject".into());
        }
        Ok((
            assets,
            Descriptor::parse(object_field(&value, "config")?, CONFIG_MEDIA_TYPE)?,
        ))
    }
}

impl GuestChild {
    pub fn validate_config(&self, bytes: &[u8]) -> Result<(), Error> {
        validate_platform_config(&self.config, self.platform, bytes)
    }
}

/// Check the same platform contract during guest and separate analysis acquisition.
pub fn validate_platform_config(
    config: &Descriptor,
    platform: ConsumerPlatform,
    bytes: &[u8],
) -> Result<(), Error> {
    config.verify(bytes)?;
    let value = parse_oci_object(bytes, OciFields::Platform)?;
    if value.len() != 2
        || ConsumerPlatform::from_oci(
            &read_field::<String>(&value, "os")?,
            &read_field::<String>(&value, "architecture")?,
        )? != platform
    {
        return Err(
            "guest config must contain only the selected consumer os and architecture".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "../component-tests/guest_archive/oci.rs"]
mod tests;
