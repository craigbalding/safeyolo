use zeroize::Zeroizing;

/// Secret material has no Debug, Display, or Serialize implementation. Explicit
/// access is required at the later authorized injection or refresh boundary.
///
/// ```compile_fail
/// use safeyolo_inspection::secret::Secret;
/// let secret = Secret::new("synthetic");
/// let _ = format!("{secret:?}");
/// ```
/// ```compile_fail
/// use safeyolo_inspection::secret::Secret;
/// let _ = serde_json::to_string(&Secret::new("synthetic"));
/// ```
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);
impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
