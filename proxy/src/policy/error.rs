use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    Unsupported,
    Read,
}

#[derive(Debug)]
pub struct PolicyError {
    pub kind: ErrorKind,
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for PolicyError {}
impl From<safeyolo_python_json::temporal::Error> for PolicyError {
    fn from(error: safeyolo_python_json::temporal::Error) -> Self {
        invalid(error.to_string())
    }
}

impl From<safeyolo_python_json::document::Error> for PolicyError {
    fn from(error: safeyolo_python_json::document::Error) -> Self {
        use safeyolo_python_json::document::ErrorKind as DocumentError;
        Self {
            kind: match error.kind {
                DocumentError::Invalid => ErrorKind::Invalid,
                DocumentError::Unsupported => ErrorKind::Unsupported,
            },
            message: error.message,
        }
    }
}

pub type Result<T> = std::result::Result<T, PolicyError>;

pub(crate) fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError {
        kind: ErrorKind::Invalid,
        message: message.into(),
    }
}
pub(crate) fn unsupported(message: impl Into<String>) -> PolicyError {
    PolicyError {
        kind: ErrorKind::Unsupported,
        message: message.into(),
    }
}
