use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("invalid profile name '{name}': {reason}")]
    InvalidProfileName { name: String, reason: &'static str },

    #[error("profile '{0}' already exists (pass --force to overwrite)")]
    ProfileAlreadyExists(String),

    #[error("profile '{0}' not found")]
    ProfileNotFound(String),

    #[error("home directory could not be determined from environment")]
    HomeDirectoryNotFound,

    #[error(
        "required WireGuard tool '{tool}' not found (searched PATH and /opt/homebrew/bin, /usr/local/bin). {install_hint}"
    )]
    MissingTool {
        tool: &'static str,
        install_hint: &'static str,
    },

    #[error("tunnel command '{command}' failed (exit code {code:?}): {message}")]
    TunnelCommandFailed {
        command: String,
        code: Option<i32>,
        message: String,
    },

    #[error("insufficient privileges: {0}")]
    PermissionDenied(String),

    #[error("tunnel for profile '{0}' is already active")]
    TunnelAlreadyActive(String),

    #[error("tunnel for profile '{0}' is not active")]
    TunnelNotActive(String),

    #[error("utun interface error: {0}")]
    Utun(String),

    #[error("routing error: {0}")]
    Route(String),

    #[error("DNS configuration error: {0}")]
    Dns(String),

    #[error("daemon IPC error: {0}")]
    Ipc(String),

    #[error("network verification failed: {0}")]
    Network(String),

    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("line {line}: key-value pair appears outside of a [Interface] or [Peer] section")]
    KeyOutsideSection { line: usize },

    #[error("line {line}: unknown section '[{section}]'")]
    UnknownSection { line: usize, section: String },

    #[error("line {line}: malformed line (expected 'Key = Value')")]
    MalformedLine { line: usize },

    #[error("line {line}: duplicate [Interface] section")]
    DuplicateInterfaceSection { line: usize },

    #[error("line {line}: unknown key '{key}' in [{section}]")]
    UnknownKey {
        line: usize,
        section: &'static str,
        key: String,
    },

    #[error("line {line}: invalid value for '{key}': {reason}")]
    InvalidValue {
        line: usize,
        key: &'static str,
        reason: String,
    },

    #[error("missing required [Interface] section")]
    MissingInterfaceSection,

    #[error("missing required field '{field}' in [{section}]")]
    MissingField {
        section: &'static str,
        field: &'static str,
    },

    #[error("at least one [Peer] section is required")]
    MissingPeerSection,
}
