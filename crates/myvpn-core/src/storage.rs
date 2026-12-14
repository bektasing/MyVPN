use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use zeroize::Zeroize;

use crate::config::{Endpoint, IpCidr, WireGuardConfig};
use crate::error::{Error, Result};

const MAX_PROFILE_NAME_LEN: usize = 64;
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// Safe summary metadata for a stored VPN profile. Never contains secret keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub name: String,
    pub path: PathBuf,
    pub addresses: Vec<IpCidr>,
    pub endpoints: Vec<Endpoint>,
    pub peer_count: usize,
}

impl ProfileSummary {
    fn from_config(name: String, path: PathBuf, config: &WireGuardConfig) -> Self {
        let endpoints = config
            .peers
            .iter()
            .filter_map(|p| p.endpoint.clone())
            .collect();
        Self {
            name,
            path,
            addresses: config.interface.addresses.clone(),
            endpoints,
            peer_count: config.peers.len(),
        }
    }
}

/// Validates a profile name for safe filesystem and `wg-quick` usage.
///
/// Allowed characters: ASCII alphanumeric, `-`, and `_`, starting with an alphanumeric character.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidProfileName {
            name: name.to_owned(),
            reason: "name cannot be empty",
        });
    }
    if name.len() > MAX_PROFILE_NAME_LEN {
        return Err(Error::InvalidProfileName {
            name: name.to_owned(),
            reason: "name must be 64 characters or fewer",
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(Error::InvalidProfileName {
            name: name.to_owned(),
            reason: "name must start with an ASCII letter or digit",
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(Error::InvalidProfileName {
            name: name.to_owned(),
            reason: "only ASCII letters, digits, '-' and '_' are allowed",
        });
    }
    Ok(())
}

/// Resolves the user's `~/.config/myvpn` root directory.
///
/// When invoked via `sudo` (e.g. `sudo -H myvpn up home`), falls back to the invoking
/// `SUDO_USER`'s home directory if `HOME` points to `/var/root`.
pub fn resolve_config_root() -> Result<PathBuf> {
    #[cfg(unix)]
    if is_effective_root()
        && let Some(sudo_home) = sudo_invoking_user_home()
    {
        return Ok(sudo_home.join(".config").join("myvpn"));
    }

    let home = std::env::var_os("HOME").ok_or(Error::HomeDirectoryNotFound)?;
    Ok(PathBuf::from(home).join(".config").join("myvpn"))
}

/// Returns true when the current process has effective UID 0.
pub fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// If running as root via `sudo`, returns the invoking user's `(uid, gid)` so runtime
/// directories and IPC sockets can remain accessible to the invoking user without root.
#[cfg(unix)]
pub fn sudo_invoking_ids() -> Option<(libc::uid_t, libc::gid_t)> {
    if !is_effective_root() {
        return None;
    }
    let uid: libc::uid_t = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid: libc::gid_t = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    Some((uid, gid))
}

/// Best-effort `chown` of a path to a specific `(uid, gid)` when running as root.
#[cfg(unix)]
pub fn chown_to_ids(path: &Path, uid: libc::uid_t, gid: libc::gid_t) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !is_effective_root() {
        return;
    }
    if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: `cpath` is a valid NUL-terminated path string.
        unsafe {
            let _ = libc::chown(cpath.as_ptr(), uid, gid);
        }
    }
}

#[cfg(unix)]
fn sudo_invoking_user_home() -> Option<PathBuf> {
    use std::ffi::{CStr, CString};

    let sudo_user = std::env::var("SUDO_USER").ok()?;
    if sudo_user.is_empty() || sudo_user == "root" {
        return None;
    }
    let c_user = CString::new(sudo_user).ok()?;
    // SAFETY: `getpwnam` is called with a valid NUL-terminated username; returned pointer
    // is checked for null and copied out immediately.
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() || (*pwd).pw_dir.is_null() {
            return None;
        }
        let dir = CStr::from_ptr((*pwd).pw_dir).to_string_lossy().into_owned();
        Some(PathBuf::from(dir))
    }
}

/// Manages locally stored WireGuard profiles under `~/.config/myvpn/profiles/`.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    profiles_dir: PathBuf,
}

impl ProfileStore {
    /// Creates a store rooted at `~/.config/myvpn/profiles/`.
    pub fn default_store() -> Result<Self> {
        let profiles_dir = resolve_config_root()?.join("profiles");
        Ok(Self { profiles_dir })
    }

    /// Creates a store using a custom directory (useful for tests or portable installations).
    pub fn with_dir(profiles_dir: PathBuf) -> Self {
        Self { profiles_dir }
    }

    pub fn profiles_dir(&self) -> &Path {
        &self.profiles_dir
    }

    /// Returns the expected `.conf` path for a validated profile name without checking existence.
    pub fn profile_path_unchecked(&self, name: &str) -> Result<PathBuf> {
        validate_profile_name(name)?;
        Ok(self.profiles_dir.join(format!("{name}.conf")))
    }

    /// Returns the path of an existing stored profile.
    pub fn get_profile_path(&self, name: &str) -> Result<PathBuf> {
        let path = self.profile_path_unchecked(name)?;
        if !path.is_file() {
            return Err(Error::ProfileNotFound(name.to_owned()));
        }
        Ok(path)
    }

    /// Imports, validates, and securely stores a WireGuard `.conf` file with `0600` permissions.
    pub fn import_profile(
        &self,
        source_path: &Path,
        name: &str,
        overwrite: bool,
    ) -> Result<ProfileSummary> {
        validate_profile_name(name)?;

        let mut raw = fs::read_to_string(source_path).map_err(|source| Error::IoPath {
            path: source_path.to_path_buf(),
            source,
        })?;
        let parse_result = WireGuardConfig::parse(&raw);
        raw.zeroize();
        let config = parse_result?;

        self.ensure_storage_dir()?;

        let target_path = self.profiles_dir.join(format!("{name}.conf"));
        if target_path.exists() && !overwrite {
            return Err(Error::ProfileAlreadyExists(name.to_owned()));
        }

        let mut rendered = config.to_conf_string();
        let write_result = write_secret_file_atomic(&target_path, rendered.as_bytes());
        rendered.zeroize();
        write_result?;

        Ok(ProfileSummary::from_config(
            name.to_owned(),
            target_path,
            &config,
        ))
    }

    /// Loads and validates a stored profile by name.
    pub fn load_profile(&self, name: &str) -> Result<WireGuardConfig> {
        let path = self.get_profile_path(name)?;
        let mut raw = fs::read_to_string(&path).map_err(|source| Error::IoPath {
            path: path.clone(),
            source,
        })?;
        let parsed = WireGuardConfig::parse(&raw);
        raw.zeroize();
        Ok(parsed?)
    }

    /// Lists all stored profiles sorted alphabetically by name.
    pub fn list_profiles(&self) -> Result<Vec<ProfileSummary>> {
        if !self.profiles_dir.exists() {
            return Ok(Vec::new());
        }

        let entries = fs::read_dir(&self.profiles_dir).map_err(|source| Error::IoPath {
            path: self.profiles_dir.clone(),
            source,
        })?;

        let mut summaries = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_profile_name(stem).is_err() {
                continue;
            }
            let mut raw = fs::read_to_string(&path).map_err(|source| Error::IoPath {
                path: path.clone(),
                source,
            })?;
            let config = WireGuardConfig::parse(&raw);
            raw.zeroize();
            let config = config?;
            summaries.push(ProfileSummary::from_config(stem.to_owned(), path, &config));
        }

        summaries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(summaries)
    }

    /// Deletes a stored profile by name.
    pub fn remove_profile(&self, name: &str) -> Result<()> {
        let path = self.get_profile_path(name)?;
        fs::remove_file(&path).map_err(|source| Error::IoPath { path, source })?;
        Ok(())
    }

    fn ensure_storage_dir(&self) -> Result<()> {
        if !self.profiles_dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(DIR_MODE);
            builder
                .create(&self.profiles_dir)
                .map_err(|source| Error::IoPath {
                    path: self.profiles_dir.clone(),
                    source,
                })?;
        }

        #[cfg(unix)]
        {
            fs::set_permissions(&self.profiles_dir, fs::Permissions::from_mode(DIR_MODE)).map_err(
                |source| Error::IoPath {
                    path: self.profiles_dir.clone(),
                    source,
                },
            )?;
            if let Some(parent) = self.profiles_dir.parent()
                && parent.file_name().and_then(|n| n.to_str()) == Some("myvpn")
            {
                fs::set_permissions(parent, fs::Permissions::from_mode(DIR_MODE)).map_err(
                    |source| Error::IoPath {
                        path: parent.to_path_buf(),
                        source,
                    },
                )?;
            }
        }

        Ok(())
    }
}

/// Writes sensitive content via a `0600` temporary file in the same directory and atomically
/// renames it into place so key material is never exposed with broader default permissions.
fn write_secret_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| Error::IoPath {
        path: target.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory"),
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile");

    let pid = std::process::id();
    let mut temp_path = None;
    let mut file = None;
    for attempt in 0..32u32 {
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(FILE_MODE);

        match opts.open(&candidate) {
            Ok(f) => {
                temp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(Error::IoPath {
                    path: candidate,
                    source,
                });
            }
        }
    }

    let temp_path = temp_path.ok_or_else(|| Error::IoPath {
        path: target.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        ),
    })?;
    let mut file = file.expect("file opened alongside temp_path");

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(Error::IoPath {
            path: temp_path,
            source,
        });
    }

    if let Err(source) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(Error::IoPath {
            path: target.to_path_buf(),
            source,
        });
    }

    #[cfg(unix)]
    fs::set_permissions(target, fs::Permissions::from_mode(FILE_MODE)).map_err(|source| {
        Error::IoPath {
            path: target.to_path_buf(),
            source,
        }
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const TEST_PRIV_KEY: &str = "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM=";
    const TEST_PUB_KEY: &str = "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM=";

    fn sample_conf() -> String {
        format!(
            "[Interface]\nPrivateKey = {TEST_PRIV_KEY}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {TEST_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"
        )
    }

    #[test]
    fn validates_profile_names() {
        assert!(validate_profile_name("home").is_ok());
        assert!(validate_profile_name("us-east_01").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name(".hidden").is_err());
        assert!(validate_profile_name("-leading-dash").is_err());
        assert!(validate_profile_name("has space").is_err());
    }

    #[test]
    fn imports_lists_and_enforces_0600_permissions() {
        let tmp = TempDir::new().expect("tempdir");
        let source_path = tmp.path().join("source.conf");
        fs::write(&source_path, sample_conf()).expect("write source");

        let store_dir = tmp.path().join("myvpn").join("profiles");
        let store = ProfileStore::with_dir(store_dir.clone());

        let summary = store
            .import_profile(&source_path, "work", false)
            .expect("import succeeds");
        assert_eq!(summary.name, "work");
        assert_eq!(summary.peer_count, 1);
        assert_eq!(summary.endpoints.len(), 1);

        // Duplicate import without overwrite fails
        assert!(matches!(
            store.import_profile(&source_path, "work", false),
            Err(Error::ProfileAlreadyExists(_))
        ));

        // Overwrite succeeds
        store
            .import_profile(&source_path, "work", true)
            .expect("overwrite succeeds");

        #[cfg(unix)]
        {
            let file_mode = fs::metadata(&summary.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "stored profile must have 0600 mode");

            let dir_mode = fs::metadata(&store_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "profiles dir must have 0700 mode");
        }

        let listed = store.list_profiles().expect("list profiles");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "work");

        // Summary Debug output must never leak private key
        let dbg = format!("{listed:?}");
        assert!(!dbg.contains(TEST_PRIV_KEY));
    }
}
