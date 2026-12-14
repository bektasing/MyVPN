use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use myvpn_core::{Error, Result, resolve_config_root, validate_profile_name};
use serde::{Deserialize, Serialize};

/// Persisted user preferences stored in `~/.config/myvpn/settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub last_profile: Option<String>,
}

/// Manages reading and atomic writing of `~/.config/myvpn/settings.json`.
#[derive(Debug, Clone)]
pub struct SettingsStore {
    path: PathBuf,
}

impl SettingsStore {
    pub fn default_store() -> Result<Self> {
        let root = resolve_config_root()?;
        Ok(Self {
            path: root.join("settings.json"),
        })
    }

    #[cfg(test)]
    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> AppSettings {
        let Ok(bytes) = fs::read(&self.path) else {
            return AppSettings::default();
        };
        let mut settings: AppSettings = serde_json::from_slice(&bytes).unwrap_or_default();
        if let Some(ref name) = settings.last_profile
            && validate_profile_name(name).is_err()
        {
            settings.last_profile = None;
        }
        settings
    }

    pub fn save(&self, settings: &AppSettings) -> Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.exists()
        {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(parent).map_err(|source| Error::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let json = serde_json::to_vec_pretty(settings)
            .map_err(|e| Error::Ipc(format!("failed to encode settings: {e}")))?;

        write_atomic(&self.path, &json)
    }
}

fn write_atomic(target: &Path, content: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| Error::IoPath {
        path: target.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent dir"),
    })?;
    let tmp = parent.join(format!(".settings.json.tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut f = opts.open(&tmp).map_err(|source| Error::IoPath {
        path: tmp.clone(),
        source,
    })?;
    f.write_all(content).map_err(|source| Error::IoPath {
        path: tmp.clone(),
        source,
    })?;
    f.sync_all().map_err(|source| Error::IoPath {
        path: tmp.clone(),
        source,
    })?;
    drop(f);

    fs::rename(&tmp, target).map_err(|source| Error::IoPath {
        path: target.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn loads_defaults_and_persists_settings_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store = SettingsStore::with_path(tmp.path().join("myvpn").join("settings.json"));

        assert_eq!(store.load(), AppSettings::default());

        let updated = AppSettings {
            auto_connect: true,
            last_profile: Some("frankfurt".to_owned()),
        };
        store.save(&updated).unwrap();
        assert_eq!(store.load(), updated);
    }

    #[test]
    fn rejects_invalid_profile_name_in_corrupted_settings() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("settings.json");
        fs::write(&path, r#"{"auto_connect":true,"last_profile":"../evil"}"#).unwrap();

        let store = SettingsStore::with_path(path);
        let loaded = store.load();
        assert!(loaded.auto_connect);
        assert_eq!(loaded.last_profile, None);
    }
}
