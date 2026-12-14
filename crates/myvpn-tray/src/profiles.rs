use std::fs;
use std::path::Path;

use myvpn_core::{
    Error, ProfileStore, ProfileSummary, Result, WireGuardConfig, validate_profile_name,
};
use zeroize::Zeroize;

const MAX_PROFILE_NAME_LEN: usize = 64;

/// Converts an arbitrary `.conf` file stem into a clean, lowercase `myvpn` profile name
/// matching `[a-z0-9][a-z0-9_-]{0,63}`.
pub fn sanitize_profile_name(raw_stem: &str) -> String {
    let mut sanitized = String::with_capacity(raw_stem.len().min(MAX_PROFILE_NAME_LEN));
    for ch in raw_stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            sanitized.push(lower);
        } else if (lower == '-' || lower.is_whitespace() || lower == '.')
            && !sanitized.ends_with('-')
            && !sanitized.is_empty()
        {
            sanitized.push('-');
        }
        if sanitized.len() >= MAX_PROFILE_NAME_LEN {
            break;
        }
    }

    let trimmed = sanitized.trim_matches(['-', '_']);
    if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        "vpn-profile".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Returns a unique valid profile name derived from `base`, auto-suffixing `-2`, `-3`, ...
/// if `base` already exists in `existing_names`.
pub fn unique_profile_name(base: &str, existing_names: &[String]) -> String {
    let clean_base = sanitize_profile_name(base);
    if !existing_names.iter().any(|n| n == &clean_base) {
        return clean_base;
    }

    for idx in 2u32..10_000 {
        let suffix = format!("-{idx}");
        let max_base_len = MAX_PROFILE_NAME_LEN.saturating_sub(suffix.len());
        let truncated =
            clean_base[..clean_base.len().min(max_base_len)].trim_end_matches(['-', '_']);
        let prefix = if truncated.is_empty() {
            "vpn"
        } else {
            truncated
        };
        let candidate = format!("{prefix}{suffix}");
        if !existing_names.iter().any(|n| n == &candidate)
            && validate_profile_name(&candidate).is_ok()
        {
            return candidate;
        }
    }

    format!("vpn-{}", std::process::id())
}

/// Validates a client WireGuard `.conf` file strictly (requiring `[Interface]`, `PrivateKey`,
/// `Address`, `[Peer]`, `PublicKey`, `AllowedIPs`, and at least one peer `Endpoint`), derives a
/// unique sanitized profile name, and imports it into `store` with `0600` permissions.
pub fn import_client_conf(store: &ProfileStore, source_path: &Path) -> Result<ProfileSummary> {
    let mut raw = fs::read_to_string(source_path).map_err(|source| Error::IoPath {
        path: source_path.to_path_buf(),
        source,
    })?;
    let parse_res = WireGuardConfig::parse(&raw);
    raw.zeroize();
    let config = parse_res?;

    if !config.peers.iter().any(|p| p.endpoint.is_some()) {
        return Err(Error::Config(myvpn_core::ConfigError::MissingField {
            section: "Peer",
            field: "Endpoint",
        }));
    }

    let raw_stem = source_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("vpn-profile");
    let existing: Vec<String> = store.list_profiles()?.into_iter().map(|p| p.name).collect();
    let profile_name = unique_profile_name(raw_stem, &existing);

    store.import_profile(source_path, &profile_name, false)
}

/// Removes a stored profile, refusing if it is currently connected so the user explicitly
/// disconnects first.
pub fn remove_stored_profile(
    store: &ProfileStore,
    profile_name: &str,
    active_profile: Option<&str>,
) -> Result<()> {
    if active_profile == Some(profile_name) {
        return Err(Error::TunnelAlreadyActive(profile_name.to_owned()));
    }
    store.remove_profile(profile_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    const TEST_PRIV: &str = "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM=";
    const TEST_PUB: &str = "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM=";

    fn valid_client_conf() -> String {
        format!(
            "[Interface]\nPrivateKey = {TEST_PRIV}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n\n\
             [Peer]\nPublicKey = {TEST_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"
        )
    }

    #[test]
    fn sanitizes_filenames_to_lowercase_valid_profile_names() {
        let cases = [
            ("wg0-client-macbook", "wg0-client-macbook"),
            ("My Office VPN (2026)", "my-office-vpn-2026"),
            ("Frankfurt.DE.01", "frankfurt-de-01"),
            ("...Weird---Name___", "weird-name"),
            ("!!!", "vpn-profile"),
        ];
        for (input, expected) in cases {
            let out = sanitize_profile_name(input);
            assert_eq!(out, expected);
            assert!(
                validate_profile_name(&out).is_ok(),
                "sanitized '{out}' must pass core validator"
            );
        }
    }

    #[test]
    fn auto_suffixes_duplicate_profile_names() {
        let empty: Vec<String> = vec![];
        assert_eq!(unique_profile_name("Frankfurt", &empty), "frankfurt");

        let one = vec!["frankfurt".to_owned()];
        assert_eq!(unique_profile_name("Frankfurt", &one), "frankfurt-2");

        let two = vec!["frankfurt".to_owned(), "frankfurt-2".to_owned()];
        assert_eq!(unique_profile_name("frankfurt", &two), "frankfurt-3");

        // Long base name still stays within 64 chars with suffix
        let long_name = "a".repeat(64);
        let with_long = vec![long_name.clone()];
        let suffixed = unique_profile_name(&long_name, &with_long);
        assert!(suffixed.len() <= 64);
        assert!(suffixed.ends_with("-2"));
        assert!(validate_profile_name(&suffixed).is_ok());
    }

    #[test]
    fn rejects_invalid_conf_files_without_writing_to_store() {
        let tmp = TempDir::new().unwrap();
        let store = ProfileStore::with_dir(tmp.path().join("profiles"));

        // Missing [Interface]
        let p1 = tmp.path().join("no-iface.conf");
        fs::write(
            &p1,
            format!("[Peer]\nPublicKey = {TEST_PUB}\nAllowedIPs = 0.0.0.0/0\n"),
        )
        .unwrap();
        assert!(import_client_conf(&store, &p1).is_err());

        // Missing PrivateKey
        let p2 = tmp.path().join("no-priv.conf");
        fs::write(
            &p2,
            format!("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {TEST_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"),
        )
        .unwrap();
        assert!(import_client_conf(&store, &p2).is_err());

        // Missing Endpoint (client config requires Endpoint)
        let p3 = tmp.path().join("no-endpoint.conf");
        fs::write(
            &p3,
            format!("[Interface]\nPrivateKey = {TEST_PRIV}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {TEST_PUB}\nAllowedIPs = 0.0.0.0/0\n"),
        )
        .unwrap();
        assert!(import_client_conf(&store, &p3).is_err());

        // Store must remain completely empty after all rejected imports
        assert!(store.list_profiles().unwrap().is_empty());
    }

    #[test]
    fn imports_with_0600_auto_suffixes_and_removes_profiles() {
        let tmp = TempDir::new().unwrap();
        let store = ProfileStore::with_dir(tmp.path().join("profiles"));
        let src = tmp.path().join("Frankfurt Office.conf");
        fs::write(&src, valid_client_conf()).unwrap();

        let first = import_client_conf(&store, &src).expect("first import");
        assert_eq!(first.name, "frankfurt-office");
        #[cfg(unix)]
        {
            let mode = fs::metadata(&first.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Second import of same filename auto-suffixes cleanly instead of failing
        let second = import_client_conf(&store, &src).expect("second import");
        assert_eq!(second.name, "frankfurt-office-2");
        assert_eq!(store.list_profiles().unwrap().len(), 2);

        // Removing the currently active profile is rejected
        assert!(
            remove_stored_profile(&store, "frankfurt-office", Some("frankfurt-office")).is_err()
        );
        assert_eq!(store.list_profiles().unwrap().len(), 2);

        // Removing an inactive profile succeeds and removes the file
        remove_stored_profile(&store, "frankfurt-office-2", Some("frankfurt-office")).unwrap();
        let remaining = store.list_profiles().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "frankfurt-office");
    }
}
