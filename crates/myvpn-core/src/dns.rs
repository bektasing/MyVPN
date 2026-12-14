use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Snapshot of a macOS network service's DNS configuration captured prior to VPN activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBackup {
    pub service_name: String,
    /// `None` represents DHCP/automatic ("empty" in `networksetup`).
    pub dns_servers: Option<Vec<String>>,
    /// `None` represents no custom search domains ("empty" in `networksetup`).
    pub search_domains: Option<Vec<String>>,
}

/// Split representation of WireGuard's `DNS = ...` entries into IP servers and search domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsConfig {
    pub servers: Vec<String>,
    pub search_domains: Vec<String>,
}

/// Splits WireGuard `DNS` entries into IP addresses (nameservers) and domain names (search domains).
pub fn split_dns_entries(entries: &[String]) -> ParsedDnsConfig {
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            servers.push(trimmed.to_owned());
        } else {
            search_domains.push(trimmed.to_owned());
        }
    }
    ParsedDnsConfig {
        servers,
        search_domains,
    }
}

/// Parses `scutil` dictionary output for a single key (e.g. `PrimaryService` or `UserDefinedName`).
pub fn parse_scutil_field(output: &str, field: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        if k.trim() == field {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Parses `networksetup -getdnsservers` or `-getsearchdomains` output.
/// Returns `None` when macOS reports that none are configured ("There aren't any ...").
pub fn parse_networksetup_list(output: &str) -> Option<Vec<String>> {
    let lines: Vec<String> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.is_empty() || lines[0].starts_with("There aren't any ") {
        None
    } else {
        Some(lines)
    }
}

/// Abstraction over macOS DNS commands for deterministic rollback unit tests.
pub trait DnsBackend {
    fn primary_service_name(&self) -> Result<String>;
    fn get_dns_servers(&self, service: &str) -> Result<Option<Vec<String>>>;
    fn get_search_domains(&self, service: &str) -> Result<Option<Vec<String>>>;
    fn set_dns_servers(&self, service: &str, servers: Option<&[String]>) -> Result<()>;
    fn set_search_domains(&self, service: &str, domains: Option<&[String]>) -> Result<()>;
    fn flush_cache(&self);
}

/// Production macOS DNS backend backed by `scutil` and `networksetup`.
#[derive(Debug, Default)]
pub struct MacOsDnsBackend;

impl MacOsDnsBackend {
    fn run_scutil(script: &str) -> Result<String> {
        let mut child = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(Error::Dns(format!("scutil failed: {stderr}")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn run_networksetup(args: &[&str]) -> Result<String> {
        let output = Command::new("/usr/sbin/networksetup").args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            return Err(Error::Dns(format!(
                "networksetup {} failed: {msg}",
                args.join(" ")
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl DnsBackend for MacOsDnsBackend {
    fn primary_service_name(&self) -> Result<String> {
        let v4_out = Self::run_scutil("show State:/Network/Global/IPv4\n")?;
        let service_id = parse_scutil_field(&v4_out, "PrimaryService").or_else(|| {
            Self::run_scutil("show State:/Network/Global/IPv6\n")
                .ok()
                .and_then(|out| parse_scutil_field(&out, "PrimaryService"))
        });
        let Some(service_id) = service_id else {
            return Err(Error::Dns(
                "could not determine active macOS PrimaryService from scutil".to_owned(),
            ));
        };

        let setup_out = Self::run_scutil(&format!("show Setup:/Network/Service/{service_id}\n"))?;
        parse_scutil_field(&setup_out, "UserDefinedName").ok_or_else(|| {
            Error::Dns(format!(
                "could not determine UserDefinedName for service {service_id}"
            ))
        })
    }

    fn get_dns_servers(&self, service: &str) -> Result<Option<Vec<String>>> {
        let out = Self::run_networksetup(&["-getdnsservers", service])?;
        Ok(parse_networksetup_list(&out))
    }

    fn get_search_domains(&self, service: &str) -> Result<Option<Vec<String>>> {
        let out = Self::run_networksetup(&["-getsearchdomains", service])?;
        Ok(parse_networksetup_list(&out))
    }

    fn set_dns_servers(&self, service: &str, servers: Option<&[String]>) -> Result<()> {
        let mut args: Vec<&str> = vec!["-setdnsservers", service];
        match servers {
            Some(list) if !list.is_empty() => {
                for s in list {
                    args.push(s.as_str());
                }
            }
            _ => args.push("empty"),
        }
        Self::run_networksetup(&args)?;
        Ok(())
    }

    fn set_search_domains(&self, service: &str, domains: Option<&[String]>) -> Result<()> {
        let mut args: Vec<&str> = vec!["-setsearchdomains", service];
        match domains {
            Some(list) if !list.is_empty() => {
                for d in list {
                    args.push(d.as_str());
                }
            }
            _ => args.push("empty"),
        }
        Self::run_networksetup(&args)?;
        Ok(())
    }

    fn flush_cache(&self) {
        let _ = Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .status();
        let _ = Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .status();
    }
}

/// RAII guard that applies VPN DNS settings on macOS and guarantees restoration of the
/// original settings on explicit `restore()`, failure, or `Drop`.
pub struct DnsGuard<B: DnsBackend = MacOsDnsBackend> {
    backend: B,
    backup: Option<DnsBackup>,
}

impl DnsGuard<MacOsDnsBackend> {
    /// Applies WireGuard DNS entries to the active primary macOS network service.
    /// If `dns_entries` is empty, no changes are made and `backup()` returns `None`.
    pub fn apply(dns_entries: &[String]) -> Result<Self> {
        Self::apply_with(MacOsDnsBackend, dns_entries)
    }

    /// Best-effort restoration from a persisted `DnsBackup` (used for crash recovery in `down`).
    pub fn restore_backup(backup: &DnsBackup) -> Result<()> {
        let backend = MacOsDnsBackend;
        backend.set_dns_servers(&backup.service_name, backup.dns_servers.as_deref())?;
        backend.set_search_domains(&backup.service_name, backup.search_domains.as_deref())?;
        backend.flush_cache();
        Ok(())
    }
}

impl<B: DnsBackend> DnsGuard<B> {
    pub fn apply_with(backend: B, dns_entries: &[String]) -> Result<Self> {
        let parsed = split_dns_entries(dns_entries);
        if parsed.servers.is_empty() && parsed.search_domains.is_empty() {
            return Ok(Self {
                backend,
                backup: None,
            });
        }

        let service_name = backend.primary_service_name()?;
        let orig_servers = backend.get_dns_servers(&service_name)?;
        let orig_domains = backend.get_search_domains(&service_name)?;
        let backup = DnsBackup {
            service_name: service_name.clone(),
            dns_servers: orig_servers,
            search_domains: orig_domains,
        };

        if !parsed.servers.is_empty()
            && let Err(err) = backend.set_dns_servers(&service_name, Some(&parsed.servers))
        {
            return Err(err);
        }

        if !parsed.search_domains.is_empty()
            && let Err(err) =
                backend.set_search_domains(&service_name, Some(&parsed.search_domains))
        {
            // Roll back servers if search domains failed.
            let _ = backend.set_dns_servers(&service_name, backup.dns_servers.as_deref());
            return Err(err);
        }

        backend.flush_cache();
        Ok(Self {
            backend,
            backup: Some(backup),
        })
    }

    pub fn backup(&self) -> Option<&DnsBackup> {
        self.backup.as_ref()
    }

    /// Restores the original DNS configuration. Idempotent.
    pub fn restore(&mut self) -> Result<()> {
        let Some(backup) = self.backup.take() else {
            return Ok(());
        };
        let res1 = self
            .backend
            .set_dns_servers(&backup.service_name, backup.dns_servers.as_deref());
        let res2 = self
            .backend
            .set_search_domains(&backup.service_name, backup.search_domains.as_deref());
        self.backend.flush_cache();
        res1?;
        res2?;
        Ok(())
    }
}

impl<B: DnsBackend> Drop for DnsGuard<B> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn splits_dns_servers_and_search_domains() {
        let parsed = split_dns_entries(&[
            "1.1.1.1".to_owned(),
            "2606:4700:4700::1111".to_owned(),
            "corp.example.com".to_owned(),
        ]);
        assert_eq!(parsed.servers, vec!["1.1.1.1", "2606:4700:4700::1111"]);
        assert_eq!(parsed.search_domains, vec!["corp.example.com"]);
    }

    #[test]
    fn parses_scutil_and_networksetup_outputs() {
        let scutil_out =
            "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : ABC-123\n}\n";
        assert_eq!(
            parse_scutil_field(scutil_out, "PrimaryService").as_deref(),
            Some("ABC-123")
        );

        let empty_out = "There aren't any DNS Servers set on Wi-Fi.\n";
        assert_eq!(parse_networksetup_list(empty_out), None);

        let custom_out = "1.1.1.1\n9.9.9.9\n";
        assert_eq!(
            parse_networksetup_list(custom_out),
            Some(vec!["1.1.1.1".to_owned(), "9.9.9.9".to_owned()])
        );
    }

    struct MockDnsBackend {
        service: String,
        servers: RefCell<Option<Vec<String>>>,
        domains: RefCell<Option<Vec<String>>>,
        flushes: RefCell<usize>,
    }

    impl DnsBackend for &MockDnsBackend {
        fn primary_service_name(&self) -> Result<String> {
            Ok(self.service.clone())
        }
        fn get_dns_servers(&self, _service: &str) -> Result<Option<Vec<String>>> {
            Ok(self.servers.borrow().clone())
        }
        fn get_search_domains(&self, _service: &str) -> Result<Option<Vec<String>>> {
            Ok(self.domains.borrow().clone())
        }
        fn set_dns_servers(&self, _service: &str, servers: Option<&[String]>) -> Result<()> {
            *self.servers.borrow_mut() = servers.map(|s| s.to_vec());
            Ok(())
        }
        fn set_search_domains(&self, _service: &str, domains: Option<&[String]>) -> Result<()> {
            *self.domains.borrow_mut() = domains.map(|d| d.to_vec());
            Ok(())
        }
        fn flush_cache(&self) {
            *self.flushes.borrow_mut() += 1;
        }
    }

    #[test]
    fn dns_guard_applies_and_restores_original_config_on_drop() {
        let mock = MockDnsBackend {
            service: "Wi-Fi".to_owned(),
            servers: RefCell::new(None),
            domains: RefCell::new(Some(vec!["local".to_owned()])),
            flushes: RefCell::new(0),
        };

        {
            let guard =
                DnsGuard::apply_with(&mock, &["1.1.1.1".to_owned(), "vpn.internal".to_owned()])
                    .expect("apply dns");
            assert_eq!(*mock.servers.borrow(), Some(vec!["1.1.1.1".to_owned()]));
            assert_eq!(
                *mock.domains.borrow(),
                Some(vec!["vpn.internal".to_owned()])
            );
            assert_eq!(guard.backup().unwrap().service_name, "Wi-Fi");
            assert_eq!(guard.backup().unwrap().dns_servers, None);
        }

        // After Drop, original values must be fully restored.
        assert_eq!(*mock.servers.borrow(), None);
        assert_eq!(*mock.domains.borrow(), Some(vec!["local".to_owned()]));
        assert_eq!(*mock.flushes.borrow(), 2);
    }
}
