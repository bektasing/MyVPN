use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::storage::is_effective_root;

const MACOS_INSTALL_HINT: &str = "Install it on macOS with: brew install wireguard-tools";
const FALLBACK_SEARCH_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];
const WIREGUARD_RUN_DIR: &str = "/var/run/wireguard";

/// Identifies which WireGuard backend manages a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelBackend {
    Embedded,
    WgQuick,
}

impl fmt::Display for TunnelBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelBackend::Embedded => f.write_str("embedded (boringtun)"),
            TunnelBackend::WgQuick => f.write_str("wg-quick"),
        }
    }
}

/// Resolved paths to the required WireGuard CLI binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPaths {
    pub wg_quick: PathBuf,
    pub wg: PathBuf,
}

/// Controls how privileged WireGuard operations (`wg-quick up/down`, `wg show`) are invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeMode {
    /// Invoke WireGuard binaries directly (e.g. when already running as root).
    Direct,
    /// Use `sudo` interactively when not running as root (suitable for CLI sessions).
    SudoInteractive,
    /// Use `sudo -n` non-interactively (fails fast if password would be required).
    SudoNonInteractive,
}

/// Summary of an active peer parsed from `wg show all dump`.
/// Secret fields (`preshared-key`) are deliberately omitted and never retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub latest_handshake_epoch: Option<u64>,
    pub transfer_rx_bytes: u64,
    pub transfer_tx_bytes: u64,
    pub persistent_keepalive: Option<u16>,
}

/// Runtime status of an active WireGuard interface/tunnel.
/// Secret fields (`private-key`) are deliberately omitted and never retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatus {
    pub backend: TunnelBackend,
    pub interface: String,
    pub profile_name: Option<String>,
    pub public_key: Option<String>,
    pub listen_port: Option<u16>,
    pub started_at_epoch: Option<u64>,
    pub peers: Vec<PeerStatus>,
    /// True when live handshake/transfer counters were read from the backend; false when only
    /// detected from runtime name files without root privileges.
    pub live_stats_available: bool,
}

/// Outcome of a `up` or `down` tunnel action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelActionResult {
    pub profile_name: String,
    pub interface: Option<String>,
    pub backend: TunnelBackend,
    pub stdout: String,
    pub stderr: String,
}

/// Platform-neutral abstraction over a WireGuard tunnel backend.
pub trait TunnelController {
    fn check_dependencies(&self) -> Result<ToolPaths>;
    fn up(&self, profile_path: &Path) -> Result<TunnelActionResult>;
    fn down(&self, profile_path: &Path) -> Result<TunnelActionResult>;
    fn status(&self) -> Result<Vec<TunnelStatus>>;
}

/// macOS tunnel controller backed by `wg-quick` and `wg` from `wireguard-tools`.
#[derive(Debug, Clone)]
pub struct MacOsWgQuickController {
    privilege_mode: PrivilegeMode,
    search_dirs: Vec<PathBuf>,
    run_dir: PathBuf,
}

impl Default for MacOsWgQuickController {
    fn default() -> Self {
        Self::new(PrivilegeMode::SudoInteractive)
    }
}

impl MacOsWgQuickController {
    pub fn new(privilege_mode: PrivilegeMode) -> Self {
        let mut search_dirs: Vec<PathBuf> = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        for dir in FALLBACK_SEARCH_DIRS {
            let pb = PathBuf::from(dir);
            if !search_dirs.contains(&pb) {
                search_dirs.push(pb);
            }
        }
        Self {
            privilege_mode,
            search_dirs,
            run_dir: PathBuf::from(WIREGUARD_RUN_DIR),
        }
    }

    /// Creates a controller with custom search and runtime directories (useful for tests).
    pub fn with_paths(
        privilege_mode: PrivilegeMode,
        search_dirs: Vec<PathBuf>,
        run_dir: PathBuf,
    ) -> Self {
        Self {
            privilege_mode,
            search_dirs,
            run_dir,
        }
    }

    fn find_binary(&self, name: &'static str) -> Result<PathBuf> {
        for dir in &self.search_dirs {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
        Err(Error::MissingTool {
            tool: name,
            install_hint: MACOS_INSTALL_HINT,
        })
    }

    /// Builds a PATH string that ensures Homebrew's `wg`, `wireguard-go`, and `bash`
    /// remain reachable even when invoked under `sudo`'s `secure_path`.
    fn augmented_path(&self, tools: &ToolPaths) -> String {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(p) = tools.wg_quick.parent() {
            dirs.push(p.to_path_buf());
        }
        if let Some(p) = tools.wg.parent() {
            let pb = p.to_path_buf();
            if !dirs.contains(&pb) {
                dirs.push(pb);
            }
        }
        for fallback in FALLBACK_SEARCH_DIRS {
            let pb = PathBuf::from(fallback);
            if !dirs.contains(&pb) {
                dirs.push(pb);
            }
        }
        for standard in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let pb = PathBuf::from(standard);
            if !dirs.contains(&pb) {
                dirs.push(pb);
            }
        }
        env::join_paths(dirs)
            .map(|os| os.to_string_lossy().into_owned())
            .unwrap_or_else(|_| {
                "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_owned()
            })
    }

    fn run_wg_quick(&self, action: &str, profile_path: &Path) -> Result<TunnelActionResult> {
        let tools = self.check_dependencies()?;
        let profile_name = profile_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_owned();

        let path_env = self.augmented_path(&tools);
        let needs_sudo = !is_effective_root() && self.privilege_mode != PrivilegeMode::Direct;

        let mut cmd = if needs_sudo {
            let mut c = Command::new("sudo");
            if self.privilege_mode == PrivilegeMode::SudoNonInteractive {
                c.arg("-n");
            }
            c.arg("env")
                .arg(format!("PATH={path_env}"))
                .arg(&tools.wg_quick)
                .arg(action)
                .arg(profile_path);
            c
        } else {
            let mut c = Command::new(&tools.wg_quick);
            c.env("PATH", &path_env).arg(action).arg(profile_path);
            c
        };

        // For interactive sudo, inherit stdin so the user can enter their password if prompted.
        if needs_sudo && self.privilege_mode == PrivilegeMode::SudoInteractive {
            cmd.stdin(Stdio::inherit());
        } else {
            cmd.stdin(Stdio::null());
        }

        let output = cmd.output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !output.status.success() {
            let message = if !stderr.trim().is_empty() {
                stderr.trim().to_owned()
            } else if !stdout.trim().is_empty() {
                stdout.trim().to_owned()
            } else {
                "command returned a non-zero exit status".to_owned()
            };
            return Err(Error::TunnelCommandFailed {
                command: format!("wg-quick {action} {profile_name}"),
                code: output.status.code(),
                message,
            });
        }

        Ok(TunnelActionResult {
            profile_name,
            interface: None,
            backend: TunnelBackend::WgQuick,
            stdout,
            stderr,
        })
    }

    /// Reads `/var/run/wireguard/*.name` on macOS to map `utunX` interface names back to
    /// `myvpn` profile names.
    fn read_interface_name_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Ok(entries) = fs::read_dir(&self.run_dir) else {
            return map;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("name") {
                continue;
            }
            let Some(profile_name) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Ok(contents) = fs::read_to_string(&path) {
                let iface = contents.trim();
                if !iface.is_empty() {
                    map.insert(iface.to_owned(), profile_name.to_owned());
                }
            }
        }
        map
    }
}

impl TunnelController for MacOsWgQuickController {
    fn check_dependencies(&self) -> Result<ToolPaths> {
        let wg_quick = self.find_binary("wg-quick")?;
        let wg = self.find_binary("wg")?;
        Ok(ToolPaths { wg_quick, wg })
    }

    fn up(&self, profile_path: &Path) -> Result<TunnelActionResult> {
        self.run_wg_quick("up", profile_path)
    }

    fn down(&self, profile_path: &Path) -> Result<TunnelActionResult> {
        self.run_wg_quick("down", profile_path)
    }

    fn status(&self) -> Result<Vec<TunnelStatus>> {
        let tools = self.check_dependencies()?;
        let iface_to_profile = self.read_interface_name_map();

        let direct_output = Command::new(&tools.wg)
            .args(["show", "all", "dump"])
            .stdin(Stdio::null())
            .output()?;

        let mut parsed = if direct_output.status.success() {
            let stdout = String::from_utf8_lossy(&direct_output.stdout);
            parse_wg_dump(&stdout, &iface_to_profile)
        } else {
            Vec::new()
        };

        // On macOS, wireguard-go sockets in /var/run/wireguard/ are root-owned (0600).
        // If active .name files exist that we couldn't inspect directly, attempt non-interactive
        // `sudo -n` (succeeds silently if sudo credentials are cached) without blocking on a prompt.
        let missing_known_iface = iface_to_profile
            .keys()
            .any(|iface| !parsed.iter().any(|t| &t.interface == iface));

        if !is_effective_root()
            && self.privilege_mode != PrivilegeMode::Direct
            && (parsed.is_empty() && !iface_to_profile.is_empty() || missing_known_iface)
            && let Ok(sudo_out) = Command::new("sudo")
                .args(["-n"])
                .arg(&tools.wg)
                .args(["show", "all", "dump"])
                .stdin(Stdio::null())
                .output()
            && sudo_out.status.success()
        {
            let stdout = String::from_utf8_lossy(&sudo_out.stdout);
            parsed = parse_wg_dump(&stdout, &iface_to_profile);
        }

        // Include any active interface known from /var/run/wireguard/*.name even if socket stats
        // required root privileges.
        for (iface, profile_name) in &iface_to_profile {
            if !parsed.iter().any(|t| &t.interface == iface) {
                parsed.push(TunnelStatus {
                    backend: TunnelBackend::WgQuick,
                    interface: iface.clone(),
                    profile_name: Some(profile_name.clone()),
                    public_key: None,
                    listen_port: None,
                    started_at_epoch: None,
                    peers: Vec::new(),
                    live_stats_available: false,
                });
            }
        }

        parsed.sort_by(|a, b| a.interface.cmp(&b.interface));
        Ok(parsed)
    }
}

/// Parses `wg show all dump` tab-separated output into `TunnelStatus` records.
///
/// Security: Immediately discards `private-key` (field 1 on interface lines) and `preshared-key`
/// (field 2 on peer lines) so sensitive keys are never retained in memory or logs.
pub fn parse_wg_dump(dump: &str, iface_to_profile: &HashMap<String, String>) -> Vec<TunnelStatus> {
    let mut tunnels: Vec<TunnelStatus> = Vec::new();
    let mut index_by_iface: HashMap<String, usize> = HashMap::new();

    for line in dump.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split('\t').collect();
        match fields.len() {
            // Interface line: interface, private-key (DISCARDED), public-key, listen-port, fwmark
            5 => {
                let iface = fields[0].to_owned();
                let public_key = none_if_placeholder(fields[2]);
                let listen_port = fields[3].parse::<u16>().ok().filter(|&p| p != 0);
                let profile_name = iface_to_profile.get(&iface).cloned();

                let idx = tunnels.len();
                index_by_iface.insert(iface.clone(), idx);
                tunnels.push(TunnelStatus {
                    backend: TunnelBackend::WgQuick,
                    interface: iface,
                    profile_name,
                    public_key,
                    listen_port,
                    started_at_epoch: None,
                    peers: Vec::new(),
                    live_stats_available: true,
                });
            }
            // Peer line: interface, public-key, preshared-key (DISCARDED), endpoint, allowed-ips,
            //            latest-handshake, transfer-rx, transfer-tx, persistent-keepalive
            9 => {
                let iface = fields[0];
                let idx = if let Some(&idx) = index_by_iface.get(iface) {
                    idx
                } else {
                    let new_idx = tunnels.len();
                    index_by_iface.insert(iface.to_owned(), new_idx);
                    tunnels.push(TunnelStatus {
                        backend: TunnelBackend::WgQuick,
                        interface: iface.to_owned(),
                        profile_name: iface_to_profile.get(iface).cloned(),
                        public_key: None,
                        listen_port: None,
                        started_at_epoch: None,
                        peers: Vec::new(),
                        live_stats_available: true,
                    });
                    new_idx
                };

                let allowed_ips = if fields[4] == "(none)" || fields[4].is_empty() {
                    Vec::new()
                } else {
                    fields[4]
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                };

                let latest_handshake_epoch = fields[5].parse::<u64>().ok().filter(|&ts| ts > 0);
                let transfer_rx_bytes = fields[6].parse::<u64>().unwrap_or(0);
                let transfer_tx_bytes = fields[7].parse::<u64>().unwrap_or(0);
                let persistent_keepalive = if fields[8] == "off" {
                    None
                } else {
                    fields[8].parse::<u16>().ok().filter(|&s| s > 0)
                };

                tunnels[idx].peers.push(PeerStatus {
                    public_key: fields[1].to_owned(),
                    endpoint: none_if_placeholder(fields[3]),
                    allowed_ips,
                    latest_handshake_epoch,
                    transfer_rx_bytes,
                    transfer_tx_bytes,
                    persistent_keepalive,
                });
            }
            _ => continue,
        }
    }

    tunnels
}

fn none_if_placeholder(val: &str) -> Option<String> {
    if val.is_empty() || val == "(none)" {
        None
    } else {
        Some(val.to_owned())
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn missing_tools_return_actionable_error() {
        let tmp = TempDir::new().expect("tempdir");
        let controller = MacOsWgQuickController::with_paths(
            PrivilegeMode::Direct,
            vec![tmp.path().to_path_buf()],
            tmp.path().join("run"),
        );

        let err = controller.check_dependencies().unwrap_err();
        match err {
            Error::MissingTool { tool, install_hint } => {
                assert_eq!(tool, "wg-quick");
                assert!(install_hint.contains("brew install wireguard-tools"));
            }
            other => panic!("expected MissingTool, got {other:?}"),
        }
    }

    #[test]
    fn parses_wg_dump_and_discards_secret_keys() {
        let fake_priv = "SECRET_PRIVATE_KEY_MUST_NOT_APPEAR_ANYWHERE=";
        let fake_psk = "SECRET_PSK_KEY_MUST_NOT_APPEAR_ANYWHERE_XXX=";
        let iface_pub = "cGxhY2Vob2xkZXItaWZhY2UtcHViLWtleTMyYnl0ZXM=";
        let peer_pub = "cGxhY2Vob2xkZXItcGVlci1wdWIta2V5LTMyYnl0ZXM=";

        let dump = format!(
            "utun4\t{fake_priv}\t{iface_pub}\t51820\toff\n\
             utun4\t{peer_pub}\t{fake_psk}\t203.0.113.5:51820\t0.0.0.0/0,::/0\t1700000000\t1048576\t524288\t25\n"
        );

        let mut map = HashMap::new();
        map.insert("utun4".to_owned(), "home".to_owned());

        let statuses = parse_wg_dump(&dump, &map);
        assert_eq!(statuses.len(), 1);
        let st = &statuses[0];
        assert_eq!(st.interface, "utun4");
        assert_eq!(st.profile_name.as_deref(), Some("home"));
        assert_eq!(st.public_key.as_deref(), Some(iface_pub));
        assert_eq!(st.listen_port, Some(51820));
        assert!(st.live_stats_available);
        assert_eq!(st.peers.len(), 1);

        let peer = &st.peers[0];
        assert_eq!(peer.public_key, peer_pub);
        assert_eq!(peer.endpoint.as_deref(), Some("203.0.113.5:51820"));
        assert_eq!(peer.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(peer.latest_handshake_epoch, Some(1_700_000_000));
        assert_eq!(peer.transfer_rx_bytes, 1_048_576);
        assert_eq!(peer.transfer_tx_bytes, 524_288);
        assert_eq!(peer.persistent_keepalive, Some(25));

        let dbg = format!("{statuses:?}");
        assert!(!dbg.contains(fake_priv));
        assert!(!dbg.contains(fake_psk));
    }

    #[test]
    fn reads_macos_var_run_wireguard_name_mapping() {
        let tmp = TempDir::new().expect("tempdir");
        fs::write(tmp.path().join("home.name"), "utun5\n").expect("write name file");

        let controller = MacOsWgQuickController::with_paths(
            PrivilegeMode::Direct,
            vec![],
            tmp.path().to_path_buf(),
        );
        let map = controller.read_interface_name_map();
        assert_eq!(map.get("utun5").map(String::as_str), Some("home"));
    }
}
