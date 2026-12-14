use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use serde::{Deserialize, Serialize};

use crate::dns::DnsBackup;
use crate::error::{Error, Result};
use crate::routing::RouteEntry;
#[cfg(unix)]
use crate::storage::{chown_to_ids, sudo_invoking_ids};
use crate::storage::{resolve_config_root, validate_profile_name};

#[cfg(unix)]
const RUN_DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const RUN_FILE_MODE: u32 = 0o600;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Persistent state stored under `~/.config/myvpn/run/<profile>.state.json` while a tunnel
/// daemon is running. Contains rollback metadata (installed routes & original DNS) so even
/// an unclean termination (`SIGKILL`) can be cleanly restored by `myvpn down`.
///
/// Never stores private keys or preshared keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStateFile {
    pub profile_name: String,
    pub pid: u32,
    pub interface: String,
    pub public_key: String,
    pub listen_port: Option<u16>,
    pub started_at_epoch: u64,
    pub installed_routes: Vec<RouteEntry>,
    pub dns_backup: Option<DnsBackup>,
}

/// Live peer telemetry returned over the daemon's Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonPeerSnapshot {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub latest_handshake_epoch: Option<u64>,
    pub transfer_rx_bytes: u64,
    pub transfer_tx_bytes: u64,
    pub persistent_keepalive: Option<u16>,
}

/// Live tunnel telemetry returned by `IpcRequest::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    pub profile_name: String,
    pub pid: u32,
    pub interface: String,
    pub public_key: String,
    pub listen_port: Option<u16>,
    pub started_at_epoch: u64,
    pub peers: Vec<DaemonPeerSnapshot>,
}

/// JSON line-delimited IPC requests sent over `~/.config/myvpn/run/<profile>.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Shutdown,
}

/// JSON line-delimited IPC responses returned by the tunnel daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(DaemonStatusSnapshot),
    Ack { message: String },
    Error { message: String },
}

/// Manages daemon runtime artifacts (`.pid`, `.sock`, `.state.json`, `.log`) under
/// `~/.config/myvpn/run/`.
#[derive(Debug, Clone)]
pub struct RuntimeStore {
    run_dir: PathBuf,
    owner_ids: Option<(u32, u32)>,
}

impl RuntimeStore {
    pub fn default_store() -> Result<Self> {
        let run_dir = resolve_config_root()?.join("run");
        #[cfg(unix)]
        let owner_ids = sudo_invoking_ids();
        #[cfg(not(unix))]
        let owner_ids = None;
        Ok(Self { run_dir, owner_ids })
    }

    pub fn with_dir(run_dir: PathBuf) -> Self {
        #[cfg(unix)]
        let owner_ids = sudo_invoking_ids();
        #[cfg(not(unix))]
        let owner_ids = None;
        Self { run_dir, owner_ids }
    }

    pub fn with_dir_and_owner(run_dir: PathBuf, owner_ids: Option<(u32, u32)>) -> Self {
        Self { run_dir, owner_ids }
    }

    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    pub fn owner_ids(&self) -> Option<(u32, u32)> {
        self.owner_ids
    }

    pub fn apply_owner(&self, path: &Path) {
        #[cfg(unix)]
        if let Some((uid, gid)) = self.owner_ids {
            chown_to_ids(path, uid, gid);
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    pub fn ensure_dir(&self) -> Result<()> {
        if !self.run_dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(RUN_DIR_MODE);
            builder
                .create(&self.run_dir)
                .map_err(|source| Error::IoPath {
                    path: self.run_dir.clone(),
                    source,
                })?;
        }
        #[cfg(unix)]
        {
            fs::set_permissions(&self.run_dir, fs::Permissions::from_mode(RUN_DIR_MODE)).map_err(
                |source| Error::IoPath {
                    path: self.run_dir.clone(),
                    source,
                },
            )?;
            self.apply_owner(&self.run_dir);
            if let Some(parent) = self.run_dir.parent()
                && parent.file_name().and_then(|n| n.to_str()) == Some("myvpn")
            {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(RUN_DIR_MODE));
                self.apply_owner(parent);
            }
        }
        Ok(())
    }

    pub fn pid_path(&self, profile: &str) -> Result<PathBuf> {
        validate_profile_name(profile)?;
        Ok(self.run_dir.join(format!("{profile}.pid")))
    }

    pub fn socket_path(&self, profile: &str) -> Result<PathBuf> {
        validate_profile_name(profile)?;
        Ok(self.run_dir.join(format!("{profile}.sock")))
    }

    pub fn state_path(&self, profile: &str) -> Result<PathBuf> {
        validate_profile_name(profile)?;
        Ok(self.run_dir.join(format!("{profile}.state.json")))
    }

    pub fn log_path(&self, profile: &str) -> Result<PathBuf> {
        validate_profile_name(profile)?;
        Ok(self.run_dir.join(format!("{profile}.log")))
    }

    pub fn write_pid(&self, profile: &str, pid: u32) -> Result<PathBuf> {
        self.ensure_dir()?;
        let path = self.pid_path(profile)?;
        write_private_file(&path, format!("{pid}\n").as_bytes(), self.owner_ids)?;
        Ok(path)
    }

    pub fn read_pid(&self, profile: &str) -> Result<Option<u32>> {
        let path = self.pid_path(profile)?;
        if !path.is_file() {
            return Ok(None);
        }
        let content = fs::read_to_string(&path).map_err(|source| Error::IoPath {
            path: path.clone(),
            source,
        })?;
        Ok(content.trim().parse::<u32>().ok())
    }

    pub fn write_state(&self, state: &DaemonStateFile) -> Result<PathBuf> {
        self.ensure_dir()?;
        let path = self.state_path(&state.profile_name)?;
        let json = serde_json::to_vec_pretty(state)
            .map_err(|e| Error::Ipc(format!("failed to serialize daemon state: {e}")))?;
        write_private_file(&path, &json, self.owner_ids)?;
        Ok(path)
    }

    pub fn read_state(&self, profile: &str) -> Result<Option<DaemonStateFile>> {
        let path = self.state_path(profile)?;
        if !path.is_file() {
            return Ok(None);
        }
        let content = fs::read(&path).map_err(|source| Error::IoPath {
            path: path.clone(),
            source,
        })?;
        let state = serde_json::from_slice(&content)
            .map_err(|e| Error::Ipc(format!("invalid state file {}: {e}", path.display())))?;
        Ok(Some(state))
    }

    /// Lists all profile names that currently have a state, pid, or socket file in `run_dir`.
    pub fn list_tracked_profiles(&self) -> Result<Vec<String>> {
        if !self.run_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.run_dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let stem = name_str
                .strip_suffix(".state.json")
                .or_else(|| name_str.strip_suffix(".sock"))
                .or_else(|| name_str.strip_suffix(".pid"));
            if let Some(stem) = stem
                && validate_profile_name(stem).is_ok()
                && !names.iter().any(|n| n == stem)
            {
                names.push(stem.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Removes `.pid`, `.sock`, and `.state.json` files for a profile.
    pub fn cleanup_files(&self, profile: &str) {
        if let Ok(p) = self.socket_path(profile) {
            let _ = fs::remove_file(p);
        }
        if let Ok(p) = self.pid_path(profile) {
            let _ = fs::remove_file(p);
        }
        if let Ok(p) = self.state_path(profile) {
            let _ = fs::remove_file(p);
        }
    }

    /// Sends a single JSON IPC request to a running daemon and returns its response.
    pub fn send_ipc(&self, profile: &str, req: &IpcRequest) -> Result<IpcResponse> {
        let sock_path = self.socket_path(profile)?;
        let mut stream = UnixStream::connect(&sock_path).map_err(|e| {
            Error::Ipc(format!("failed to connect to {}: {e}", sock_path.display()))
        })?;
        stream.set_read_timeout(Some(IPC_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IPC_IO_TIMEOUT))?;

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| Error::Ipc(format!("failed to encode IPC request: {e}")))?;
        payload.push(b'\n');
        stream.write_all(&payload)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            return Err(Error::Ipc("empty response from tunnel daemon".to_owned()));
        }
        serde_json::from_str(&line)
            .map_err(|e| Error::Ipc(format!("invalid IPC response from daemon: {e}")))
    }
}

/// Checks whether a process with `pid` is currently alive.
pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        // SAFETY: `kill(pid, 0)` performs existence/permission check without sending a signal.
        let ret = unsafe { libc::kill(raw_pid, 0) };
        if ret == 0 {
            return true;
        }
        // EPERM means the process exists (e.g. owned by root) even if caller is non-root.
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Sends `SIGTERM` to a running daemon process.
pub fn send_sigterm(pid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        let raw_pid =
            libc::pid_t::try_from(pid).map_err(|_| Error::Ipc(format!("invalid PID {pid}")))?;
        // SAFETY: Sending SIGTERM to a validated positive PID.
        let ret = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            return Err(Error::PermissionDenied(format!(
                "cannot signal tunnel daemon (pid {pid}); run with sudo"
            )));
        }
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(Error::Io(err))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err(Error::Ipc(
            "signals not supported on this platform".to_owned(),
        ))
    }
}

fn write_private_file(path: &Path, data: &[u8], owner_ids: Option<(u32, u32)>) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(RUN_FILE_MODE);

    let mut f = opts.open(path).map_err(|source| Error::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    f.write_all(data).map_err(|source| Error::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    f.sync_all().map_err(|source| Error::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(RUN_FILE_MODE));
        if let Some((uid, gid)) = owner_ids {
            chown_to_ids(path, uid, gid);
        }
    }
    #[cfg(not(unix))]
    let _ = owner_ids;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    #[test]
    fn serializes_and_restores_daemon_state_file() {
        let tmp = TempDir::new().unwrap();
        let store = RuntimeStore::with_dir(tmp.path().join("run"));

        let state = DaemonStateFile {
            profile_name: "home".to_owned(),
            pid: 4242,
            interface: "utun7".to_owned(),
            public_key: "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM=".to_owned(),
            listen_port: Some(51820),
            started_at_epoch: 1_700_000_000,
            installed_routes: vec![RouteEntry::InterfaceNet {
                dest: "0.0.0.0/1".to_owned(),
                is_ipv6: false,
                interface: "utun7".to_owned(),
            }],
            dns_backup: Some(DnsBackup {
                service_name: "Wi-Fi".to_owned(),
                dns_servers: None,
                search_domains: None,
            }),
        };

        store.write_pid("home", 4242).unwrap();
        store.write_state(&state).unwrap();

        assert_eq!(store.read_pid("home").unwrap(), Some(4242));
        assert_eq!(store.read_state("home").unwrap(), Some(state));
        assert_eq!(store.list_tracked_profiles().unwrap(), vec!["home"]);

        store.cleanup_files("home");
        assert_eq!(store.read_pid("home").unwrap(), None);
        assert_eq!(store.read_state("home").unwrap(), None);
    }

    #[test]
    fn ipc_roundtrips_status_and_shutdown_over_unix_socket() {
        let tmp = TempDir::new().unwrap();
        let store = RuntimeStore::with_dir(tmp.path().join("run"));
        store.ensure_dir().unwrap();
        let sock_path = store.socket_path("office").unwrap();
        let listener = UnixListener::bind(&sock_path).unwrap();

        let snapshot = DaemonStatusSnapshot {
            profile_name: "office".to_owned(),
            pid: 999,
            interface: "utun8".to_owned(),
            public_key: "pub".to_owned(),
            listen_port: Some(51820),
            started_at_epoch: 1_700_000_000,
            peers: vec![DaemonPeerSnapshot {
                public_key: "peerpub".to_owned(),
                endpoint: Some("203.0.113.10:51820".to_owned()),
                allowed_ips: vec!["0.0.0.0/0".to_owned()],
                latest_handshake_epoch: Some(1_700_000_050),
                transfer_rx_bytes: 1234,
                transfer_tx_bytes: 5678,
                persistent_keepalive: Some(25),
            }],
        };
        let expected = snapshot.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: IpcRequest = serde_json::from_str(&line).unwrap();
                let resp = match req {
                    IpcRequest::Status => IpcResponse::Status(snapshot.clone()),
                    IpcRequest::Shutdown => IpcResponse::Ack {
                        message: "shutting down".to_owned(),
                    },
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });

        let status_resp = store.send_ipc("office", &IpcRequest::Status).unwrap();
        assert_eq!(status_resp, IpcResponse::Status(expected));

        let down_resp = store.send_ipc("office", &IpcRequest::Shutdown).unwrap();
        assert_eq!(
            down_resp,
            IpcResponse::Ack {
                message: "shutting down".to_owned()
            }
        );

        server.join().unwrap();
    }
}
