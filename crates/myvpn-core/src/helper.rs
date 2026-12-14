use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::boringtun_engine::BoringTunController;
use crate::error::{Error, Result};
use crate::runtime::{DaemonPeerSnapshot, DaemonStatusSnapshot, RuntimeStore};
use crate::storage::{ProfileStore, chown_to_ids, is_effective_root, validate_profile_name};
use crate::tunnel::TunnelController;

pub const HELPER_LABEL: &str = "com.myvpn.daemon";
pub const HELPER_PLIST_PATH: &str = "/Library/LaunchDaemons/com.myvpn.daemon.plist";
pub const HELPER_BIN_PATH: &str = "/usr/local/libexec/myvpn";
pub const HELPER_RUN_DIR: &str = "/var/run/myvpn";
pub const HELPER_SOCKET_PATH: &str = "/var/run/myvpn/control.sock";
const HELPER_LOG_PATH: &str = "/var/run/myvpn/daemon.log";

const MAX_REQUEST_BYTES: u64 = 4096;
const POLL_TIMEOUT_MS: libc::c_int = 250;
const HELPER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HELPER_ACTION_TIMEOUT: Duration = Duration::from_secs(15);
const HELPER_BOOT_WAIT: Duration = Duration::from_secs(4);

static DAEMON_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_daemon_signal(_sig: libc::c_int) {
    DAEMON_STOP.store(true, Ordering::SeqCst);
}

fn install_daemon_signal_handlers() {
    DAEMON_STOP.store(false, Ordering::SeqCst);
    // SAFETY: `handle_daemon_signal` performs only an async-signal-safe atomic store.
    // Omitting SA_RESTART ensures `libc::poll` wakes immediately on SIGTERM/SIGINT.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_daemon_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;

        let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

/// Structured JSON commands accepted by the privileged `launchd` helper daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    Status,
    Up { profile: String },
    Down { profile: String },
}

/// Structured JSON responses returned by the privileged `launchd` helper daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperResponse {
    Pong {
        version: String,
        authorized_user: String,
    },
    Status {
        tunnels: Vec<DaemonStatusSnapshot>,
    },
    Ok {
        profile: String,
        interface: Option<String>,
        message: String,
    },
    Error {
        message: String,
    },
}

/// Installation and liveness summary for `myvpn helper status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperStatus {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub authorized_user: Option<String>,
    pub plist_path: PathBuf,
    pub binary_path: PathBuf,
    pub socket_path: PathBuf,
}

/// Resolved macOS user account metadata from `getpwnam`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home_dir: PathBuf,
}

/// Validates a local macOS username for `LaunchDaemon` authorization.
pub fn validate_username(username: &str) -> Result<()> {
    if username.is_empty() || username.len() > 64 {
        return Err(Error::Ipc(
            "authorized username must be 1 to 64 characters".to_owned(),
        ));
    }
    if username == "root" {
        return Err(Error::Ipc(
            "authorized helper user must be a non-root local user".to_owned(),
        ));
    }
    let bytes = username.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() && bytes[0] != b'_' {
        return Err(Error::Ipc(format!(
            "invalid username '{username}': must start with a letter, digit, or '_'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
    {
        return Err(Error::Ipc(format!(
            "invalid username '{username}': contains disallowed characters"
        )));
    }
    Ok(())
}

/// Looks up a local Unix user via `getpwnam`.
pub fn lookup_system_user(username: &str) -> Result<SystemUser> {
    validate_username(username)?;
    let c_user =
        CString::new(username).map_err(|_| Error::Ipc("username contains NUL byte".to_owned()))?;

    // SAFETY: `getpwnam` is called with a valid NUL-terminated string and fields are copied out
    // immediately before returning.
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() || (*pwd).pw_dir.is_null() {
            return Err(Error::Ipc(format!(
                "local user '{username}' was not found on this system"
            )));
        }
        let home = CStr::from_ptr((*pwd).pw_dir).to_string_lossy().into_owned();
        Ok(SystemUser {
            username: username.to_owned(),
            uid: (*pwd).pw_uid,
            gid: (*pwd).pw_gid,
            home_dir: PathBuf::from(home),
        })
    }
}

/// Generates the macOS `LaunchDaemon` property list for `/Library/LaunchDaemons/com.myvpn.daemon.plist`.
pub fn render_launchd_plist(binary_path: &str, username: &str) -> Result<String> {
    validate_username(username)?;
    let bin_escaped = xml_escape(binary_path);
    let user_escaped = xml_escape(username);
    let log_escaped = xml_escape(HELPER_LOG_PATH);

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{HELPER_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin_escaped}</string>
        <string>daemon</string>
        <string>--user</string>
        <string>{user_escaped}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_escaped}</string>
    <key>StandardErrorPath</key>
    <string>{log_escaped}</string>
</dict>
</plist>
"#
    ))
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Verifies the connecting Unix domain socket client's effective UID via macOS `getpeereid()`.
/// Only `authorized_uid` or `root` (UID 0) is permitted.
pub fn verify_peer_uid(stream: &UnixStream, authorized_uid: u32) -> Result<u32> {
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;

    // SAFETY: `stream.as_raw_fd()` is an open Unix domain socket fd and output pointers are valid.
    let ret = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if ret != 0 {
        return Err(Error::PermissionDenied(format!(
            "getpeereid failed: {}",
            io::Error::last_os_error()
        )));
    }

    if euid == authorized_uid || euid == 0 {
        Ok(euid)
    } else {
        Err(Error::PermissionDenied(format!(
            "unauthorized client UID {euid} (expected {authorized_uid} or 0)"
        )))
    }
}

/// Runs the root `launchd` helper daemon listening on `/var/run/myvpn/control.sock`.
pub fn run_helper_daemon(username: &str) -> Result<()> {
    if !is_effective_root() {
        return Err(Error::PermissionDenied(
            "myvpn daemon must run as root (managed by launchd)".to_owned(),
        ));
    }

    let user = lookup_system_user(username)?;
    install_daemon_signal_handlers();

    let run_dir = Path::new(HELPER_RUN_DIR);
    ensure_root_dir(run_dir, 0o755)?;

    let sock_path = Path::new(HELPER_SOCKET_PATH);
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }

    let listener = UnixListener::bind(sock_path).map_err(|source| Error::IoPath {
        path: sock_path.to_path_buf(),
        source,
    })?;
    listener.set_nonblocking(true)?;

    // Socket is owned by root:<user_gid> with mode 0660 so the authorized user can connect,
    // and every connection is strictly authenticated via `getpeereid()`.
    chown_to_ids(sock_path, 0, user.gid);
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660)).map_err(|source| {
        Error::IoPath {
            path: sock_path.to_path_buf(),
            source,
        }
    })?;

    let profile_store = ProfileStore::with_dir(user.home_dir.join(".config/myvpn/profiles"));
    let runtime_store = RuntimeStore::with_dir_and_owner(
        user.home_dir.join(".config/myvpn/run"),
        Some((user.uid, user.gid)),
    );
    let controller = BoringTunController::new(runtime_store);

    let mut pollfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    while !DAEMON_STOP.load(Ordering::SeqCst) {
        pollfd.revents = 0;
        // SAFETY: `pollfd` points to a valid open listening socket descriptor.
        let ret = unsafe { libc::poll(&mut pollfd, 1, POLL_TIMEOUT_MS) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Io(err));
        }

        if pollfd.revents & libc::POLLIN == 0 {
            continue;
        }

        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    handle_helper_connection(stream, &user, &profile_store, &controller);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(_) => break,
            }
        }
    }

    drop(listener);
    let _ = fs::remove_file(sock_path);
    Ok(())
}

fn handle_helper_connection(
    mut stream: UnixStream,
    authorized_user: &SystemUser,
    profile_store: &ProfileStore,
    controller: &BoringTunController,
) {
    let _ = stream.set_read_timeout(Some(HELPER_CONNECT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HELPER_CONNECT_TIMEOUT));

    if let Err(err) = verify_peer_uid(&stream, authorized_user.uid) {
        let _ = write_helper_response(
            &mut stream,
            &HelperResponse::Error {
                message: err.to_string(),
            },
        );
        return;
    }

    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone.take(MAX_REQUEST_BYTES));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        let _ = write_helper_response(
            &mut stream,
            &HelperResponse::Error {
                message: "empty or unreadable request".to_owned(),
            },
        );
        return;
    }

    let response = match serde_json::from_str::<HelperRequest>(&line) {
        Ok(req) => {
            dispatch_helper_request(req, &authorized_user.username, profile_store, controller)
        }
        Err(e) => HelperResponse::Error {
            message: format!("invalid request JSON: {e}"),
        },
    };

    let _ = stream.set_write_timeout(Some(HELPER_ACTION_TIMEOUT));
    let _ = write_helper_response(&mut stream, &response);
}

fn dispatch_helper_request(
    req: HelperRequest,
    authorized_username: &str,
    profile_store: &ProfileStore,
    controller: &BoringTunController,
) -> HelperResponse {
    match req {
        HelperRequest::Ping => HelperResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            authorized_user: authorized_username.to_owned(),
        },
        HelperRequest::Status => match controller.status() {
            Ok(statuses) => {
                let tunnels = statuses
                    .into_iter()
                    .map(|t| DaemonStatusSnapshot {
                        profile_name: t.profile_name.unwrap_or_else(|| t.interface.clone()),
                        pid: 0,
                        interface: t.interface,
                        public_key: t.public_key.unwrap_or_default(),
                        listen_port: t.listen_port,
                        started_at_epoch: t.started_at_epoch.unwrap_or(0),
                        peers: t
                            .peers
                            .into_iter()
                            .map(|p| DaemonPeerSnapshot {
                                public_key: p.public_key,
                                endpoint: p.endpoint,
                                allowed_ips: p.allowed_ips,
                                latest_handshake_epoch: p.latest_handshake_epoch,
                                transfer_rx_bytes: p.transfer_rx_bytes,
                                transfer_tx_bytes: p.transfer_tx_bytes,
                                persistent_keepalive: p.persistent_keepalive,
                            })
                            .collect(),
                    })
                    .collect();
                HelperResponse::Status { tunnels }
            }
            Err(err) => HelperResponse::Error {
                message: err.to_string(),
            },
        },
        HelperRequest::Up { profile } => {
            let path = match resolve_safe_profile_path(profile_store, &profile) {
                Ok(p) => p,
                Err(err) => {
                    return HelperResponse::Error {
                        message: err.to_string(),
                    };
                }
            };
            match controller.up(&path) {
                Ok(res) => HelperResponse::Ok {
                    profile: res.profile_name,
                    interface: res.interface,
                    message: "tunnel up".to_owned(),
                },
                Err(err) => HelperResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        HelperRequest::Down { profile } => {
            if let Err(err) = validate_profile_name(&profile) {
                return HelperResponse::Error {
                    message: err.to_string(),
                };
            }
            let path = match profile_store.profile_path_unchecked(&profile) {
                Ok(p) => p,
                Err(err) => {
                    return HelperResponse::Error {
                        message: err.to_string(),
                    };
                }
            };
            match controller.down(&path) {
                Ok(res) => HelperResponse::Ok {
                    profile: res.profile_name,
                    interface: res.interface,
                    message: "tunnel down".to_owned(),
                },
                Err(err) => HelperResponse::Error {
                    message: err.to_string(),
                },
            }
        }
    }
}

/// Strictly validates `profile` name and confirms the target `.conf` file lives inside
/// `profile_store.profiles_dir()` (blocking path traversal and symlink escapes).
fn resolve_safe_profile_path(store: &ProfileStore, profile: &str) -> Result<PathBuf> {
    validate_profile_name(profile)?;
    let path = store.get_profile_path(profile)?;
    let canonical_dir = fs::canonicalize(store.profiles_dir()).map_err(|source| Error::IoPath {
        path: store.profiles_dir().to_path_buf(),
        source,
    })?;
    let canonical_file = fs::canonicalize(&path).map_err(|source| Error::IoPath {
        path: path.clone(),
        source,
    })?;
    if !canonical_file.starts_with(&canonical_dir) {
        return Err(Error::PermissionDenied(format!(
            "profile '{profile}' resolves outside the profiles directory"
        )));
    }
    Ok(path)
}

fn write_helper_response(stream: &mut UnixStream, resp: &HelperResponse) -> io::Result<()> {
    let mut payload =
        serde_json::to_vec(resp).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()
}

/// Installs `/usr/local/libexec/myvpn` (`root:wheel`, `0755`) and loads
/// `/Library/LaunchDaemons/com.myvpn.daemon.plist` via `launchctl bootstrap`.
pub fn install_helper(target_user: Option<&str>) -> Result<HelperStatus> {
    if !is_effective_root() {
        return Err(Error::PermissionDenied(
            "installing the helper daemon requires root privileges. Run with: sudo myvpn helper install"
                .to_owned(),
        ));
    }

    let username = match target_user {
        Some(u) => u.to_owned(),
        None => std::env::var("SUDO_USER").map_err(|_| {
            Error::Ipc(
                "could not determine local user from SUDO_USER; pass --user <username>".to_owned(),
            )
        })?,
    };
    let user = lookup_system_user(&username)?;

    // 1. Install root-owned binary at /usr/local/libexec/myvpn (atomic replace).
    let bin_path = Path::new(HELPER_BIN_PATH);
    if let Some(parent) = bin_path.parent() {
        ensure_root_dir(parent, 0o755)?;
    }
    let current_exe = std::env::current_exe()?;
    let tmp_bin = PathBuf::from(format!("{HELPER_BIN_PATH}.tmp.{}", std::process::id()));
    fs::copy(&current_exe, &tmp_bin).map_err(|source| Error::IoPath {
        path: tmp_bin.clone(),
        source,
    })?;
    chown_to_ids(&tmp_bin, 0, 0);
    fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755)).map_err(|source| {
        Error::IoPath {
            path: tmp_bin.clone(),
            source,
        }
    })?;
    fs::rename(&tmp_bin, bin_path).map_err(|source| {
        let _ = fs::remove_file(&tmp_bin);
        Error::IoPath {
            path: bin_path.to_path_buf(),
            source,
        }
    })?;

    // 2. Ensure /var/run/myvpn exists.
    ensure_root_dir(Path::new(HELPER_RUN_DIR), 0o755)?;

    // 3. Write /Library/LaunchDaemons/com.myvpn.daemon.plist (root:wheel 0644).
    let plist_content = render_launchd_plist(HELPER_BIN_PATH, &user.username)?;
    let plist_path = Path::new(HELPER_PLIST_PATH);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o644);
    let mut f = opts.open(plist_path).map_err(|source| Error::IoPath {
        path: plist_path.to_path_buf(),
        source,
    })?;
    f.write_all(plist_content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    chown_to_ids(plist_path, 0, 0);
    fs::set_permissions(plist_path, fs::Permissions::from_mode(0o644))?;

    // 4. Reload via launchctl bootout (best-effort) + bootstrap.
    let domain_target = format!("system/{HELPER_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &domain_target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let boot = Command::new("/bin/launchctl")
        .args(["bootstrap", "system", HELPER_PLIST_PATH])
        .stdin(Stdio::null())
        .output()?;
    if !boot.status.success() {
        let stderr = String::from_utf8_lossy(&boot.stderr).trim().to_owned();
        return Err(Error::TunnelCommandFailed {
            command: format!("launchctl bootstrap system {HELPER_PLIST_PATH}"),
            code: boot.status.code(),
            message: stderr,
        });
    }

    let _ = Command::new("/bin/launchctl")
        .args(["kickstart", "-k", &domain_target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // 5. Wait briefly for the helper socket to respond to Ping.
    let deadline = Instant::now() + HELPER_BOOT_WAIT;
    while Instant::now() < deadline {
        if helper_ping().is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }

    let status = helper_status();
    if !status.running {
        return Err(Error::Ipc(format!(
            "LaunchDaemon was installed but did not respond on {HELPER_SOCKET_PATH} (check {HELPER_LOG_PATH})"
        )));
    }
    Ok(status)
}

/// Unloads and removes the `LaunchDaemon` plist, `/var/run/myvpn`, and `/usr/local/libexec/myvpn`.
pub fn uninstall_helper() -> Result<()> {
    if !is_effective_root() {
        return Err(Error::PermissionDenied(
            "uninstalling the helper daemon requires root privileges. Run with: sudo myvpn helper uninstall"
                .to_owned(),
        ));
    }

    let domain_target = format!("system/{HELPER_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &domain_target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", "system", HELPER_PLIST_PATH])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let plist_path = Path::new(HELPER_PLIST_PATH);
    if plist_path.exists() {
        fs::remove_file(plist_path).map_err(|source| Error::IoPath {
            path: plist_path.to_path_buf(),
            source,
        })?;
    }

    let run_dir = Path::new(HELPER_RUN_DIR);
    if run_dir.exists() {
        fs::remove_dir_all(run_dir).map_err(|source| Error::IoPath {
            path: run_dir.to_path_buf(),
            source,
        })?;
    }

    let bin_path = Path::new(HELPER_BIN_PATH);
    if bin_path.exists() {
        fs::remove_file(bin_path).map_err(|source| Error::IoPath {
            path: bin_path.to_path_buf(),
            source,
        })?;
    }

    Ok(())
}

/// Sends a structured `HelperRequest` to `/var/run/myvpn/control.sock` and returns the response.
pub fn send_helper_request(req: &HelperRequest, timeout: Duration) -> Result<HelperResponse> {
    send_helper_request_to(Path::new(HELPER_SOCKET_PATH), req, timeout)
}

fn send_helper_request_to(
    socket_path: &Path,
    req: &HelperRequest,
    timeout: Duration,
) -> Result<HelperResponse> {
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        Error::Ipc(format!(
            "helper daemon unavailable at {}: {e}",
            socket_path.display()
        ))
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(HELPER_CONNECT_TIMEOUT))?;

    let mut payload = serde_json::to_vec(req)
        .map_err(|e| Error::Ipc(format!("failed to encode helper request: {e}")))?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.trim().is_empty() {
        return Err(Error::Ipc("empty response from helper daemon".to_owned()));
    }
    serde_json::from_str(&line)
        .map_err(|e| Error::Ipc(format!("invalid response from helper daemon: {e}")))
}

/// Pings the helper daemon and returns `(version, authorized_user)`.
pub fn helper_ping() -> Result<(String, String)> {
    match send_helper_request(&HelperRequest::Ping, HELPER_CONNECT_TIMEOUT)? {
        HelperResponse::Pong {
            version,
            authorized_user,
        } => Ok((version, authorized_user)),
        HelperResponse::Error { message } => Err(Error::Ipc(message)),
        other => Err(Error::Ipc(format!("unexpected ping response: {other:?}"))),
    }
}

/// Returns true if `/var/run/myvpn/control.sock` exists and responds cleanly to `Ping`.
pub fn is_helper_available() -> bool {
    Path::new(HELPER_SOCKET_PATH).exists() && helper_ping().is_ok()
}

/// Returns installation and live `Ping` status of the helper daemon (safe for non-root callers).
pub fn helper_status() -> HelperStatus {
    let plist_path = PathBuf::from(HELPER_PLIST_PATH);
    let binary_path = PathBuf::from(HELPER_BIN_PATH);
    let socket_path = PathBuf::from(HELPER_SOCKET_PATH);
    let installed = plist_path.is_file() && binary_path.is_file();

    let (running, version, authorized_user) = match helper_ping() {
        Ok((ver, user)) => (true, Some(ver), Some(user)),
        Err(_) => (false, None, None),
    };

    HelperStatus {
        installed,
        running,
        version,
        authorized_user,
        plist_path,
        binary_path,
        socket_path,
    }
}

/// Requests the helper daemon to bring up a validated profile without a password prompt.
pub fn helper_up(profile: &str) -> Result<HelperResponse> {
    validate_profile_name(profile)?;
    let resp = send_helper_request(
        &HelperRequest::Up {
            profile: profile.to_owned(),
        },
        HELPER_ACTION_TIMEOUT,
    )?;
    if let HelperResponse::Error { message } = resp {
        return Err(Error::TunnelCommandFailed {
            command: format!("helper up {profile}"),
            code: None,
            message,
        });
    }
    Ok(resp)
}

/// Requests the helper daemon to bring down a validated profile without a password prompt.
pub fn helper_down(profile: &str) -> Result<HelperResponse> {
    validate_profile_name(profile)?;
    let resp = send_helper_request(
        &HelperRequest::Down {
            profile: profile.to_owned(),
        },
        HELPER_ACTION_TIMEOUT,
    )?;
    if let HelperResponse::Error { message } = resp {
        return Err(Error::TunnelCommandFailed {
            command: format!("helper down {profile}"),
            code: None,
            message,
        });
    }
    Ok(resp)
}

fn ensure_root_dir(dir: &Path, mode: u32) -> Result<()> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(mode);
        builder.create(dir).map_err(|source| Error::IoPath {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    chown_to_ids(dir, 0, 0);
    fs::set_permissions(dir, fs::Permissions::from_mode(mode)).map_err(|source| Error::IoPath {
        path: dir.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn serializes_and_deserializes_helper_protocol_messages() {
        let requests = [
            HelperRequest::Ping,
            HelperRequest::Status,
            HelperRequest::Up {
                profile: "frankfurt".to_owned(),
            },
            HelperRequest::Down {
                profile: "frankfurt".to_owned(),
            },
        ];
        for req in requests {
            let json = serde_json::to_string(&req).unwrap();
            let decoded: HelperRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(req, decoded);
        }

        let responses = [
            HelperResponse::Pong {
                version: "0.1.0".to_owned(),
                authorized_user: "alice".to_owned(),
            },
            HelperResponse::Ok {
                profile: "frankfurt".to_owned(),
                interface: Some("utun4".to_owned()),
                message: "tunnel up".to_owned(),
            },
            HelperResponse::Error {
                message: "unauthorized".to_owned(),
            },
        ];
        for resp in responses {
            let json = serde_json::to_string(&resp).unwrap();
            let decoded: HelperResponse = serde_json::from_str(&json).unwrap();
            assert_eq!(resp, decoded);
        }
    }

    #[test]
    fn rejects_invalid_and_traversal_profile_names_in_dispatch() {
        let tmp = TempDir::new().unwrap();
        let pstore = ProfileStore::with_dir(tmp.path().join("profiles"));
        let rstore = RuntimeStore::with_dir(tmp.path().join("run"));
        let ctrl = BoringTunController::new(rstore);

        for bad in [
            "../etc/passwd",
            "a/b",
            "",
            ".hidden",
            "bad space",
            ";rm -rf",
        ] {
            let up_resp = dispatch_helper_request(
                HelperRequest::Up {
                    profile: bad.to_owned(),
                },
                "alice",
                &pstore,
                &ctrl,
            );
            assert!(
                matches!(up_resp, HelperResponse::Error { .. }),
                "Up must reject '{bad}'"
            );

            let down_resp = dispatch_helper_request(
                HelperRequest::Down {
                    profile: bad.to_owned(),
                },
                "alice",
                &pstore,
                &ctrl,
            );
            assert!(
                matches!(down_resp, HelperResponse::Error { .. }),
                "Down must reject '{bad}'"
            );
        }
    }

    #[test]
    fn generates_valid_launchd_plist_and_validates_usernames() {
        let plist = render_launchd_plist(HELPER_BIN_PATH, "alice").unwrap();
        assert!(plist.contains("<string>com.myvpn.daemon</string>"));
        assert!(plist.contains("<string>/usr/local/libexec/myvpn</string>"));
        assert!(plist.contains("<string>daemon</string>"));
        assert!(plist.contains("<string>--user</string>"));
        assert!(plist.contains("<string>alice</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));

        assert!(render_launchd_plist(HELPER_BIN_PATH, "root").is_err());
        assert!(render_launchd_plist(HELPER_BIN_PATH, "").is_err());
        assert!(render_launchd_plist(HELPER_BIN_PATH, "bad user").is_err());
        assert!(render_launchd_plist(HELPER_BIN_PATH, "bad;cmd").is_err());
    }

    #[test]
    fn verifies_peer_credentials_over_unix_socket() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: `geteuid()` has no preconditions.
        let my_uid = unsafe { libc::geteuid() };

        assert_eq!(verify_peer_uid(&a, my_uid).unwrap(), my_uid);

        // If we are not root, authorizing an unrelated UID must reject our connection.
        if my_uid != 0 {
            let other_uid = my_uid.wrapping_add(12345);
            assert!(matches!(
                verify_peer_uid(&a, other_uid),
                Err(Error::PermissionDenied(_))
            ));
        }
    }
}
