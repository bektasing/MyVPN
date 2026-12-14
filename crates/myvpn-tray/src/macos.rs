use std::env;
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::thread;

use myvpn_core::{
    BoringTunController, Error, ProfileStore, TunnelController, helper_down, helper_up,
    is_helper_available, validate_profile_name,
};

type OSStatus = i32;
type AuthorizationRef = *mut c_void;

const ERR_AUTHORIZATION_SUCCESS: OSStatus = 0;
const ERR_AUTHORIZATION_DENIED: OSStatus = -60005;
const ERR_AUTHORIZATION_CANCELED: OSStatus = -60006;
const K_AUTHORIZATION_FLAG_DEFAULTS: u32 = 0;
const K_AUTHORIZATION_FLAG_DESTROY_RIGHTS: u32 = 1 << 3;

#[cfg(target_os = "macos")]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn AuthorizationCreate(
        rights: *const c_void,
        environment: *const c_void,
        flags: u32,
        authorization: *mut AuthorizationRef,
    ) -> OSStatus;

    fn AuthorizationExecuteWithPrivileges(
        authorization: AuthorizationRef,
        path_to_tool: *const c_char,
        options: u32,
        arguments: *const *mut c_char,
        communications_pipe: *mut *mut libc::FILE,
    ) -> OSStatus;

    fn AuthorizationFree(authorization: AuthorizationRef, flags: u32) -> OSStatus;
}

/// Outcome of a privileged macOS operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevateError {
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for ElevateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ElevateError::Cancelled => f.write_str("Authentication canceled"),
            ElevateError::Failed(msg) => f.write_str(msg),
        }
    }
}

/// RAII wrapper around a macOS `Security.framework` `AuthorizationRef`.
#[cfg(target_os = "macos")]
struct AuthorizationGuard(AuthorizationRef);

#[cfg(target_os = "macos")]
impl AuthorizationGuard {
    fn create() -> Result<Self, ElevateError> {
        let mut auth_ref: AuthorizationRef = ptr::null_mut();
        // SAFETY: Passing null rights/environment creates an empty authorization reference;
        // `AuthorizationExecuteWithPrivileges` triggers the native macOS dialog branded as MyVPN.
        let status = unsafe {
            AuthorizationCreate(
                ptr::null(),
                ptr::null(),
                K_AUTHORIZATION_FLAG_DEFAULTS,
                &mut auth_ref,
            )
        };
        map_os_status("AuthorizationCreate", status)?;
        if auth_ref.is_null() {
            return Err(ElevateError::Failed(
                "AuthorizationCreate returned a null reference".to_owned(),
            ));
        }
        Ok(Self(auth_ref))
    }

    fn execute(&self, tool_path: &Path, args: &[String]) -> Result<String, ElevateError> {
        let c_tool = CString::new(tool_path.as_os_str().as_bytes())
            .map_err(|_| ElevateError::Failed("CLI path contains interior NUL byte".to_owned()))?;

        let mut c_args: Vec<CString> = Vec::with_capacity(args.len());
        for arg in args {
            let c_str = CString::new(arg.as_str()).map_err(|_| {
                ElevateError::Failed("argument contains interior NUL byte".to_owned())
            })?;
            c_args.push(c_str);
        }

        // Null-terminated argv array (excluding argv[0], per Security.framework contract).
        let mut argv_ptrs: Vec<*mut c_char> =
            c_args.iter().map(|s| s.as_ptr().cast_mut()).collect();
        argv_ptrs.push(ptr::null_mut());

        let mut pipe: *mut libc::FILE = ptr::null_mut();
        // SAFETY: `self.0` is a valid AuthorizationRef; `c_tool` and `c_args` remain alive for
        // the duration of the FFI call; `argv_ptrs` is null-terminated.
        let status = unsafe {
            AuthorizationExecuteWithPrivileges(
                self.0,
                c_tool.as_ptr(),
                K_AUTHORIZATION_FLAG_DEFAULTS,
                argv_ptrs.as_ptr(),
                &mut pipe,
            )
        };
        map_os_status("AuthorizationExecuteWithPrivileges", status)?;

        // Drain stdout from the tool's communication pipe until EOF, then close it.
        let output = read_and_close_pipe(pipe);

        // Reap the privileged child process cleanly to avoid zombies and check exit status.
        let exit_code = reap_child_exit_code();
        if let Some(err_msg) = extract_error_line(&output) {
            return Err(ElevateError::Failed(err_msg));
        }
        if let Some(code) = exit_code
            && code != 0
        {
            let trimmed = output.trim();
            return Err(ElevateError::Failed(if trimmed.is_empty() {
                format!("privileged command exited with status {code}")
            } else {
                trimmed.to_owned()
            }));
        }

        Ok(output.trim().to_owned())
    }
}

#[cfg(target_os = "macos")]
impl Drop for AuthorizationGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is owned exclusively by this guard and freed exactly once.
            unsafe {
                let _ = AuthorizationFree(self.0, K_AUTHORIZATION_FLAG_DESTROY_RIGHTS);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn read_and_close_pipe(pipe: *mut libc::FILE) -> String {
    if pipe.is_null() {
        return String::new();
    }
    let mut collected = Vec::new();
    let mut buf = [0u8; 4096];
    // SAFETY: `pipe` is a valid open `FILE*` returned by `AuthorizationExecuteWithPrivileges`.
    unsafe {
        loop {
            let n = libc::fread(buf.as_mut_ptr().cast::<c_void>(), 1, buf.len(), pipe);
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
        }
        libc::fclose(pipe);
    }
    String::from_utf8_lossy(&collected).into_owned()
}

#[cfg(target_os = "macos")]
fn reap_child_exit_code() -> Option<i32> {
    let mut raw_status: libc::c_int = 0;
    loop {
        // SAFETY: Reaping child spawned by `AuthorizationExecuteWithPrivileges`.
        let pid = unsafe { libc::waitpid(-1, &mut raw_status, 0) };
        if pid > 0 {
            if libc::WIFEXITED(raw_status) {
                return Some(libc::WEXITSTATUS(raw_status));
            }
            if libc::WIFSIGNALED(raw_status) {
                return Some(128 + libc::WTERMSIG(raw_status));
            }
            return Some(1);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        // ECHILD: already reaped or no remaining child process.
        return None;
    }
}

fn map_os_status(op: &str, status: OSStatus) -> Result<(), ElevateError> {
    match status {
        ERR_AUTHORIZATION_SUCCESS => Ok(()),
        ERR_AUTHORIZATION_CANCELED => Err(ElevateError::Cancelled),
        ERR_AUTHORIZATION_DENIED => Err(ElevateError::Failed(
            "Administrator authorization was denied".to_owned(),
        )),
        other => Err(ElevateError::Failed(format!(
            "{op} failed with OSStatus {other}"
        ))),
    }
}

fn extract_error_line(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("error:") {
            return Some(rest.trim().to_owned());
        }
    }
    None
}

/// Resolves the current macOS desktop user's username via `getpwuid(getuid())`, falling back
/// to `USER`.
pub fn current_username() -> Result<String, String> {
    // SAFETY: `getuid()` and `getpwuid()` are standard POSIX calls; returned pointer is checked
    // for null and copied out immediately.
    unsafe {
        let uid = libc::getuid();
        let pwd = libc::getpwuid(uid);
        if !pwd.is_null() && !(*pwd).pw_name.is_null() {
            let name = CStr::from_ptr((*pwd).pw_name)
                .to_string_lossy()
                .into_owned();
            if !name.is_empty() && name != "root" {
                return Ok(name);
            }
        }
    }

    env::var("USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
        .ok_or_else(|| "could not determine current non-root macOS username".to_owned())
}

/// Builds a clean `argv` vector for privileged `myvpn` execution (no shell string interpolation,
/// never passing secrets—only validated profile names and the local username).
pub fn build_cli_args(username: &str, subcommand_args: &[&str]) -> Vec<String> {
    let mut args = Vec::with_capacity(subcommand_args.len() + 3);
    args.push("--as-user".to_owned());
    args.push(username.to_owned());
    args.push("--error-to-stdout".to_owned());
    for &arg in subcommand_args {
        args.push(arg.to_owned());
    }
    args
}

/// Locates the sibling `myvpn` CLI binary next to `myvpn-tray` (e.g. inside
/// `MyVPN.app/Contents/MacOS/myvpn` or `target/release/myvpn`), falling back to `PATH`.
pub fn resolve_cli_binary() -> Result<PathBuf, String> {
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("myvpn");
        if is_executable(&sibling) {
            return Ok(sibling);
        }
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("myvpn");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(
        "Could not locate sibling 'myvpn' CLI binary. Build both with `cargo build --release` or run `scripts/bundle-macos.sh`."
            .to_owned(),
    )
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

#[cfg(target_os = "macos")]
fn run_privileged_cli(subcommand_args: &[&str]) -> Result<String, ElevateError> {
    let cli = resolve_cli_binary().map_err(ElevateError::Failed)?;
    let username = current_username().map_err(ElevateError::Failed)?;
    let args = build_cli_args(&username, subcommand_args);
    let auth = AuthorizationGuard::create()?;
    auth.execute(&cli, &args)
}

#[cfg(not(target_os = "macos"))]
fn run_privileged_cli(_subcommand_args: &[&str]) -> Result<String, ElevateError> {
    Err(ElevateError::Failed(
        "native Security.framework elevation is only supported on macOS".to_owned(),
    ))
}

/// Connects a validated profile using the embedded backend.
///
/// Uses the privileged `launchd` helper daemon over `/var/run/myvpn/control.sock` when available
/// (instant, zero password prompt), falling back seamlessly to macOS's native Security.framework
/// authorization dialog branded as **MyVPN**.
pub fn connect_profile(profile: &str) -> Result<(), ElevateError> {
    validate_profile_name(profile).map_err(|e| ElevateError::Failed(e.to_string()))?;
    if is_helper_available() {
        helper_up(profile).map_err(|e| ElevateError::Failed(e.to_string()))?;
        return Ok(());
    }
    run_privileged_cli(&["up", "--no-verify", profile])?;
    Ok(())
}

/// Disconnects an active profile cleanly: first attempts password-free local IPC shutdown
/// via `BoringTunController`, then the `launchd` helper daemon if installed, falling back to
/// macOS Security.framework elevation only if crash recovery requires root without the helper.
pub fn disconnect_profile(profile: &str) -> Result<(), ElevateError> {
    validate_profile_name(profile).map_err(|e| ElevateError::Failed(e.to_string()))?;

    let store = ProfileStore::default_store().map_err(|e| ElevateError::Failed(e.to_string()))?;
    let path = store
        .get_profile_path(profile)
        .map_err(|e| ElevateError::Failed(e.to_string()))?;
    let controller = BoringTunController::default_controller()
        .map_err(|e| ElevateError::Failed(e.to_string()))?;

    match controller.down(&path) {
        Ok(_) | Err(Error::TunnelNotActive(_)) => Ok(()),
        Err(Error::PermissionDenied(_)) => {
            if is_helper_available() {
                helper_down(profile).map_err(|e| ElevateError::Failed(e.to_string()))?;
                return Ok(());
            }
            run_privileged_cli(&["down", profile])?;
            Ok(())
        }
        Err(other) => Err(ElevateError::Failed(other.to_string())),
    }
}

/// Switches from one active profile to another cleanly.
/// Uses passwordless helper IPC when installed; otherwise reuses a single `AuthorizationRef`
/// so the user authenticates at most once.
pub fn switch_profile(from: &str, to: &str) -> Result<(), ElevateError> {
    validate_profile_name(from).map_err(|e| ElevateError::Failed(e.to_string()))?;
    validate_profile_name(to).map_err(|e| ElevateError::Failed(e.to_string()))?;

    let down_via_ipc_ok = ProfileStore::default_store()
        .and_then(|s| s.get_profile_path(from))
        .and_then(|p| BoringTunController::default_controller()?.down(&p))
        .is_ok();

    if is_helper_available() {
        if !down_via_ipc_ok {
            let _ = helper_down(from);
        }
        helper_up(to).map_err(|e| ElevateError::Failed(e.to_string()))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let cli = resolve_cli_binary().map_err(ElevateError::Failed)?;
        let username = current_username().map_err(ElevateError::Failed)?;
        let auth = AuthorizationGuard::create()?;
        if !down_via_ipc_ok {
            let down_args = build_cli_args(&username, &["down", from]);
            auth.execute(&cli, &down_args)?;
        }
        let up_args = build_cli_args(&username, &["up", "--no-verify", to]);
        auth.execute(&cli, &up_args)?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    Err(ElevateError::Failed(
        "native Security.framework elevation is only supported on macOS".to_owned(),
    ))
}

/// Installs and loads the opt-in root `LaunchDaemon` via a single native macOS admin dialog.
pub fn enable_passwordless_helper() -> Result<(), ElevateError> {
    let username = current_username().map_err(ElevateError::Failed)?;
    run_privileged_cli(&["helper", "install", "--user", &username])?;
    Ok(())
}

/// Unloads and removes the root `LaunchDaemon` via a single native macOS admin dialog.
pub fn disable_passwordless_helper() -> Result<(), ElevateError> {
    run_privileged_cli(&["helper", "uninstall"])?;
    Ok(())
}

fn applescript_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Displays a native macOS notification banner on a background thread and reaps its process.
pub fn send_notification(title: &str, message: &str) {
    let script = format!(
        "display notification {} with title {}",
        applescript_quote(message),
        applescript_quote(title)
    );
    thread::spawn(move || {
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_security_framework_status_codes() {
        assert!(map_os_status("test", ERR_AUTHORIZATION_SUCCESS).is_ok());
        assert_eq!(
            map_os_status("test", ERR_AUTHORIZATION_CANCELED),
            Err(ElevateError::Cancelled)
        );
        assert!(matches!(
            map_os_status("test", ERR_AUTHORIZATION_DENIED),
            Err(ElevateError::Failed(_))
        ));
    }

    #[test]
    fn builds_clean_argv_without_shell_interpolation_or_secrets() {
        let args = build_cli_args("alice", &["up", "--no-verify", "frankfurt"]);
        assert_eq!(
            args,
            vec![
                "--as-user",
                "alice",
                "--error-to-stdout",
                "up",
                "--no-verify",
                "frankfurt",
            ]
        );
    }

    #[test]
    fn extracts_error_lines_from_tool_pipe_output() {
        assert_eq!(
            extract_error_line("error: profile 'foo' not found\n"),
            Some("profile 'foo' not found".to_owned())
        );
        assert_eq!(extract_error_line("Tunnel 'home' is up.\n"), None);
    }
}
