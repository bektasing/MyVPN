use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::config::{IpCidr, PeerConfig, WireGuardConfig};
use crate::dns::DnsGuard;
use crate::error::{Error, Result};
use crate::routing::{RouteGuard, cidr_contains_ip, compute_route_plan, discover_default_gateway};
use crate::runtime::{
    DaemonPeerSnapshot, DaemonStateFile, DaemonStatusSnapshot, IpcRequest, IpcResponse,
    RuntimeStore, is_process_alive, send_sigterm,
};
use crate::storage::{is_effective_root, validate_profile_name};
use crate::tunnel::{
    PeerStatus, ToolPaths, TunnelActionResult, TunnelBackend, TunnelController, TunnelStatus,
};
use crate::utun::UtunDevice;

const DEFAULT_MTU: u16 = 1420;
const PACKET_BUF_LEN: usize = 65_664;
const POLL_TIMEOUT_MS: libc::c_int = 250;
const TIMER_INTERVAL: Duration = Duration::from_millis(250);
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(8);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PACKETS_PER_WAKE: usize = 64;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    // SAFETY: `handle_termination_signal` only performs an atomic store (async-signal-safe).
    // Omitting SA_RESTART ensures `libc::poll` wakes immediately with EINTR upon SIGINT/SIGTERM.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_termination_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;

        let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

struct ActivePeer {
    public_key: String,
    allowed_ips: Vec<IpCidr>,
    endpoint: Option<SocketAddr>,
    persistent_keepalive: Option<u16>,
    tunn: Tunn,
}

impl ActivePeer {
    fn from_config(static_private: &StaticSecret, peer: &PeerConfig, index: u32) -> Result<Self> {
        let peer_pub_bytes = decode_wg_key_bytes(&peer.public_key)?;
        let peer_pub = PublicKey::from(peer_pub_bytes);

        let psk = match &peer.preshared_key {
            Some(secret) => Some(decode_wg_key_bytes(secret.expose_secret())?),
            None => None,
        };

        let endpoint = match &peer.endpoint {
            Some(ep) => Some(resolve_endpoint(&ep.to_string())?),
            None => None,
        };

        let tunn = Tunn::new(
            static_private.clone(),
            peer_pub,
            psk,
            peer.persistent_keepalive,
            index,
            None,
        );

        Ok(Self {
            public_key: peer.public_key.clone(),
            allowed_ips: peer.allowed_ips.clone(),
            endpoint,
            persistent_keepalive: peer.persistent_keepalive,
            tunn,
        })
    }

    fn snapshot(&self) -> DaemonPeerSnapshot {
        let (since_handshake, tx_bytes, rx_bytes, _loss, _rtt) = self.tunn.stats();
        let now_epoch = unix_now_secs();
        let latest_handshake_epoch = since_handshake.map(|d| now_epoch.saturating_sub(d.as_secs()));

        DaemonPeerSnapshot {
            public_key: self.public_key.clone(),
            endpoint: self.endpoint.map(|e| e.to_string()),
            allowed_ips: self.allowed_ips.iter().map(ToString::to_string).collect(),
            latest_handshake_epoch,
            transfer_rx_bytes: rx_bytes as u64,
            transfer_tx_bytes: tx_bytes as u64,
            persistent_keepalive: self.persistent_keepalive,
        }
    }
}

/// Zero-dependency embedded WireGuard controller powered by `boringtun` and macOS `utun`.
#[derive(Debug, Clone)]
pub struct BoringTunController {
    runtime_store: RuntimeStore,
}

impl BoringTunController {
    pub fn default_controller() -> Result<Self> {
        Ok(Self {
            runtime_store: RuntimeStore::default_store()?,
        })
    }

    pub fn new(runtime_store: RuntimeStore) -> Self {
        Self { runtime_store }
    }

    pub fn runtime_store(&self) -> &RuntimeStore {
        &self.runtime_store
    }

    /// Runs the embedded WireGuard tunnel in the current process until `SIGINT`, `SIGTERM`,
    /// or an IPC `Shutdown` command is received. Guarantees DNS, route, and `utun` cleanup.
    pub fn run_foreground(&self, profile_path: &Path, verbose: bool) -> Result<()> {
        let profile_name = profile_name_from_path(profile_path)?;
        if !is_effective_root() {
            return Err(Error::PermissionDenied(format!(
                "embedded WireGuard tunnel requires root privileges to create a utun interface and configure routes/DNS. Run with: sudo myvpn up {profile_name}"
            )));
        }

        // Clean up any stale state from an abruptly killed prior daemon before starting.
        self.check_not_already_active(&profile_name)?;

        let mut raw = fs::read_to_string(profile_path).map_err(|source| Error::IoPath {
            path: profile_path.to_path_buf(),
            source,
        })?;
        let parse_res = WireGuardConfig::parse(&raw);
        raw.zeroize();
        let config = parse_res?;

        install_signal_handlers();

        // 1. Decode local keys (zeroize intermediate raw bytes immediately) and resolve endpoints
        //    BEFORE mutating routes or DNS.
        let mut priv_bytes = decode_wg_key_bytes(config.interface.private_key.expose_secret())?;
        let static_private = StaticSecret::from(priv_bytes);
        priv_bytes.zeroize();
        let local_public_key = STANDARD.encode(PublicKey::from(&static_private).as_bytes());

        let mut peers = Vec::with_capacity(config.peers.len());
        for (idx, peer_cfg) in config.peers.iter().enumerate() {
            peers.push(ActivePeer::from_config(
                &static_private,
                peer_cfg,
                (idx as u32) + 1,
            )?);
        }

        // 2. Discover original default gateways before installing any VPN routes.
        let default_v4 = discover_default_gateway(false);
        let default_v6 = discover_default_gateway(true);

        // 3. Open and configure native macOS utun device.
        let utun = UtunDevice::open()?;
        let utun_name = utun.name().to_owned();
        let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
        utun.configure(&config.interface.addresses, mtu)?;
        if verbose {
            eprintln!("[myvpn] opened {utun_name} (mtu {mtu})");
        }

        // 4. Compute and apply routing table updates (RAII RouteGuard rolls back on any error).
        let all_allowed: Vec<IpCidr> = peers
            .iter()
            .flat_map(|p| p.allowed_ips.iter().cloned())
            .collect();
        let endpoint_ips: Vec<IpAddr> = peers
            .iter()
            .filter_map(|p| p.endpoint.map(|s| s.ip()))
            .collect();
        let route_plan = compute_route_plan(
            &utun_name,
            &all_allowed,
            &endpoint_ips,
            default_v4.as_ref(),
            default_v6.as_ref(),
        )?;
        let mut route_guard = RouteGuard::apply(&route_plan)?;
        if verbose {
            eprintln!(
                "[myvpn] installed {} route(s) via {utun_name}",
                route_guard.installed_routes().len()
            );
        }

        // 5. Configure DNS on macOS primary network service (RAII DnsGuard restores on drop).
        let mut dns_guard = DnsGuard::apply(&config.interface.dns)?;
        if verbose && let Some(backup) = dns_guard.backup() {
            eprintln!(
                "[myvpn] configured DNS on '{}' (backup captured)",
                backup.service_name
            );
        }

        // 6. Bind UDP socket for WireGuard outer transport.
        let use_v6_bind = peers
            .iter()
            .any(|p| p.endpoint.is_some_and(|ep| ep.is_ipv6()));
        let bind_port = config.interface.listen_port.unwrap_or(0);
        let bind_addr: SocketAddr = if use_v6_bind {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_port)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port)
        };
        let udp = UdpSocket::bind(bind_addr)?;
        udp.set_nonblocking(true)?;
        let actual_listen_port = udp.local_addr().ok().map(|a| a.port());

        // 7. Initiate handshakes before exposing the IPC socket so packets are already in flight
        //    by the time `myvpn up` observes daemon readiness.
        let mut send_buf = vec![0u8; PACKET_BUF_LEN];
        for peer in &mut peers {
            if let Some(ep) = peer.endpoint
                && let TunnResult::WriteToNetwork(pkt) =
                    peer.tunn.format_handshake_initiation(&mut send_buf, false)
            {
                let _ = udp.send_to(pkt, ep);
            }
        }

        // 8. Bind IPC Unix domain socket and persist PID + rollback state file.
        self.runtime_store.ensure_dir()?;
        let sock_path = self.runtime_store.socket_path(&profile_name)?;
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let ipc_listener = UnixListener::bind(&sock_path).map_err(|source| Error::IoPath {
            path: sock_path.clone(),
            source,
        })?;
        ipc_listener.set_nonblocking(true)?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        self.runtime_store.apply_owner(&sock_path);

        let pid = std::process::id();
        let started_at_epoch = unix_now_secs();
        let state_file = DaemonStateFile {
            profile_name: profile_name.clone(),
            pid,
            interface: utun_name.clone(),
            public_key: local_public_key.clone(),
            listen_port: actual_listen_port,
            started_at_epoch,
            installed_routes: route_guard.installed_routes().to_vec(),
            dns_backup: dns_guard.backup().cloned(),
        };
        self.runtime_store.write_pid(&profile_name, pid)?;
        self.runtime_store.write_state(&state_file)?;

        if verbose {
            eprintln!("[myvpn] tunnel '{profile_name}' running on {utun_name} (pid {pid})");
        }

        // 9. Run packet & IPC poll loop until shutdown requested.
        let loop_res = run_packet_loop(
            &utun,
            &udp,
            &ipc_listener,
            &mut peers,
            &state_file,
            &mut send_buf,
        );

        // 10. Explicit deterministic teardown (RAII guards also protect early returns/panics).
        if verbose {
            eprintln!("[myvpn] shutting down '{profile_name}': restoring DNS and routes...");
        }
        let _ = dns_guard.restore();
        let _ = route_guard.teardown();
        drop(ipc_listener);
        self.runtime_store.cleanup_files(&profile_name);
        drop(utun);

        loop_res
    }

    fn check_not_already_active(&self, profile_name: &str) -> Result<()> {
        let existing_pid = self.runtime_store.read_pid(profile_name)?;
        if let Some(pid) = existing_pid {
            if is_process_alive(pid) {
                return Err(Error::TunnelAlreadyActive(profile_name.to_owned()));
            }
            // Prior process died unexpectedly: recover saved DNS/routes and clean stale files.
            self.recover_stale_state(profile_name);
        } else if self.runtime_store.state_path(profile_name)?.exists()
            || self.runtime_store.socket_path(profile_name)?.exists()
        {
            self.recover_stale_state(profile_name);
        }
        Ok(())
    }

    fn recover_stale_state(&self, profile_name: &str) {
        if let Ok(Some(state)) = self.runtime_store.read_state(profile_name) {
            if let Some(dns_backup) = &state.dns_backup {
                let _ = DnsGuard::restore_backup(dns_backup);
            }
            RouteGuard::cleanup_persisted(&state.installed_routes);
        }
        self.runtime_store.cleanup_files(profile_name);
    }

    fn spawn_daemon(&self, profile_name: &str, profile_path: &Path) -> Result<TunnelActionResult> {
        self.runtime_store.ensure_dir()?;
        let log_path = self.runtime_store.log_path(profile_name)?;
        let log_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&log_path)
            .map_err(|source| Error::IoPath {
                path: log_path.clone(),
                source,
            })?;
        self.runtime_store.apply_owner(&log_path);
        let log_file_err = log_file.try_clone()?;

        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(&exe);
        cmd.arg("__run-daemon")
            .arg("--profile-path")
            .arg(profile_path)
            .arg("--run-dir")
            .arg(self.runtime_store.run_dir());
        if let Some((uid, gid)) = self.runtime_store.owner_ids() {
            cmd.arg("--owner-uid")
                .arg(uid.to_string())
                .arg("--owner-gid")
                .arg(gid.to_string());
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_file_err));

        // SAFETY: `setsid()` is async-signal-safe and detaches the background daemon into its own
        // session so closing the terminal will not kill the tunnel.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + DAEMON_START_TIMEOUT;

        loop {
            if let Ok(IpcResponse::Status(snapshot)) = self
                .runtime_store
                .send_ipc(profile_name, &IpcRequest::Status)
            {
                // Reap the detached child when it eventually exits so long-lived callers
                // (such as the root `launchd` helper daemon) never accumulate zombie processes.
                thread::spawn(move || {
                    let _ = child.wait();
                });

                return Ok(TunnelActionResult {
                    profile_name: profile_name.to_owned(),
                    interface: Some(snapshot.interface),
                    backend: TunnelBackend::Embedded,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }

            if let Some(exit_status) = child.try_wait()? {
                let log_msg = fs::read_to_string(&log_path).unwrap_or_default();
                let message = if log_msg.trim().is_empty() {
                    "embedded tunnel daemon exited before becoming ready".to_owned()
                } else {
                    log_msg.trim().to_owned()
                };
                return Err(Error::TunnelCommandFailed {
                    command: format!("myvpn up {profile_name}"),
                    code: exit_status.code(),
                    message,
                });
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let log_msg = fs::read_to_string(&log_path).unwrap_or_default();
                return Err(Error::TunnelCommandFailed {
                    command: format!("myvpn up {profile_name}"),
                    code: None,
                    message: format!(
                        "timed out waiting for tunnel daemon readiness{}",
                        if log_msg.trim().is_empty() {
                            String::new()
                        } else {
                            format!(": {}", log_msg.trim())
                        }
                    ),
                });
            }

            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl TunnelController for BoringTunController {
    fn check_dependencies(&self) -> Result<ToolPaths> {
        let self_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("myvpn"));
        Ok(ToolPaths {
            wg_quick: self_bin.clone(),
            wg: self_bin,
        })
    }

    fn up(&self, profile_path: &Path) -> Result<TunnelActionResult> {
        let profile_name = profile_name_from_path(profile_path)?;
        if !is_effective_root() {
            return Err(Error::PermissionDenied(format!(
                "embedded WireGuard tunnel requires root privileges to create a utun interface and configure routes/DNS. Run with: sudo myvpn up {profile_name}"
            )));
        }

        // Validate config before spawning daemon so user gets instant feedback on syntax errors.
        let mut raw = fs::read_to_string(profile_path).map_err(|source| Error::IoPath {
            path: profile_path.to_path_buf(),
            source,
        })?;
        let parse_res = WireGuardConfig::parse(&raw);
        raw.zeroize();
        let _ = parse_res?;

        self.check_not_already_active(&profile_name)?;
        self.spawn_daemon(&profile_name, profile_path)
    }

    fn down(&self, profile_path: &Path) -> Result<TunnelActionResult> {
        let profile_name = profile_name_from_path(profile_path)?;
        let state = self.runtime_store.read_state(&profile_name)?;
        let pid = self
            .runtime_store
            .read_pid(&profile_name)?
            .or_else(|| state.as_ref().map(|s| s.pid));
        let iface = state.as_ref().map(|s| s.interface.clone());

        if pid.is_none()
            && state.is_none()
            && !self.runtime_store.socket_path(&profile_name)?.exists()
        {
            return Err(Error::TunnelNotActive(profile_name));
        }

        // Step 1: Request clean shutdown over the daemon's Unix domain socket.
        let ipc_acked = matches!(
            self.runtime_store
                .send_ipc(&profile_name, &IpcRequest::Shutdown),
            Ok(IpcResponse::Ack { .. })
        );

        let deadline = Instant::now() + DAEMON_STOP_TIMEOUT;
        let mut sigterm_sent = false;
        let pid_path = self.runtime_store.pid_path(&profile_name)?;
        let sock_path = self.runtime_store.socket_path(&profile_name)?;
        let state_path = self.runtime_store.state_path(&profile_name)?;

        if let Some(pid) = pid {
            while is_process_alive(pid) {
                // Once IPC shutdown was acknowledged and the daemon removed all runtime files
                // (which happens only after DNS, routes, and socket teardown), do not hang on a
                // zombie PID that has already finished cleanup.
                if ipc_acked && !pid_path.exists() && !sock_path.exists() && !state_path.exists() {
                    break;
                }

                if (!ipc_acked || Instant::now() + Duration::from_secs(3) >= deadline)
                    && !sigterm_sent
                {
                    send_sigterm(pid)?;
                    sigterm_sent = true;
                }
                if Instant::now() >= deadline {
                    return Err(Error::TunnelCommandFailed {
                        command: format!("myvpn down {profile_name}"),
                        code: None,
                        message: format!("timed out waiting for tunnel daemon (pid {pid}) to exit"),
                    });
                }
                thread::sleep(Duration::from_millis(50));
            }
        }

        // Step 2: Verify cleanup completed; if the daemon had died abruptly before teardown,
        // recover routes and DNS from the saved state file (requires root if DNS/routes remain).
        if let Ok(Some(leftover_state)) = self.runtime_store.read_state(&profile_name) {
            if !is_effective_root() {
                return Err(Error::PermissionDenied(format!(
                    "tunnel daemon exited unexpectedly and left route/DNS rollback state behind. Run with: sudo myvpn down {profile_name}"
                )));
            }
            if let Some(dns_backup) = &leftover_state.dns_backup {
                DnsGuard::restore_backup(dns_backup)?;
            }
            RouteGuard::cleanup_persisted(&leftover_state.installed_routes);
            self.runtime_store.cleanup_files(&profile_name);
        } else {
            self.runtime_store.cleanup_files(&profile_name);
        }

        Ok(TunnelActionResult {
            profile_name,
            interface: iface,
            backend: TunnelBackend::Embedded,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn status(&self) -> Result<Vec<TunnelStatus>> {
        let tracked = self.runtime_store.list_tracked_profiles()?;
        let mut statuses = Vec::new();

        for profile in tracked {
            match self.runtime_store.send_ipc(&profile, &IpcRequest::Status) {
                Ok(IpcResponse::Status(snap)) => {
                    statuses.push(TunnelStatus {
                        backend: TunnelBackend::Embedded,
                        interface: snap.interface,
                        profile_name: Some(snap.profile_name),
                        public_key: Some(snap.public_key),
                        listen_port: snap.listen_port,
                        started_at_epoch: Some(snap.started_at_epoch),
                        peers: snap
                            .peers
                            .into_iter()
                            .map(|p| PeerStatus {
                                public_key: p.public_key,
                                endpoint: p.endpoint,
                                allowed_ips: p.allowed_ips,
                                latest_handshake_epoch: p.latest_handshake_epoch,
                                transfer_rx_bytes: p.transfer_rx_bytes,
                                transfer_tx_bytes: p.transfer_tx_bytes,
                                persistent_keepalive: p.persistent_keepalive,
                            })
                            .collect(),
                        live_stats_available: true,
                    });
                }
                _ => {
                    // If PID is alive but socket couldn't be read, still report basic status.
                    if let Ok(Some(state)) = self.runtime_store.read_state(&profile)
                        && is_process_alive(state.pid)
                    {
                        statuses.push(TunnelStatus {
                            backend: TunnelBackend::Embedded,
                            interface: state.interface,
                            profile_name: Some(state.profile_name),
                            public_key: Some(state.public_key),
                            listen_port: state.listen_port,
                            started_at_epoch: Some(state.started_at_epoch),
                            peers: Vec::new(),
                            live_stats_available: false,
                        });
                    }
                }
            }
        }

        statuses.sort_by(|a, b| a.interface.cmp(&b.interface));
        Ok(statuses)
    }
}

fn run_packet_loop(
    utun: &UtunDevice,
    udp: &UdpSocket,
    ipc_listener: &UnixListener,
    peers: &mut [ActivePeer],
    state: &DaemonStateFile,
    send_buf: &mut [u8],
) -> Result<()> {
    let mut tun_read_buf = vec![0u8; PACKET_BUF_LEN];
    let mut udp_read_buf = vec![0u8; PACKET_BUF_LEN];
    let mut decap_buf = vec![0u8; PACKET_BUF_LEN];
    let mut last_timer_tick = Instant::now();

    let mut fds = [
        libc::pollfd {
            fd: utun.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: udp.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ipc_listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        for fd in &mut fds {
            fd.revents = 0;
        }

        // SAFETY: `fds` is a valid array of 3 `pollfd` structs with open file descriptors.
        let poll_ret =
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, POLL_TIMEOUT_MS) };
        if poll_ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Io(err));
        }

        // 1. Outbound: utun -> BoringTun encapsulate -> UDP
        if fds[0].revents & libc::POLLIN != 0 {
            for _ in 0..MAX_PACKETS_PER_WAKE {
                match utun.read_packet(&mut tun_read_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let pkt = &tun_read_buf[..n];
                        let Some(dst_ip) = Tunn::dst_address(pkt) else {
                            continue;
                        };
                        let Some(peer_idx) = select_peer_for_dst_ip(peers, dst_ip) else {
                            continue;
                        };
                        let peer = &mut peers[peer_idx];
                        let Some(ep) = peer.endpoint else {
                            continue;
                        };
                        if let TunnResult::WriteToNetwork(wg_pkt) =
                            peer.tunn.encapsulate(pkt, send_buf)
                        {
                            let _ = udp.send_to(wg_pkt, ep);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                    Err(e) => return Err(Error::Io(e)),
                }
            }
        }

        // 2. Inbound: UDP -> BoringTun decapsulate -> utun (plus queued flush)
        if fds[1].revents & libc::POLLIN != 0 {
            for _ in 0..MAX_PACKETS_PER_WAKE {
                match udp.recv_from(&mut udp_read_buf) {
                    Ok((n, src_addr)) => {
                        let datagram = &udp_read_buf[..n];
                        handle_inbound_datagram(
                            datagram,
                            src_addr,
                            peers,
                            udp,
                            utun,
                            &mut decap_buf,
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                    Err(e) => return Err(Error::Io(e)),
                }
            }
        }

        // 3. IPC queries (status / shutdown)
        if fds[2].revents & libc::POLLIN != 0 {
            handle_ipc_connections(ipc_listener, peers, state);
        }

        // 4. Periodic WireGuard timers (keepalive, rekey, handshake retry)
        if last_timer_tick.elapsed() >= TIMER_INTERVAL {
            last_timer_tick = Instant::now();
            for peer in peers.iter_mut() {
                let Some(ep) = peer.endpoint else {
                    continue;
                };
                if let TunnResult::WriteToNetwork(pkt) = peer.tunn.update_timers(send_buf) {
                    let _ = udp.send_to(pkt, ep);
                }
            }
        }
    }

    Ok(())
}

fn handle_inbound_datagram(
    datagram: &[u8],
    src_addr: SocketAddr,
    peers: &mut [ActivePeer],
    udp: &UdpSocket,
    utun: &UtunDevice,
    decap_buf: &mut [u8],
) {
    // Prefer the peer whose current endpoint matches `src_addr`; otherwise try remaining peers
    // (supports WireGuard endpoint roaming and multi-peer setups).
    let primary_idx = peers.iter().position(|p| p.endpoint == Some(src_addr));
    let mut candidate_indices: Vec<usize> = Vec::with_capacity(peers.len());
    if let Some(idx) = primary_idx {
        candidate_indices.push(idx);
    }
    for idx in 0..peers.len() {
        if Some(idx) != primary_idx {
            candidate_indices.push(idx);
        }
    }

    for idx in candidate_indices {
        let peer = &mut peers[idx];
        match peer
            .tunn
            .decapsulate(Some(src_addr.ip()), datagram, decap_buf)
        {
            TunnResult::WriteToTunnelV4(ip_pkt, src_v4) => {
                // Enforce WireGuard cryptokey routing: source IP must belong to peer's AllowedIPs.
                if peer
                    .allowed_ips
                    .iter()
                    .any(|cidr| cidr_contains_ip(cidr, IpAddr::V4(src_v4)))
                {
                    peer.endpoint = Some(src_addr);
                    let _ = utun.write_packet(ip_pkt);
                }
                return;
            }
            TunnResult::WriteToTunnelV6(ip_pkt, src_v6) => {
                if peer
                    .allowed_ips
                    .iter()
                    .any(|cidr| cidr_contains_ip(cidr, IpAddr::V6(src_v6)))
                {
                    peer.endpoint = Some(src_addr);
                    let _ = utun.write_packet(ip_pkt);
                }
                return;
            }
            TunnResult::WriteToNetwork(resp) => {
                peer.endpoint = Some(src_addr);
                let _ = udp.send_to(resp, src_addr);
                // Flush any queued packets buffered while waiting for the handshake response.
                while let TunnResult::WriteToNetwork(queued) =
                    peer.tunn.decapsulate(None, &[], decap_buf)
                {
                    let _ = udp.send_to(queued, src_addr);
                }
                return;
            }
            TunnResult::Done => {
                peer.endpoint = Some(src_addr);
                return;
            }
            TunnResult::Err(_) => continue,
        }
    }
}

fn handle_ipc_connections(listener: &UnixListener, peers: &[ActivePeer], state: &DaemonStateFile) {
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    continue;
                }
                let response = match serde_json::from_str::<IpcRequest>(&line) {
                    Ok(IpcRequest::Status) => IpcResponse::Status(DaemonStatusSnapshot {
                        profile_name: state.profile_name.clone(),
                        pid: state.pid,
                        interface: state.interface.clone(),
                        public_key: state.public_key.clone(),
                        listen_port: state.listen_port,
                        started_at_epoch: state.started_at_epoch,
                        peers: peers.iter().map(ActivePeer::snapshot).collect(),
                    }),
                    Ok(IpcRequest::Shutdown) => {
                        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                        IpcResponse::Ack {
                            message: "shutting down".to_owned(),
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        message: format!("invalid IPC request: {e}"),
                    },
                };

                if let Ok(mut payload) = serde_json::to_vec(&response) {
                    payload.push(b'\n');
                    let _ = stream.write_all(&payload);
                    let _ = stream.flush();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

/// Selects the peer whose `AllowedIPs` contains `dst_ip` with the longest prefix match.
fn select_peer_for_dst_ip(peers: &[ActivePeer], dst_ip: IpAddr) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (idx, peer) in peers.iter().enumerate() {
        for cidr in &peer.allowed_ips {
            if cidr_contains_ip(cidr, dst_ip) {
                match best {
                    Some((_, best_prefix)) if cidr.prefix_len <= best_prefix => {}
                    _ => best = Some((idx, cidr.prefix_len)),
                }
            }
        }
    }
    best.map(|(idx, _)| idx)
}

fn decode_wg_key_bytes(b64: &str) -> Result<[u8; 32]> {
    let mut buf = [0u8; 36];
    let len = STANDARD
        .decode_slice(b64.trim().as_bytes(), &mut buf)
        .map_err(|_| Error::Utun("failed to decode WireGuard base64 key".to_owned()))?;
    if len != 32 {
        buf.zeroize();
        return Err(Error::Utun(
            "decoded WireGuard key must be exactly 32 bytes".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[..32]);
    buf.zeroize();
    Ok(out)
}

fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    let mut addrs = endpoint.to_socket_addrs().map_err(|e| {
        Error::Network(format!("failed to resolve peer endpoint '{endpoint}': {e}"))
    })?;
    // Prefer IPv4 if both A and AAAA are returned and IPv4 is available.
    let all: Vec<SocketAddr> = addrs.by_ref().collect();
    all.iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| all.first().copied())
        .ok_or_else(|| {
            Error::Network(format!(
                "peer endpoint '{endpoint}' resolved to no addresses"
            ))
        })
}

fn profile_name_from_path(profile_path: &Path) -> Result<String> {
    let stem = profile_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::InvalidProfileName {
            name: profile_path.display().to_string(),
            reason: "profile path has no valid filename stem",
        })?;
    validate_profile_name(stem)?;
    Ok(stem.to_owned())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tempfile::TempDir;

    #[test]
    fn longest_prefix_match_selects_most_specific_peer() {
        let priv_key = StaticSecret::from([1u8; 32]);
        let pub_a = PublicKey::from([2u8; 32]);
        let pub_b = PublicKey::from([3u8; 32]);

        let peers = vec![
            ActivePeer {
                public_key: "peerA".to_owned(),
                allowed_ips: vec![IpCidr::from_str("0.0.0.0/0").unwrap()],
                endpoint: None,
                persistent_keepalive: None,
                tunn: Tunn::new(priv_key.clone(), pub_a, None, None, 1, None),
            },
            ActivePeer {
                public_key: "peerB".to_owned(),
                allowed_ips: vec![IpCidr::from_str("10.20.0.0/16").unwrap()],
                endpoint: None,
                persistent_keepalive: None,
                tunn: Tunn::new(priv_key, pub_b, None, None, 2, None),
            },
        ];

        assert_eq!(
            select_peer_for_dst_ip(&peers, "10.20.5.9".parse().unwrap()),
            Some(1)
        );
        assert_eq!(
            select_peer_for_dst_ip(&peers, "1.1.1.1".parse().unwrap()),
            Some(0)
        );
    }

    #[test]
    fn non_root_up_returns_actionable_sudo_error() {
        if is_effective_root() {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let ctrl = BoringTunController::new(RuntimeStore::with_dir(tmp.path().join("run")));
        let conf_path = tmp.path().join("home.conf");
        let err = ctrl.up(&conf_path).unwrap_err();
        match err {
            Error::PermissionDenied(msg) => {
                assert!(msg.contains("sudo myvpn up home"));
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    #[test]
    fn down_on_inactive_profile_returns_tunnel_not_active() {
        let tmp = TempDir::new().unwrap();
        let ctrl = BoringTunController::new(RuntimeStore::with_dir(tmp.path().join("run")));
        let conf_path = tmp.path().join("home.conf");
        assert!(matches!(
            ctrl.down(&conf_path),
            Err(Error::TunnelNotActive(name)) if name == "home"
        ));
    }

    #[test]
    fn client_and_server_complete_noise_handshake_and_exchange_encrypted_packet() {
        let client_priv = StaticSecret::from([11u8; 32]);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from([22u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let psk = Some([33u8; 32]);

        let mut client = Tunn::new(client_priv, server_pub, psk, Some(25), 1, None);
        let mut server = Tunn::new(server_priv, client_pub, psk, None, 2, None);

        let mut buf_a = vec![0u8; PACKET_BUF_LEN];
        let mut buf_b = vec![0u8; PACKET_BUF_LEN];

        // 1. Client initiates handshake
        let init_len = match client.format_handshake_initiation(&mut buf_a, false) {
            TunnResult::WriteToNetwork(pkt) => pkt.len(),
            other => panic!("expected handshake init packet, got {other:?}"),
        };

        // 2. Server processes initiation and emits response
        let resp_len = match server.decapsulate(None, &buf_a[..init_len], &mut buf_b) {
            TunnResult::WriteToNetwork(pkt) => pkt.len(),
            other => panic!("expected handshake response, got {other:?}"),
        };

        // 3. Client processes response and emits empty keepalive/confirmation
        let keepalive_len = match client.decapsulate(None, &buf_b[..resp_len], &mut buf_a) {
            TunnResult::WriteToNetwork(pkt) => pkt.len(),
            other => panic!("expected keepalive after handshake, got {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &buf_a[..keepalive_len], &mut buf_b),
            TunnResult::Done
        ));

        // 4. Client encrypts a minimal valid IPv4 packet and server decrypts it identically
        let mut ip_pkt = [0u8; 28];
        let pkt_len = ip_pkt.len() as u16;
        ip_pkt[0] = 0x45; // IPv4, IHL=5
        ip_pkt[2..4].copy_from_slice(&pkt_len.to_be_bytes());
        ip_pkt[9] = 17; // UDP
        ip_pkt[12..16].copy_from_slice(&[10, 66, 66, 2]);
        ip_pkt[16..20].copy_from_slice(&[10, 66, 66, 1]);
        ip_pkt[20..28].copy_from_slice(b"myvpn-ok");

        let enc_len = match client.encapsulate(&ip_pkt, &mut buf_a) {
            TunnResult::WriteToNetwork(pkt) => pkt.len(),
            other => panic!("expected encrypted data packet, got {other:?}"),
        };

        match server.decapsulate(None, &buf_a[..enc_len], &mut buf_b) {
            TunnResult::WriteToTunnelV4(decrypted, src) => {
                assert_eq!(src, Ipv4Addr::new(10, 66, 66, 2));
                assert_eq!(decrypted, &ip_pkt);
            }
            other => panic!("expected decrypted IPv4 packet, got {other:?}"),
        }

        // Verify live stats report completed handshake and transferred bytes
        let (since_hs, tx_bytes, _rx_bytes, _, _) = client.stats();
        assert!(since_hs.is_some());
        assert!(tx_bytes >= ip_pkt.len());
    }

    #[test]
    fn down_completes_without_timeout_when_ipc_acked_and_files_cleaned_even_if_pid_lingers() {
        let tmp = TempDir::new().unwrap();
        let store = RuntimeStore::with_dir(tmp.path().join("run"));
        store.ensure_dir().unwrap();

        // Write our own live PID to simulate a lingering/zombie PID that still answers kill(pid, 0).
        store.write_pid("frankfurt", std::process::id()).unwrap();
        let sock_path = store.socket_path("frankfurt").unwrap();
        let listener = UnixListener::bind(&sock_path).unwrap();

        let store_clone = store.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: IpcRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req, IpcRequest::Shutdown);

            // Simulate daemon tearing down and cleaning up runtime files before process exit.
            drop(listener);
            store_clone.cleanup_files("frankfurt");

            let mut out = serde_json::to_vec(&IpcResponse::Ack {
                message: "shutting down".to_owned(),
            })
            .unwrap();
            out.push(b'\n');
            stream.write_all(&out).unwrap();
        });

        let ctrl = BoringTunController::new(store);
        let conf_path = tmp.path().join("frankfurt.conf");
        let res = ctrl
            .down(&conf_path)
            .expect("down should succeed without timing out");
        assert_eq!(res.profile_name, "frankfurt");
        server.join().unwrap();
    }
}
