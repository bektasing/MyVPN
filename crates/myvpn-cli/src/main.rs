use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use myvpn_core::{
    BoringTunController, Error, HelperResponse, MacOsWgQuickController, PrivilegeMode,
    ProfileStore, RuntimeStore, TunnelBackend, TunnelController, helper_down, helper_status,
    helper_up, install_helper, is_effective_root, is_helper_available, lookup_system_user,
    run_helper_daemon, uninstall_helper, verify_connection,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendChoice {
    /// Self-contained userspace WireGuard engine (boringtun + macOS utun)
    Embedded,
    /// External wg-quick / wireguard-tools backend
    #[value(name = "wg-quick")]
    WgQuick,
}

#[derive(Debug, Parser)]
#[command(name = "myvpn", version, about = "Lightweight WireGuard VPN manager")]
struct Cli {
    /// WireGuard backend to use
    #[arg(long, value_enum, global = true, default_value_t = BackendChoice::Embedded)]
    backend: BackendChoice,

    /// Resolve ~/.config/myvpn/ and runtime ownership for this local user (used under root elevation)
    #[arg(long, global = true, hide = true)]
    as_user: Option<String>,

    /// Mirror error output to stdout for callers reading a stdout-only IPC pipe
    #[arg(long, global = true, hide = true)]
    error_to_stdout: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Import and validate a WireGuard .conf file into ~/.config/myvpn/profiles/
    Import {
        /// Path to the WireGuard .conf file to import
        path: PathBuf,
        /// Name for the stored profile
        #[arg(long)]
        name: String,
        /// Overwrite an existing profile with the same name
        #[arg(long)]
        force: bool,
    },
    /// List stored VPN profiles
    List,
    /// Bring up a WireGuard tunnel for a stored profile
    Up {
        /// Profile name to connect
        profile: String,
        /// Run the embedded WireGuard engine in the foreground (useful for debugging)
        #[arg(long)]
        foreground: bool,
        /// Skip public IP verification after bringing the tunnel up
        #[arg(long)]
        no_verify: bool,
    },
    /// Bring down an active WireGuard tunnel for a stored profile
    Down {
        /// Profile name to disconnect
        profile: String,
    },
    /// Show active WireGuard tunnels and current public IP
    Status {
        /// Skip external public IP lookup
        #[arg(long)]
        no_ip: bool,
    },
    /// Manage the opt-in root launchd helper daemon for passwordless connect
    Helper {
        #[command(subcommand)]
        action: HelperCommands,
    },
    /// Run the privileged launchd helper daemon (managed by launchd)
    Daemon {
        /// Authorized local macOS username allowed to control tunnels over IPC
        #[arg(long)]
        user: String,
    },
    /// Internal detached daemon entry point invoked by `myvpn up`
    #[command(name = "__run-daemon", hide = true)]
    RunDaemon {
        #[arg(long)]
        profile_path: PathBuf,
        #[arg(long)]
        run_dir: PathBuf,
        #[arg(long)]
        owner_uid: Option<u32>,
        #[arg(long)]
        owner_gid: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
enum HelperCommands {
    /// Install /usr/local/libexec/myvpn and load the macOS LaunchDaemon (requires sudo)
    Install {
        /// Local macOS username to authorize (defaults to SUDO_USER)
        #[arg(long)]
        user: Option<String>,
    },
    /// Unload and remove the macOS LaunchDaemon and helper binary (requires sudo)
    Uninstall,
    /// Show whether the helper daemon is installed and responding
    Status,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let error_to_stdout = cli.error_to_stdout;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if error_to_stdout {
                println!("error: {err}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn resolve_stores(as_user: Option<&str>) -> Result<(ProfileStore, RuntimeStore), Error> {
    if let Some(username) = as_user {
        let user = lookup_system_user(username)?;
        let profile_store = ProfileStore::with_dir(user.home_dir.join(".config/myvpn/profiles"));
        let runtime_store = RuntimeStore::with_dir_and_owner(
            user.home_dir.join(".config/myvpn/run"),
            Some((user.uid, user.gid)),
        );
        return Ok((profile_store, runtime_store));
    }
    Ok((
        ProfileStore::default_store()?,
        RuntimeStore::default_store()?,
    ))
}

fn make_controller(
    backend: BackendChoice,
    runtime_store: RuntimeStore,
) -> Box<dyn TunnelController> {
    match backend {
        BackendChoice::Embedded => Box::new(BoringTunController::new(runtime_store)),
        BackendChoice::WgQuick => {
            Box::new(MacOsWgQuickController::new(PrivilegeMode::SudoInteractive))
        }
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    let as_user = cli.as_user.clone();

    match cli.command {
        Commands::RunDaemon {
            profile_path,
            run_dir,
            owner_uid,
            owner_gid,
        } => {
            let owner_ids = owner_uid.zip(owner_gid);
            let runtime_store = if owner_ids.is_some() {
                RuntimeStore::with_dir_and_owner(run_dir, owner_ids)
            } else {
                RuntimeStore::with_dir(run_dir)
            };
            let ctrl = BoringTunController::new(runtime_store);
            return ctrl.run_foreground(&profile_path, false);
        }
        Commands::Daemon { user } => {
            return run_helper_daemon(&user);
        }
        Commands::Helper { action } => {
            return run_helper_command(action, as_user.as_deref());
        }
        _ => {}
    }

    let (store, runtime_store) = resolve_stores(as_user.as_deref())?;
    let controller = make_controller(cli.backend, runtime_store.clone());

    match cli.command {
        Commands::Import { path, name, force } => {
            let summary = store.import_profile(&path, &name, force)?;
            let addrs = join_display(&summary.addresses);
            let endpoints = if summary.endpoints.is_empty() {
                "-".to_owned()
            } else {
                join_display(&summary.endpoints)
            };
            println!("Imported profile '{}'", summary.name);
            println!("  Path:      {}", summary.path.display());
            println!("  Address:   {addrs}");
            println!("  Endpoint:  {endpoints}");
            println!("  Peers:     {}", summary.peer_count);
            Ok(())
        }
        Commands::List => {
            let profiles = store.list_profiles()?;
            if profiles.is_empty() {
                println!("No profiles stored in {}.", store.profiles_dir().display());
                println!("Import one with: myvpn import <path> --name <profile>");
                return Ok(());
            }

            let active_profiles: Vec<String> = controller
                .status()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|t| t.profile_name)
                .collect();

            println!(
                "{:<18} {:<10} {:<24} ENDPOINT",
                "PROFILE", "STATE", "ADDRESS"
            );
            for profile in profiles {
                let state = if active_profiles.iter().any(|p| p == &profile.name) {
                    "up"
                } else {
                    "down"
                };
                let addr = profile
                    .addresses
                    .first()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "-".to_owned());
                let endpoint = profile
                    .endpoints
                    .first()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "-".to_owned());
                println!(
                    "{:<18} {:<10} {:<24} {}",
                    profile.name, state, addr, endpoint
                );
            }
            Ok(())
        }
        Commands::Up {
            profile,
            foreground,
            no_verify,
        } => {
            let path = store.get_profile_path(&profile)?;
            if foreground {
                if cli.backend != BackendChoice::Embedded {
                    return Err(Error::TunnelCommandFailed {
                        command: format!("myvpn up {profile} --foreground"),
                        code: None,
                        message: "--foreground is only supported with --backend embedded"
                            .to_owned(),
                    });
                }
                let embedded = BoringTunController::new(runtime_store);
                return embedded.run_foreground(&path, true);
            }

            let config = store.load_profile(&profile)?;
            let (profile_name, interface, backend_display) = if cli.backend
                == BackendChoice::Embedded
                && !is_effective_root()
                && is_helper_available()
            {
                match helper_up(&profile)? {
                    HelperResponse::Ok {
                        profile, interface, ..
                    } => (
                        profile,
                        interface,
                        format!("{} via helper", TunnelBackend::Embedded),
                    ),
                    other => {
                        return Err(Error::Ipc(format!("unexpected helper response: {other:?}")));
                    }
                }
            } else {
                let result = controller.up(&path)?;
                (
                    result.profile_name,
                    result.interface,
                    result.backend.to_string(),
                )
            };

            match &interface {
                Some(iface) => {
                    println!("Tunnel '{profile_name}' is up ({iface}, backend: {backend_display}).")
                }
                None => println!("Tunnel '{profile_name}' is up (backend: {backend_display})."),
            }

            if !no_verify {
                let expected_ip = config
                    .peers
                    .iter()
                    .find_map(|p| p.endpoint.as_ref().and_then(|e| e.ip()));
                match verify_connection(expected_ip) {
                    Ok(ver) => {
                        let match_note = match ver.matches_expected {
                            Some(true) => " (matches peer endpoint)",
                            Some(false) => " (differs from peer endpoint IP)",
                            None => "",
                        };
                        println!(
                            "Public IP: {}{} ({} ms via {})",
                            ver.public_ip.ip,
                            match_note,
                            ver.public_ip.latency_ms,
                            ver.public_ip.provider
                        );
                    }
                    Err(err) => {
                        eprintln!("warning: could not verify public IP: {err}");
                    }
                }
            }
            Ok(())
        }
        Commands::Down { profile } => {
            let path = store.get_profile_path(&profile)?;
            let (profile_name, interface) = match controller.down(&path) {
                Ok(result) => (result.profile_name, result.interface),
                Err(Error::PermissionDenied(_))
                    if cli.backend == BackendChoice::Embedded && is_helper_available() =>
                {
                    match helper_down(&profile)? {
                        HelperResponse::Ok {
                            profile, interface, ..
                        } => (profile, interface),
                        other => {
                            return Err(Error::Ipc(format!(
                                "unexpected helper response: {other:?}"
                            )));
                        }
                    }
                }
                Err(err) => return Err(err),
            };
            match &interface {
                Some(iface) => println!(
                    "Tunnel '{profile_name}' is down ({iface} closed; routes and DNS restored)."
                ),
                None => println!("Tunnel '{profile_name}' is down."),
            }
            Ok(())
        }
        Commands::Status { no_ip } => {
            match controller.status() {
                Ok(tunnels) if tunnels.is_empty() => {
                    println!("Active tunnels: none");
                }
                Ok(tunnels) => {
                    println!("Active tunnels ({}):", tunnels.len());
                    for tunnel in tunnels {
                        let label = match &tunnel.profile_name {
                            Some(name) => format!("{name} ({})", tunnel.interface),
                            None => tunnel.interface.clone(),
                        };
                        println!("\n  {label}");
                        println!("    backend:     {}", tunnel.backend);
                        if !tunnel.live_stats_available {
                            println!(
                                "    status:      active (run with sudo for handshake and transfer stats)"
                            );
                            continue;
                        }
                        if let Some(port) = tunnel.listen_port {
                            println!("    listen port: {port}");
                        }
                        for peer in tunnel.peers {
                            let endpoint = peer.endpoint.as_deref().unwrap_or("-");
                            let handshake = format_handshake(peer.latest_handshake_epoch);
                            let rx = format_bytes(peer.transfer_rx_bytes);
                            let tx = format_bytes(peer.transfer_tx_bytes);
                            println!("    peer: {}", peer.public_key);
                            println!("      endpoint:  {endpoint}");
                            println!("      handshake: {handshake}");
                            println!("      transfer:  {rx} received, {tx} sent");
                        }
                    }
                }
                Err(err) => return Err(err),
            }

            if !no_ip {
                match verify_connection(None) {
                    Ok(ver) => {
                        println!(
                            "\nPublic IP: {} ({} ms via {})",
                            ver.public_ip.ip, ver.public_ip.latency_ms, ver.public_ip.provider
                        );
                    }
                    Err(err) => {
                        eprintln!("\nwarning: public IP lookup failed: {err}");
                    }
                }
            }
            Ok(())
        }
        Commands::RunDaemon { .. } | Commands::Daemon { .. } | Commands::Helper { .. } => {
            unreachable!("handled above")
        }
    }
}

fn run_helper_command(action: HelperCommands, fallback_user: Option<&str>) -> Result<(), Error> {
    match action {
        HelperCommands::Install { user } => {
            let effective_user = user.as_deref().or(fallback_user);
            let status = install_helper(effective_user)?;
            println!("MyVPN helper daemon installed and running.");
            println!("  Binary:  {}", status.binary_path.display());
            println!("  Plist:   {}", status.plist_path.display());
            println!("  Socket:  {}", status.socket_path.display());
            if let Some(auth_user) = status.authorized_user {
                println!("  User:    {auth_user}");
            }
            Ok(())
        }
        HelperCommands::Uninstall => {
            uninstall_helper()?;
            println!("MyVPN helper daemon unloaded and removed.");
            Ok(())
        }
        HelperCommands::Status => {
            let status = helper_status();
            println!(
                "Helper installed: {}",
                if status.installed { "yes" } else { "no" }
            );
            println!(
                "Helper running:   {}",
                if status.running {
                    "yes (responding to Ping)"
                } else {
                    "no"
                }
            );
            if let Some(ver) = status.version {
                println!("Helper version:   {ver}");
            }
            if let Some(user) = status.authorized_user {
                println!("Authorized user:  {user}");
            }
            println!("Plist path:       {}", status.plist_path.display());
            println!("Socket path:      {}", status.socket_path.display());
            Ok(())
        }
    }
}

fn join_display<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_handshake(epoch_secs: Option<u64>) -> String {
    let Some(ts) = epoch_secs else {
        return "never".to_owned();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now < ts {
        return format!("epoch {ts}");
    }
    let delta = now - ts;
    if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3600 {
        format!("{}m {}s ago", delta / 60, delta % 60)
    } else {
        format!("{}h {}m ago", delta / 3600, (delta % 3600) / 60)
    }
}
