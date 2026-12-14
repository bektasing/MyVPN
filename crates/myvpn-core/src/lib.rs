pub mod boringtun_engine;
pub mod config;
pub mod dns;
pub mod error;
pub mod helper;
pub mod network;
pub mod routing;
pub mod runtime;
pub mod secret;
pub mod storage;
pub mod tunnel;
pub mod utun;

pub use boringtun_engine::BoringTunController;
pub use config::{Endpoint, InterfaceConfig, IpCidr, PeerConfig, WireGuardConfig};
pub use dns::{DnsBackup, DnsGuard};
pub use error::{ConfigError, Error, Result};
pub use helper::{
    HELPER_BIN_PATH, HELPER_LABEL, HELPER_PLIST_PATH, HELPER_RUN_DIR, HELPER_SOCKET_PATH,
    HelperRequest, HelperResponse, HelperStatus, SystemUser, helper_down, helper_ping,
    helper_status, helper_up, install_helper, is_helper_available, lookup_system_user,
    render_launchd_plist, run_helper_daemon, uninstall_helper,
};
pub use network::{
    ConnectionVerification, DEFAULT_IP_PROVIDERS, PublicIpInfo, fetch_public_ip,
    fetch_public_ip_from, verify_connection,
};
pub use routing::{DefaultGateway, RouteEntry, RouteGuard, RoutePlan, compute_route_plan};
pub use runtime::{
    DaemonPeerSnapshot, DaemonStateFile, DaemonStatusSnapshot, IpcRequest, IpcResponse,
    RuntimeStore,
};
pub use secret::SecretKey;
pub use storage::{
    ProfileStore, ProfileSummary, is_effective_root, resolve_config_root, validate_profile_name,
};
pub use tunnel::{
    MacOsWgQuickController, PeerStatus, PrivilegeMode, ToolPaths, TunnelActionResult,
    TunnelBackend, TunnelController, TunnelStatus,
};
pub use utun::UtunDevice;
