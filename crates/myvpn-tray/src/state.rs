use std::collections::VecDeque;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use myvpn_core::{ProfileSummary, PublicIpInfo, TunnelStatus};
use serde::Serialize;

use crate::icon::IconKind;
use crate::settings::AppSettings;

pub const SPARKLINE_SAMPLES: usize = 20;

/// Current public IP lookup state displayed in the popover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicIpState {
    Unknown,
    Fetching,
    Resolved(PublicIpInfo),
    Unavailable(String),
}

/// Active transition while a connect/disconnect/switch command is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusyAction {
    Connecting(String),
    Disconnecting(String),
    Switching { from: String, to: String },
}

/// Tracks instantaneous download/upload rates and bounded sparkline history from cumulative
/// `rx_bytes` and `tx_bytes` counters polled over local IPC.
#[derive(Debug, Clone)]
pub struct ThroughputTracker {
    active_key: Option<String>,
    last_sample: Option<(Instant, u64, u64)>,
    down_bps: f64,
    up_bps: f64,
    down_history_kbps: VecDeque<f64>,
    up_history_kbps: VecDeque<f64>,
}

impl Default for ThroughputTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ThroughputTracker {
    pub fn new() -> Self {
        Self {
            active_key: None,
            last_sample: None,
            down_bps: 0.0,
            up_bps: 0.0,
            down_history_kbps: VecDeque::from(vec![0.0; SPARKLINE_SAMPLES]),
            up_history_kbps: VecDeque::from(vec![0.0; SPARKLINE_SAMPLES]),
        }
    }

    pub fn reset(&mut self) {
        self.active_key = None;
        self.last_sample = None;
        self.down_bps = 0.0;
        self.up_bps = 0.0;
        self.down_history_kbps.clear();
        self.down_history_kbps
            .extend(std::iter::repeat_n(0.0, SPARKLINE_SAMPLES));
        self.up_history_kbps.clear();
        self.up_history_kbps
            .extend(std::iter::repeat_n(0.0, SPARKLINE_SAMPLES));
    }

    /// Feeds a new cumulative `(rx_bytes, tx_bytes)` observation for `tunnel_key`.
    pub fn record_sample(&mut self, tunnel_key: &str, now: Instant, rx_bytes: u64, tx_bytes: u64) {
        if self.active_key.as_deref() != Some(tunnel_key) {
            self.reset();
            self.active_key = Some(tunnel_key.to_owned());
            self.last_sample = Some((now, rx_bytes, tx_bytes));
            return;
        }

        if let Some((prev_time, prev_rx, prev_tx)) = self.last_sample {
            let dt = now.saturating_duration_since(prev_time).as_secs_f64();
            if dt >= 0.05 {
                let drx = rx_bytes.saturating_sub(prev_rx) as f64;
                let dtx = tx_bytes.saturating_sub(prev_tx) as f64;
                self.down_bps = (drx * 8.0) / dt;
                self.up_bps = (dtx * 8.0) / dt;
                push_bounded(&mut self.down_history_kbps, self.down_bps / 1000.0);
                push_bounded(&mut self.up_history_kbps, self.up_bps / 1000.0);
                self.last_sample = Some((now, rx_bytes, tx_bytes));
            }
        } else {
            self.last_sample = Some((now, rx_bytes, tx_bytes));
        }
    }

    pub fn down_bps(&self) -> f64 {
        self.down_bps
    }

    pub fn up_bps(&self) -> f64 {
        self.up_bps
    }

    pub fn down_history_kbps(&self) -> Vec<f64> {
        self.down_history_kbps.iter().copied().collect()
    }

    pub fn up_history_kbps(&self) -> Vec<f64> {
        self.up_history_kbps.iter().copied().collect()
    }
}

fn push_bounded(buf: &mut VecDeque<f64>, val: f64) {
    if buf.len() >= SPARKLINE_SAMPLES {
        buf.pop_front();
    }
    buf.push_back(val);
}

/// Complete tray application state maintained on the Rust main thread.
#[derive(Debug, Clone)]
pub struct AppState {
    pub profiles: Vec<ProfileSummary>,
    pub selected_profile: Option<String>,
    pub active_tunnel: Option<TunnelStatus>,
    pub public_ip: PublicIpState,
    pub busy: Option<BusyAction>,
    pub last_error: Option<String>,
    pub settings: AppSettings,
    pub passwordless_enabled: bool,
    pub throughput: ThroughputTracker,
    /// Tracks the last active profile name (`None` = disconnected) to trigger public IP
    /// refreshes strictly on startup and connect/disconnect transitions.
    pub last_ip_transition_key: Option<Option<String>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            selected_profile: None,
            active_tunnel: None,
            public_ip: PublicIpState::Unknown,
            busy: None,
            last_error: None,
            settings: AppSettings::default(),
            passwordless_enabled: false,
            throughput: ThroughputTracker::new(),
            last_ip_transition_key: None,
        }
    }
}

impl AppState {
    pub fn active_profile_name(&self) -> Option<&str> {
        self.active_tunnel
            .as_ref()
            .and_then(|t| t.profile_name.as_deref())
    }

    /// Ensures `selected_profile` points to the active tunnel, persisted `last_profile`,
    /// or first available stored profile.
    pub fn reconcile_selected_profile(&mut self) {
        if let Some(active) = self.active_profile_name() {
            self.selected_profile = Some(active.to_owned());
            return;
        }
        if let Some(ref sel) = self.selected_profile
            && self.profiles.iter().any(|p| &p.name == sel)
        {
            return;
        }
        if let Some(ref last) = self.settings.last_profile
            && self.profiles.iter().any(|p| &p.name == last)
        {
            self.selected_profile = Some(last.clone());
            return;
        }
        self.selected_profile = self.profiles.first().map(|p| p.name.clone());
    }

    /// Updates live throughput telemetry from the latest polled `TunnelStatus`.
    pub fn update_telemetry(&mut self, now: Instant) {
        let Some(tunnel) = &self.active_tunnel else {
            self.throughput.reset();
            return;
        };
        if !tunnel.live_stats_available {
            return;
        }
        let key = tunnel
            .profile_name
            .as_deref()
            .unwrap_or(&tunnel.interface)
            .to_owned();
        let (rx, tx) = aggregate_transfer(tunnel);
        self.throughput.record_sample(&key, now, rx, tx);
    }

    pub fn icon_kind(&self) -> IconKind {
        if self.busy.is_some() {
            IconKind::Transitioning
        } else if self.active_tunnel.is_some() {
            IconKind::Connected
        } else {
            IconKind::Disconnected
        }
    }

    /// Returns true if the connection state changed since the last public IP check
    /// (startup, connect, disconnect, or profile switch), recording the new transition key.
    pub fn should_refresh_public_ip(&mut self) -> bool {
        if self.busy.is_some() {
            return false;
        }
        let current_key = self.active_profile_name().map(ToOwned::to_owned);
        match &self.last_ip_transition_key {
            Some(prev) if prev == &current_key => false,
            _ => {
                self.last_ip_transition_key = Some(current_key);
                true
            }
        }
    }

    pub fn tooltip(&self) -> String {
        if let Some(busy) = &self.busy {
            let label = match busy {
                BusyAction::Connecting(name) => format!("Connecting to {name}..."),
                BusyAction::Disconnecting(name) => format!("Disconnecting {name}..."),
                BusyAction::Switching { to, .. } => format!("Switching to {to}..."),
            };
            return format!("MyVPN — {label}");
        }
        match &self.active_tunnel {
            Some(t) => {
                let name = t.profile_name.as_deref().unwrap_or(&t.interface);
                format!("MyVPN — Connected: {name} ({})", t.interface)
            }
            None => "MyVPN — Disconnected".to_owned(),
        }
    }

    /// Builds a sanitized JSON snapshot for the WKWebView UI (zero secret material).
    pub fn to_ui_snapshot(&self, now_epoch: u64) -> UiStateSnapshot {
        let status_kind = if self.busy.is_some() {
            "transitioning"
        } else if self.active_tunnel.is_some() {
            "connected"
        } else {
            "disconnected"
        };

        let status_label = match &self.busy {
            Some(BusyAction::Connecting(_)) => "CONNECTING...",
            Some(BusyAction::Disconnecting(_)) => "DISCONNECTING...",
            Some(BusyAction::Switching { .. }) => "SWITCHING...",
            None if self.active_tunnel.is_some() => "CONNECTED",
            None => "DISCONNECTED",
        };

        let button_label = match &self.busy {
            Some(BusyAction::Connecting(_)) => "CONNECTING",
            Some(BusyAction::Disconnecting(_)) => "STOPPING",
            Some(BusyAction::Switching { .. }) => "SWITCHING",
            None if self.active_tunnel.is_some() => "CONNECTED",
            None => "CONNECT",
        };

        let active_name = self.active_profile_name().map(ToOwned::to_owned);
        let selected_name = self
            .selected_profile
            .clone()
            .or_else(|| active_name.clone());

        let selected_profile_info = selected_name
            .as_deref()
            .and_then(|name| self.profiles.iter().find(|p| p.name == name));

        let selected_endpoint = selected_profile_info
            .and_then(|p| p.endpoints.first())
            .map(ToString::to_string);

        let selected_endpoint_host = selected_profile_info
            .and_then(|p| p.endpoints.first())
            .map(|e| e.host.clone());

        let (public_ip_text, latency_ms, ip_fetching) = match &self.public_ip {
            PublicIpState::Unknown => ("—".to_owned(), None, false),
            PublicIpState::Fetching => ("Checking...".to_owned(), None, true),
            PublicIpState::Resolved(info) => (info.ip.to_string(), Some(info.latency_ms), false),
            PublicIpState::Unavailable(_) => ("Unavailable".to_owned(), None, false),
        };

        let (interface, uptime_text, total_data_text, handshake_text) = match &self.active_tunnel {
            Some(t) => {
                let (rx, tx) = aggregate_transfer(t);
                let latest_hs = t
                    .peers
                    .iter()
                    .filter_map(|p| p.latest_handshake_epoch)
                    .max();
                (
                    Some(t.interface.clone()),
                    format_uptime(t.started_at_epoch, now_epoch),
                    format_data_total(rx.saturating_add(tx)),
                    format_handshake_age(latest_hs, now_epoch),
                )
            }
            None => (
                None,
                "00:00:00".to_owned(),
                "0 B".to_owned(),
                "—".to_owned(),
            ),
        };

        let profiles = self
            .profiles
            .iter()
            .map(|p| UiProfile {
                name: p.name.clone(),
                endpoint: p.endpoints.first().map(ToString::to_string),
                endpoint_host: p.endpoints.first().map(|e| e.host.clone()),
                address: p.addresses.first().map(ToString::to_string),
                is_active: active_name.as_deref() == Some(p.name.as_str()),
                is_selected: selected_name.as_deref() == Some(p.name.as_str()),
            })
            .collect();

        UiStateSnapshot {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            status_kind: status_kind.to_owned(),
            status_label: status_label.to_owned(),
            button_label: button_label.to_owned(),
            is_connected: self.active_tunnel.is_some(),
            is_busy: self.busy.is_some(),
            active_profile: active_name,
            selected_profile: selected_name,
            selected_endpoint,
            selected_endpoint_host,
            interface,
            public_ip: public_ip_text,
            latency_ms,
            ip_fetching,
            down_rate: format_rate_bps(self.throughput.down_bps()),
            up_rate: format_rate_bps(self.throughput.up_bps()),
            down_history: self.throughput.down_history_kbps(),
            up_history: self.throughput.up_history_kbps(),
            uptime: uptime_text,
            total_data: total_data_text,
            handshake: handshake_text,
            auto_connect: self.settings.auto_connect,
            passwordless_enabled: self.passwordless_enabled,
            last_error: self.last_error.clone(),
            profiles,
        }
    }
}

/// Sanitized profile metadata exposed to the popover WebView.
#[derive(Debug, Clone, Serialize)]
pub struct UiProfile {
    pub name: String,
    pub endpoint: Option<String>,
    pub endpoint_host: Option<String>,
    pub address: Option<String>,
    pub is_active: bool,
    pub is_selected: bool,
}

/// Sanitized UI state JSON pushed to the popover WebView. Never contains private keys.
#[derive(Debug, Clone, Serialize)]
pub struct UiStateSnapshot {
    pub version: String,
    pub status_kind: String,
    pub status_label: String,
    pub button_label: String,
    pub is_connected: bool,
    pub is_busy: bool,
    pub active_profile: Option<String>,
    pub selected_profile: Option<String>,
    pub selected_endpoint: Option<String>,
    pub selected_endpoint_host: Option<String>,
    pub interface: Option<String>,
    pub public_ip: String,
    pub latency_ms: Option<u64>,
    pub ip_fetching: bool,
    pub down_rate: String,
    pub up_rate: String,
    pub down_history: Vec<f64>,
    pub up_history: Vec<f64>,
    pub uptime: String,
    pub total_data: String,
    pub handshake: String,
    pub auto_connect: bool,
    pub passwordless_enabled: bool,
    pub last_error: Option<String>,
    pub profiles: Vec<UiProfile>,
}

fn aggregate_transfer(tunnel: &TunnelStatus) -> (u64, u64) {
    let mut rx = 0u64;
    let mut tx = 0u64;
    for peer in &tunnel.peers {
        rx = rx.saturating_add(peer.transfer_rx_bytes);
        tx = tx.saturating_add(peer.transfer_tx_bytes);
    }
    (rx, tx)
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a throughput rate in bits/second as `Kbps`, `Mbps`, or `Gbps`.
pub fn format_rate_bps(bps: f64) -> String {
    let bps = if bps.is_finite() && bps > 0.0 {
        bps
    } else {
        0.0
    };
    const KBPS: f64 = 1_000.0;
    const MBPS: f64 = 1_000_000.0;
    const GBPS: f64 = 1_000_000_000.0;

    if bps >= GBPS {
        format!("{:.2} Gbps", bps / GBPS)
    } else if bps >= MBPS {
        format!("{:.1} Mbps", bps / MBPS)
    } else {
        format!("{:.1} Kbps", bps / KBPS)
    }
}

/// Formats elapsed tunnel uptime as `HH:MM:SS`.
pub fn format_uptime(started_at_epoch: Option<u64>, now_epoch: u64) -> String {
    let Some(start) = started_at_epoch else {
        return "00:00:00".to_owned();
    };
    let elapsed = now_epoch.saturating_sub(start);
    let hours = elapsed / 3600;
    let minutes = (elapsed % 3600) / 60;
    let seconds = elapsed % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// Formats cumulative transferred bytes for the dashboard (`B`, `KB`, `MB`, `GB`).
pub fn format_data_total(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_handshake_age(epoch_secs: Option<u64>, now_secs: u64) -> String {
    let Some(ts) = epoch_secs else {
        return "waiting...".to_owned();
    };
    if now_secs < ts {
        return "just now".to_owned();
    }
    let delta = now_secs - ts;
    if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3600 {
        format!("{}m {}s ago", delta / 60, delta % 60)
    } else {
        format!("{}h {}m ago", delta / 3600, (delta % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use myvpn_core::{PeerStatus, TunnelBackend};
    use std::time::Duration;

    fn sample_tunnel(name: &str, started_at: u64) -> TunnelStatus {
        TunnelStatus {
            backend: TunnelBackend::Embedded,
            interface: "utun4".to_owned(),
            profile_name: Some(name.to_owned()),
            public_key: Some("pub".to_owned()),
            listen_port: Some(51820),
            started_at_epoch: Some(started_at),
            peers: vec![PeerStatus {
                public_key: "peer".to_owned(),
                endpoint: Some("203.0.113.5:51820".to_owned()),
                allowed_ips: vec!["0.0.0.0/0".to_owned()],
                latest_handshake_epoch: Some(1_000),
                transfer_rx_bytes: 2_097_152,
                transfer_tx_bytes: 524_288,
                persistent_keepalive: Some(25),
            }],
            live_stats_available: true,
        }
    }

    #[test]
    fn triggers_public_ip_refresh_only_on_transitions() {
        let mut state = AppState::default();

        assert!(state.should_refresh_public_ip());
        assert!(!state.should_refresh_public_ip());

        state.active_tunnel = Some(sample_tunnel("home", 1_000));
        assert!(state.should_refresh_public_ip());
        assert!(!state.should_refresh_public_ip());

        state.active_tunnel = Some(sample_tunnel("work", 1_010));
        assert!(state.should_refresh_public_ip());
        assert!(!state.should_refresh_public_ip());

        state.active_tunnel = None;
        assert!(state.should_refresh_public_ip());
        assert!(!state.should_refresh_public_ip());
    }

    #[test]
    fn computes_throughput_rates_and_caps_sparkline_history() {
        let mut tracker = ThroughputTracker::new();
        let t0 = Instant::now();

        // First sample establishes baseline (0 bps)
        tracker.record_sample("home", t0, 1_000_000, 500_000);
        assert_eq!(tracker.down_bps(), 0.0);

        // +250_000 bytes rx in 2s = 1_000_000 bps = 1.0 Mbps
        // +50_000 bytes tx in 2s = 200_000 bps = 200.0 Kbps
        tracker.record_sample("home", t0 + Duration::from_secs(2), 1_250_000, 550_000);
        assert!((tracker.down_bps() - 1_000_000.0).abs() < 1.0);
        assert!((tracker.up_bps() - 200_000.0).abs() < 1.0);
        assert_eq!(format_rate_bps(tracker.down_bps()), "1.0 Mbps");
        assert_eq!(format_rate_bps(tracker.up_bps()), "200.0 Kbps");

        // Feed 30 samples; sparkline history stays capped at SPARKLINE_SAMPLES (20)
        for i in 1..=30u64 {
            tracker.record_sample(
                "home",
                t0 + Duration::from_secs(2 + i),
                1_250_000 + i * 10_000,
                550_000 + i * 5_000,
            );
        }
        assert_eq!(tracker.down_history_kbps().len(), SPARKLINE_SAMPLES);
        assert_eq!(tracker.up_history_kbps().len(), SPARKLINE_SAMPLES);

        // Switching tunnel key resets cleanly
        tracker.record_sample("work", t0 + Duration::from_secs(40), 100, 50);
        assert_eq!(tracker.down_bps(), 0.0);
        assert_eq!(tracker.up_bps(), 0.0);
    }

    #[test]
    fn formats_uptime_and_data_totals() {
        assert_eq!(format_uptime(None, 5_000), "00:00:00");
        assert_eq!(
            format_uptime(Some(1_000), 1_000 + 3600 + 42 * 60 + 8),
            "01:42:08"
        );
        assert_eq!(format_uptime(Some(5_000), 4_000), "00:00:00");

        assert_eq!(format_data_total(512), "512 B");
        assert_eq!(format_data_total(2_621_440), "2.50 MB");
        assert_eq!(format_data_total(1_524_713_390), "1.42 GB");
    }

    #[test]
    fn ui_snapshot_builds_cleanly() {
        let state = AppState {
            active_tunnel: Some(sample_tunnel("frankfurt", 1_000)),
            ..AppState::default()
        };
        let snap = state.to_ui_snapshot(1_000 + 6_128);
        assert_eq!(snap.status_label, "CONNECTED");
        assert_eq!(snap.uptime, "01:42:08");
        assert_eq!(snap.total_data, "2.50 MB");
        assert_eq!(snap.interface.as_deref(), Some("utun4"));
    }
}
