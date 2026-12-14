use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::ConfigError;
use crate::secret::{SecretKey, validate_wg_key_format};

/// An IPv4 or IPv6 network address with prefix length (e.g. `10.0.0.2/32`, `0.0.0.0/0`, `fd00::2/128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, String> {
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_prefix {
            return Err(format!(
                "prefix length /{prefix_len} exceeds maximum /{max_prefix} for {addr}"
            ));
        }
        Ok(Self { addr, prefix_len })
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty CIDR address".to_owned());
        }

        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let addr: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP address '{ip_part}'"))?;
            let prefix_len: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix length '{prefix_part}'"))?;
            Self::new(addr, prefix_len)
        } else {
            let addr: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP address '{trimmed}'"))?;
            let prefix_len = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self { addr, prefix_len })
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// A validated WireGuard peer endpoint (`host:port`, `ipv4:port`, or `[ipv6]:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Returns the endpoint host as an `IpAddr` if it is a numeric IP literal.
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

impl FromStr for Endpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty endpoint".to_owned());
        }

        let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
            let (ipv6_host, after_bracket) = rest
                .split_once(']')
                .ok_or_else(|| "unclosed '[' in IPv6 endpoint".to_owned())?;
            let port_str = after_bracket
                .strip_prefix(':')
                .ok_or_else(|| "missing ':port' after IPv6 endpoint".to_owned())?;
            let parsed_ip: IpAddr = ipv6_host
                .parse()
                .map_err(|_| format!("invalid IPv6 address '{ipv6_host}' in endpoint"))?;
            if !parsed_ip.is_ipv6() {
                return Err("bracketed endpoint host must be an IPv6 address".to_owned());
            }
            (ipv6_host.to_owned(), port_str)
        } else {
            let (host_part, port_str) = trimmed
                .rsplit_once(':')
                .ok_or_else(|| "endpoint must be in 'host:port' format".to_owned())?;
            if host_part.contains(':') {
                return Err("IPv6 endpoints must be bracketed as '[addr]:port'".to_owned());
            }
            if host_part.is_empty() {
                return Err("endpoint host cannot be empty".to_owned());
            }
            if host_part.parse::<IpAddr>().is_err() && !is_valid_hostname(host_part) {
                return Err(format!("invalid endpoint hostname '{host_part}'"));
            }
            (host_part.to_owned(), port_str)
        };

        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid endpoint port '{port_str}'"))?;
        if port == 0 {
            return Err("endpoint port must be between 1 and 65535".to_owned());
        }

        Ok(Self { host, port })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Validated `[Interface]` section of a WireGuard configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub private_key: SecretKey,
    pub addresses: Vec<IpCidr>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    pub table: Option<String>,
    pub pre_up: Vec<String>,
    pub post_up: Vec<String>,
    pub pre_down: Vec<String>,
    pub post_down: Vec<String>,
    pub save_config: Option<bool>,
}

/// Validated `[Peer]` section of a WireGuard configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub public_key: String,
    pub preshared_key: Option<SecretKey>,
    pub allowed_ips: Vec<IpCidr>,
    pub endpoint: Option<Endpoint>,
    pub persistent_keepalive: Option<u16>,
}

/// Validated WireGuard configuration consisting of one `[Interface]` and one or more `[Peer]`s.
///
/// All secret key material (`private_key`, `preshared_key`) is stored in `SecretKey`
/// and automatically redacted in `Debug` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardConfig {
    pub interface: InterfaceConfig,
    pub peers: Vec<PeerConfig>,
}

#[derive(Default)]
struct InterfaceBuilder {
    private_key: Option<SecretKey>,
    addresses: Vec<IpCidr>,
    dns: Vec<String>,
    mtu: Option<u16>,
    listen_port: Option<u16>,
    table: Option<String>,
    pre_up: Vec<String>,
    post_up: Vec<String>,
    pre_down: Vec<String>,
    post_down: Vec<String>,
    save_config: Option<bool>,
}

impl InterfaceBuilder {
    fn build(self) -> Result<InterfaceConfig, ConfigError> {
        let private_key = self.private_key.ok_or(ConfigError::MissingField {
            section: "Interface",
            field: "PrivateKey",
        })?;
        if self.addresses.is_empty() {
            return Err(ConfigError::MissingField {
                section: "Interface",
                field: "Address",
            });
        }
        Ok(InterfaceConfig {
            private_key,
            addresses: self.addresses,
            dns: self.dns,
            mtu: self.mtu,
            listen_port: self.listen_port,
            table: self.table,
            pre_up: self.pre_up,
            post_up: self.post_up,
            pre_down: self.pre_down,
            post_down: self.post_down,
            save_config: self.save_config,
        })
    }
}

#[derive(Default)]
struct PeerBuilder {
    public_key: Option<String>,
    preshared_key: Option<SecretKey>,
    allowed_ips: Vec<IpCidr>,
    endpoint: Option<Endpoint>,
    persistent_keepalive: Option<u16>,
}

impl PeerBuilder {
    fn build(self) -> Result<PeerConfig, ConfigError> {
        let public_key = self.public_key.ok_or(ConfigError::MissingField {
            section: "Peer",
            field: "PublicKey",
        })?;
        if self.allowed_ips.is_empty() {
            return Err(ConfigError::MissingField {
                section: "Peer",
                field: "AllowedIPs",
            });
        }
        Ok(PeerConfig {
            public_key,
            preshared_key: self.preshared_key,
            allowed_ips: self.allowed_ips,
            endpoint: self.endpoint,
            persistent_keepalive: self.persistent_keepalive,
        })
    }
}

enum ActiveSection {
    Interface,
    Peer,
}

impl WireGuardConfig {
    /// Parses and validates a WireGuard `.conf` document.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let mut active_section: Option<ActiveSection> = None;
        let mut interface_builder: Option<InterfaceBuilder> = None;
        let mut current_peer: Option<PeerBuilder> = None;
        let mut peers: Vec<PeerConfig> = Vec::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }

            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let section_name = trimmed[1..trimmed.len() - 1].trim();
                if section_name.eq_ignore_ascii_case("Interface") {
                    if interface_builder.is_some() {
                        return Err(ConfigError::DuplicateInterfaceSection { line: line_no });
                    }
                    if let Some(peer) = current_peer.take() {
                        peers.push(peer.build()?);
                    }
                    interface_builder = Some(InterfaceBuilder::default());
                    active_section = Some(ActiveSection::Interface);
                } else if section_name.eq_ignore_ascii_case("Peer") {
                    if let Some(peer) = current_peer.take() {
                        peers.push(peer.build()?);
                    }
                    current_peer = Some(PeerBuilder::default());
                    active_section = Some(ActiveSection::Peer);
                } else {
                    return Err(ConfigError::UnknownSection {
                        line: line_no,
                        section: section_name.to_owned(),
                    });
                }
                continue;
            }

            let (raw_key, raw_value) = trimmed
                .split_once('=')
                .ok_or(ConfigError::MalformedLine { line: line_no })?;
            let key = raw_key.trim();
            if key.is_empty() {
                return Err(ConfigError::MalformedLine { line: line_no });
            }

            let Some(section) = &active_section else {
                return Err(ConfigError::KeyOutsideSection { line: line_no });
            };

            match section {
                ActiveSection::Interface => {
                    let iface = interface_builder
                        .as_mut()
                        .expect("interface builder initialized when active");
                    parse_interface_field(iface, key, raw_value.trim(), line_no)?;
                }
                ActiveSection::Peer => {
                    let peer = current_peer
                        .as_mut()
                        .expect("peer builder initialized when active");
                    parse_peer_field(peer, key, raw_value.trim(), line_no)?;
                }
            }
        }

        if let Some(peer) = current_peer.take() {
            peers.push(peer.build()?);
        }

        let interface = interface_builder
            .ok_or(ConfigError::MissingInterfaceSection)?
            .build()?;

        if peers.is_empty() {
            return Err(ConfigError::MissingPeerSection);
        }

        Ok(Self { interface, peers })
    }

    /// Renders this validated configuration back to canonical `wg-quick` `.conf` format.
    ///
    /// Note: The returned string contains sensitive key material (`PrivateKey` and optional
    /// `PresharedKey`) and must only be written to `0600` files — never logged.
    pub fn to_conf_string(&self) -> String {
        let mut out = String::new();
        out.push_str("[Interface]\n");
        out.push_str("PrivateKey = ");
        out.push_str(self.interface.private_key.expose_secret());
        out.push('\n');

        let addrs: Vec<String> = self
            .interface
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect();
        out.push_str("Address = ");
        out.push_str(&addrs.join(", "));
        out.push('\n');

        if !self.interface.dns.is_empty() {
            out.push_str("DNS = ");
            out.push_str(&self.interface.dns.join(", "));
            out.push('\n');
        }
        if let Some(mtu) = self.interface.mtu {
            out.push_str(&format!("MTU = {mtu}\n"));
        }
        if let Some(port) = self.interface.listen_port {
            out.push_str(&format!("ListenPort = {port}\n"));
        }
        if let Some(table) = &self.interface.table {
            out.push_str(&format!("Table = {table}\n"));
        }
        for cmd in &self.interface.pre_up {
            out.push_str(&format!("PreUp = {cmd}\n"));
        }
        for cmd in &self.interface.post_up {
            out.push_str(&format!("PostUp = {cmd}\n"));
        }
        for cmd in &self.interface.pre_down {
            out.push_str(&format!("PreDown = {cmd}\n"));
        }
        for cmd in &self.interface.post_down {
            out.push_str(&format!("PostDown = {cmd}\n"));
        }
        if let Some(save) = self.interface.save_config {
            out.push_str(&format!("SaveConfig = {save}\n"));
        }

        for peer in &self.peers {
            out.push_str("\n[Peer]\n");
            out.push_str(&format!("PublicKey = {}\n", peer.public_key));
            if let Some(psk) = &peer.preshared_key {
                out.push_str("PresharedKey = ");
                out.push_str(psk.expose_secret());
                out.push('\n');
            }
            let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
            out.push_str(&format!("AllowedIPs = {}\n", allowed.join(", ")));
            if let Some(endpoint) = &peer.endpoint {
                out.push_str(&format!("Endpoint = {endpoint}\n"));
            }
            if let Some(keepalive) = peer.persistent_keepalive {
                out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
            }
        }

        out
    }
}

fn strip_inline_comment(value: &str) -> &str {
    match value.find('#') {
        Some(pos) => value[..pos].trim(),
        None => value.trim(),
    }
}

fn parse_interface_field(
    iface: &mut InterfaceBuilder,
    key: &str,
    raw_value: &str,
    line: usize,
) -> Result<(), ConfigError> {
    if key.eq_ignore_ascii_case("PrivateKey") {
        let val = strip_inline_comment(raw_value);
        let secret = SecretKey::parse(val).map_err(|reason| ConfigError::InvalidValue {
            line,
            key: "PrivateKey",
            reason: reason.to_owned(),
        })?;
        iface.private_key = Some(secret);
    } else if key.eq_ignore_ascii_case("Address") {
        let val = strip_inline_comment(raw_value);
        for item in split_comma_list(val) {
            let cidr = IpCidr::from_str(item).map_err(|reason| ConfigError::InvalidValue {
                line,
                key: "Address",
                reason,
            })?;
            iface.addresses.push(cidr);
        }
    } else if key.eq_ignore_ascii_case("DNS") {
        let val = strip_inline_comment(raw_value);
        for item in split_comma_list(val) {
            if item.parse::<IpAddr>().is_err() && !is_valid_hostname(item) {
                return Err(ConfigError::InvalidValue {
                    line,
                    key: "DNS",
                    reason: format!("'{item}' is neither a valid IP address nor a valid domain"),
                });
            }
            iface.dns.push(item.to_owned());
        }
    } else if key.eq_ignore_ascii_case("MTU") {
        let val = strip_inline_comment(raw_value);
        let mtu: u16 = val.parse().map_err(|_| ConfigError::InvalidValue {
            line,
            key: "MTU",
            reason: format!("invalid MTU '{val}'"),
        })?;
        if mtu < 576 {
            return Err(ConfigError::InvalidValue {
                line,
                key: "MTU",
                reason: "MTU must be at least 576".to_owned(),
            });
        }
        iface.mtu = Some(mtu);
    } else if key.eq_ignore_ascii_case("ListenPort") {
        let val = strip_inline_comment(raw_value);
        let port: u16 = val.parse().map_err(|_| ConfigError::InvalidValue {
            line,
            key: "ListenPort",
            reason: format!("invalid port '{val}'"),
        })?;
        if port == 0 {
            return Err(ConfigError::InvalidValue {
                line,
                key: "ListenPort",
                reason: "ListenPort must be between 1 and 65535".to_owned(),
            });
        }
        iface.listen_port = Some(port);
    } else if key.eq_ignore_ascii_case("Table") {
        let val = strip_inline_comment(raw_value);
        if val.is_empty() {
            return Err(ConfigError::InvalidValue {
                line,
                key: "Table",
                reason: "Table cannot be empty".to_owned(),
            });
        }
        iface.table = Some(val.to_owned());
    } else if key.eq_ignore_ascii_case("PreUp") {
        if !raw_value.is_empty() {
            iface.pre_up.push(raw_value.to_owned());
        }
    } else if key.eq_ignore_ascii_case("PostUp") {
        if !raw_value.is_empty() {
            iface.post_up.push(raw_value.to_owned());
        }
    } else if key.eq_ignore_ascii_case("PreDown") {
        if !raw_value.is_empty() {
            iface.pre_down.push(raw_value.to_owned());
        }
    } else if key.eq_ignore_ascii_case("PostDown") {
        if !raw_value.is_empty() {
            iface.post_down.push(raw_value.to_owned());
        }
    } else if key.eq_ignore_ascii_case("SaveConfig") {
        let val = strip_inline_comment(raw_value);
        let parsed = match val.to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => {
                return Err(ConfigError::InvalidValue {
                    line,
                    key: "SaveConfig",
                    reason: format!("expected 'true' or 'false', got '{val}'"),
                });
            }
        };
        iface.save_config = Some(parsed);
    } else {
        return Err(ConfigError::UnknownKey {
            line,
            section: "Interface",
            key: key.to_owned(),
        });
    }

    Ok(())
}

fn parse_peer_field(
    peer: &mut PeerBuilder,
    key: &str,
    raw_value: &str,
    line: usize,
) -> Result<(), ConfigError> {
    let val = strip_inline_comment(raw_value);
    if key.eq_ignore_ascii_case("PublicKey") {
        validate_wg_key_format(val).map_err(|reason| ConfigError::InvalidValue {
            line,
            key: "PublicKey",
            reason: reason.to_owned(),
        })?;
        peer.public_key = Some(val.to_owned());
    } else if key.eq_ignore_ascii_case("PresharedKey") {
        let secret = SecretKey::parse(val).map_err(|reason| ConfigError::InvalidValue {
            line,
            key: "PresharedKey",
            reason: reason.to_owned(),
        })?;
        peer.preshared_key = Some(secret);
    } else if key.eq_ignore_ascii_case("AllowedIPs") {
        for item in split_comma_list(val) {
            let cidr = IpCidr::from_str(item).map_err(|reason| ConfigError::InvalidValue {
                line,
                key: "AllowedIPs",
                reason,
            })?;
            peer.allowed_ips.push(cidr);
        }
    } else if key.eq_ignore_ascii_case("Endpoint") {
        let endpoint = Endpoint::from_str(val).map_err(|reason| ConfigError::InvalidValue {
            line,
            key: "Endpoint",
            reason,
        })?;
        peer.endpoint = Some(endpoint);
    } else if key.eq_ignore_ascii_case("PersistentKeepalive") {
        let secs = if val.eq_ignore_ascii_case("off") {
            0
        } else {
            val.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                line,
                key: "PersistentKeepalive",
                reason: format!("expected integer seconds or 'off', got '{val}'"),
            })?
        };
        peer.persistent_keepalive = Some(secs);
    } else {
        return Err(ConfigError::UnknownKey {
            line,
            section: "Peer",
            key: key.to_owned(),
        });
    }

    Ok(())
}

fn split_comma_list(val: &str) -> Vec<&str> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PRIV_KEY: &str = "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM=";
    const SAMPLE_PUB_KEY: &str = "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM=";
    const SAMPLE_PSK: &str = "cGxhY2Vob2xkZXItcHNrLWtleS0tLS0tMzItYnl0ZXM=";

    fn sample_config() -> String {
        format!(
            r#"
# Sample WireGuard client config
[Interface]
PrivateKey = {SAMPLE_PRIV_KEY}
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 9.9.9.9
MTU = 1420

[Peer]
PublicKey = {SAMPLE_PUB_KEY}
PresharedKey = {SAMPLE_PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
"#
        )
    }

    #[test]
    fn parses_valid_config_and_roundtrips() {
        let cfg = WireGuardConfig::parse(&sample_config()).expect("valid config");
        assert_eq!(cfg.interface.addresses.len(), 2);
        assert_eq!(cfg.interface.dns, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(cfg.interface.mtu, Some(1420));
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].public_key, SAMPLE_PUB_KEY);
        assert_eq!(
            cfg.peers[0].endpoint,
            Some(Endpoint {
                host: "vpn.example.com".to_owned(),
                port: 51820,
            })
        );
        assert_eq!(cfg.peers[0].persistent_keepalive, Some(25));

        let rendered = cfg.to_conf_string();
        let reparsed = WireGuardConfig::parse(&rendered).expect("roundtrip parse");
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn redacts_private_key_and_preshared_key_in_debug() {
        let cfg = WireGuardConfig::parse(&sample_config()).expect("valid config");
        let debug_compact = format!("{cfg:?}");
        let debug_pretty = format!("{cfg:#?}");

        assert!(!debug_compact.contains(SAMPLE_PRIV_KEY));
        assert!(!debug_compact.contains(SAMPLE_PSK));
        assert!(!debug_pretty.contains(SAMPLE_PRIV_KEY));
        assert!(!debug_pretty.contains(SAMPLE_PSK));
        assert!(debug_compact.contains("[REDACTED]"));
        // Public key is not secret and remains visible for diagnostics
        assert!(debug_compact.contains(SAMPLE_PUB_KEY));
    }

    #[test]
    fn parses_ipv6_endpoint_and_multiple_peers() {
        let input = format!(
            r#"
[Interface]
PrivateKey = {SAMPLE_PRIV_KEY}
Address = 10.0.0.2/24

[Peer]
PublicKey = {SAMPLE_PUB_KEY}
AllowedIPs = 10.0.0.0/24
Endpoint = [2001:db8::1]:51820

[Peer]
PublicKey = {SAMPLE_PUB_KEY}
AllowedIPs = 192.168.100.0/24
Endpoint = 198.51.100.10:51821
"#
        );
        let cfg = WireGuardConfig::parse(&input).expect("multi-peer config");
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(
            cfg.peers[0].endpoint.as_ref().unwrap().to_string(),
            "[2001:db8::1]:51820"
        );
        assert_eq!(
            cfg.peers[1].endpoint.as_ref().unwrap().to_string(),
            "198.51.100.10:51821"
        );
    }

    #[test]
    fn rejects_missing_required_fields() {
        let no_iface = format!("[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\n");
        assert_eq!(
            WireGuardConfig::parse(&no_iface),
            Err(ConfigError::MissingInterfaceSection)
        );

        let no_priv = format!(
            "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\n"
        );
        assert_eq!(
            WireGuardConfig::parse(&no_priv),
            Err(ConfigError::MissingField {
                section: "Interface",
                field: "PrivateKey",
            })
        );

        let no_peer =
            format!("[Interface]\nPrivateKey = {SAMPLE_PRIV_KEY}\nAddress = 10.0.0.2/32\n");
        assert_eq!(
            WireGuardConfig::parse(&no_peer),
            Err(ConfigError::MissingPeerSection)
        );

        let no_allowed_ips = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV_KEY}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\n"
        );
        assert_eq!(
            WireGuardConfig::parse(&no_allowed_ips),
            Err(ConfigError::MissingField {
                section: "Peer",
                field: "AllowedIPs",
            })
        );
    }

    #[test]
    fn rejects_invalid_cidr_and_endpoint_and_never_leaks_bad_private_key() {
        let bad_cidr = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV_KEY}\nAddress = 10.0.0.2/33\n[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\n"
        );
        assert!(matches!(
            WireGuardConfig::parse(&bad_cidr),
            Err(ConfigError::InvalidValue { key: "Address", .. })
        ));

        let bad_endpoint = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV_KEY}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 2001:db8::1:51820\n"
        );
        assert!(matches!(
            WireGuardConfig::parse(&bad_endpoint),
            Err(ConfigError::InvalidValue {
                key: "Endpoint",
                ..
            })
        ));

        let bad_secret = "MY_LEAKED_SECRET_VALUE_12345";
        let bad_key_cfg = format!(
            "[Interface]\nPrivateKey = {bad_secret}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SAMPLE_PUB_KEY}\nAllowedIPs = 0.0.0.0/0\n"
        );
        let err = WireGuardConfig::parse(&bad_key_cfg).unwrap_err();
        let err_msg = err.to_string();
        assert!(!err_msg.contains(bad_secret));
    }

    #[test]
    fn rejects_structural_errors_and_handles_comments_and_hooks() {
        assert_eq!(
            WireGuardConfig::parse("PrivateKey = foo\n"),
            Err(ConfigError::KeyOutsideSection { line: 1 })
        );

        assert_eq!(
            WireGuardConfig::parse("[Unknown]\nKey = Val\n"),
            Err(ConfigError::UnknownSection {
                line: 1,
                section: "Unknown".to_owned(),
            })
        );

        let dup_iface = format!(
            "[Interface]\nPrivateKey = {SAMPLE_PRIV_KEY}\nAddress = 10.0.0.2/32\n[Interface]\n"
        );
        assert_eq!(
            WireGuardConfig::parse(&dup_iface),
            Err(ConfigError::DuplicateInterfaceSection { line: 4 })
        );

        let with_comments = format!(
            "; semicolon comment\n\
             [Interface]\n\
             PrivateKey = {SAMPLE_PRIV_KEY} # inline comment\n\
             Address = 10.0.0.2/32\n\
             PostUp = echo connected # shell comment\n\
             [Peer]\n\
             PublicKey = {SAMPLE_PUB_KEY}\n\
             AllowedIPs = 0.0.0.0/0\n\
             PersistentKeepalive = off\n"
        );
        let cfg = WireGuardConfig::parse(&with_comments).expect("comments and hooks parse");
        assert_eq!(
            cfg.interface.post_up,
            vec!["echo connected # shell comment"]
        );
        assert_eq!(cfg.peers[0].persistent_keepalive, Some(0));
    }
}
