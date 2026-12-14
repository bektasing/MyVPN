use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Ordered HTTPS endpoints that return the caller's public IP address as plain text.
pub const DEFAULT_IP_PROVIDERS: &[&str] = &[
    "https://api.ipify.org",
    "https://icanhazip.com",
    "https://ifconfig.me/ip",
];

/// Result of querying an external public IP echo service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIpInfo {
    pub ip: IpAddr,
    pub provider: String,
    pub latency_ms: u64,
}

/// Result of verifying external connectivity and optionally comparing against an expected VPN IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionVerification {
    pub public_ip: PublicIpInfo,
    pub expected_ip: Option<IpAddr>,
    pub matches_expected: Option<bool>,
}

/// Fetches the current public IP address using HTTPS echo providers with automatic fallback.
pub fn fetch_public_ip() -> Result<PublicIpInfo> {
    fetch_public_ip_from(DEFAULT_IP_PROVIDERS, DEFAULT_TIMEOUT)
}

/// Fetches the current public IP address from a caller-supplied list of endpoints and timeout.
pub fn fetch_public_ip_from(providers: &[&str], timeout: Duration) -> Result<PublicIpInfo> {
    if providers.is_empty() {
        return Err(Error::Network(
            "no public IP providers configured".to_owned(),
        ));
    }

    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .build();
    let agent: ureq::Agent = config.into();

    let mut errors = Vec::new();
    for &url in providers {
        let started = Instant::now();
        match agent
            .get(url)
            .header("User-Agent", "myvpn/0.1")
            .call()
            .and_then(|mut resp| resp.body_mut().read_to_string())
        {
            Ok(body) => match parse_ip_response(&body) {
                Ok(ip) => {
                    return Ok(PublicIpInfo {
                        ip,
                        provider: url.to_owned(),
                        latency_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(reason) => errors.push(format!("{url}: {reason}")),
            },
            Err(err) => errors.push(format!("{url}: {err}")),
        }
    }

    Err(Error::Network(format!(
        "all public IP providers failed ({})",
        errors.join("; ")
    )))
}

/// Verifies external internet connectivity and optionally checks whether the observed egress IP
/// matches an expected VPN server IP.
pub fn verify_connection(expected_ip: Option<IpAddr>) -> Result<ConnectionVerification> {
    let public_ip = fetch_public_ip()?;
    let matches_expected = expected_ip.map(|expected| public_ip.ip == expected);
    Ok(ConnectionVerification {
        public_ip,
        expected_ip,
        matches_expected,
    })
}

/// Parses a plain-text IP echo response, rejecting HTML captive portals or invalid payloads.
pub fn parse_ip_response(body: &str) -> std::result::Result<IpAddr, String> {
    let trimmed = body.trim();
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| format!("response is not a valid IP address (len={})", trimmed.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_valid_ipv4_and_ipv6_responses() {
        assert_eq!(
            parse_ip_response("203.0.113.42\n").unwrap(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
        );
        assert_eq!(
            parse_ip_response("  2001:db8::1  \r\n").unwrap(),
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn rejects_html_or_garbage_response() {
        assert!(parse_ip_response("<html><body>Captive Portal</body></html>").is_err());
        assert!(parse_ip_response("").is_err());
    }

    #[test]
    fn rejects_empty_provider_list() {
        assert!(fetch_public_ip_from(&[], Duration::from_secs(1)).is_err());
    }
}
