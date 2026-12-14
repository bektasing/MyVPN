use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config::IpCidr;
use crate::error::{Error, Result};

/// Default gateway discovered from macOS's routing table before bringing up the VPN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultGateway {
    pub gateway: Option<String>,
    pub interface: Option<String>,
}

/// A single macOS kernel route entry that can be installed and cleanly rolled back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteEntry {
    /// Host route via an existing gateway IP or interface (used to exempt VPN server endpoints).
    Host {
        dest: IpAddr,
        gateway: Option<String>,
        interface: Option<String>,
    },
    /// Network route directed into the tunnel `utunN` interface.
    InterfaceNet {
        dest: String,
        is_ipv6: bool,
        interface: String,
    },
}

impl RouteEntry {
    /// Arguments passed to `/sbin/route -n add ...`.
    pub fn add_args(&self) -> Vec<String> {
        let mut args = vec!["-n".to_owned(), "add".to_owned()];
        self.append_route_spec(&mut args, true);
        args
    }

    /// Arguments passed to `/sbin/route -n delete ...`.
    pub fn delete_args(&self) -> Vec<String> {
        let mut args = vec!["-n".to_owned(), "delete".to_owned()];
        self.append_route_spec(&mut args, false);
        args
    }

    fn append_route_spec(&self, args: &mut Vec<String>, include_target: bool) {
        match self {
            RouteEntry::Host {
                dest,
                gateway,
                interface,
            } => {
                args.push(if dest.is_ipv6() {
                    "-inet6".to_owned()
                } else {
                    "-inet".to_owned()
                });
                args.push("-host".to_owned());
                args.push(dest.to_string());
                if include_target {
                    if let Some(gw) = gateway {
                        args.push(gw.clone());
                    } else if let Some(iface) = interface {
                        args.push("-interface".to_owned());
                        args.push(iface.clone());
                    }
                }
            }
            RouteEntry::InterfaceNet {
                dest,
                is_ipv6,
                interface,
            } => {
                args.push(if *is_ipv6 {
                    "-inet6".to_owned()
                } else {
                    "-inet".to_owned()
                });
                args.push("-net".to_owned());
                args.push(dest.clone());
                if include_target {
                    args.push("-interface".to_owned());
                    args.push(interface.clone());
                }
            }
        }
    }
}

/// Ordered plan of routes to install for a WireGuard session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub routes: Vec<RouteEntry>,
}

/// Checks whether a given IP address falls inside a CIDR prefix.
pub fn cidr_contains_ip(cidr: &IpCidr, ip: IpAddr) -> bool {
    match (cidr.addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if cidr.prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX
                .checked_shl(32 - u32::from(cidr.prefix_len))
                .unwrap_or(0);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if cidr.prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX
                .checked_shl(128 - u32::from(cidr.prefix_len))
                .unwrap_or(0);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

/// Computes the exact macOS route plan for a tunnel:
///
/// 1. For every VPN peer endpoint IP covered by any peer's `AllowedIPs`, emits an explicit
///    `/32` or `/128` host route via the original default gateway to prevent routing loops.
/// 2. Expands `0.0.0.0/0` into `0.0.0.0/1` + `128.0.0.0/1` (and `::/0` into `::/1` + `8000::/1`)
///    so macOS's native default route remains intact while 100% of traffic routes through `utun`.
/// 3. Deduplicates all routes while preserving deterministic installation order.
pub fn compute_route_plan(
    utun_name: &str,
    allowed_ips: &[IpCidr],
    endpoint_ips: &[IpAddr],
    default_v4: Option<&DefaultGateway>,
    default_v6: Option<&DefaultGateway>,
) -> Result<RoutePlan> {
    let mut routes: Vec<RouteEntry> = Vec::new();

    // Step 1: Endpoint host bypass routes (must be installed before tunnel routes).
    for &ep_ip in endpoint_ips {
        let covered_by_tunnel = allowed_ips.iter().any(|cidr| cidr_contains_ip(cidr, ep_ip));
        if !covered_by_tunnel {
            continue;
        }

        let gw = match ep_ip {
            IpAddr::V4(_) => default_v4,
            IpAddr::V6(_) => default_v6,
        };
        let Some(gw) = gw else {
            return Err(Error::Route(format!(
                "cannot determine original default gateway to route VPN endpoint {ep_ip} without looping"
            )));
        };
        if gw.gateway.is_none() && gw.interface.is_none() {
            return Err(Error::Route(format!(
                "original default gateway for {ep_ip} has neither gateway IP nor interface"
            )));
        }

        let entry = RouteEntry::Host {
            dest: ep_ip,
            gateway: gw.gateway.clone(),
            interface: gw.interface.clone(),
        };
        if !routes.contains(&entry) {
            routes.push(entry);
        }
    }

    // Step 2: AllowedIPs routes directed into the utun interface.
    for cidr in allowed_ips {
        match cidr.addr {
            IpAddr::V4(_) if cidr.prefix_len == 0 => {
                for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                    let entry = RouteEntry::InterfaceNet {
                        dest: half.to_owned(),
                        is_ipv6: false,
                        interface: utun_name.to_owned(),
                    };
                    if !routes.contains(&entry) {
                        routes.push(entry);
                    }
                }
            }
            IpAddr::V6(_) if cidr.prefix_len == 0 => {
                for half in ["::/1", "8000::/1"] {
                    let entry = RouteEntry::InterfaceNet {
                        dest: half.to_owned(),
                        is_ipv6: true,
                        interface: utun_name.to_owned(),
                    };
                    if !routes.contains(&entry) {
                        routes.push(entry);
                    }
                }
            }
            IpAddr::V4(v4) => {
                let net = mask_ipv4(v4, cidr.prefix_len);
                let entry = RouteEntry::InterfaceNet {
                    dest: format!("{net}/{}", cidr.prefix_len),
                    is_ipv6: false,
                    interface: utun_name.to_owned(),
                };
                if !routes.contains(&entry) {
                    routes.push(entry);
                }
            }
            IpAddr::V6(v6) => {
                let net = mask_ipv6(v6, cidr.prefix_len);
                let entry = RouteEntry::InterfaceNet {
                    dest: format!("{net}/{}", cidr.prefix_len),
                    is_ipv6: true,
                    interface: utun_name.to_owned(),
                };
                if !routes.contains(&entry) {
                    routes.push(entry);
                }
            }
        }
    }

    Ok(RoutePlan { routes })
}

fn mask_ipv4(addr: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX
            .checked_shl(32 - u32::from(prefix_len))
            .unwrap_or(0)
    };
    Ipv4Addr::from(u32::from(addr) & mask)
}

fn mask_ipv6(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u128::MAX
            .checked_shl(128 - u32::from(prefix_len))
            .unwrap_or(0)
    };
    Ipv6Addr::from(u128::from(addr) & mask)
}

/// Parses macOS `route -n get default` / `route -n get -inet6 default` output.
pub fn parse_route_get_output(output: &str) -> Option<DefaultGateway> {
    let mut gateway = None;
    let mut interface = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("gateway:") {
            let v = val.trim();
            if !v.is_empty() && !v.starts_with("link#") {
                gateway = Some(v.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("interface:") {
            let v = val.trim();
            if !v.is_empty() {
                interface = Some(v.to_owned());
            }
        }
    }

    if gateway.is_some() || interface.is_some() {
        Some(DefaultGateway { gateway, interface })
    } else {
        None
    }
}

/// Queries macOS for the current IPv4 or IPv6 default gateway.
pub fn discover_default_gateway(ipv6: bool) -> Option<DefaultGateway> {
    let mut cmd = Command::new("/sbin/route");
    cmd.args(["-n", "get"]);
    if ipv6 {
        cmd.arg("-inet6");
    }
    cmd.arg("default");

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_route_get_output(&stdout)
}

/// Executes OS route mutations (abstracted for deterministic rollback unit tests).
pub trait RouteExecutor {
    fn add_route(&mut self, entry: &RouteEntry) -> Result<()>;
    fn delete_route(&mut self, entry: &RouteEntry) -> Result<()>;
}

/// Real macOS `/sbin/route` executor.
#[derive(Debug, Default)]
pub struct MacOsRouteExecutor;

impl RouteExecutor for MacOsRouteExecutor {
    fn add_route(&mut self, entry: &RouteEntry) -> Result<()> {
        let args = entry.add_args();
        let output = Command::new("/sbin/route").args(&args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            return Err(Error::Route(format!(
                "route {} failed: {msg}",
                args.join(" ")
            )));
        }
        Ok(())
    }

    fn delete_route(&mut self, entry: &RouteEntry) -> Result<()> {
        let args = entry.delete_args();
        let output = Command::new("/sbin/route").args(&args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            // "not in table" means the kernel already removed it (e.g. utun closed).
            if stderr.contains("not in table") {
                return Ok(());
            }
            return Err(Error::Route(format!(
                "route {} failed: {stderr}",
                args.join(" ")
            )));
        }
        Ok(())
    }
}

/// RAII guard that installs a `RoutePlan` and guarantees rollback of every installed route
/// (in reverse order) on explicit `teardown()`, mid-installation failure, or `Drop`.
pub struct RouteGuard<E: RouteExecutor = MacOsRouteExecutor> {
    executor: E,
    installed: Vec<RouteEntry>,
}

impl RouteGuard<MacOsRouteExecutor> {
    pub fn apply(plan: &RoutePlan) -> Result<Self> {
        Self::apply_with(MacOsRouteExecutor, plan)
    }

    /// Best-effort cleanup of previously persisted routes (used for crash recovery in `down`).
    pub fn cleanup_persisted(routes: &[RouteEntry]) {
        let mut exec = MacOsRouteExecutor;
        for entry in routes.iter().rev() {
            let _ = exec.delete_route(entry);
        }
    }
}

impl<E: RouteExecutor> RouteGuard<E> {
    pub fn apply_with(mut executor: E, plan: &RoutePlan) -> Result<Self> {
        let mut installed = Vec::with_capacity(plan.routes.len());
        for entry in &plan.routes {
            if let Err(err) = executor.add_route(entry) {
                // Roll back everything already installed in reverse order.
                for prev in installed.iter().rev() {
                    let _ = executor.delete_route(prev);
                }
                return Err(err);
            }
            installed.push(entry.clone());
        }
        Ok(Self {
            executor,
            installed,
        })
    }

    pub fn installed_routes(&self) -> &[RouteEntry] {
        &self.installed
    }

    /// Removes all installed routes in reverse order. Idempotent.
    pub fn teardown(&mut self) -> Vec<Error> {
        let mut errors = Vec::new();
        while let Some(entry) = self.installed.pop() {
            if let Err(err) = self.executor.delete_route(&entry) {
                errors.push(err);
            }
        }
        errors
    }
}

impl<E: RouteExecutor> Drop for RouteGuard<E> {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn full_tunnel_adds_endpoint_host_route_and_split_default_halves() {
        let allowed = vec![
            IpCidr::from_str("0.0.0.0/0").unwrap(),
            IpCidr::from_str("::/0").unwrap(),
        ];
        let endpoints = vec!["198.51.100.20".parse::<IpAddr>().unwrap()];
        let gw_v4 = DefaultGateway {
            gateway: Some("192.168.1.1".to_owned()),
            interface: Some("en0".to_owned()),
        };

        let plan = compute_route_plan("utun4", &allowed, &endpoints, Some(&gw_v4), None)
            .expect("route plan");

        assert_eq!(plan.routes.len(), 5);
        assert_eq!(
            plan.routes[0],
            RouteEntry::Host {
                dest: "198.51.100.20".parse().unwrap(),
                gateway: Some("192.168.1.1".to_owned()),
                interface: Some("en0".to_owned()),
            }
        );
        assert_eq!(
            plan.routes[1],
            RouteEntry::InterfaceNet {
                dest: "0.0.0.0/1".to_owned(),
                is_ipv6: false,
                interface: "utun4".to_owned(),
            }
        );
        assert_eq!(
            plan.routes[2],
            RouteEntry::InterfaceNet {
                dest: "128.0.0.0/1".to_owned(),
                is_ipv6: false,
                interface: "utun4".to_owned(),
            }
        );
        assert_eq!(
            plan.routes[3],
            RouteEntry::InterfaceNet {
                dest: "::/1".to_owned(),
                is_ipv6: true,
                interface: "utun4".to_owned(),
            }
        );
        assert_eq!(
            plan.routes[4],
            RouteEntry::InterfaceNet {
                dest: "8000::/1".to_owned(),
                is_ipv6: true,
                interface: "utun4".to_owned(),
            }
        );
    }

    #[test]
    fn split_tunnel_skips_endpoint_host_route_when_outside_allowed_ips() {
        let allowed = vec![IpCidr::from_str("10.8.0.0/24").unwrap()];
        let endpoints = vec!["198.51.100.20".parse::<IpAddr>().unwrap()];

        let plan = compute_route_plan("utun5", &allowed, &endpoints, None, None)
            .expect("split tunnel plan needs no default gateway");

        assert_eq!(
            plan.routes,
            vec![RouteEntry::InterfaceNet {
                dest: "10.8.0.0/24".to_owned(),
                is_ipv6: false,
                interface: "utun5".to_owned(),
            }]
        );
    }

    #[test]
    fn full_tunnel_without_default_gateway_returns_error() {
        let allowed = vec![IpCidr::from_str("0.0.0.0/0").unwrap()];
        let endpoints = vec!["198.51.100.20".parse::<IpAddr>().unwrap()];
        let err = compute_route_plan("utun4", &allowed, &endpoints, None, None).unwrap_err();
        assert!(matches!(err, Error::Route(_)));
    }

    #[test]
    fn parses_macos_route_get_default_output() {
        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 172.20.10.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        let gw = parse_route_get_output(sample).expect("parsed gateway");
        assert_eq!(gw.gateway.as_deref(), Some("172.20.10.1"));
        assert_eq!(gw.interface.as_deref(), Some("en0"));
    }

    struct MockExecutor {
        fail_on_add_index: Option<usize>,
        added: Vec<RouteEntry>,
        deleted: Vec<RouteEntry>,
    }

    impl RouteExecutor for MockExecutor {
        fn add_route(&mut self, entry: &RouteEntry) -> Result<()> {
            if self.fail_on_add_index == Some(self.added.len()) {
                return Err(Error::Route("simulated add failure".to_owned()));
            }
            self.added.push(entry.clone());
            Ok(())
        }

        fn delete_route(&mut self, entry: &RouteEntry) -> Result<()> {
            self.deleted.push(entry.clone());
            Ok(())
        }
    }

    #[test]
    fn route_guard_rolls_back_on_partial_failure_and_on_drop() {
        let r1 = RouteEntry::Host {
            dest: "203.0.113.1".parse().unwrap(),
            gateway: Some("192.168.1.1".to_owned()),
            interface: Some("en0".to_owned()),
        };
        let r2 = RouteEntry::InterfaceNet {
            dest: "0.0.0.0/1".to_owned(),
            is_ipv6: false,
            interface: "utun4".to_owned(),
        };
        let r3 = RouteEntry::InterfaceNet {
            dest: "128.0.0.0/1".to_owned(),
            is_ipv6: false,
            interface: "utun4".to_owned(),
        };
        let plan = RoutePlan {
            routes: vec![r1.clone(), r2.clone(), r3.clone()],
        };

        // Failure on 3rd route rolls back r2 then r1.
        let mut fail_exec = MockExecutor {
            fail_on_add_index: Some(2),
            added: Vec::new(),
            deleted: Vec::new(),
        };
        // Use a shared reference adapter to inspect rollback log
        struct RefExec<'a>(&'a mut MockExecutor);
        impl RouteExecutor for RefExec<'_> {
            fn add_route(&mut self, e: &RouteEntry) -> Result<()> {
                self.0.add_route(e)
            }
            fn delete_route(&mut self, e: &RouteEntry) -> Result<()> {
                self.0.delete_route(e)
            }
        }

        assert!(RouteGuard::apply_with(RefExec(&mut fail_exec), &plan).is_err());
        assert_eq!(fail_exec.added, vec![r1.clone(), r2.clone()]);
        assert_eq!(fail_exec.deleted, vec![r2.clone(), r1.clone()]);

        // Full apply followed by Drop deletes r3, r2, r1 in reverse order.
        let mut ok_exec = MockExecutor {
            fail_on_add_index: None,
            added: Vec::new(),
            deleted: Vec::new(),
        };
        {
            let guard = RouteGuard::apply_with(RefExec(&mut ok_exec), &plan).expect("apply ok");
            assert_eq!(guard.installed_routes().len(), 3);
        }
        assert_eq!(ok_exec.deleted, vec![r3, r2, r1]);
    }
}
