use std::ffi::CStr;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::process::Command;

use crate::config::IpCidr;
use crate::error::{Error, Result};

#[cfg(target_os = "macos")]
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
#[cfg(target_os = "macos")]
const UTUN_OPT_IFNAME: libc::c_int = 2;
#[cfg(target_os = "macos")]
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
#[cfg(target_os = "macos")]
const AF_SYS_CONTROL: u16 = 2;
#[cfg(target_os = "macos")]
const SYSPROTO_CONTROL: libc::c_int = 2;

/// Native macOS `utun` network device backed by a kernel control socket.
///
/// Closing the file descriptor on `Drop` automatically tears down the kernel `utunN` interface.
pub struct UtunDevice {
    fd: RawFd,
    name: String,
}

impl std::fmt::Debug for UtunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UtunDevice")
            .field("fd", &self.fd)
            .field("name", &self.name)
            .finish()
    }
}

impl UtunDevice {
    /// Opens the next available macOS `utunN` interface.
    ///
    /// Requires root privileges (`EPERM`/`EACCES` returns `Error::PermissionDenied`).
    #[cfg(target_os = "macos")]
    pub fn open() -> Result<Self> {
        // SAFETY: Standard POSIX/Darwin kernel control socket syscalls with validated structs.
        unsafe {
            let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if fd < 0 {
                let err = io::Error::last_os_error();
                return Err(map_utun_os_error("socket(PF_SYSTEM)", err));
            }

            // Ensure FD_CLOEXEC so child commands (ifconfig, route, networksetup) do not inherit
            // the utun file descriptor (which would prevent kernel teardown if a child lingered).
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }

            let mut info: libc::ctl_info = std::mem::zeroed();
            std::ptr::copy_nonoverlapping(
                UTUN_CONTROL_NAME.as_ptr().cast::<libc::c_char>(),
                info.ctl_name.as_mut_ptr(),
                UTUN_CONTROL_NAME.len(),
            );

            if libc::ioctl(fd, CTLIOCGINFO, &mut info) < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(map_utun_os_error("ioctl(CTLIOCGINFO)", err));
            }

            let addr = libc::sockaddr_ctl {
                sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: 0, // 0 instructs Darwin to allocate the next free utun unit
                sc_reserved: [0; 5],
            };

            let ret = libc::connect(
                fd,
                (&addr as *const libc::sockaddr_ctl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            );
            if ret < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(map_utun_os_error("connect(utun)", err));
            }

            let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ + 1];
            let mut name_len = (name_buf.len() - 1) as libc::socklen_t;
            if libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut name_len,
            ) < 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(map_utun_os_error("getsockopt(UTUN_OPT_IFNAME)", err));
            }

            let name = CStr::from_ptr(name_buf.as_ptr())
                .to_string_lossy()
                .into_owned();

            // Set non-blocking mode for the poll()-driven packet loop.
            let status_flags = libc::fcntl(fd, libc::F_GETFL);
            if status_flags < 0
                || libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) < 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(map_utun_os_error("fcntl(O_NONBLOCK)", err));
            }

            Ok(Self { fd, name })
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn open() -> Result<Self> {
        Err(Error::Utun(
            "native utun backend is only supported on macOS".to_owned(),
        ))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Reads a single IPv4/IPv6 packet from the `utun` interface into `out`, stripping macOS's
    /// 4-byte protocol family header.
    pub fn read_packet(&self, out: &mut [u8]) -> io::Result<usize> {
        let mut header = [0u8; 4];
        let mut iov = [
            libc::iovec {
                iov_base: header.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: out.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: out.len(),
            },
        ];

        // SAFETY: Both iovec buffers are valid, disjoint, and live for the duration of readv.
        let n = unsafe { libc::readv(self.fd, iov.as_mut_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let total = n as usize;
        if total <= 4 {
            return Ok(0);
        }
        Ok(total - 4)
    }

    /// Writes a single raw IPv4/IPv6 packet to the `utun` interface, prepending macOS's
    /// 4-byte big-endian `AF_INET`/`AF_INET6` protocol header via scatter-gather `writev`.
    pub fn write_packet(&self, ip_packet: &[u8]) -> io::Result<usize> {
        let Some(&first_byte) = ip_packet.first() else {
            return Ok(0);
        };
        let family: u32 = match first_byte >> 4 {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            version => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported IP packet version: {version}"),
                ));
            }
        };

        let header = family.to_be_bytes();
        let iov = [
            libc::iovec {
                iov_base: header.as_ptr() as *mut libc::c_void,
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: ip_packet.as_ptr() as *mut libc::c_void,
                iov_len: ip_packet.len(),
            },
        ];

        // SAFETY: Both iovec buffers are valid and read-only for the duration of writev.
        let n = unsafe { libc::writev(self.fd, iov.as_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let written = n as usize;
        Ok(written.saturating_sub(4))
    }

    /// Configures IPv4/IPv6 addresses, MTU, and brings the `utun` interface up via `/sbin/ifconfig`.
    pub fn configure(&self, addresses: &[IpCidr], mtu: u16) -> Result<()> {
        for cidr in addresses {
            match cidr.addr {
                IpAddr::V4(v4) => {
                    let cidr_str = format!("{v4}/{}", cidr.prefix_len);
                    let peer_str = v4.to_string();
                    run_ifconfig(&[&self.name, "inet", &cidr_str, &peer_str, "alias"])?;
                }
                IpAddr::V6(v6) => {
                    let cidr_str = format!("{v6}/{}", cidr.prefix_len);
                    run_ifconfig(&[&self.name, "inet6", &cidr_str, "alias"])?;
                }
            }
        }

        let mtu_str = mtu.to_string();
        run_ifconfig(&[&self.name, "mtu", &mtu_str, "up"])?;
        Ok(())
    }
}

impl AsRawFd for UtunDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for UtunDevice {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is owned exclusively by `UtunDevice` and closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn run_ifconfig(args: &[&str]) -> Result<()> {
    let output = Command::new("/sbin/ifconfig").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(Error::Utun(format!(
            "ifconfig {} failed: {}",
            args.join(" "),
            stderr
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn map_utun_os_error(op: &str, err: io::Error) -> Error {
    if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
        Error::PermissionDenied(
            "opening a macOS utun interface requires root privileges (run with sudo)".to_owned(),
        )
    } else {
        Error::Utun(format!("{op} failed: {err}"))
    }
}
