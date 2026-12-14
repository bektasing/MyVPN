# MyVPN

MyVPN is a lightweight macOS menu bar WireGuard client written in Rust. It uses `boringtun` and macOS's native `utun` interface directly, so you don't need to install `wireguard-tools` or any external binaries.

<p align="center">
  <img src="assets/screenshot-connected.png" alt="MyVPN connected state" width="300" />
  <img src="assets/screenshot-disconnected.png" alt="MyVPN disconnected state" width="300" />
</p>

MyVPN does not include VPN servers. Bring your own WireGuard `.conf` file from a VPS, home router, or VPN provider and import it from the app (`+ Import .conf...`) or via the CLI (`myvpn import <file.conf> --name <name>`).

## What it does

- Lives in the macOS menu bar with a popover UI and right-click menu.
- Imports, stores (`0600` under `~/.config/myvpn/profiles/`), and switches between WireGuard `.conf` profiles.
- Shows live download/upload speed, sparklines, uptime, data transferred, public IP, and latency.
- Uses macOS `Security.framework` for admin prompts when opening `utun` interfaces and updating routes/DNS.
- Includes an optional `launchd` helper daemon for passwordless connect and disconnect.
- Includes a standalone `myvpn` CLI (`import`, `list`, `up`, `down`, `status`, `helper`).

## Download

Grab the latest prebuilt macOS (`arm64`) `.dmg` or `.zip` from the GitHub Releases page and copy `MyVPN.app` into `/Applications`.

Because the app is unsigned (no Apple Developer ID), macOS Gatekeeper will block it on first launch. Clear the quarantine flag once in Terminal before opening it:

```bash
xattr -cr /Applications/MyVPN.app
```

## Build from source

Requires macOS 13+ and Rust 1.85+.

```bash
./scripts/bundle-macos.sh
cp -R target/release/MyVPN.app /Applications/
open /Applications/MyVPN.app
```

## Passwordless helper (optional)

By default, macOS asks for your admin password when starting a tunnel. If you'd rather connect and disconnect without a prompt each time, you can install the local `launchd` helper daemon:

- **From the app:** open the gear menu and select **Enable Passwordless Connect** (you can remove it anytime from the same menu).
- **From the CLI:**
  ```bash
  sudo myvpn helper install
  sudo myvpn helper uninstall
  ```

The helper runs at `/usr/local/libexec/myvpn`, listens on `/var/run/myvpn/control.sock`, and checks the connecting user's UID via `getpeereid()`.

## License

[GPL-3.0](LICENSE)
