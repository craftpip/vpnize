# WireGuard devices

vpnize can run a WireGuard server for your phones and computers. Each device has its own profile and its own internet exit. The [diagram in the README](../README.md#how-it-works) shows how the parts connect.

The server runs as the host systemd service `vpnize-wireguard.service`, using the kernel interface `vpnize-wg`. Keeping the incoming server on the host allows its public UDP endpoint to remain independent of the selected outbound VPNs. It requires `sudo`, `wireguard-tools`, `iproute2`, `iptables`/`iptables-restore`, `nsenter`, Docker, and optionally `qrencode`.

## Set up a server

Your router must forward the selected UDP port to this host, and the endpoint must be reachable by your devices. VPNize does not configure the router or a dynamic DNS service.

```bash
vpnize wireguard create --endpoint vpn.example.com --port 51820
vpnize wireguard up
vpnize wireguard status
```

`create` saves configuration without starting the service. `up` installs/enables the systemd service and starts it. The default client subnet is `10.77.0.0/24` with server address `10.77.0.1`; use `--subnet ADDRESS/PREFIX` to change it. The default DNS resolver is `1.1.1.1`, configurable with `--dns` during creation.

## Add devices and select their VPNs

```bash
vpnize wireguard client add phone --vpn 1
vpnize wireguard client add pc --vpn 4
vpnize wireguard client ls

# Scan on a phone, or export a file to import into the WireGuard app.
vpnize wireguard client show phone --qr
vpnize wireguard client export pc --output ~/pc-wireguard.conf

# Change a device's exit without replacing its WireGuard profile.
vpnize wireguard client route phone 4
vpnize wireguard client route pc 1

# Revoke a device.
vpnize wireguard client rm phone
```

Profile exports and QR codes contain client private keys. Generated profiles are also saved under `wireguard/clients/` with private permissions. Keys and server state are stored in `wireguard/config.json`; the entire `wireguard/` directory is excluded from Git.

The running controller normally applies client and route changes within three seconds. Check `vpnize wireguard status` for applied routing state and handshakes; `client ls` shows saved assignments. `vpnize deps <vpn>` includes assigned WireGuard clients, and VPNize refuses to delete a VPN until its WireGuard clients have been moved or removed.

## Choose LAN-only, home internet, or a provider VPN

Each client has independently configurable routing and DNS. Register your **home** LAN networks first (these are the networks behind the server, not the remote phone's current Wi-Fi network):

```bash
vpnize wireguard config --lan-subnet 192.168.1.0/24
# Repeat --lan-subnet for multiple home networks; this replaces the saved list.
vpnize wireguard config
```

| Mode | Traffic sent through WireGuard | Internet exit |
| --- | --- | --- |
| `lan` | Home LAN and the WireGuard server address only | The device's own connection; internet is not tunneled |
| `direct` | Internet, plus home LAN if enabled | This server's normal home connection |
| `vpn` | Internet, plus home LAN if enabled | The selected Gluetun provider container |

```bash
# Restore LAN-only / split-tunnel behavior for a device.
vpnize wireguard client config phone --mode lan

# Send internet through home, with access to home LAN services.
vpnize wireguard client config phone --mode direct --lan on

# Send internet through ProtonVPN, while retaining home LAN access.
vpnize wireguard client config phone --mode vpn --vpn 4 --lan on

# Send internet through NordVPN and bypass home LAN routes on the device.
vpnize wireguard client config phone --mode vpn --vpn 1 --lan off --dns auto

# Configure interactively; non-terminal output shows policy/AllowedIPs without private keys.
vpnize wireguard client config phone
```

`--lan on` sends home-LAN traffic through WireGuard and permits access to LAN services and the host. `--lan off` excludes the configured home-LAN ranges from the generated internet-mode profile, allowing those addresses to use the device's local routing instead. The server also blocks that client's access to those LAN ranges even if its profile is manually changed. LAN-only mode always enables LAN access. WireGuard peer-to-peer access remains blocked.

In VPN mode, home-LAN traffic goes directly to the home LAN, not through NordVPN or ProtonVPN. If the selected provider is unavailable, internet access fails closed while permitted LAN access remains available. Direct mode deliberately uses the home internet connection and is independent of provider-container availability.

**After changing mode, LAN policy, or DNS, import the regenerated profile on the device.** The server applies forwarding changes automatically, but cannot rewrite a profile already installed on a phone or computer. Changing only the selected VPN within VPN mode does not normally require a new device profile.

## Custom DNS, including Pi-hole

Set a client-specific DNS IP; for a Pi-hole on the home LAN, enable LAN access as well. The following IP is an example—use your Pi-hole's actual address:

```bash
vpnize wireguard client config phone --lan on --dns 192.168.1.2
vpnize wireguard client show phone --qr

# Or create a LAN-only profile using Pi-hole.
vpnize wireguard client add laptop --mode lan --dns 192.168.1.2

# Restore inherited/default DNS for a client.
vpnize wireguard client config phone --dns auto
```

Use `vpnize wireguard config --dns IP` to change the server-wide default for internet-mode clients without an override. All inheriting clients must have LAN enabled if that default is a LAN resolver. LAN-only mode with `--dns auto` omits the DNS field so the device keeps its own DNS settings; explicitly set the LAN DNS address if you need home hostname resolution.

The configured address is written into the exported profile and enforced for tunneled TCP/UDP port-53 DNS requests. A home Pi-hole is reached through WireGuard and the home LAN; its own upstream DNS traffic follows the Pi-hole's configuration, not the device's selected provider VPN. Encrypted DNS configured separately in browsers/apps is not redirected by these port-53 rules.

## Routing behavior

- Each client gets a source-based routing table. VPN-mode clients use a VPNize-managed, healthy Gluetun container with a `tun0` interface; LAN-only and direct clients do not require a Gluetun container.
- Temporary gateway links connect the host to the VPN container's network namespace. Forwarded traffic is allowed out only through the provider tunnel, with NAT inside that namespace.
- An unavailable VPN blocks that client's internet traffic. Unreachable fallback routes and host/container firewall rules prevent fallback to the host's direct connection.
- The controller watches container identity and health and rebuilds its gateway links as needed. Clients assigned to other healthy VPNs retain their own routes.
- DNS requests on TCP/UDP port 53 are redirected to each client's selected resolver, when one is configured. Public resolvers follow the client's internet exit; permitted LAN resolvers use the home LAN.
- This version provides IPv4 egress. Internet-mode profiles capture IPv6's default route but the server does not forward IPv6. LAN-only profiles capture only the configured IPv4 LAN ranges and server address, leaving the device's ordinary internet routing intact.
- LAN and host access require LAN permission. Communication between WireGuard peers is blocked in every mode.

Restarting the WireGuard server briefly interrupts clients; WireGuard may need time to establish a new handshake. `routing: ready` means the forwarding path is configured, not that an external device has successfully connected.

```bash
vpnize wireguard logs
vpnize wireguard down    # Stops and disables autostart; preserves configuration
vpnize wireguard up      # Starts and enables autostart again
```

## Import an existing WireGuard server

Stop the existing service before starting the replacement on the same port. Import preserves the server key, listen port, client subnet, peer public keys and optional preshared keys. Existing `PostUp`/`PostDown` hooks are not imported or executed.

```bash
vpnize wireguard create --endpoint vpn.example.com \
  --import-config /etc/wireguard/existing.conf \
  --clients-dir /etc/wireguard/clients --vpn 1
vpnize wireguard up
```

`--clients-dir` is optional; it imports matching private keys so profiles can be re-exported under their existing filenames. Without those keys, imported peers can still connect using their existing profiles. The source configuration files are left intact. Arrange for only one server to start at boot when migrating.

**Existing LAN-only profiles must be replaced with the newly exported full-tunnel profiles** to capture internet traffic. Existing profiles that omit IPv6 default routing also cannot provide the new profiles' IPv6 capture behavior.

## Live status

**Live status** on the home screen shows every device with how long it has been connected, its traffic and its current speed, refreshed every 2 seconds. A device page adds when it connected, its last activity, its public address and its total traffic. The WireGuard service records this in `wireguard/devices.json`. WireGuard has no disconnect event, so a device that goes away shows as connected for up to 3 minutes.
