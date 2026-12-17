# vpnize

**vpnize anything** — route Docker Compose apps (and your phone or laptop) through NordVPN or ProtonVPN.

vpnize routes Docker Compose applications through [Gluetun](https://github.com/qdm12/gluetun) VPN clients. It manages NordVPN and ProtonVPN clients, attaches apps to them, publishes app ports through the VPN container, and helps restart dependent containers when a VPN is recreated.

```bash
vpnize provider add        # 1. NordVPN token or ProtonVPN WireGuard .conf
vpnize create              # 2. pick account + country; the rest is automatic
vpnize ~/apps/myapp        # 3. route a Compose app through a VPN
vpnize rotate 1 -c japan   # new IP / country; attached apps are restarted for you
```

## Install

Requirements: Linux, Python 3.8+ (standard library only) and [Docker](https://docs.docker.com/engine/install/) with the Compose plugin. `vpnize install` checks the rest and offers to install what is missing with apt, dnf, yum, pacman, zypper or apk: iproute2 (`ip`, `ss`) and, for the WireGuard server, `wireguard-tools`, `iptables`, `nsenter` (util-linux) and `qrencode` (optional). Docker itself is not installed for you; vpnize tells you if it is missing, stopped or not accessible.

```bash
git clone https://github.com/craftpip/vpnize.git
cd vpnize
./vpnize install             # asks: global command? WireGuard service?
```

| Command | Effect |
| --- | --- |
| `vpnize install --deps` | installs only the missing tools |
| `vpnize install --global` | links `/usr/local/bin/vpnize` to this checkout, so it works for sudo, cron and every shell |
| `vpnize install --service` | installs and starts `vpnize-wireguard.service` (only once a WireGuard server is configured) |
| `vpnize uninstall [--global\|--service] [-y]` | removes them; the service warns when devices are connected |
| `vpnize install --status` | shows the data folder and what is installed |

Update with `git pull`. vpnize keeps its data (VPN client folders, `providers.json`, state) outside the checkout, in `~/.local/share/vpnize` by default. Set `VPNIZE_HOME` to use another folder; `vpnize install` records it in `vpnize.local` next to the code so sudo and cron use the same one.

## Terminal interface

Start with:

```bash
vpnize
# Or explicitly:
vpnize menu
```

In a terminal, bare `vpnize` opens a full-screen, arrow-key interface built around **your devices and VPN connections**. The home screen lists devices with their current internet exits and VPNs with their recorded status. Select an object to manage it; applications, provider accounts, and WireGuard server settings have their own pages.

Use **↑/↓** to move, **Enter** to open or change an item, **Esc** to go back, and **q** to leave a page. **/** searches a list; Page Up/Down work on long lists such as countries and servers. There are no numbered choices or command/flag pickers. The top line is a breadcrumb showing where you are, such as `VPNize › phone › Internet exit`.

A device page shows its current settings directly:

```text
VPNize › phone

  Internet exit      Home internet
  Home LAN access    On
  DNS server         192.168.1.2

  Show QR code
  Export profile
  Revoke device
```

Enter on **Internet exit** selects device internet (LAN-only), home internet, or a named provider connection. Enter on **Home LAN access** toggles it; **DNS server** opens automatic/custom DNS options. Each accepted change is validated, saved, and reflected on the same page. Escape cancels an open picker/editor; it does not undo changes already accepted. The page indicates when an updated device profile must be imported.

VPN pages provide connection status, IP/country rotation, reconnect/start/stop, published ports, dependents, logs, searchable country/server selection, cloning, and advanced settings. App pages provide their VPN connection, update/start/stop/restart, logs, port/service configuration, and detach. Creation and advanced operations use task-specific forms with descriptive actions such as **Create connection** or **Publish port**, rather than a generic Run step. Long-running command output temporarily uses the normal terminal; Enter returns to the interface afterwards.

For WireGuard specifically:

```bash
vpnize wg                     # All WireGuard server/client operations
vpnize wg menu                # Device browser
vpnize wg menu phone          # Open this device's settings directly
```

In a terminal, `vpnize wg client config` also opens the device browser/settings page, optionally with a device name. Interactive prompts in explicit CLI operations use arrow-key selectors and text editors too. Credentials are masked during entry.

Explicit commands and flags remain available for scripting. Non-terminal `vpnize` retains its client-list output; `vpnize ls` always lists clients. Menus require an interactive terminal.

## Quick start

```bash
# Add a provider account and enter its credentials when prompted.
vpnize provider add

# Create a Gluetun client; choose the account and country when prompted.
vpnize create

# Route a Compose application through a VPN.
vpnize attach /path/to/app 1

# Inspect the result.
vpnize apps
vpnize app /path/to/app status
vpnize status 1
```

The shorthand `vpnize /path/to/app 1` also attaches an app. You can identify an app by its Compose folder, container, or Compose project name. VPNs can be identified by their fixed number, such as `1` or `vpn1`, or by a unique name such as `gluetun-nordvpn1`.

Provider credentials are stored in `providers.json` (mode `600`); client credentials can also appear in project `.env` files. Keep these files private.

### Walkthrough: provider → VPN client → attached app

For example, add a named NordVPN account, create a VPN client in Japan, and attach an existing Compose app:

```bash
vpnize provider add nordvpn --as personal-nord
vpnize create personal-nord -c Japan --name gluetun-personal-japan
vpnize attach /path/to/app gluetun-personal-japan
vpnize app /path/to/app ip
```

The provider command prompts for a NordVPN access token or WireGuard private key. When given a token, VPNize retrieves the WireGuard key. `create` writes and starts the VPN Compose project; `attach` routes the existing app through it.

For ProtonVPN, use `vpnize provider add protonvpn --as personal-proton`. At the credential prompt, provide a ProtonVPN WireGuard configuration file path or its private key. Generate a configuration with NAT-PMP port forwarding enabled when using forwarding-capable servers. Then use the same `create` and `attach` workflow with that account name.

## How app attachment works

VPNize reads the app's Compose configuration and creates `docker-compose.vpn.yml` in its folder. It sets `COMPOSE_FILE` in the app's `.env` so Docker Compose loads both the original configuration and this override. The original Compose file is left intact.

For each attached service, the override sets `network_mode: container:<vpn-container>` and resets incompatible network settings and published ports. VPNize publishes the app's host-to-container port mappings on Gluetun and updates its firewall input ports. For example, an app's `8080:80` mapping is published on the VPN container, allowing the app to be reached on host port `8080` while it shares the VPN network namespace.

Services sharing the VPN namespace reach each other on `localhost`, not by Compose service name. If only some services are attached, they cannot reach the others by Compose service name through the original network; use an appropriate published host port instead.

```bash
# Preview an attachment.
vpnize attach /path/to/app 1 --dry-run

# Attach only selected services (repeat -s for more than one).
vpnize attach /path/to/app 1 -s web

# Attach without publishing the app's ports on the VPN.
vpnize attach /path/to/app 1 --no-ports

# Move an attached app to another VPN.
vpnize attach /path/to/app 2

# Restore the app's own networking and ports.
vpnize detach /path/to/app
```

Moving an app releases its recorded ports on the old VPN and applies its configuration to the new one. Attaching, moving, detaching, or changing ports can recreate VPN and app containers, briefly interrupting affected services. Use `vpnize detach /path/to/app --no-start` to leave the detached app stopped.

## Update an attached app

After editing the original Compose file, run:

```bash
vpnize app myapp update
```

This keeps the app on its existing VPN, synchronizes its published port mappings with the current Compose configuration, pulls images or builds as applicable, and updates the app. Synchronization adds new ports, removes old ones, and replaces changed mappings; unrelated VPN port mappings are preserved. Port changes can recreate the VPN and its running dependents.

You can also rerun `vpnize attach /path/to/app 1` to synchronize the attachment without pulling or building. Add `--dry-run` to preview the port changes. If ports were changed independently on the VPN and conflict with the app's recorded mappings, resolve the conflict before syncing.

## Everyday commands

```bash
vpnize                     # Interactive menu
vpnize ls                  # List VPN clients
vpnize status              # Live status, IPs, locations and dependents
vpnize ip 1                # Public IP of VPN 1
vpnize apps                # List attached Compose apps
vpnize deps 1              # Containers using VPN 1

vpnize up 1                # Start a VPN
vpnize down 1              # Stop a VPN and containers using it
vpnize restart 1           # Recreate with the same settings
vpnize rotate 1            # Request a different server/IP
vpnize rotate 1 -c Japan   # Change country and rotate
vpnize rotate 1 --dry-run  # Preview a rotation
vpnize logs 1 -f           # Follow Gluetun logs
```

Rotation and VPN recreation also affect running containers sharing that VPN's network namespace. VPNize waits for health and checks the VPN public IP against the host IP; a changed IP is not guaranteed on every rotation.

`vpnize status` also lists the WireGuard clients assigned to each VPN, or `none` when there are no assignments. This is the saved exit assignment, not a claim that a device is currently connected; use `vpnize wireguard status` to inspect handshakes and routing state.

Manage an attached app without leaving the CLI:

```bash
vpnize app myapp status
vpnize app myapp up
vpnize app myapp down
vpnize app myapp restart
vpnize app myapp update
vpnize app myapp logs
vpnize app myapp ip
```

## Servers, providers and ports

```bash
vpnize provider ls
vpnize provider add
vpnize provider key nordvpn      # Replace an account's credentials
vpnize countries 1
vpnize servers 1 Japan
vpnize servers 4 Switzerland --pf
vpnize update-servers 1          # Refresh NordVPN server data

vpnize ports 1 ls
vpnize ports 1 add 8080:80 --note myapp
vpnize ports 1 add 5353:5353/udp
vpnize ports 1 rm 8080
```

Port forwarding availability depends on the provider and server. NordVPN does not support Gluetun port forwarding; ProtonVPN port-forward-capable servers can be listed using `--pf`.

Forwarding filters are shown only for ProtonVPN in the terminal interface. Its forwarding-only default follows the connection settings and can be turned off for browsing. An explicit `--pf` on a NordVPN listing prints an explanation and lists its available servers/countries. Empty filtered results are reported without a traceback.

To create another client from an existing one, use `vpnize clone 1 -c Japan`; add `--up` to start it immediately. `vpnize rm 5` removes a client and moves its project folder into `.trash/`.

## WireGuard devices: choose a VPN per phone or computer

VPNize can also run an inbound WireGuard server. Each device has its own WireGuard profile and an independent Gluetun exit assignment:

```text
Phone ── encrypted WireGuard ──┐
                              ├── Host WireGuard server ── NordVPN container ── Internet
PC ───── encrypted WireGuard ──┘                       └── ProtonVPN container ── Internet
```

The server runs as the host systemd service `vpnize-wireguard.service`, using the kernel interface `vpnize-wg`. Keeping the incoming server on the host allows its public UDP endpoint to remain independent of the selected outbound VPNs. It requires `sudo`, `wireguard-tools`, `iproute2`, `iptables`/`iptables-restore`, `nsenter`, Docker, and optionally `qrencode`.

### Set up a server

Your router must forward the selected UDP port to this host, and the endpoint must be reachable by your devices. VPNize does not configure the router or a dynamic DNS service.

```bash
vpnize wireguard create --endpoint vpn.example.com --port 51820
vpnize wireguard up
vpnize wireguard status
```

`create` saves configuration without starting the service. `up` installs/enables the systemd service and starts it. The default client subnet is `10.77.0.0/24` with server address `10.77.0.1`; use `--subnet ADDRESS/PREFIX` to change it. The default DNS resolver is `1.1.1.1`, configurable with `--dns` during creation.

### Add devices and select their VPNs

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

### Choose LAN-only, home internet, or a provider VPN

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

### Custom DNS, including Pi-hole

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

### Routing behavior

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

### Import an existing WireGuard server

Stop the existing service before starting the replacement on the same port. Import preserves the server key, listen port, client subnet, peer public keys and optional preshared keys. Existing `PostUp`/`PostDown` hooks are not imported or executed.

```bash
vpnize wireguard create --endpoint vpn.example.com \
  --import-config /etc/wireguard/existing.conf \
  --clients-dir /etc/wireguard/clients --vpn 1
vpnize wireguard up
```

`--clients-dir` is optional; it imports matching private keys so profiles can be re-exported under their existing filenames. Without those keys, imported peers can still connect using their existing profiles. The source configuration files are left intact. Arrange for only one server to start at boot when migrating.

**Existing LAN-only profiles must be replaced with the newly exported full-tunnel profiles** to capture internet traffic. Existing profiles that omit IPv6 default routing also cannot provide the new profiles' IPv6 capture behavior.

### Verification

Run the non-networking WireGuard tests with:

```bash
python3 -m unittest discover -v
```

Development verification also used temporary WireGuard clients in isolated Linux network namespaces to check actual NordVPN and ProtonVPN public exits, independent assignments, DNS redirection, unavailable-VPN blocking, prevention of accidental direct-host fallback, and recovery after controller restart and gateway-link loss. Additional checks covered LAN-only access, explicit direct-home internet, LAN/host permission changes, and a custom LAN DNS server. Temporary test clients were removed afterwards. An external phone/laptop connection still needs to be verified using the exported profiles and your router's UDP forwarding.

## Files and configuration

| Path | Purpose |
| --- | --- |
| `vpnize` | Main CLI; run `vpnize help` or `vpnize <command> --help` for all options. |
| `vpnize_menu.py` | Full-screen curses UI: device, VPN, application, provider and server pages. |
| `vpnize_wireguard.py` | WireGuard CLI integration and root routing controller. |
| `vpnize.local` | Optional `home=/path` data-folder setting next to the code (written by `vpnize install`). |
| `<data>/wireguard/` | Private WireGuard configuration and client exports. |
| `<data>/gluetun-*` | Individual VPN Compose projects and their `.env` settings. |
| `<data>/providers.json` | Provider account credentials (mode 600). |
| `<data>/apps.json` | Registry of VPNized Compose apps and their recorded port mappings. |
| `<data>/vpn-state.json` | VPN status information maintained by the CLI. |
| `<data>/vpn-inventory.md` | VPN inventory maintained by the CLI. |
| `<app>/docker-compose.vpn.yml` | Generated app override; managed by VPNize. |

Set `VPNIZE_VERBOSE` for verbose Compose output, or `NO_COLOR` to disable colored output.

## Disclaimer

vpnize is an independent project, not affiliated with or endorsed by NordVPN, Proton AG or the Gluetun project. Use it in line with your VPN provider's terms. It stores VPN credentials in plain files with private permissions; keep the data folder private.

## License

[MIT](LICENSE)
