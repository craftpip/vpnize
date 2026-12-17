# Reference

## The menu

Start with:

```bash
vpnize
# Or explicitly:
vpnize menu
```

In a terminal, bare `vpnize` opens a full-screen, arrow-key interface built around **your devices and VPN connections**. The home screen lists devices with their current internet exits and VPNs with their recorded status. Select an object to manage it; applications, provider accounts, and WireGuard server settings have their own pages.

Use **↑/↓** to move, **Enter** to open or change an item, **Esc** to go back, and **q** to leave a page. **/** searches a list; Page Up/Down work on long lists such as countries and servers. There are no numbered choices or command/flag pickers. The top line is a breadcrumb showing where you are, such as `VPNize › phone › Internet exit`.

Enter on **Internet exit** selects device internet (LAN-only), home internet, or a named provider connection. Enter on **Home LAN access** toggles it; **DNS server** opens automatic/custom DNS options. Each accepted change is validated, saved, and reflected on the same page. Escape cancels an open picker/editor; it does not undo changes already accepted. The page indicates when an updated device profile must be imported.

VPN pages provide connection status, IP/country rotation, reconnect/start/stop, published ports, dependents, logs, searchable country/server selection, cloning, and advanced settings. App pages provide their VPN connection, update/start/stop/restart, logs, port/service configuration, and detach. Creation and advanced operations use task-specific forms with descriptive actions such as **Create connection** or **Publish port**, rather than a generic Run step. Status, logs and lists open inside the menu. Actions that change something, live-follow logs, QR codes and the text editor use the normal terminal for a moment; Enter returns to the menu afterwards.

For WireGuard specifically:

```bash
vpnize wg                     # All WireGuard server/client operations
vpnize wg menu                # Device browser
vpnize wg menu phone          # Open this device's settings directly
```

In a terminal, `vpnize wg client config` also opens the device browser/settings page, optionally with a device name. Interactive prompts in explicit CLI operations use arrow-key selectors and text editors too. Credentials are masked during entry.

Explicit commands and flags remain available for scripting. Non-terminal `vpnize` retains its client-list output; `vpnize ls` always lists clients. Menus require an interactive terminal.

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

`vpnize status` also lists the WireGuard clients assigned to each VPN, or `none` when there are no assignments. This is the saved exit assignment, not a claim that a device is currently connected; open **Live status** in the menu for that, or use `vpnize wireguard status` to inspect handshakes and routing state.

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

## Installer

| Command | Effect |
| --- | --- |
| `vpnize install --deps` | installs only the missing tools |
| `vpnize install --global` | links `/usr/local/bin/vpnize` to this installation, so it works for sudo, cron and every shell |
| `vpnize install --service` | installs and starts `vpnize-wireguard.service` (only once a WireGuard server is configured) |
| `vpnize uninstall [--global\|--service] [-y]` | removes them; the service warns when devices are connected |
| `vpnize install --status` | shows the data folder and what is installed |

`vpnize install` supports apt, dnf, yum, pacman, zypper and apk. It never installs Docker itself; it tells you when Docker is missing, stopped or not accessible.

## Files and configuration

| Path | Purpose |
| --- | --- |
| `vpnize_cli.py` | Main CLI (`vpnize` starts it from a checkout); run `vpnize help` or `vpnize <command> --help` for all options. |
| `vpnize_menu.py` | Full-screen curses UI: device, VPN, application, provider and server pages. |
| `vpnize_wireguard.py` | WireGuard CLI integration and root routing controller. |
| `vpnize.local` | Optional `home=/path` data-folder setting next to the code (written by `vpnize install`). |
| `<data>/wireguard/` | Private WireGuard configuration and client exports. |
| `<data>/gluetun-*` | Individual VPN Compose projects and their `.env` settings. |
| `<data>/wireguard/devices.json` | Connection times and traffic per device, written by the service. |
| `<data>/providers.json` | Provider account credentials (mode 600). |
| `<data>/apps.json` | Registry of VPNized Compose apps and their recorded port mappings. |
| `<data>/vpn-state.json` | VPN status information maintained by the CLI. |
| `<data>/vpn-inventory.md` | VPN inventory maintained by the CLI. |
| `<app>/docker-compose.vpn.yml` | Generated app override; managed by VPNize. |

Set `VPNIZE_VERBOSE` for verbose Compose output, or `NO_COLOR` to disable colored output.
