# Docker Compose apps

How to route containers through a VPN with vpnize. For phones and computers, see [WireGuard devices](devices.md).

## Walkthrough: provider, VPN, app

For example, add a named NordVPN account, create a VPN client in Japan, and attach an existing Compose app:

```bash
vpnize provider add nordvpn --as personal-nord
vpnize create personal-nord -c Japan --name gluetun-personal-japan
vpnize attach /path/to/app gluetun-personal-japan
vpnize app /path/to/app ip
```

The provider command prompts for a NordVPN access token or WireGuard private key. When given a token, VPNize retrieves the WireGuard key. `create` writes and starts the VPN Compose project; `attach` routes the existing app through it.

For ProtonVPN, use `vpnize provider add protonvpn --as personal-proton`. At the credential prompt, provide a ProtonVPN WireGuard configuration file path or its private key. Generate a configuration with NAT-PMP port forwarding enabled when using forwarding-capable servers. Then use the same `create` and `attach` workflow with that account name.

The shorthand `vpnize /path/to/app 1` also attaches an app. You can identify an app by its Compose folder, container, or Compose project name. VPNs can be identified by their fixed number, such as `1` or `vpn1`, or by a unique name such as `gluetun-nordvpn1`.

Provider credentials are stored in `providers.json` (mode `600`); client credentials can also appear in project `.env` files. Keep these files private.

## How attaching works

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

Forwarding filters are shown only for ProtonVPN in the terminal interface. Its forwarding-only default follows the connection settings and can be turned off for browsing. An explicit `--pf` on a NordVPN listing prints an explanation and lists its available servers/countries.

To create another client from an existing one, use `vpnize clone 1 -c Japan`; add `--up` to start it immediately. `vpnize rm 5` removes a client and moves its project folder into `.trash/`.
