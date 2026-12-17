# vpnize

**Route your containers and your devices through NordVPN or Proton VPN, from one terminal menu.**

[![CI](https://github.com/craftpip/vpnize/actions/workflows/ci.yml/badge.svg)](https://github.com/craftpip/vpnize/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/craftpip/vpnize)](https://github.com/craftpip/vpnize/releases)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/craftpip/vpnize/blob/main/LICENSE)

vpnize turns a Linux server into a VPN hub. Docker Compose apps, phones, laptops and TVs each get the VPN exit you choose for them, and you can change it at any time. It runs the VPN connections with [Gluetun](https://github.com/qdm12/gluetun) and connects your devices with [WireGuard](https://www.wireguard.com/).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/craftpip/vpnize/main/docs/images/how-it-works-dark.svg">
  <img alt="Devices connect over WireGuard to your Linux server. Each device and Docker Compose app is assigned to a Gluetun VPN container, which connects to NordVPN or Proton VPN and on to the internet." src="https://raw.githubusercontent.com/craftpip/vpnize/main/docs/images/how-it-works-light.svg">
</picture>

1. **Devices** connect to your server with the normal WireGuard app. Each one has its own profile.
2. **Containers** join a VPN through a small override file. Your original Compose file is not changed.
3. **Each VPN** is a Gluetun container connected to one provider, country and server. Run as many as your provider allows.
4. **You choose the exit** for every device and app. Moving a device to another VPN does not need a new profile.

## Features

- **Many devices, separate exits:** each device can use a VPN, your home connection, or only your home network.
- **Any Compose app:** attach it with one command; its published ports keep working through the VPN.
- **Live status:** see who is connected, since when, how much data was transferred and the current speed.
- **New IP or country:** rotate a VPN, and the running containers that use it are recreated for you.
- **No silent leaks:** when a VPN is down, the traffic assigned to it is blocked.
- **Home network access and DNS:** reach your LAN while away, with Pi-hole, custom DNS or the VPN's own DNS.
- **Light:** plain Python with no Python dependencies. The WireGuard server runs as a systemd service.

<img alt="The vpnize live status page: connection time, traffic and speed for each device" src="https://raw.githubusercontent.com/craftpip/vpnize/main/docs/images/menu-live.svg">

## Install

You need Linux, Python 3.9 or newer, [Docker](https://docs.docker.com/engine/install/) with the Compose plugin, and a NordVPN or Proton VPN account. The WireGuard server for devices also needs systemd.

Install with [pipx](https://pipx.pypa.io/stable/installation/):

```bash
pipx install git+https://github.com/craftpip/vpnize.git
pipx ensurepath      # then open a new terminal
vpnize install       # checks for missing tools, adds the global command
```

<details>
<summary>Or run it from a checkout</summary>

```bash
git clone https://github.com/craftpip/vpnize.git
cd vpnize
./vpnize install
```

</details>

### The system service

The WireGuard server runs as `vpnize-wireguard.service` and starts at boot. It is installed the first time you start the server:

```bash
vpnize wireguard create --endpoint vpn.example.com   # your public hostname or IP
vpnize wireguard up                                  # installs, enables and starts the service
```

Forward UDP port 51820 on your router to this server. You only need the service for devices; containers work without it.

### Update and uninstall

```bash
pipx upgrade vpnize                           # or `git pull` in a checkout
sudo systemctl restart vpnize-wireguard       # if you use devices; they reconnect by themselves

vpnize uninstall                              # removes the service and the global command
pipx uninstall vpnize
```

Your data stays in `~/.local/share/vpnize`. Set `VPNIZE_HOME` to use another folder.

## Quick start

Run `vpnize` to open the menu. Everything below can be done there too.

**Connect a provider and create a VPN**

```bash
vpnize provider add          # NordVPN token, or Proton VPN WireGuard configuration
vpnize create                # pick an account and a country
```

**Route a container**

```bash
vpnize attach ~/apps/myapp 1     # send this Compose app through VPN 1
vpnize app ~/apps/myapp ip       # check its public IP
```

**Route a device** (after setting up the service above)

```bash
vpnize wireguard client add phone --vpn 1
vpnize wireguard client show phone --qr      # scan it in the WireGuard app
vpnize wireguard client route phone 2        # later: move it to VPN 2
```

<img alt="The vpnize home screen listing devices, VPN connections and settings" src="https://raw.githubusercontent.com/craftpip/vpnize/main/docs/images/menu-home.svg">

## Common commands

| Command | What it does |
| --- | --- |
| `vpnize` | Open the menu |
| `vpnize status` | Live state, public IP and assignments of every VPN |
| `vpnize rotate 1 -c Japan` | Move VPN 1 to a new server in Japan |
| `vpnize apps` | List the apps that use a VPN |
| `vpnize detach ~/apps/myapp` | Give an app its own network back |
| `vpnize ports 1 add 8080:80` | Publish a port through VPN 1 |
| `vpnize wireguard client ls` | List devices and their exits |
| `vpnize help` | Show every command |

## Documentation

- [Docker Compose apps](https://github.com/craftpip/vpnize/blob/main/docs/containers.md): attaching, ports, updates and providers
- [WireGuard devices](https://github.com/craftpip/vpnize/blob/main/docs/devices.md): server setup, exits, home network, DNS and importing a server
- [Reference](https://github.com/craftpip/vpnize/blob/main/docs/reference.md): the menu, commands, installer and files
- [Changelog](https://github.com/craftpip/vpnize/blob/main/CHANGELOG.md)

## Good to know

- Only NordVPN and Proton VPN are supported.
- Devices use IPv4. Internet profiles also capture IPv6, so it is blocked instead of leaking.
- Provider credentials and device keys are stored in plain files that only your user can read. Keep the data folder private.
- Your provider's limit on simultaneous connections applies to each VPN you run, not to each device or container.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](https://github.com/craftpip/vpnize/blob/main/CONTRIBUTING.md), and [SECURITY.md](https://github.com/craftpip/vpnize/blob/main/SECURITY.md) for security problems.

## License

[MIT](https://github.com/craftpip/vpnize/blob/main/LICENSE). vpnize is an independent project, not affiliated with or endorsed by NordVPN, Proton AG, WireGuard or Gluetun. Use it within your VPN provider's terms.
