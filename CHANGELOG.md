# Changelog

## 1.0.0 - 2026-12-17

First packaged release.

- Install with pipx or pip, and `vpnize --version`.
- Live status: connection time, traffic and speed for every device, updated every 2 seconds. Totals are kept across service restarts.
- Connection details on each device page: last activity, public address and total traffic.
- Breadcrumb on every menu page, and devices listed alphabetically.
- Status, logs, server lists and help open inside the menu.
- New documentation with a connection diagram.

After updating from an earlier checkout, run `sudo systemctl restart vpnize-wireguard` once to start recording device activity.
