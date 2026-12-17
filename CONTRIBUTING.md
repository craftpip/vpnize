# Contributing

1. Open an issue first for larger changes, so we can agree on the approach.
2. Keep vpnize free of Python dependencies; it uses only the standard library and supports Python 3.9 and newer.
3. Run the tests. They need neither Docker nor root:

   ```bash
   python3 -m unittest -v
   ```

4. Try networking changes on a test server. The WireGuard service changes firewall rules and routes.

Never include real keys, tokens, IP addresses or configuration files in issues, tests or logs.

| File | Contents |
| --- | --- |
| `vpnize_cli.py` | Commands, providers, Docker Compose apps, installer |
| `vpnize_menu.py` | Terminal menu |
| `vpnize_wireguard.py` | WireGuard commands and the system service |
