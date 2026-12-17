import os
import sys
import json
import argparse
import ipaddress
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

import vpnize_wireguard as wg


class WireGuardTests(unittest.TestCase):
    def config(self):
        return {"private_key": "server-secret", "public_key": "server-public",
                "endpoint": "vpn.example.test", "port": 51820, "dns": "1.1.1.1",
                "address": "10.77.0.1/24", "clients": {}, "gateways": {}}

    def test_profile_captures_both_ip_families_and_does_not_expose_server_secret(self):
        cfg = self.config()
        peer = {"private_key": "client-secret", "address": "10.77.0.2",
                "public_key": "client-public", "preshared_key": "shared"}
        text = wg.profile(cfg, peer)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", text)
        self.assertIn("PresharedKey = shared", text)
        self.assertNotIn("server-secret", text)
        self.assertEqual(dict(wg.parse_conf(text))["Interface"]["Address"], "10.77.0.2/32")

    def test_import_parser_preserves_multiple_peers_and_ignores_hooks(self):
        sections = wg.parse_conf("[Interface]\nPrivateKey = secret\nPostUp = dangerous\n"
                                 "[Peer]\nPublicKey = one\nAllowedIPs = 10.8.0.2/32\n"
                                 "[Peer]\nPublicKey = two\nAllowedIPs = 10.8.0.3/32 # comment\n")
        self.assertEqual(len(sections), 3)
        cfg = self.config()
        cfg["clients"] = {str(i): {"public_key": d["PublicKey"], "address": str(ipaddress.ip_interface(d["AllowedIPs"]).ip)}
                          for i, (name, d) in enumerate(sections) if name == "Peer"}
        output = wg.server_conf(cfg)
        self.assertEqual(output.count("[Peer]"), 2)
        self.assertNotIn("PostUp", output)

    def test_private_files_and_stable_gateway_allocation(self):
        with tempfile.TemporaryDirectory() as base:
            cfg = self.config()
            self.assertEqual(wg.vpn_slot(cfg, "nord"), 1)
            self.assertEqual(wg.vpn_slot(cfg, "proton"), 2)
            self.assertEqual(wg.vpn_slot(cfg, "nord"), 1)
            wg.save(base, cfg)
            self.assertEqual(wg.load(base), cfg)
            self.assertEqual((Path(base) / "wireguard/config.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual((Path(base) / "wireguard").stat().st_mode & 0o777, 0o700)

    def test_client_validation_rejects_duplicate_and_out_of_subnet_addresses(self):
        cfg = self.config()
        cfg["clients"] = {"phone": {"address": "10.77.0.2", "public_key": "one", "vpn": "nord"},
                          "pc": {"address": "10.77.0.2", "public_key": "two", "vpn": "nord"}}
        with self.assertRaises(ValueError):
            wg.validate(cfg)
        cfg["clients"]["pc"]["address"] = "10.78.0.2"
        with self.assertRaises(ValueError):
            wg.validate(cfg)
        cfg["clients"]["pc"]["address"] = "10.77.0.3"
        wg.validate(cfg)

    def test_unavailable_vpn_removes_only_usable_route_and_keeps_drop(self):
        cfg = self.config()
        cfg["clients"]["phone"] = {"address": "10.77.0.2", "public_key": "public", "vpn": "nord"}
        cfg["gateways"] = {"nord": 1}
        with tempfile.TemporaryDirectory() as base, patch.object(wg, "command") as cmd:
            ctl = wg.Controller(base)
            ctl.peers = {"10.77.0.2": 42000}
            with patch.object(ctl, "peer_rules"), patch.object(ctl, "gateway", return_value=None):
                ctl.reconcile(cfg)
            cmd.assert_any_call("ip", "route", "del", "default", "metric", "10", "table", "42000", check=False)
            restore = [c for c in cmd.call_args_list if c.args[0] == "iptables-restore"][-1]
            self.assertIn(f"-A {wg.CHAIN} -j DROP", restore.kwargs["input"])
            self.assertNotIn("-j ACCEPT", restore.kwargs["input"])

    def test_independent_clients_get_separate_egress_rules(self):
        cfg = self.config()
        cfg["clients"] = {"phone": {"address": "10.77.0.2", "vpn": "nord"},
                          "pc": {"address": "10.77.0.3", "vpn": "proton"}}
        cfg["gateways"] = {"nord": 1, "proton": 2}
        with tempfile.TemporaryDirectory() as base, patch.object(wg, "command") as cmd:
            ctl = wg.Controller(base)
            ctl.peers = {"10.77.0.2": 42000, "10.77.0.3": 42001}
            with patch.object(ctl, "peer_rules"), patch.object(ctl, "gateway", side_effect=lambda n, *_: {
                    "host": "vzwh1" if n == "nord" else "vzwh2", "gateway": "169.254.200.6"}):
                ctl.reconcile(cfg)
            restore = [c for c in cmd.call_args_list if c.args[0] == "iptables-restore"][-1]
            self.assertIn("-s 10.77.0.2/32 -o vzwh1 -j ACCEPT", restore.kwargs["input"])
            self.assertIn("-s 10.77.0.3/32 -o vzwh2 -j ACCEPT", restore.kwargs["input"])

    def test_lan_only_profile_does_not_capture_internet_and_supports_pihole(self):
        cfg = self.config()
        cfg["lan_subnets"] = ["10.10.0.0/16"]
        p = {"mode": "lan", "private_key": "client-secret", "address": "10.77.0.2"}
        text = wg.profile(cfg, p)
        self.assertNotIn("DNS =", text)
        self.assertIn("AllowedIPs = 10.10.0.0/16, 10.77.0.1/32", text)
        self.assertNotIn("::/0", text)
        p["dns"] = "10.10.1.106"
        self.assertIn("DNS = 10.10.1.106", wg.profile(cfg, p))

    def test_lan_bypass_excludes_only_configured_lan(self):
        cfg = self.config()
        cfg["lan_subnets"] = ["10.10.0.0/16", "192.168.5.0/24"]
        p = {"mode": "vpn", "lan_access": False}
        routes = [ipaddress.ip_network(n) for n in wg.allowed_ips(cfg, p) if ":" not in n]
        for ip in ("10.10.1.106", "192.168.5.50"):
            self.assertFalse(any(ipaddress.ip_address(ip) in n for n in routes))
        for ip in ("1.1.1.1", "10.70.0.1", "192.168.6.1"):
            self.assertTrue(any(ipaddress.ip_address(ip) in n for n in routes))
        p["lan_access"] = True
        self.assertEqual(wg.allowed_ips(cfg, p), ["0.0.0.0/0", "::/0"])

    def test_lan_dns_is_rejected_without_lan_access(self):
        cfg = self.config()
        cfg["lan_subnets"] = ["10.10.0.0/16"]
        cfg["clients"]["phone"] = {"address": "10.77.0.2", "public_key": "one", "vpn": "nord", "dns": "10.10.1.106"}
        with self.assertRaisesRegex(ValueError, "LAN DNS requires"):
            wg.validate(cfg)
        cfg["clients"]["phone"]["lan_access"] = True
        wg.validate(cfg)

    def test_client_configuration_refreshes_exports_and_preserves_lan_when_selecting_vpn(self):
        cfg = self.config()
        cfg["lan_subnets"] = ["10.10.0.0/16"]
        cfg["clients"]["phone"] = {"address": "10.77.0.2", "public_key": "one", "private_key": "client-secret", "vpn": "nord"}
        api = {"discover": lambda: [], "pick_vpn": lambda *_: SimpleNamespace(container="proton")}
        with tempfile.TemporaryDirectory() as base, patch("builtins.print"):
            wg.save(base, cfg)
            args = SimpleNamespace(client_action="config", name="phone", mode="lan", vpn=None, lan=None, dns="10.10.1.106")
            wg.client_command(args, base, api)
            path = Path(base) / "wireguard/clients/phone.conf"
            self.assertIn("AllowedIPs = 10.10.0.0/16", path.read_text())
            self.assertEqual(wg.dependents(base, "nord"), [])
            args.mode, args.vpn, args.dns = None, "4", None
            wg.client_command(args, base, api)
            p = wg.load(base)["clients"]["phone"]
            self.assertTrue(p["lan_access"])
            self.assertEqual(p["mode"], "vpn")
            self.assertEqual(p["dns"], "10.10.1.106")
            self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", path.read_text())
            self.assertEqual(wg.dependents(base, "proton"), ["phone"])

    def test_direct_and_lan_modes_use_no_gluetun_and_lan_only_has_no_default(self):
        cfg = self.config()
        cfg["lan_subnets"] = ["10.10.0.0/16"]
        cfg["clients"] = {"lan": {"address": "10.77.0.2", "mode": "lan", "dns": "10.10.1.106"},
                          "home": {"address": "10.77.0.3", "mode": "direct"}}
        def result(*args, **kwargs):
            return subprocess.CompletedProcess(args, 0, '[{"dev":"enp7s0"}]', '')
        with tempfile.TemporaryDirectory() as base, patch.object(wg, "command", side_effect=result) as cmd:
            ctl = wg.Controller(base)
            ctl.peers = {"10.77.0.2": 42000, "10.77.0.3": 42001}
            with patch.object(ctl, "peer_rules"), patch.object(ctl, "gateway") as gateway:
                ctl.reconcile(cfg)
            gateway.assert_not_called()
            cmd.assert_any_call("ip", "route", "del", "default", "metric", "10", "table", "42000", check=False)
            cmd.assert_any_call("ip", "route", "replace", "throw", "default", "metric", "10", "table", "42001")
            restore = [c for c in cmd.call_args_list if c.args[0] == "iptables-restore"][-1].kwargs["input"]
            self.assertIn("-s 10.77.0.3/32 -o enp7s0 -j ACCEPT", restore)
            self.assertNotIn("-s 10.77.0.2/32 -o enp7s0 -j ACCEPT", restore)
            self.assertIn("--to-destination 10.10.1.106", restore)

    def test_vpn_dns_keeps_profile_and_redirects_to_gateway_resolver(self):
        cfg = self.config()
        cfg["clients"]["phone"] = {"address": "10.77.0.2", "public_key": "public", "private_key": "k",
                                   "vpn": "nord", "dns": wg.VPN_DNS}
        cfg["gateways"] = {"nord": 1}
        wg.validate(cfg)
        self.assertIn("DNS = 1.1.1.1", wg.profile(cfg, cfg["clients"]["phone"]))
        self.assertEqual(wg.dns_label(cfg, cfg["clients"]["phone"]), "VPN's DNS")
        with tempfile.TemporaryDirectory() as base, patch.object(wg, "command") as cmd:
            ctl = wg.Controller(base)
            ctl.peers = {"10.77.0.2": 42000}
            with patch.object(ctl, "peer_rules"), patch.object(ctl, "gateway", return_value={
                    "host": "vzwh1", "gateway": "169.254.200.6"}):
                ctl.reconcile(cfg)
            restore = [c for c in cmd.call_args_list if c.args[0] == "iptables-restore"][-1].kwargs["input"]
            self.assertIn("-s 10.77.0.2/32 -p udp --dport 53 -j DNAT --to-destination 169.254.200.6", restore)
        # Outside VPN mode it falls back to the server default instead of failing.
        cfg["clients"]["phone"]["mode"] = "direct"
        self.assertIn("DNS = 1.1.1.1", wg.profile(cfg, cfg["clients"]["phone"]))

    def test_settings_change_resets_only_older_connections(self):
        cfg = self.config()
        cfg["clients"]["phone"] = {"address": "10.77.0.2", "public_key": "public", "vpn": "nord"}
        cfg["gateways"] = {"nord": 1}
        def marks(ctl, cmd):
            with patch.object(ctl, "peer_rules"), patch.object(ctl, "gateway", return_value={
                    "host": "vzwh1", "gateway": "169.254.200.6"}):
                ctl.reconcile(cfg)
            restore = [c for c in cmd.call_args_list if c.args[0] == "iptables-restore"][-1].kwargs["input"]
            return [l for l in restore.splitlines() if "connmark" in l or "CONNMARK" in l]
        with tempfile.TemporaryDirectory() as base, patch.object(wg, "command") as cmd:
            ctl = wg.Controller(base)
            ctl.peers = {"10.77.0.2": 42000}
            first = marks(ctl, cmd)
            self.assertIn(f"-A {wg.CHAIN} -s 10.77.0.2/32 -m conntrack --ctstate NEW -j CONNMARK --set-xmark 0x1000000/0xf000000", first)
            self.assertEqual(marks(ctl, cmd), first)          # no change: no reset
            cfg["clients"]["phone"]["reset"] = 1.5            # "Apply settings"
            second = marks(ctl, cmd)
            self.assertIn(f"-A {wg.CHAIN} -s 10.77.0.2/32 -p tcp -m connmark ! --mark 0x2000000/0xf000000 -j REJECT --reject-with tcp-reset", second)
            cfg["clients"]["phone"]["dns"] = "9.9.9.9"          # DNS change bumps it too
            self.assertIn("0x3000000/0xf000000", marks(ctl, cmd)[0])

    def test_track_records_sessions_and_keeps_totals_across_restarts(self):
        cfg = {"clients": {"phone": {"public_key": "pk"}}}
        def step(ctl, now, handshake, up, down):
            dump = f"SECRET\tserver\t51820\toff\npk\t(none)\t203.0.113.9:4000\t10.77.0.2/32\t{handshake}\t{up}\t{down}\toff\n"
            with patch.object(wg, "command", return_value=subprocess.CompletedProcess([], 0, dump, "")), \
                    patch.object(wg.time, "time", return_value=now):
                ctl.track(cfg)
            text = (Path(ctl.base) / "wireguard/devices.json").read_text()
            self.assertNotIn("SECRET", text)
            return json.loads(text)["clients"]["phone"]
        with tempfile.TemporaryDirectory() as base:
            ctl = wg.Controller(base)
            self.assertFalse(step(ctl, 1000, 0, 0, 0)["connected"])
            d = step(ctl, 1002, 1001, 100, 400)
            self.assertEqual((d["connected"], d["since"], d["down_rate"], d["endpoint"]), (True, 1002, 200, "203.0.113.9:4000"))
            # Service restart: WireGuard counters and handshake start again, the session goes on.
            ctl = wg.Controller(base)
            d = step(ctl, 1010, 0, 10, 20)
            self.assertEqual((d["connected"], d["since"], d["up"], d["down"]), (True, 1002, 110, 420))
            d = step(ctl, 1300, 0, 10, 20)
            self.assertEqual((d["connected"], d["ended"]), (False, 1010))
            d = step(ctl, 1400, 1399, 15, 20)
            self.assertEqual((d["since"], d["up"] - d["start_up"], d["up"]), (1400, 5, 115))

    def test_track_ignores_traffic_from_before_it_started(self):
        with tempfile.TemporaryDirectory() as base:
            ctl = wg.Controller(base)
            dump = "SECRET\tserver\t51820\toff\noff\t(none)\t203.0.113.9:1\tx\t500\t70\t80\t25\non\t(none)\t203.0.113.9:2\tx\t990\t70\t80\t25\n"
            with patch.object(wg, "command", return_value=subprocess.CompletedProcess([], 0, dump, "")), \
                    patch.object(wg.time, "time", return_value=1000):
                ctl.track({"clients": {"away": {"public_key": "off"}, "here": {"public_key": "on"}}})
            self.assertEqual((ctl.devices["away"]["connected"], ctl.devices["away"]["last_data"]), (False, None))
            self.assertEqual((ctl.devices["here"]["start_down"], ctl.devices["here"]["down"]), (80, 80))

    def test_commands_work_from_every_entry_point(self):
        root = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, dict(self.config(), clients={}))
            for start in ([str(root / "vpnize")], [str(root / "vpnize_cli.py")],
                          ["-c", "import sys; sys.argv[0] = 'vpnize'; from vpnize_cli import main; main()"]):
                p = subprocess.run([sys.executable, *start, "wireguard", "config"], cwd=root, text=True,
                                   env=dict(os.environ, VPNIZE_HOME=base), capture_output=True)
                self.assertEqual((p.returncode, "dns" in p.stdout), (0, True), p.stderr)

    def test_cli_parser(self):
        parser = argparse.ArgumentParser()
        wg.add_parser(parser.add_subparsers())
        args = parser.parse_args(["wireguard", "client", "route", "phone", "4"])
        self.assertEqual((args.name, args.vpn), ("phone", "4"))


if __name__ == "__main__":
    unittest.main()
