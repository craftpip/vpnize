import argparse
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


class StatusTests(unittest.TestCase):
    def test_status_shows_assigned_wireguard_clients_and_none_for_unused_vpn(self):
        fn = runpy.run_path(str(Path(__file__).with_name("vpnize_cli.py")))["cmd_status"]
        clients = [SimpleNamespace(num=1, name="nord", container="nord", country="Japan", hostname=""),
                   SimpleNamespace(num=4, name="proton", container="proton", country="Switzerland", hostname="")]
        table = Mock()
        replacements = {"resolve": lambda *a, **k: clients, "inspect": lambda _: {},
                        "all_containers": lambda: [], "dependents_map": lambda _: {},
                        "host_ip": lambda: "192.0.2.1", "state_of": lambda _: "healthy",
                        "live": lambda *a: {"ip": "203.0.113.1", "location": "", "port": ""},
                        "save_state": Mock(), "table": table, "print": Mock()}
        with patch.dict(fn.__globals__, replacements), patch("vpnize_wireguard.dependents", side_effect=[["phone", "laptop"], []]):
            fn(argparse.Namespace(vpn=None), clients)
        headers, rows = table.call_args.args
        self.assertEqual(headers[-1], "WIREGUARD CLIENTS (assigned)")
        self.assertEqual(rows[0][-1], "phone, laptop")
        self.assertIn("none", rows[1][-1])


if __name__ == "__main__":
    unittest.main()
