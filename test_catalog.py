import argparse
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import vpnize_menu as menu


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = runpy.run_path(str(Path(__file__).with_name("vpnize_cli.py")))

    def test_empty_country_filter_is_reported_without_a_traceback(self):
        fn = self.module["cmd_countries"]
        c = SimpleNamespace(provider="protonvpn", pf_only=True, country="Switzerland")
        warning, columns = Mock(), Mock()
        with patch.dict(fn.__globals__, {"resolve": lambda *a: [c], "servers": lambda *a: [],
                                        "TTY": True, "print": Mock(), "warn": warning, "print_columns": columns}):
            fn(argparse.Namespace(vpn="4", pf=True, all=False), [c])
        warning.assert_called_once()
        columns.assert_not_called()

    def test_nordvpn_forwarding_filter_still_lists_its_countries(self):
        fn = self.module["cmd_countries"]
        c = SimpleNamespace(provider="nordvpn", pf_only=False, country="Japan")
        columns = Mock()
        with patch.dict(fn.__globals__, {"resolve": lambda *a: [c], "servers": lambda *a: [{"country": "Japan", "port_forward": False}],
                                        "TTY": True, "print": Mock(), "warn": Mock(), "print_columns": columns}):
            fn(argparse.Namespace(vpn="3", pf=True, all=False), [c])
        columns.assert_called_once_with(["Japan"], highlight="Japan")

    def test_nordvpn_browse_page_does_not_offer_forwarding_filters(self):
        parser = argparse.ArgumentParser(); sub = parser.add_subparsers()
        p = sub.add_parser("countries")
        p.add_argument("vpn"); p.add_argument("--pf", action="store_true"); p.add_argument("--all", action="store_true")
        ui = SimpleNamespace(choose=Mock(return_value=None), notice="")
        c = SimpleNamespace(container="nord", provider="nordvpn")
        menu.App(ui, parser, {"BASE": Path("/tmp"), "discover": lambda: [c]}).form("Countries", ["countries"], {"vpn": "nord"})
        rows = ui.choose.call_args.args[1]
        self.assertNotIn("pf", [r[0] for r in rows])
        self.assertNotIn("all", [r[0] for r in rows])

    def test_country_listing_provider_filter_empty_and_terminal_matrix(self):
        fn = self.module["cmd_countries"]
        for provider in ("nordvpn", "protonvpn"):
            for pf in (False, True):
                for all_ in (False, True):
                    for tty in (False, True):
                        for data in ([], [{"country": "Japan", "port_forward": False}, {"country": "Switzerland", "port_forward": True}]):
                            with self.subTest(provider=provider, pf=pf, all=all_, tty=tty, empty=not data):
                                c = SimpleNamespace(provider=provider, pf_only=provider == "protonvpn", country="Japan")
                                with patch.dict(fn.__globals__, {"resolve": lambda *a: [c], "servers": lambda *a: data,
                                                                "TTY": tty, "print": Mock(), "warn": Mock(), "print_columns": Mock()}):
                                    fn(argparse.Namespace(vpn="1", pf=pf, all=all_), [c])

    def test_random_rotation_with_no_countries_fails_cleanly(self):
        fn = self.module["plan_rotation"]
        for provider in ("nordvpn", "protonvpn"):
            c = SimpleNamespace(provider=provider, pf_only=provider == "protonvpn", country="Japan")
            failure = Mock(side_effect=SystemExit(1))
            with patch.dict(fn.__globals__, {"servers": lambda *a: [], "fail": failure}):
                with self.assertRaises(SystemExit):
                    fn(c, [c], country="random")
            self.assertIn("No countries", failure.call_args.args[0])

    def test_integer_vpn_identifiers_from_app_updates_are_supported(self):
        client = SimpleNamespace(num=3)
        self.assertEqual(self.module["resolve"]([client], 3), [client])

    def test_empty_location_picker_does_not_offer_random_or_modify_selection(self):
        c = SimpleNamespace(container="nord", provider="nordvpn", country="Japan", pf_only=False)
        ui = SimpleNamespace(choose=Mock(), notice="")
        api = {"BASE": Path("/tmp"), "discover": lambda: [c], "load_accounts": lambda: {}, "servers": lambda *a: []}
        values = {"vpn": "nord", "country": "Japan"}
        menu.App(ui, None, api).location("country", values)
        ui.choose.assert_not_called()
        self.assertEqual(values, {"vpn": "nord", "country": "Japan"})
        self.assertIn("No servers", ui.notice)

    def test_changing_country_discards_a_pin_from_the_previous_country(self):
        c = SimpleNamespace(container="nord", provider="nordvpn", country="Japan", pf_only=False)
        ui = SimpleNamespace(choose=Mock(return_value="France"), notice="")
        api = {"BASE": Path("/tmp"), "discover": lambda: [c], "load_accounts": lambda: {},
               "servers": lambda *a: [{"country": "Japan", "hostname": "jp.example"}, {"country": "France", "hostname": "fr.example"}]}
        values = {"vpn": "nord", "country": "Japan", "host": "jp.example"}
        menu.App(ui, None, api).location("country", values)
        self.assertEqual(values["country"], "France")
        self.assertNotIn("host", values)

    def test_nordvpn_server_listing_ignores_unsupported_forwarding_filter(self):
        fn = self.module["cmd_servers"]
        c = SimpleNamespace(provider="nordvpn", country="Japan", hostname="")
        table = Mock()
        with patch.dict(fn.__globals__, {"resolve": lambda *a: [c], "warn": Mock(), "table": table,
                                        "servers": lambda *a: [{"country": "Japan", "hostname": "jp.example", "port_forward": False}]}):
            fn(argparse.Namespace(vpn="3", pf=True, country=None), [c])
        self.assertEqual(table.call_args.args[1][0][0], "jp.example")

    def test_proton_forwarding_filter_matches_connection_default_and_can_be_disabled(self):
        parser = argparse.ArgumentParser(); sub = parser.add_subparsers()
        p = sub.add_parser("countries")
        p.add_argument("vpn"); p.add_argument("--pf", action="store_true"); p.add_argument("--all", action="store_true")
        ui = SimpleNamespace(choose=Mock(side_effect=["pf", "__save__"]), notice="")
        c = SimpleNamespace(container="proton", provider="protonvpn", pf_only=True)
        runner = Mock(return_value=0)
        menu.App(ui, parser, {"BASE": Path("/tmp"), "discover": lambda: [c]}, runner).form("Countries", ["countries"], {"vpn": "proton"})
        initial = ui.choose.call_args_list[0].args[1]
        self.assertEqual(next(r[2] for r in initial if r[0] == "pf"), "On")
        self.assertNotIn("all", [r[0] for r in initial])
        runner.assert_called_once_with(["countries", "proton", "--all"])

    def test_provider_pages_only_offer_supported_manual_server_updates(self):
        for provider in ("nordvpn", "protonvpn"):
            with self.subTest(provider=provider):
                c = SimpleNamespace(container=provider, provider=provider, country="Japan")
                ui = SimpleNamespace(choose=Mock(return_value=None), notice="")
                menu.App(ui, None, {"BASE": Path("/tmp"), "discover": lambda: [c]}).vpn(provider)
                actions = [r[0] for r in ui.choose.call_args.args[1]]
                self.assertEqual("update-servers" in actions, provider == "nordvpn")

    def test_malformed_catalogs_fail_with_an_explanation_instead_of_python_errors(self):
        fn = self.module["parse_servers"]
        for raw in ('{"nordvpn":', '[]', '{"nordvpn":null}', '{"nordvpn":{"servers":{}}}'):
            with self.subTest(raw=raw):
                failure = Mock(side_effect=SystemExit(1))
                with patch.dict(fn.__globals__, {"fail": failure}):
                    with self.assertRaises(SystemExit):
                        fn(raw, "nordvpn")
                self.assertIn("server", failure.call_args.args[0])

    def test_catalog_parser_filters_protocols_and_skips_invalid_records(self):
        data = self.module["parse_servers"]('{"nordvpn":{"servers":[null,{"vpn":"openvpn"},{"vpn":"wireguard","hostname":"jp.example"}]}}', "nordvpn")
        self.assertEqual(data, [{"vpn": "wireguard", "hostname": "jp.example"}])


if __name__ == "__main__":
    unittest.main()
