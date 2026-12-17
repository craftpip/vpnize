import argparse
import curses
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import vpnize_menu as menu
import vpnize_wireguard as wg


class Screen:
    def __init__(self, keys, height=28, width=100):
        self.keys = iter(keys)
        self.height, self.width = height, width
        self.lines, self.frames = {}, []

    def keypad(self, _): pass
    def timeout(self, _): pass
    def getmaxyx(self): return self.height, self.width
    def erase(self): self.lines = {}
    def move(self, *args): pass
    def refresh(self): self.frames.append("\n".join(self.lines.values()))
    def addnstr(self, y, x, text, length, attr=0):
        line = self.lines.get(y, "").ljust(x)
        self.lines[y] = line[:x] + text[:length] + line[x + len(text[:length]):]
    def get_wch(self):
        try: return next(self.keys)
        except StopIteration: raise curses.error("no more input")


class MenuTests(unittest.TestCase):
    def setUp(self):
        self.color = patch.object(curses, "has_colors", return_value=False)
        self.cursor = patch.object(curses, "curs_set")
        self.color.start(); self.cursor.start()
        self.addCleanup(self.color.stop); self.addCleanup(self.cursor.stop)
        # The WireGuard service is not running in tests; pretend it applied the change.
        self.applied = patch.object(menu.App, "wait_applied", return_value={"routing": "ready"})
        self.applied.start(); self.addCleanup(self.applied.stop)

    def cfg(self):
        return {"private_key": "server-secret", "public_key": "server-public", "endpoint": "vpn.example.test",
                "port": 51820, "dns": "1.1.1.1", "address": "10.77.0.1/24", "lan_subnets": ["10.10.0.0/16"],
                "clients": {"phone": {"address": "10.77.0.2", "public_key": "client-public",
                                      "private_key": "client-secret", "vpn": "nord"}}}

    def clients(self):
        return [SimpleNamespace(container="nord", provider="nordvpn", country="Japan", num=1, name="nord", pf_only=False),
                SimpleNamespace(container="proton", provider="protonvpn", country="Switzerland", num=4, name="proton", pf_only=True)]

    def test_arrow_navigation_skips_headings_and_enter_selects(self):
        screen = Screen([curses.KEY_DOWN, "\n"])
        ui = menu.Terminal(screen)
        result = ui.choose("Device", [(None, "SETTINGS", ""), ("exit", "Internet exit", "Home internet"),
                                     (None, "PROFILE", ""), ("qr", "Show QR code", "")])
        self.assertEqual(result, "qr")
        self.assertIn("Home internet", screen.frames[0])
        self.assertNotIn("1)", screen.frames[0])

    def test_escape_cancels_and_does_not_select_an_action(self):
        self.assertIsNone(menu.Terminal(Screen(["\x1b"])).choose("Device", [("delete", "Delete", "")]))

    def test_choice_focus_is_preserved_after_a_setting_changes(self):
        ui = menu.Terminal(Screen([curses.KEY_DOWN, "\n", "\n"]))
        rows = [("exit", "Internet exit", "Home internet"), ("dns", "DNS server", "1.1.1.1")]
        self.assertEqual(ui.choose("Phone", rows), "dns")
        self.assertEqual(ui.choose("Phone", rows), "dns")

    def test_saved_setting_overrides_selection_remembered_from_another_device(self):
        ui = menu.Terminal(Screen(["\n", "\n"]))
        choices = [("nord", "NordVPN", ""), ("proton", "ProtonVPN", "")]
        self.assertEqual(ui.choose("Internet exit", choices, default="proton"), "proton")
        self.assertEqual(ui.choose("Internet exit", choices, default="nord"), "nord")

    def test_search_filters_long_location_lists(self):
        screen = Screen(["/", *"Japan", "\n", "\n"])
        result = menu.Terminal(screen).choose("Countries", [("France", "France", ""), ("Japan", "Japan", "")])
        self.assertEqual(result, "Japan")

    def test_country_and_server_selection_use_provider_catalog(self):
        ui = SimpleNamespace(choose=Mock(side_effect=["France", "fr.example"]), notice="")
        api = {"BASE": Path("/tmp"), "discover": self.clients, "load_accounts": lambda: {},
               "servers": lambda *_: [{"country": "Japan", "hostname": "jp.example"},
                                        {"country": "France", "hostname": "fr.example"}]}
        values = {"vpn": "nord"}
        app = menu.App(ui, None, api)
        app.location("country", values)
        app.location("host", values)
        self.assertEqual((values["country"], values["host"]), ("France", "fr.example"))
        self.assertNotIn("jp.example", str(ui.choose.call_args.args[1]))

    def test_text_can_be_edited_and_validated_without_repeating_other_questions(self):
        screen = Screen(["\x15", *"10.10.1.106", "\n"])
        self.assertEqual(menu.Terminal(screen).text("DNS", "1.1.1.1"), "10.10.1.106")

    def test_secret_entry_never_renders_the_secret(self):
        screen = Screen([*"supersecret", "\n"])
        self.assertEqual(menu.Terminal(screen).text("Key", secret=True), "supersecret")
        self.assertNotIn("supersecret", "\n".join(screen.frames))

    def test_device_page_changes_only_selected_fields_and_updates_profile(self):
        ui = SimpleNamespace(choose=Mock(side_effect=["exit", ("direct", None), "dns", "custom", True, None]),
                             text=Mock(return_value="10.10.1.106"), notice="")
        with tempfile.TemporaryDirectory() as base:
            cfg = self.cfg(); wg.save(base, cfg)
            app = menu.App(ui, None, {"BASE": Path(base), "discover": self.clients})
            app.device("phone")
            saved = wg.load(base)["clients"]["phone"]
            self.assertEqual((saved["mode"], saved["dns"], saved["lan_access"]), ("direct", "10.10.1.106", True))
            self.assertEqual(saved["private_key"], "client-secret")
            self.assertIn("DNS = 10.10.1.106", (Path(base) / "wireguard/clients/phone.conf").read_text())
            labels = [r[1] for r in ui.choose.call_args_list[0].args[1]]
            self.assertEqual(labels[:3], ["Internet exit", "Home LAN access", "DNS server"])
            self.assertNotIn("Run", labels)

    def test_vpn_dns_and_apply_settings_from_device_page(self):
        ui = SimpleNamespace(choose=Mock(side_effect=["dns", "vpn", "apply", None]), text=Mock(), notice="")
        with tempfile.TemporaryDirectory() as base:
            cfg = self.cfg(); wg.save(base, cfg); wg.write_exports(base, cfg)
            before = (Path(base) / "wireguard/clients/phone.conf").read_text()
            menu.App(ui, None, {"BASE": Path(base), "discover": self.clients}).device("phone")
            saved = wg.load(base)["clients"]["phone"]
            self.assertEqual(saved["dns"], wg.VPN_DNS)
            self.assertIn("reset", saved)
            ui.text.assert_not_called()
            self.assertEqual((Path(base) / "wireguard/clients/phone.conf").read_text(), before)
            rows = {r[0]: r[2] for r in ui.choose.call_args_list[2].args[1]}
            self.assertEqual(rows["dns"], "VPN's DNS")
            final = {r[0]: r[2] for r in ui.choose.call_args_list[3].args[1]}
            self.assertTrue(final["apply"].startswith("✓ Applied"))

    def test_wait_applied_requires_the_saved_config_to_be_loaded(self):
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg())
            status = Path(base) / "wireguard/status.json"
            app = menu.App(SimpleNamespace(), None, {"BASE": Path(base), "discover": self.clients})
            self.applied.stop()
            try:
                status.write_text('{"config_mtime": 0, "clients": {"phone": {"routing": "ready"}}}')
                self.assertIsNone(app.wait_applied("phone", timeout=0.3))
                mtime = (Path(base) / "wireguard/config.json").stat().st_mtime
                status.write_text('{"config_mtime": %r, "clients": {"phone": {"routing": "ready"}}}' % mtime)
                self.assertEqual(app.wait_applied("phone", timeout=0.3), {"routing": "ready"})
            finally:
                self.applied.start()

    def test_exit_picker_shows_live_vpn_status(self):
        ui = SimpleNamespace(choose=Mock(side_effect=["exit", None, None]), notice="")
        states = {"nord": {"State": {"Running": True, "Health": {"Status": "healthy"}}}}
        api = {"BASE": None, "discover": self.clients, "inspect": lambda names: states,
               "state_of": lambda o: "missing" if not o else "healthy",
               "dexec": lambda name, cmd, timeout=25: "203.0.113.7"}
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg()); api["BASE"] = Path(base)
            menu.App(ui, None, api).device("phone")
            page = {r[0]: r[2] for r in ui.choose.call_args_list[0].args[1]}
            self.assertTrue(page["exit"].endswith("● Up · 203.0.113.7"))
            picker = {r[1]: r[2] for r in ui.choose.call_args_list[1].args[1]}
            self.assertEqual(picker["VPN 1 · NordVPN · Japan"], "● Up · 203.0.113.7")
            self.assertEqual(picker["VPN 4 · ProtonVPN · Switzerland"], "○ Not created")

    def test_cancelled_exit_selection_preserves_configuration(self):
        ui = SimpleNamespace(choose=Mock(side_effect=["exit", None, None]), notice="")
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg())
            path = Path(base) / "wireguard/config.json"
            before = path.read_bytes()
            menu.App(ui, None, {"BASE": Path(base), "discover": self.clients}).device("phone")
            self.assertEqual(path.read_bytes(), before)

    def test_invalid_lan_toggle_preserves_working_dns_and_policy(self):
        cfg = self.cfg(); cfg["clients"]["phone"].update(lan_access=True, dns="10.10.1.106")
        ui = SimpleNamespace(choose=Mock(side_effect=["lan", None]), notice="")
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, cfg)
            menu.App(ui, None, {"BASE": Path(base), "discover": self.clients}).device("phone")
            self.assertTrue(wg.load(base)["clients"]["phone"]["lan_access"])
            self.assertIn("needs home LAN access", ui.notice)
            self.assertNotIn("--lan", ui.notice)

    def test_provider_only_change_needs_no_profile_reimport(self):
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg())
            self.assertFalse(menu.save_device(base, "phone", {"vpn": "proton"}))
            self.assertTrue(menu.save_device(base, "phone", {"mode": "lan", "lan_access": True}))

    def test_home_screen_lists_devices_and_vpns_without_command_flags(self):
        ui = SimpleNamespace(choose=Mock(return_value=None), notice="")
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg())
            menu.App(ui, None, {"BASE": Path(base), "discover": self.clients}).home()
            rows = ui.choose.call_args.args[1]
            self.assertIn(("device", "phone"), [r[0] for r in rows])
            self.assertIn(("vpn", "nord"), [r[0] for r in rows])
            self.assertNotIn("--", str(rows))

    def test_argument_builder_preserves_spaces_repeated_values_and_booleans(self):
        p = argparse.ArgumentParser()
        p.add_argument("folder"); p.add_argument("--service", action="append")
        p.add_argument("--dry-run", action="store_true")
        args = menu.build_args(p, {"folder": "/tmp/my app", "service": ["web", "worker"], "dry_run": True})
        parsed = p.parse_args(args)
        self.assertEqual(parsed.folder, "/tmp/my app")
        self.assertEqual(parsed.service, ["web", "worker"])
        self.assertTrue(parsed.dry_run)

    def test_advanced_form_keeps_missing_earlier_positional_from_being_misparsed(self):
        parser = argparse.ArgumentParser(); sub = parser.add_subparsers()
        p = sub.add_parser("attach"); p.add_argument("folder", nargs="?"); p.add_argument("vpn", nargs="?")
        ui = SimpleNamespace(choose=Mock(side_effect=["__save__", None]), notice="")
        runner = Mock()
        menu.App(ui, parser, {"BASE": Path("/tmp"), "discover": self.clients}, runner).form("Attach", ["attach"], {"vpn": "nord"})
        runner.assert_not_called()
        self.assertIn("Application folder", ui.notice)

    def test_failed_action_remains_on_the_form_with_its_settings(self):
        parser = argparse.ArgumentParser(); sub = parser.add_subparsers()
        sub.add_parser("countries").add_argument("vpn")
        ui = SimpleNamespace(choose=Mock(side_effect=["__save__", None]), notice="")
        runner = Mock(return_value=1)
        result = menu.App(ui, parser, {"BASE": Path("/tmp"), "discover": self.clients}, runner).form("Countries", ["countries"], {"vpn": "nord"})
        self.assertFalse(result)
        runner.assert_called_once_with(["countries", "nord"])
        self.assertIn("did not complete", ui.notice)
        self.assertEqual(ui.choose.call_count, 2)

    def test_empty_installation_home_and_provider_pages_have_creation_actions(self):
        ui = SimpleNamespace(choose=Mock(side_effect=[None, None]), notice="")
        with tempfile.TemporaryDirectory() as base:
            app = menu.App(ui, None, {"BASE": Path(base), "discover": lambda: [], "load_accounts": lambda: {}})
            app.home(); app.providers()
            home = ui.choose.call_args_list[0].args[1]
            self.assertIn(("create", None), [r[0] for r in home])
            self.assertIn("__add__", [r[0] for r in ui.choose.call_args_list[1].args[1]])

    def test_breadcrumb_follows_pages_pickers_and_back(self):
        # home > phone > Internet exit > search, then back out one level at a time
        screen = Screen(["\n", "\n", "/", "\n", "q", "q", "q"])
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg())
            ui = menu.Terminal(screen)
            menu.App(ui, None, {"BASE": Path(base), "discover": self.clients}).home()
        titles = [f.split("\n")[0].strip() for f in screen.frames]
        self.assertEqual(titles, ["VPNize", "VPNize › phone", "VPNize › phone › Internet exit",
                                  "VPNize › phone › Internet exit › Search", "VPNize › phone › Internet exit",
                                  "VPNize › phone", "VPNize"])
        self.assertEqual(ui.trail, [])

    def test_devices_are_listed_alphabetically(self):
        ui = SimpleNamespace(choose=Mock(return_value=None), notice="")
        with tempfile.TemporaryDirectory() as base:
            cfg = self.cfg()
            for i, name in enumerate(("Tablet", "laptop"), 3):
                cfg["clients"][name] = dict(cfg["clients"]["phone"], address=f"10.77.0.{i}", public_key=f"key-{i}")
            wg.save(base, cfg)
            app = menu.App(ui, None, {"BASE": Path(base), "discover": self.clients})
            app.home(); app.devices()
        home, devices = [c.args[1] for c in ui.choose.call_args_list]
        self.assertEqual([r[1] for r in home if r[0] and r[0][0] == "device"], ["laptop", "phone", "Tablet"])
        self.assertEqual([r[0] for r in devices], ["laptop", "phone", "Tablet", "__add__"])

    def test_read_only_commands_stay_in_the_menu(self):
        for args in (["status", "nord"], ["logs", "nord", "-n", "50"], ["app", "/a", "ip"], ["wireguard", "logs"], ["help"]):
            self.assertIsNotNone(menu.view_title(args), args)
        for args in (["logs", "nord", "--follow"], ["rotate", "nord"], ["app", "/a", "update"], ["wireguard", "up"],
                     ["wireguard", "client", "rm", "x"], ["edit", "nord"], ["install"]):
            self.assertIsNone(menu.view_title(args), args)

    def test_view_scrolls_and_strips_colors(self):
        screen = Screen([curses.KEY_END, "q"], height=12)
        menu.Terminal(screen).view("Logs", "\n".join(f"\x1b[32mline {i}\x1b[0m" for i in range(1, 11)))
        self.assertIn("   line 1\n", screen.frames[0])
        self.assertIn("1-4 of 10", screen.frames[0])
        self.assertIn("line 10", screen.frames[1])
        self.assertNotIn("\x1b", screen.frames[0])

    def test_home_and_end_sequences_are_not_taken_for_escape(self):
        for sequence, key in (("\x1b[4~", curses.KEY_END), ("\x1b[1~", curses.KEY_HOME), ("\x1bOF", curses.KEY_END),
                              ("\x1b[5~", curses.KEY_PPAGE), ("\x1b[A", curses.KEY_UP), ("\x1b", "\x1b")):
            self.assertEqual(menu.Terminal(Screen(sequence)).key(), key, sequence)

    def test_view_wraps_long_lines(self):
        screen = Screen(["q"], width=46)
        menu.Terminal(screen).view("Logs", "a" * 40 + "END")
        self.assertIn("   " + "a" * 40 + "\n   END", screen.frames[0])

    def live(self, base, **changes):
        now = menu.time.time()
        d = {"connected": True, "since": now - 8040, "ended": None, "handshake": now - 20, "last_data": now - 5,
             "endpoint": "203.0.113.9:4000", "up": 3000, "down": 5000000, "start_up": 952, "start_down": 0,
             "first_tracked": now - 90000, "up_rate": 0, "down_rate": 2048, **changes}
        (Path(base) / "wireguard/devices.json").write_text(menu.json.dumps({"updated": now, "clients": {"phone": d}}))

    def test_live_status_updates_while_the_page_is_open(self):
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg()); self.live(base)
            screen = Screen([])
            def keys():
                self.live(base, connected=False)
                raise curses.error("timeout")
            events = iter([keys, lambda: "q"])
            screen.get_wch = lambda: next(events)()
            menu.App(menu.Terminal(screen), None, {"BASE": Path(base), "discover": self.clients}).live_status()
        self.assertRegex(screen.frames[0], r"phone +● 2h 14m +4\.8 MB +2\.0 KB +↓ 2\.0 KB/s")
        self.assertIn("○ Last seen 5s ago", screen.frames[1])

    def test_device_and_home_pages_show_the_connection(self):
        ui = SimpleNamespace(choose=Mock(return_value=None), notice="")
        with tempfile.TemporaryDirectory() as base:
            wg.save(base, self.cfg()); self.live(base)
            app = menu.App(ui, None, {"BASE": Path(base), "discover": self.clients})
            app.home(); app.device("phone")
        home, device = [{r[1]: r[2] for r in c.args[1]} for c in ui.choose.call_args_list]
        self.assertEqual(home["phone"], "● 2h 14m · NordVPN / Japan")
        self.assertTrue(home["Live status"].startswith("1 of 1 connected"))
        self.assertIn("Connected for 2h 14m", device["Status"])
        self.assertEqual(device["Connected from"], "203.0.113.9:4000")

    def test_breadcrumb_drops_outer_pages_when_narrow(self):
        screen = Screen(["\x1b"], width=40)
        ui = menu.Terminal(screen)
        ui.trail = ["VPNize", "a-rather-long-device-name"]
        ui.choose("Internet exit", [("a", "A", "")])
        self.assertEqual(screen.frames[0].split("\n")[0].strip(), "… › Internet exit")


if __name__ == "__main__":
    unittest.main()
