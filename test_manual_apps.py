import unittest
from unittest.mock import Mock

import vpnize_menu as menu


class ManualAppsTests(unittest.TestCase):
    def test_apps_page_lists_manual_and_orphaned_apps_from_every_vpn(self):
        manual = [{"project": "torrents", "vpn": "gluetun-proton1", "services": ["web"], "containers": ["torrents"],
                   "states": ["running"], "dir": "/srv/torrents"},
                  {"project": "dev", "vpn": "gluetun-nordvpn1", "services": ["dev"], "containers": ["dev"],
                   "states": ["running"], "dir": "/srv/dev"},
                  {"project": "old", "vpn": None, "services": ["old"], "containers": ["old"],
                   "states": ["exited"], "dir": ""}]
        api = {"BASE": "/tmp", "discover": lambda: [], "manual_apps": lambda clients: manual,
               "load_apps": lambda: {"/srv/app": {"project": "app", "vpn": "gluetun-nordvpn2"}}}
        ui = Mock(); ui.choose = Mock(return_value=None)
        menu.App(ui, None, api).apps()
        rows = ui.choose.call_args.args[1]
        self.assertEqual([r[1] for r in rows], ["app", "torrents", "dev", "old", "Attach an application"])
        self.assertIn("own compose file", rows[1][2])
        self.assertIn("gone", rows[3][2])


if __name__ == "__main__":
    unittest.main()
