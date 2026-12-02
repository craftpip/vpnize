import unittest
from unittest.mock import Mock

import vpnize_menu as menu

MANUAL = [{"project": "torrents", "vpn": "gluetun-proton1", "services": ["web"], "containers": ["torrents"],
           "states": ["running"], "dir": "/srv/torrents"},
          {"project": "dev", "vpn": "gluetun-nordvpn1", "services": ["dev"], "containers": ["dev"],
           "states": ["running"], "dir": "/srv/dev"},
          {"project": "old", "vpn": None, "services": ["old"], "containers": ["old"],
           "states": ["exited"], "dir": "/gone"}]


def api(hidden):
    return {"BASE": "/tmp", "discover": lambda: [],
            "manual_apps": lambda clients, hidden=False: [m for m in MANUAL if hidden or m["project"] not in store],
            "load_hidden": lambda: set(store), "save_hidden": lambda names: (store.clear(), store.update(names)),
            "load_apps": lambda: {"/srv/app": {"project": "app", "vpn": "gluetun-nordvpn2"}}} if (store := hidden) is not None else None


class ManualAppsTests(unittest.TestCase):
    def test_apps_page_lists_manual_and_orphaned_apps_from_every_vpn(self):
        ui = Mock(); ui.choose = Mock(return_value=None)
        menu.App(ui, None, api(set())).apps()
        rows = ui.choose.call_args.args[1]
        self.assertEqual([r[1] for r in rows], ["app", "torrents", "dev", "old", "Attach an application"])
        self.assertIn("own compose file", rows[1][2])
        self.assertIn("gone", rows[3][2])

    def test_orphan_can_be_removed_from_the_list_and_shown_again(self):
        hidden = set()
        ui = Mock()
        # open the orphan, choose "Remove from list", then leave the page
        ui.choose = Mock(side_effect=["manual:old", "hide", None])
        menu.App(ui, None, api(hidden)).apps()
        self.assertEqual(hidden, {"old"})
        page = [r[0] for r in ui.choose.call_args_list[1].args[1]]
        self.assertNotIn("restart", page)  # its VPN container is gone
        self.assertIn("hide", page)
        rows = ui.choose.call_args_list[2].args[1]
        self.assertNotIn("old", [r[1] for r in rows])
        self.assertEqual(rows[-1][0], "__hidden__")
        # bring it back
        ui.choose = Mock(side_effect=["__hidden__", "old", None])
        menu.App(ui, None, api(hidden)).apps()
        self.assertEqual(hidden, set())


if __name__ == "__main__":
    unittest.main()
