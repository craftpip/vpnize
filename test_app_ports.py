from pathlib import Path
import runpy
import unittest


class AppPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(Path(__file__).with_name("vpnize_cli.py")))

    def sync(self, current, owned, desired, firewall):
        parse = self.api["parse_port"]
        return self.api["sync_app_ports"](list(map(parse, current)), owned, list(map(parse, desired)), firewall)

    def test_add_remove_and_same_host_target_change_preserve_other_apps(self):
        entries, fw, changed = self.sync(["8080:80", "8081:81", "9000:81"], {(8080, "tcp"), (8081, "tcp")},
                                          ["8080:82", "8082:83"], [80, 81, 777])
        self.assertEqual([self.api["port_str"](p) for p in entries], ["9000:81", "8080:82", "8082:83"])
        self.assertEqual(fw, [81, 777, 82, 83])
        self.assertTrue(changed)

    def test_removing_all_owned_ports_keeps_unrelated_mapping_and_firewall(self):
        entries, fw, changed = self.sync(["8080:80", "9000:90"], {(8080, "tcp")}, [], [80, 90, 777])
        self.assertEqual([self.api["port_str"](p) for p in entries], ["9000:90"])
        self.assertEqual(fw, [90, 777])
        self.assertTrue(changed)

    def test_unchanged_mapping_does_not_request_recreation(self):
        _, _, changed = self.sync(["8080:80/udp"], {(8080, "udp")}, ["8080:80/udp"], [80])
        self.assertFalse(changed)

    def test_binding_change_is_detected(self):
        entries, fw, changed = self.sync(["8080:80"], {(8080, "tcp")}, ["127.0.0.1:8080:80"], [80])
        self.assertTrue(changed)
        self.assertEqual(entries[0]["ip"], "127.0.0.1")
        self.assertEqual(fw, [80])


if __name__ == "__main__":
    unittest.main()
