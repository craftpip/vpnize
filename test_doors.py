from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest

g = runpy.run_path(str(Path(__file__).with_name("vpnize_cli.py")))


def ctr(cid, name, project=None, mode="bridge", nets=(), bindings=None, cmd=(), aliases=()):
    return {"Id": cid, "Name": "/" + name, "State": {"Status": "running", "Running": True},
            "Config": {"Labels": {"com.docker.compose.project": project} if project else {},
                       "Entrypoint": None, "Cmd": list(cmd), "Hostname": cid[:12]},
            "HostConfig": {"NetworkMode": mode, "PortBindings": bindings or {}},
            "NetworkSettings": {"Networks": {n: {"Aliases": list(aliases), "DNSNames": [name, *aliases],
                                                 "IPAddress": "10.9.0.2"} for n in nets}}}


class DoorTests(unittest.TestCase):
    def setUp(self):
        self.vpn = ctr("a" * 64, "vpn1", nets=["vpn1_default"], aliases=["gluetun"])
        self.app = ctr("b" * 64, "app", project="app", mode="container:vpn1")
        self.clients = [SimpleNamespace(container="vpn1")]

    def test_socat_door_maps_host_ports_to_ports_inside_the_vpn(self):
        door = ctr("c" * 64, "app-door", project="app", nets=["vpn1_default"],
                   bindings={"2222/tcp": [{"HostIp": "", "HostPort": "2222"}],
                             "8080/tcp": [{"HostIp": "", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}]},
                   cmd=["sh", "-c", "socat TCP-LISTEN:2222,fork TCP:gluetun:22 & socat TCP4-LISTEN:8080,fork TCP:10.9.0.2:80"])
        doors = g["vpn_doors"](self.clients, [self.vpn, self.app, door])["vpn1"]
        self.assertEqual([g["door_port_str"](p) for p in doors[0]["ports"]], ["2222→22", "8080→80"])

    def test_unknown_forwarder_still_reports_its_host_ports(self):
        door = ctr("c" * 64, "app-proxy", project="app", nets=["vpn1_default"],
                   bindings={"443/tcp": [{"HostIp": "", "HostPort": "8443"}]}, cmd=["nginx"])
        doors = g["vpn_doors"](self.clients, [self.vpn, self.app, door])["vpn1"]
        self.assertEqual(g["door_port_str"](doors[0]["ports"][0]), "8443→?")

    def test_unrelated_containers_on_the_vpn_network_are_not_doors(self):
        other = ctr("d" * 64, "web", project="other", nets=["vpn1_default"],
                    bindings={"80/tcp": [{"HostIp": "", "HostPort": "80"}]})
        no_ports = ctr("e" * 64, "db", project="app", nets=["vpn1_default"])
        self.assertEqual(g["vpn_doors"](self.clients, [self.vpn, self.app, other, no_ports]), {})


if __name__ == "__main__":
    unittest.main()
