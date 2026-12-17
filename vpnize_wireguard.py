"""WireGuard ingress and per-peer, fail-closed Gluetun gateways for VPNize."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

INTERFACE = "vpnize-wg"
UNIT = "vpnize-wireguard.service"
CHAIN = "VPNIZE-WG"
INPUT_CHAIN = "VPNIZE-WG-IN"
RETURN_CHAIN = "VPNIZE-WG-RETURN"
DNS_CHAIN = "VPNIZE-WG-DNS"
NAT_CHAIN = "VPNIZE-WG-NAT"
RUNTIME = Path("/run/vpnize-wireguard-runtime.json")
# Special per-device DNS value: the resolver inside the device's VPN container.
VPN_DNS = "vpn"
# Connection-mark bits that tag each device's connections with its settings generation.
# When settings change, connections from an older generation are reset, so apps reconnect
# on the new route instead of carrying on through the old one.
CONN_MASK = 0x0F000000
# WireGuard has no "disconnected" event. An active device renews its handshake about every
# two minutes, so one without a handshake for this many seconds counts as disconnected.
ONLINE_SECONDS = 180


def require(*cmds):
    import shutil
    miss = [c for c in cmds if not shutil.which(c)]
    if miss:
        raise ValueError(f"missing {', '.join(miss)}; install with `vpnize install --deps`")


def command(*args, check=True, input=None):
    p = subprocess.run(list(map(str, args)), input=input, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if check and p.returncode:
        # Never include stdin: WireGuard keys are passed there.
        raise RuntimeError(f"{args[0]} failed: {p.stderr.strip()}")
    return p


def authorize():
    """Let sudo ask for a password once, in a terminal; the commands below then use `sudo -n`."""
    if os.geteuid() and sys.stdin.isatty() and command("sudo", "-n", "true", check=False).returncode:
        if subprocess.run(["sudo", "true"]).returncode:
            raise RuntimeError("administrator rights are needed (sudo)")


def private_write(path, text):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load(base):
    path = Path(base) / "wireguard" / "config.json"
    if not path.exists():
        raise ValueError("WireGuard is not configured; run `vpnize wireguard create`")
    return json.loads(path.read_text())


def dependents(base, container):
    if not (Path(base) / "wireguard" / "config.json").exists():
        return []
    return [name for name, peer in load(base)["clients"].items()
            if peer.get("mode", "vpn") == "vpn" and peer.get("vpn") == container]


def save(base, cfg):
    private_write(Path(base) / "wireguard" / "config.json", json.dumps(cfg, indent=2) + "\n")


def validate(cfg):
    interface = ipaddress.IPv4Interface(cfg["address"])
    network = interface.network
    if not 16 <= network.prefixlen <= 29 or interface.ip in (network.network_address, network.broadcast_address):
        raise ValueError("Use a valid server host address in a /16 through /29 subnet")
    if len(cfg["clients"]) > 6000:
        raise ValueError("At most 6000 WireGuard clients are supported")
    addresses, keys = {str(interface.ip)}, set()
    lans = [ipaddress.IPv4Network(n, strict=True) for n in cfg.get("lan_subnets", [])]
    for lan in lans:
        if not lan.is_private or lan.prefixlen < 8 or lan.overlaps(network):
            raise ValueError("LAN subnets must be private IPv4 networks distinct from the WireGuard subnet")
    for peer in cfg["clients"].values():
        address = ipaddress.IPv4Address(peer["address"])
        if (address not in network or address in (network.network_address, network.broadcast_address)
                or str(address) in addresses or peer["public_key"] in keys):
            raise ValueError("WireGuard clients must have unique keys and unique host addresses in the server subnet")
        addresses.add(str(address))
        keys.add(peer["public_key"])
        mode = peer.get("mode", "vpn")
        if mode not in ("lan", "direct", "vpn") or (mode == "vpn" and not peer.get("vpn")):
            raise ValueError("Choose lan, direct, or vpn mode; vpn mode needs a VPN assignment")
        if lan_enabled(peer) and not lans:
            raise ValueError("Configure home LAN subnets first: `vpnize wireguard config --lan-subnet CIDR`")
        dns = effective_dns(cfg, peer)
        if dns:
            dns_ip = ipaddress.IPv4Address(dns)
            if mode == "lan" and not any(dns_ip in n for n in lans):
                raise ValueError("LAN-only DNS must be inside a configured LAN subnet, or use --dns auto")
            if not lan_enabled(peer) and any(dns_ip in n for n in lans):
                raise ValueError("LAN DNS requires --lan on")


def lan_enabled(peer):
    return peer.get("mode", "vpn") == "lan" or peer.get("lan_access", False)


def client_dns(cfg, peer):
    if "dns" in peer:
        return peer["dns"]
    return None if peer.get("mode", "vpn") == "lan" else cfg["dns"]


def effective_dns(cfg, peer):
    """The resolver written to the profile. VPN DNS is reached by redirecting port 53, so the
    profile keeps the server default (or the device default for LAN-only)."""
    dns = client_dns(cfg, peer)
    if dns == VPN_DNS:
        return None if peer.get("mode", "vpn") == "lan" else cfg["dns"]
    return dns


def dns_label(cfg, peer):
    dns = client_dns(cfg, peer)
    if dns == VPN_DNS:
        return "VPN's DNS" if peer.get("mode", "vpn") == "vpn" else f"VPN's DNS (inactive, using {effective_dns(cfg, peer) or 'device default'})"
    return dns or "Device default"


def allowed_ips(cfg, peer):
    lans = [ipaddress.IPv4Network(n) for n in cfg.get("lan_subnets", [])]
    server = str(ipaddress.ip_interface(cfg["address"]).ip) + "/32"
    if peer.get("mode", "vpn") == "lan":
        return [str(n) for n in lans] + [server]
    routes = [ipaddress.IPv4Network("0.0.0.0/0")]
    if not lan_enabled(peer):
        for lan in lans:
            remaining = []
            for route in routes:
                if route.subnet_of(lan):
                    continue
                remaining.extend(route.address_exclude(lan) if lan.subnet_of(route) else [route])
            routes = remaining
    return [str(n) for n in ipaddress.collapse_addresses(routes)] + ["::/0"]


def write_exports(base, cfg):
    for name, peer in cfg["clients"].items():
        if peer.get("private_key"):
            private_write(Path(base) / "wireguard" / "clients" / f"{name}.conf", profile(cfg, peer))


def keypair():
    private = command("wg", "genkey").stdout.strip()
    return private, command("wg", "pubkey", input=private + "\n").stdout.strip()


def parse_conf(text):
    sections = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("["):
            sections.append((line.strip("[]"), {}))
        elif "=" in line and sections:
            k, v = line.split("=", 1)
            sections[-1][1][k.strip()] = v.strip()
    return sections


def root_read(path):
    return command("sudo", "-n", "python3", "-c",
                   "from pathlib import Path; import sys; print(Path(sys.argv[1]).read_text())", path).stdout


def profile(cfg, peer):
    if not peer.get("private_key"):
        raise ValueError("This imported peer has no saved private key; retain its existing device profile")
    dns = effective_dns(cfg, peer)
    return (f"[Interface]\nPrivateKey = {peer['private_key']}\nAddress = {peer['address']}/32\n"
            + (f"DNS = {dns}\n" if dns else "")
            + f"MTU = 1280\n\n[Peer]\nPublicKey = {cfg['public_key']}\n"
            + (f"PresharedKey = {peer['preshared_key']}\n" if peer.get("preshared_key") else "")
            + f"Endpoint = {cfg['endpoint']}:{cfg['port']}\nAllowedIPs = {', '.join(allowed_ips(cfg, peer))}\nPersistentKeepalive = 25\n")


def server_conf(cfg):
    text = f"[Interface]\nPrivateKey = {cfg['private_key']}\nListenPort = {cfg['port']}\n"
    for peer in cfg["clients"].values():
        text += f"\n[Peer]\nPublicKey = {peer['public_key']}\nAllowedIPs = {peer['address']}/32\n"
        if peer.get("preshared_key"):
            text += f"PresharedKey = {peer['preshared_key']}\n"
    return text


def vpn_slot(cfg, container):
    gateways = cfg.setdefault("gateways", {})
    if container not in gateways:
        used = set(gateways.values())
        slot = next((n for n in range(1, 64) if n not in used), None)
        if slot is None:
            raise ValueError("At most 63 VPN gateways are supported")
        gateways[container] = slot
    return gateways[container]


def install(base):
    module = Path(__file__).resolve()
    # Quote systemd arguments, including percent specifiers.
    def quote(s):
        return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'
    unit = ("[Unit]\nDescription=VPNize WireGuard server and per-client VPN routing\n"
            "After=network-online.target docker.service\nWants=network-online.target docker.service\n\n"
            "[Service]\nType=simple\nUMask=0077\n"
            f"ExecStart={quote(sys.executable)} {quote(module)} --daemon {quote(Path(base).resolve())}\n"
            f"ExecStopPost={quote(sys.executable)} {quote(module)} --cleanup {quote(Path(base).resolve())}\n"
            "Restart=on-failure\nRestartSec=3\nTimeoutStopSec=30\n\n[Install]\nWantedBy=multi-user.target\n")
    command("sudo", "-n", "tee", f"/etc/systemd/system/{UNIT}", input=unit)
    command("sudo", "-n", "systemctl", "daemon-reload")
    command("sudo", "-n", "systemctl", "enable", UNIT)


def menu(args, base, api):
    from vpnize_menu import device_menu
    return device_menu(args, base, api)


def client_command(args, base, api):
    cfg = load(base)
    name = args.name
    action = args.client_action
    if action == "ls":
        rows = [[n, p["address"], p.get("mode", "vpn"),
                 p.get("vpn", "-") if p.get("mode", "vpn") == "vpn" else "home" if p.get("mode") == "direct" else "-",
                 "on" if lan_enabled(p) else "off", dns_label(cfg, p).lower() if client_dns(cfg, p) == VPN_DNS else client_dns(cfg, p) or "device default"]
                for n, p in cfg["clients"].items()]
        api["table"](["CLIENT", "ADDRESS", "MODE", "EXIT", "LAN", "DNS"], rows)
        return
    if not name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", name):
        raise ValueError("Supply a client name using letters, numbers, underscores or hyphens")
    if action == "add":
        if name in cfg["clients"]:
            raise ValueError(f"Client {name} already exists")
        if args.vpn and args.mode in ("lan", "direct"):
            raise ValueError("--vpn can only be used with VPN mode")
        network = ipaddress.ip_interface(cfg["address"]).network
        used = {p["address"] for p in cfg["clients"].values()} | {cfg["address"].split("/")[0]}
        address = next((str(ip) for ip in network.hosts() if str(ip) not in used), None)
        if address is None:
            raise ValueError("WireGuard client subnet is full")
        private, public = keypair()
        cfg["clients"][name] = {"address": address, "private_key": private,
                                "public_key": public, "mode": args.mode or "vpn"}
        if cfg["clients"][name]["mode"] == "vpn":
            vpn = api["pick_vpn"](api["discover"](), args.vpn)
            cfg["clients"][name]["vpn"] = vpn.container
            vpn_slot(cfg, vpn.container)
    elif name not in cfg["clients"]:
        raise ValueError(f"Unknown client {name}")
    elif action == "route":
        vpn = api["pick_vpn"](api["discover"](), args.vpn)
        cfg["clients"][name]["lan_access"] = lan_enabled(cfg["clients"][name])
        cfg["clients"][name]["vpn"] = vpn.container
        cfg["clients"][name]["mode"] = "vpn"
        vpn_slot(cfg, vpn.container)
    elif action == "config":
        if not any(getattr(args, k, None) is not None for k in ("mode", "vpn", "lan", "dns")):
            p = cfg["clients"][name]
            print(json.dumps({"client": name, "mode": p.get("mode", "vpn"), "vpn": p.get("vpn"),
                              "lan": lan_enabled(p), "dns": client_dns(cfg, p),
                              "allowed_ips": allowed_ips(cfg, p)}, indent=2))
            return
        p = cfg["clients"][name]
        if args.mode:
            p["lan_access"] = lan_enabled(p)
            p["mode"] = args.mode
            if args.mode == "lan":
                p["lan_access"] = True
        if args.vpn:
            if args.mode and args.mode != "vpn":
                raise ValueError("--vpn can only be used with VPN mode")
            vpn = api["pick_vpn"](api["discover"](), args.vpn)
            p["lan_access"] = lan_enabled(p)
            p["mode"], p["vpn"] = "vpn", vpn.container
            vpn_slot(cfg, vpn.container)
        if p.get("mode", "vpn") == "vpn" and not p.get("vpn"):
            vpn = api["pick_vpn"](api["discover"](), None)
            p["vpn"] = vpn.container
            vpn_slot(cfg, vpn.container)
    elif action == "rm":
        del cfg["clients"][name]
        export = Path(base) / "wireguard" / "clients" / f"{name}.conf"
        export.unlink(missing_ok=True)
    elif action in ("show", "export"):
        text = profile(cfg, cfg["clients"][name])
        if args.qr:
            require("qrencode")
            p = subprocess.run(["qrencode", "-t", "ANSIUTF8"], input=text, text=True)
            if p.returncode:
                raise RuntimeError("qrencode failed")
        elif args.output:
            private_write(Path(args.output).expanduser(), text)
            print(f"Profile written to {args.output}")
        else:
            print(text, end="")
        return
    if action in ("add", "config"):
        p = cfg["clients"][name]
        if args.lan is not None:
            if p.get("mode") == "lan" and args.lan == "off":
                raise ValueError("LAN-only mode requires LAN access")
            p["lan_access"] = args.lan == "on"
        if args.dns is not None:
            if args.dns == "auto":
                p.pop("dns", None)
            elif args.dns == VPN_DNS:
                p["dns"] = VPN_DNS
            else:
                p["dns"] = str(ipaddress.IPv4Address(args.dns))
    validate(cfg)
    save(base, cfg)
    write_exports(base, cfg)
    if action == "add":
        dest = Path(base) / "wireguard" / "clients" / f"{name}.conf"
        print(f"Created {name}; profile: {dest}")
    else:
        print(f"Saved {action} for {name}")
    print("The running controller applies changes within 3 seconds; use `vpnize wireguard status` to verify.")
    if action in ("add", "config"):
        print("Import the updated profile on the device when mode, LAN routing, or DNS changes.")


def create(args, base, api):
    if (Path(base) / "wireguard" / "config.json").exists():
        raise ValueError("WireGuard configuration already exists")
    endpoint = args.endpoint or api["ask"]("Public hostname or IP (without port)")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", endpoint):
        raise ValueError("Endpoint must be an IPv4 address or hostname, without port")
    address = str(ipaddress.IPv4Interface(args.subnet))
    if not 16 <= ipaddress.ip_interface(address).network.prefixlen <= 29:
        raise ValueError("Use a client subnet between /16 and /29")
    private, public = keypair()
    cfg = {"endpoint": endpoint, "port": args.port, "address": address,
           "dns": str(ipaddress.IPv4Address(args.dns)), "private_key": private,
           "public_key": public, "clients": {}, "gateways": {},
           "lan_subnets": args.lan_subnet or []}
    if args.import_config:
        sections = parse_conf(root_read(args.import_config))
        interface = next(d for name, d in sections if name == "Interface")
        cfg["private_key"] = interface["PrivateKey"]
        cfg["public_key"] = command("wg", "pubkey", input=cfg["private_key"] + "\n").stdout.strip()
        cfg["address"] = str(ipaddress.IPv4Interface(interface["Address"].split(",")[0].strip()))
        cfg["port"] = int(interface.get("ListenPort", args.port))
        vpn = api["pick_vpn"](api["discover"](), args.vpn)
        vpn_slot(cfg, vpn.container)
        profiles = {}
        if args.clients_dir:
            raw = command("sudo", "-n", "python3", "-c",
                          "import json,sys; from pathlib import Path; print(json.dumps({p.stem:p.read_text() for p in Path(sys.argv[1]).glob('*.conf')}))",
                          args.clients_dir).stdout
            profiles = json.loads(raw)
        for n, (_, data) in enumerate((s for s in sections if s[0] == "Peer"), 1):
            addr = str(ipaddress.IPv4Interface(data["AllowedIPs"]).ip)
            peer = {"address": addr, "public_key": data["PublicKey"], "vpn": vpn.container}
            if data.get("PresharedKey"):
                peer["preshared_key"] = data["PresharedKey"]
            name = f"imported-{n}"
            for candidate, text in profiles.items():
                section = dict(parse_conf(text)).get("Interface", {})
                key = section.get("PrivateKey")
                if key and command("wg", "pubkey", input=key + "\n").stdout.strip() == peer["public_key"]:
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", candidate):
                        name = candidate
                    peer["private_key"] = key
            cfg["clients"][name] = peer
    if not 1 <= cfg["port"] <= 65535:
        raise ValueError("Port out of range")
    validate(cfg)
    network = ipaddress.ip_interface(cfg["address"]).network
    for route in json.loads(command("ip", "-json", "route", "show", "table", "main").stdout):
        dst = route.get("dst", "default")
        if dst != "default" and network.overlaps(ipaddress.ip_network(dst, strict=False)):
            raise ValueError(f"WireGuard subnet overlaps the existing route {dst}; stop the old server or choose another subnet")
    save(base, cfg)
    for name, peer in cfg["clients"].items():
        if peer.get("private_key"):
            private_write(Path(base) / "wireguard" / "clients" / f"{name}.conf", profile(cfg, peer))
    print(f"Configured WireGuard on UDP {cfg['port']} with {len(cfg['clients'])} imported clients.")
    print("Start with `vpnize wireguard up`.")


def cli(args, api):
    base = api["BASE"]
    try:
        action = args.wg_action
        if action in ("create", "up"):
            require("sudo", "wg", "iptables", "iptables-restore", "nsenter")
        if action in ("up", "down", "logs", "status") or (action == "create" and args.import_config):
            authorize()
        if action is None or (action == "client" and args.client_action is None):
            from vpnize_menu import run_menu
            run_menu(args._menu_parser, api, ["wireguard"] + (["client"] if action == "client" else []))
        elif action == "menu":
            menu(args, base, api)
        elif (action == "client" and args.client_action == "config"
              and not any(getattr(args, k, None) is not None for k in ("mode", "vpn", "lan", "dns"))
              and api["interactive"]()):
            menu(args, base, api)
        elif action == "create":
            create(args, base, api)
        elif action == "config":
            cfg = load(base)
            if args.lan_subnet is None and args.dns is None:
                print(json.dumps({"lan_subnets": cfg.get("lan_subnets", []), "dns": cfg["dns"]}, indent=2))
                return
            if args.lan_subnet is not None:
                cfg["lan_subnets"] = [str(ipaddress.IPv4Network(n, strict=True)) for n in args.lan_subnet]
            if args.dns is not None:
                cfg["dns"] = str(ipaddress.IPv4Address(args.dns))
            validate(cfg)
            save(base, cfg)
            write_exports(base, cfg)
            print("Settings saved and client exports refreshed. Re-import profiles affected by DNS or LAN route changes.")
        elif action == "client":
            client_command(args, base, api)
        elif action == "up":
            load(base)
            install(base)
            command("sudo", "-n", "systemctl", "start", UNIT)
            for _ in range(15):
                if command("sudo", "-n", "wg", "show", INTERFACE, "listen-port", check=False).returncode == 0:
                    print("WireGuard controller started; use `vpnize wireguard status` to verify routing.")
                    break
                time.sleep(1)
            else:
                raise RuntimeError("WireGuard did not start; inspect `vpnize wireguard logs`")
        elif action == "down":
            command("sudo", "-n", "systemctl", "disable", "--now", UNIT)
            print("WireGuard stopped; configuration preserved.")
        elif action == "logs":
            subprocess.run(["sudo", "-n", "journalctl", "-u", UNIT, "-n", "50", "--no-pager"])
        else:
            cfg = load(base)
            state = command("systemctl", "is-active", UNIT, check=False).stdout.strip()
            print(f"WireGuard: {state}; endpoint {cfg['endpoint']}:{cfg['port']}; interface {INTERFACE}")
            p = command("sudo", "-n", "wg", "show", INTERFACE, check=False)
            print(p.stdout or p.stderr, end="")
            runtime = Path(base) / "wireguard" / "status.json"
            if runtime.exists():
                print(runtime.read_text(), end="")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        api["fail"](str(e))


def add_parser(sub, api=None):
    p = sub.add_parser("wireguard", aliases=["wg"], help="WireGuard server and per-device VPN routing")
    p.set_defaults(fn=lambda args, clients: cli(args, api))
    p.set_defaults(_menu_parser=p)
    s = p.add_subparsers(dest="wg_action")
    s.add_parser("menu", help="interactive device routing, LAN and DNS configuration").add_argument("name", nargs="?")
    c = s.add_parser("create", help="configure a WireGuard ingress server")
    c.add_argument("--endpoint", help="public hostname/IP without port")
    c.add_argument("--port", type=int, default=51820)
    c.add_argument("--subnet", default="10.77.0.1/24", help="server address/prefix")
    c.add_argument("--dns", default="1.1.1.1", help="IPv4 resolver, reached through the selected VPN")
    c.add_argument("--lan-subnet", action="append", help="home LAN CIDR (repeatable)")
    c.add_argument("--import-config", help="existing wg-quick config; keys, addresses and peers only")
    c.add_argument("--clients-dir", help="import matching client private keys from this directory")
    c.add_argument("--vpn", help="VPN assigned to imported peers")
    for action in ("up", "down", "status", "logs"):
        s.add_parser(action)
    c = s.add_parser("config", help="show or set default DNS and home LAN subnets")
    c.add_argument("--lan-subnet", action="append", help="replace the LAN list (repeatable)")
    c.add_argument("--dns", help="default IPv4 DNS server, including a LAN Pi-hole address")
    c = s.add_parser("client")
    c.set_defaults(_menu_parser=c)
    cs = c.add_subparsers(dest="client_action")
    for action in ("ls", "add", "config", "rm", "route", "show", "export"):
        cp = cs.add_parser(action)
        cp.set_defaults(name=None, vpn=None, qr=False, output=None)
        if action != "ls":
            cp.add_argument("name", **({"nargs": "?"} if action == "config" else {}))
        if action in ("add", "config"):
            cp.add_argument("--vpn", help="VPN number/name")
            cp.add_argument("--mode", choices=["lan", "direct", "vpn"])
            cp.add_argument("--lan", choices=["on", "off"], help="route home LAN through WireGuard, or bypass it locally")
            cp.add_argument("--dns", help="custom DNS IPv4 address (e.g. Pi-hole); vpn uses the VPN connection's own resolver; auto restores the default")
        if action in ("show", "export"):
            cp.add_argument("--qr", action="store_true", help="display profile as a QR code")
            cp.add_argument("--output", help="write profile to this file")
        if action == "route":
            cp.add_argument("vpn", help="VPN number/name")


def ipt(*args, pid=None, check=True):
    prefix = ["nsenter", "-t", str(pid), "-n"] if pid else []
    return command(*prefix, "iptables", "-w", "5", *args, check=check)


def ensure_rule(*rule, pid=None, table="filter", first=False):
    if ipt("-t", table, "-C", *rule, pid=pid, check=False).returncode:
        ipt("-t", table, "-I" if first else "-A", *rule, pid=pid)


class Controller:
    def __init__(self, base):
        self.base = Path(base)
        self.links = {}
        self.peers = {}
        self.host_rules = []
        self.last_conf = None
        self.last_policy = None
        self.lan_routes = {}
        self.generations = {}
        self.devices = None  # connection records per device, see track()
        self.counters = {}
        self.tracked_at = None

    def persist(self):
        private_write(RUNTIME, json.dumps({"links": self.links, "peers": self.peers,
                                          "host_rules": self.host_rules}))

    def recover(self):
        if RUNTIME.exists():
            state = json.loads(RUNTIME.read_text())
            self.links = state["links"]
            self.peers = state["peers"]
            self.host_rules = state["host_rules"]
            self.cleanup()
            self.links, self.peers, self.host_rules = {}, {}, []

    def host_rule(self, *rule, table="filter"):
        ensure_rule(*rule, table=table, first=True)
        item = (table, rule)
        if item not in self.host_rules:
            self.host_rules.append(item)
        self.persist()

    def setup(self, cfg):
        for rule in json.loads(command("ip", "-json", "rule", "show").stdout):
            if 24000 <= rule.get("priority", 0) <= 29999:
                raise RuntimeError("Reserved WireGuard rule priorities 24000..29999 are already in use")
        # Guard the interface before creating it; no traffic can escape during setup.
        for chain in (CHAIN, INPUT_CHAIN, RETURN_CHAIN):
            ipt("-N", chain, check=False)
            ipt("-F", chain)
            ipt("-A", chain, "-j", "DROP")
        for chain in (DNS_CHAIN, NAT_CHAIN):
            ipt("-t", "nat", "-N", chain, check=False)
            ipt("-t", "nat", "-F", chain)
        self.host_rule("FORWARD", "-i", INTERFACE, "-j", CHAIN)
        self.host_rule("FORWARD", "-o", INTERFACE, "-j", RETURN_CHAIN)
        self.host_rule("INPUT", "-i", INTERFACE, "-j", INPUT_CHAIN)
        self.host_rule("PREROUTING", "-i", INTERFACE, "-j", DNS_CHAIN, table="nat")
        subnet = str(ipaddress.ip_interface(cfg["address"]).network)
        self.host_rule("POSTROUTING", "-s", subnet, "-j", NAT_CHAIN, table="nat")
        self.host_rule("INPUT", "-p", "udp", "--dport", str(cfg["port"]), "-j", "ACCEPT")
        command("ip", "link", "add", INTERFACE, "type", "wireguard")
        command("ip", "address", "add", cfg["address"], "dev", INTERFACE)
        command("ip", "link", "set", INTERFACE, "mtu", "1280", "up")
        command("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
        command("sysctl", "-q", "-w", f"net.ipv4.conf.{INTERFACE}.rp_filter=0")

    def peer_rules(self, cfg):
        desired = {p["address"]: p for p in cfg["clients"].values()}
        # A permanent unreachable default prevents source rules falling through to main.
        for addr in set(self.peers) - set(desired):
            self.generations.pop(addr + "/32", None)
            table = self.peers.pop(addr)
            command("ip", "rule", "del", "priority", str(table - 18000), "iif", INTERFACE,
                    "from", addr + "/32", "table", str(table), check=False)
            command("ip", "route", "flush", "table", str(table), check=False)
        used = set(self.peers.values())
        for addr in desired:
            if addr not in self.peers:
                table = next(t for t in range(42000, 48000) if t not in used)
                used.add(table)
                self.peers[addr] = table
                self.persist()
                command("ip", "route", "add", "unreachable", "default", "metric", "32760", "table", str(table))
                command("ip", "rule", "add", "priority", str(table - 18000), "iif", INTERFACE,
                        "from", addr + "/32", "table", str(table))
        text = server_conf(cfg)
        if text != self.last_conf:
            with tempfile.NamedTemporaryFile(mode="w") as f:
                os.chmod(f.name, 0o600)
                f.write(text)
                f.flush()
                command("wg", "syncconf", INTERFACE, f.name)
            self.last_conf = text

    def remove_link(self, name):
        link = self.links.pop(name, None)
        if link:
            command("ip", "link", "del", link["host"], check=False)
            pid, peer, slot = link["pid"], link["peer"], link["slot"]
            try:
                if link.get("namespace") is not None and os.stat(f"/proc/{pid}/ns/net").st_ino != link["namespace"]:
                    return
            except FileNotFoundError:
                return
            ns = ["nsenter", "-t", str(pid), "-n"]
            command(*ns, "ip", "rule", "del", "priority", "90", "iif", peer,
                    "table", str(41900 + slot), check=False)
            command(*ns, "ip", "rule", "del", "priority", "91", "iif", "tun0", "to", link["subnet"],
                    "table", "main", check=False)
            command(*ns, "ip", "rule", "del", "priority", "92", "from", link["gateway"], "to", link["subnet"],
                    "table", "main", check=False)
            command(*ns, "ip", "route", "flush", "table", str(41900 + slot), check=False)
            for table, rule in link.get("rules", []):
                ipt("-t", table, "-D", *rule, pid=pid, check=False)
            ipt("-F", "VZWG" + str(slot), pid=pid, check=False)
            ipt("-X", "VZWG" + str(slot), pid=pid, check=False)

    def gateway(self, name, slot, cfg):
        obj = command("docker", "inspect", name, check=False)
        if obj.returncode:
            self.remove_link(name)
            return None
        obj = json.loads(obj.stdout)[0]
        state = obj["State"]
        if not state.get("Running") or state.get("Health", {}).get("Status") != "healthy":
            self.remove_link(name)
            return None
        pid = state["Pid"]
        identity = (obj["Id"], pid)
        current = self.links.get(name)
        if (current and current["identity"] == identity
                and not command("ip", "link", "show", current["host"], check=False).returncode
                and not ipt("-C", "FORWARD", "-i", current["peer"], "-j", "VZWG" + str(slot),
                            pid=pid, check=False).returncode
                and not ipt("-C", "INPUT", "-i", current["peer"], "-s", current["subnet"], "-p", "udp",
                            "--dport", "53", "-j", "ACCEPT", pid=pid, check=False).returncode):
            command("nsenter", "-t", str(pid), "-n", "ip", "route", "replace", "default", "dev", "tun0",
                    "metric", "10", "table", str(41900 + slot))
            return current
        self.remove_link(name)
        # Refuse containers without Gluetun's tunnel interface.
        if command("nsenter", "-t", str(pid), "-n", "ip", "link", "show", "tun0", check=False).returncode:
            return None
        host, peer = f"vzwh{slot}", f"vzwp{slot}"
        network = ipaddress.ip_network(f"169.254.200.{slot * 4}/30")
        host_ip, peer_ip = str(network[1]), str(network[2])
        command("ip", "link", "del", host, check=False)
        command("ip", "link", "add", host, "type", "veth", "peer", "name", peer)
        subnet = str(ipaddress.ip_interface(cfg["address"]).network)
        link = {"host": host, "peer": peer, "gateway": peer_ip, "pid": pid, "identity": identity,
                "slot": slot, "subnet": subnet, "rules": [],
                "namespace": os.stat(f"/proc/{pid}/ns/net").st_ino}
        self.links[name] = link
        self.persist()
        command("ip", "link", "set", peer, "netns", str(pid))
        command("ip", "address", "add", host_ip + "/30", "dev", host)
        ns = ["nsenter", "-t", str(pid), "-n"]
        command(*ns, "ip", "address", "add", peer_ip + "/30", "dev", peer)
        command("ip", "link", "set", host, "mtu", "1280", "up")
        command(*ns, "ip", "link", "set", peer, "mtu", "1280", "up")
        command(*ns, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
        command(*ns, "sysctl", "-q", "-w", f"net.ipv4.conf.{peer}.rp_filter=0")
        command(*ns, "ip", "route", "replace", subnet, "via", host_ip, "dev", peer)
        table = str(41900 + slot)
        command(*ns, "ip", "route", "replace", "unreachable", "default", "metric", "32760", "table", table)
        command(*ns, "ip", "route", "replace", "default", "dev", "tun0", "metric", "10", "table", table)
        command(*ns, "ip", "rule", "add", "priority", "90", "iif", peer, "table", table)
        command(*ns, "ip", "rule", "add", "priority", "91", "iif", "tun0", "to", subnet, "table", "main")
        # Replies from Gluetun's own resolver ("VPN's DNS") go back over the link, not into tun0.
        command(*ns, "ip", "rule", "add", "priority", "92", "from", peer_ip, "to", subnet, "table", "main")
        # Only tun0 is permitted: disappearance of a provider route cannot use eth0.
        chain = "VZWG" + str(slot)
        ipt("-N", chain, pid=pid, check=False)
        ipt("-F", chain, pid=pid)
        ipt("-A", chain, "-s", subnet, "-o", "tun0", "-j", "ACCEPT", pid=pid)
        ipt("-A", chain, "-j", "DROP", pid=pid)
        link["rules"] = [
            ("filter", ("FORWARD", "-i", peer, "-j", chain)),
            ("filter", ("FORWARD", "-i", "tun0", "-o", peer, "-d", subnet, "-m", "conntrack",
                        "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")),
            # "VPN's DNS": devices query Gluetun's own resolver over this link.
            ("filter", ("INPUT", "-i", peer, "-s", subnet, "-p", "udp", "--dport", "53", "-j", "ACCEPT")),
            ("filter", ("INPUT", "-i", peer, "-s", subnet, "-p", "tcp", "--dport", "53", "-j", "ACCEPT")),
            ("nat", ("POSTROUTING", "-s", subnet, "-o", "tun0", "-j", "MASQUERADE")),
            ("mangle", ("FORWARD", "-i", peer, "-o", "tun0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                        "-j", "TCPMSS", "--clamp-mss-to-pmtu")),
        ]
        self.persist()
        for table_name, rule in link["rules"]:
            ensure_rule(*rule, pid=pid, table=table_name, first=True)
        command("ip", "link", "set", host, "mtu", "1280", "up")
        command(*ns, "ip", "link", "set", peer, "mtu", "1280", "up")
        command("sysctl", "-q", "-w", f"net.ipv4.conf.{host}.rp_filter=0")
        return link

    def reconcile(self, cfg, config_mtime=0):
        policy = json.dumps({"clients": [{k: p.get(k) for k in ("address", "mode", "vpn", "lan_access", "dns", "reset")}
                                        for p in cfg["clients"].values()],
                             "dns": cfg["dns"], "lan": cfg.get("lan_subnets", [])}, sort_keys=True)
        if policy != self.last_policy:
            # Close old permissions before changing routing, particularly direct -> VPN.
            block = ["*filter"]
            for chain in (CHAIN, INPUT_CHAIN, RETURN_CHAIN):
                block += [f":{chain} - [0:0]", f"-F {chain}", f"-A {chain} -j DROP"]
            command("iptables-restore", "--wait", "5", "--noflush", input="\n".join(block + ["COMMIT", ""]))
        self.peer_rules(cfg)
        active = {p["vpn"] for p in cfg["clients"].values() if p.get("mode", "vpn") == "vpn"}
        for name in set(self.links) - active:
            self.remove_link(name)
        gateways = {name: self.gateway(name, cfg["gateways"][name], cfg) for name in active}
        # Replace this small dedicated chain atomically, leaving host/Docker rules alone.
        rules = ["*filter"]
        for chain in (CHAIN, INPUT_CHAIN, RETURN_CHAIN):
            rules += [f":{chain} - [0:0]", f"-F {chain}"]
        nat = ["*nat", f":{DNS_CHAIN} - [0:0]", f"-F {DNS_CHAIN}",
               f":{NAT_CHAIN} - [0:0]", f"-F {NAT_CHAIN}"]
        lans = cfg.get("lan_subnets", [])
        uplink = None
        if any(p.get("mode") == "direct" for p in cfg["clients"].values()):
            defaults = json.loads(command("ip", "-json", "route", "show", "default", "table", "main").stdout)
            uplink = next((r["dev"] for r in defaults if r.get("dev") and r["dev"] != INTERFACE), None)
        status = {}
        for name, peer in cfg["clients"].items():
            table = str(self.peers[peer["address"]])
            mode = peer.get("mode", "vpn")
            lan = lan_enabled(peer)
            source = peer["address"] + "/32"
            local = set(lans + [str(ipaddress.ip_interface(cfg["address"]).ip) + "/32"]) if lan else set()
            for subnet in self.lan_routes.get(source, set()) - local:
                command("ip", "route", "del", "throw", subnet, "table", table, check=False)
            for subnet in local:
                command("ip", "route", "replace", "throw", subnet, "table", table)
            self.lan_routes[source] = local
            link = gateways.get(peer.get("vpn")) if mode == "vpn" else None
            # Bump the device's generation when its settings change (or "Apply settings" sets
            # reset); its older connections are then reset below and apps reconnect at once.
            signature = json.dumps([mode, peer.get("vpn"), lan, peer.get("dns"), peer.get("reset"),
                                    cfg["dns"], lans])
            old = self.generations.get(source)
            generation = 1 if old is None else old[1] if old[0] == signature else old[1] % 15 + 1
            self.generations[source] = (signature, generation)
            mark = f"{generation << 24:#x}/{CONN_MASK:#x}"
            rules.append(f"-A {CHAIN} -s {source} -m conntrack --ctstate NEW -j CONNMARK --set-xmark {mark}")
            rules.append(f"-A {CHAIN} -s {source} -p tcp -m connmark ! --mark {mark} -j REJECT --reject-with tcp-reset")
            rules.append(f"-A {CHAIN} -s {source} -m connmark ! --mark {mark} -j REJECT --reject-with icmp-port-unreachable")
            rules.append(f"-A {RETURN_CHAIN} -d {source} -m connmark ! --mark {mark} -j DROP")
            if link:
                command("ip", "route", "replace", "default", "via", link["gateway"], "dev", link["host"],
                        "metric", "10", "table", table)
            elif mode == "direct" and uplink:
                command("ip", "route", "replace", "throw", "default", "metric", "10", "table", table)
            else:
                command("ip", "route", "del", "default", "metric", "10", "table", table, check=False)
            for subnet in lans:
                if lan:
                    rules.append(f"-A {CHAIN} -s {source} -d {subnet} ! -o {INTERFACE} -j ACCEPT")
                    rules.append(f"-A {INPUT_CHAIN} -s {source} -d {subnet} -j ACCEPT")
                    rules.append(f"-A {RETURN_CHAIN} ! -i {INTERFACE} -s {subnet} -d {source} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
                    # Docker-published ports on a LAN host are DNATed to a container address
                    # before FORWARD; match the original LAN destination so they stay reachable.
                    rules.append(f"-A {CHAIN} -s {source} ! -o {INTERFACE} -m conntrack --ctstate DNAT --ctorigdst {subnet} -j ACCEPT")
                    rules.append(f"-A {RETURN_CHAIN} ! -i {INTERFACE} -d {source} -m conntrack --ctstate ESTABLISHED,RELATED --ctorigdst {subnet} -j ACCEPT")
                    nat.append(f"-A {NAT_CHAIN} -s {source} -d {subnet} -j MASQUERADE")
                else:
                    rules.append(f"-A {CHAIN} -s {source} -d {subnet} -j DROP")
            if lan:
                server_ip = str(ipaddress.ip_interface(cfg["address"]).ip)
                rules.append(f"-A {INPUT_CHAIN} -s {source} -d {server_ip}/32 -j ACCEPT")
            egress = link["host"] if link else uplink if mode == "direct" else None
            if egress:
                rules.append(f"-A {CHAIN} -s {source} -o {egress} -j ACCEPT")
                rules.append(f"-A {RETURN_CHAIN} -i {egress} -d {source} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
                if mode == "direct":
                    nat.append(f"-A {NAT_CHAIN} -s {source} -o {egress} -j MASQUERADE")
            dns = effective_dns(cfg, peer)
            if client_dns(cfg, peer) == VPN_DNS and link:
                dns = link["gateway"]
            if dns:
                for proto in ("udp", "tcp"):
                    nat.append(f"-A {DNS_CHAIN} -s {source} -p {proto} --dport 53 -j DNAT --to-destination {dns}")
            ready = mode == "lan" or bool(egress)
            status[name] = {"address": peer["address"], "mode": mode, "lan": lan, "dns": dns,
                            "dns_via_vpn": client_dns(cfg, peer) == VPN_DNS and bool(link),
                            "generation": generation,
                            "vpn": peer.get("vpn") if mode == "vpn" else None,
                            "routing": "ready" if ready else "blocked (exit unavailable)"}
        for chain in (CHAIN, INPUT_CHAIN, RETURN_CHAIN):
            rules.append(f"-A {chain} -j DROP")
        command("iptables-restore", "--wait", "5", "--noflush", input="\n".join(rules + ["COMMIT"] + nat + ["COMMIT", ""]))
        self.last_policy = policy
        # Status has no keys and is readable by the regular CLI user.
        path = self.base / "wireguard" / "status.json"
        private_write(path, json.dumps({"updated": int(time.time()), "config_mtime": config_mtime,
                                         "clients": status}, indent=2) + "\n")
        os.chmod(path, 0o644)

    def track(self, cfg):
        """Record who is connected, since when, and traffic, in wireguard/devices.json.

        WireGuard's own counters restart at zero with the interface, so totals are summed here
        and read back after a restart. "up" and "down" are from the device's point of view.
        """
        path = self.base / "wireguard" / "devices.json"
        if self.devices is None:
            try:
                self.devices = json.loads(path.read_text())["clients"]
            except (OSError, ValueError, KeyError):
                self.devices = {}
        now = time.time()
        # The first line describes the server and holds its private key; skip it.
        peers = {f[0]: f for f in (line.split("\t") for line in
                 command("wg", "show", INTERFACE, "dump").stdout.splitlines()[1:])}
        elapsed = now - self.tracked_at if self.tracked_at else None
        devices, counters = {}, {}
        for name, peer in cfg["clients"].items():
            key = peer["public_key"]
            old = self.devices.get(name, {})
            d = {"connected": False, "since": None, "ended": None, "handshake": 0, "last_data": None,
                 "endpoint": None, "up": 0, "down": 0, "start_up": 0, "start_down": 0,
                 "first_tracked": now, **old, "up_rate": 0, "down_rate": 0}
            before = d["up"], d["down"]
            online = False
            if key in peers:
                endpoint, handshake, up, down = (peers[key][i] for i in (2, 4, 5, 6))
                counters[key] = int(up), int(down)
                last = self.counters.get(key, (0, 0))
                added = [n - o if n >= o else n for n, o in zip(counters[key], last)]
                d["up"] += added[0]
                d["down"] += added[1]
                d["handshake"] = max(d["handshake"], int(handshake))
                if endpoint != "(none)":
                    d["endpoint"] = endpoint
                online = now - d["handshake"] < ONLINE_SECONDS
                if not old:  # earlier traffic belongs to the total, not to this connection
                    before = d["up"], d["down"]
                if added[0] and online:
                    d["last_data"] = now
                if elapsed:
                    d["up_rate"], d["down_rate"] = (round(n / elapsed) for n in added)
            connected = online or now - d["handshake"] < ONLINE_SECONDS
            if connected and not d["connected"]:
                d.update(since=now, ended=None, start_up=before[0], start_down=before[1])
            elif d["connected"] and not connected:
                d["ended"] = d["last_data"] or d["handshake"]
            d["connected"] = connected
            devices[name] = d
        self.devices, self.counters, self.tracked_at = devices, counters, now
        private_write(path, json.dumps({"updated": now, "clients": devices}, indent=2) + "\n")
        os.chmod(path, 0o644)

    def cleanup(self):
        # Remove ingress first, before removing fail-closed routes or firewall rules.
        command("ip", "link", "del", INTERFACE, check=False)
        for name in list(self.links):
            self.remove_link(name)
        for addr, table in self.peers.items():
            command("ip", "rule", "del", "priority", str(table - 18000), "iif", INTERFACE,
                    "from", addr + "/32", "table", str(table), check=False)
            command("ip", "route", "flush", "table", str(table), check=False)
        for table, rule in reversed(self.host_rules):
            ipt("-t", table, "-D", *rule, check=False)
        for table, chains in (("filter", (CHAIN, INPUT_CHAIN, RETURN_CHAIN)), ("nat", (DNS_CHAIN, NAT_CHAIN))):
            for chain in chains:
                ipt("-t", table, "-F", chain, check=False)
                ipt("-t", table, "-X", chain, check=False)
        RUNTIME.unlink(missing_ok=True)


def daemon(base):
    if os.geteuid():
        raise RuntimeError("The WireGuard controller must run as root")
    lock = open("/run/vpnize-wireguard.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    ctl = Controller(base)
    running = True
    def stop(*_):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        ctl.recover()
        cfg = load(base)
        ctl.setup(cfg)
        config = Path(base) / "wireguard" / "config.json"
        while running:
            # Recorded before loading, so the menu knows when a saved change is live.
            stamp = config.stat().st_mtime
            cfg = load(base)
            ctl.reconcile(cfg, stamp)
            try:
                ctl.track(cfg)
            except (RuntimeError, OSError, ValueError, IndexError, subprocess.SubprocessError) as e:
                # Statistics must never interrupt routing.
                print(f"device statistics unavailable: {e}", file=sys.stderr, flush=True)
            time.sleep(2)
    finally:
        ctl.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--daemon")
    mode.add_argument("--cleanup")
    args = parser.parse_args()
    if args.cleanup:
        Controller(args.cleanup).recover()
    else:
        daemon(args.daemon)
