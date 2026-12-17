"""vpnize - route anything through a VPN (Gluetun clients for NordVPN and ProtonVPN).

Each client is a Compose project folder (gluetun-<provider><n>) with its own .env.
Clients are numbered 1..N in folder order; any command accepts a number,
"vpn2", a project/container name, or a unique part of one ("proton").
Run `vpnize help` or `vpnize <command> -h` for details.
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import difflib
import ipaddress
import json
import os
import random
import re
import shutil
import site
import subprocess
import sys
import sysconfig
import time
import urllib.request
from pathlib import Path

__version__ = "1.0.0"

# Debian leaves these out of a normal user's PATH, which hides iptables and others.
os.environ["PATH"] = os.pathsep.join(dict.fromkeys(
    os.environ.get("PATH", os.defpath).split(os.pathsep) + ["/usr/local/sbin", "/usr/sbin", "/sbin"]))


def _home():
    """Data folder (VPN clients, accounts, state): $VPNIZE_HOME, else home= in vpnize.local
    next to this file (written by `vpnize install`, so sudo and cron find it), else ~/.local/share/vpnize."""
    for var in ("VPNIZE_HOME", "VPN_BASE"):
        if os.environ.get(var):
            return Path(os.environ[var]).expanduser().resolve()
    local = Path(__file__).resolve().with_name("vpnize.local")
    if local.exists():
        for line in local.read_text().splitlines():
            if line.strip().startswith("home="):
                return Path(line.split("=", 1)[1].strip()).expanduser()
    return Path.home() / ".local" / "share" / "vpnize"


BASE = _home()
STATE = BASE / "vpn-state.json"
INVENTORY = BASE / "vpn-inventory.md"
AGENTS = BASE / "AGENTS.md"
IMAGE = "ghcr.io/qdm12/gluetun:v3.41.1"
PROVIDERS = {"nordvpn": "NordVPN", "protonvpn": "ProtonVPN"}
SHORT = {"nordvpn": "nordvpn", "protonvpn": "proton"}
HEALTH_TIMEOUT = 180
QUIET = [] if os.environ.get("VPNIZE_VERBOSE") else ["--progress", "quiet"]

# ---------------------------------------------------------------- output
TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code):
    return (lambda s: f"\033[{code}m{s}\033[0m") if TTY else (lambda s: str(s))


green, red, yellow, bold, dim, cyan = _c("32"), _c("31"), _c("33"), _c("1"), _c("2"), _c("36")


def info(msg):
    print(f"{green('•')} {msg}", flush=True)


def warn(msg):
    print(f"{yellow('!')} {msg}", flush=True)


def fail(msg, code=1):
    print(f"{red('✗')} {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def strip_ansi(s):
    return re.sub(r"\033\[[0-9;]*m", "", s)


def table(headers, rows):
    rows = [[str(x) for x in r] for r in rows]
    widths = [max(len(strip_ansi(x)) for x in col) for col in zip(headers, *rows)]

    def line(cells):
        return "  ".join(c + " " * (w - len(strip_ansi(c))) for c, w in zip(cells, widths)).rstrip()

    print(bold(line(headers)))
    for r in rows:
        print(line(r))


def colour_state(state):
    if state in ("healthy",):
        return green(state)
    if state in ("unhealthy", "dead", "missing"):
        return red(state)
    if state in ("starting", "restarting"):
        return yellow(state)
    return dim(state)


# ---------------------------------------------------------------- shell / docker
def run(cmd, cwd=None, check=False, capture=True, timeout=None, input=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, text=True, timeout=timeout, input=input,
                           stdout=subprocess.PIPE if capture else None,
                           stderr=subprocess.PIPE if capture else None)
    except subprocess.TimeoutExpired:
        if check:
            fail(f"timed out: {' '.join(cmd)}")
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")
    if check and p.returncode != 0:
        fail(f"command failed ({p.returncode}): {' '.join(cmd)}\n{(p.stderr or '').strip()}")
    return p


def inspect(names):
    """docker inspect -> {name_or_id: obj}; missing ones are simply absent."""
    names = [n for n in names if n]
    if not names:
        return {}
    p = run(["docker", "inspect", *names])
    try:
        objs = json.loads(p.stdout or "[]")
    except json.JSONDecodeError:
        objs = []
    out = {}
    for o in objs:
        out[o["Name"].lstrip("/")] = o
        out[o["Id"]] = o
    return out


def all_containers():
    ids = run(["docker", "ps", "-aq", "--no-trunc"]).stdout.split()
    if not ids:
        return []
    p = run(["docker", "inspect", *ids])
    try:
        return json.loads(p.stdout or "[]")
    except json.JSONDecodeError:
        return []


def state_of(obj):
    if not obj:
        return "missing"
    st = obj["State"]
    if st.get("Running"):
        h = (st.get("Health") or {}).get("Status")
        return h or "running"
    return st.get("Status", "stopped")


def dexec(container, shell_cmd, timeout=25):
    p = run(["docker", "exec", container, "sh", "-c", shell_cmd], timeout=timeout)
    return (p.stdout or "").strip() if p.returncode == 0 else ""


# ---------------------------------------------------------------- env files
def read_env(path):
    env = {}
    if path.exists():
        for line in path.read_text().splitlines():
            m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", line)
            if m:
                v = m.group(2).strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                env[m.group(1)] = v
    return env


def write_env(path, updates, backup=True):
    """Update keys in place (keeping comments/order); back up the old file."""
    text = path.read_text() if path.exists() else ""
    if text and backup:
        (path.parent / (path.name + ".bak")).write_text(text)
    lines = text.splitlines()
    done = set()
    for i, line in enumerate(lines):
        m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if m and m.group(1) in updates:
            lines[i] = f"{m.group(1)}={updates[m.group(1)]}"
            done.add(m.group(1))
    lines += [f"{k}={v}" for k, v in updates.items() if k not in done]
    existed = path.exists()
    path.write_text("\n".join(lines) + "\n")
    if not existed or path.resolve().is_relative_to(BASE):
        os.chmod(path, 0o600)


# ---------------------------------------------------------------- prompts
def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def ask(prompt, default=None, secret=False, check=None):
    """Ask until check(value) returns a value (or raises SystemExit). Fails when not interactive."""
    if not interactive():
        if default is not None:
            return default
        fail(f"missing: {prompt} (pass it as an option when not interactive)")
    from vpnize_menu import standalone_text
    return standalone_text(prompt, default, secret, check)


def choose(prompt, options, default=None):
    """options: [(value, label)]; returns value. One option = picked automatically."""
    if len(options) == 1:
        return options[0][0]
    if not interactive():
        if default is not None:
            return default
        fail(f"missing: {prompt}")
    from vpnize_menu import standalone_choose
    return standalone_choose(prompt, options, default)


def confirm(prompt, default=False):
    if not interactive():
        return default
    return choose(prompt, [(True, "Yes"), (False, "No")], default)


# ---------------------------------------------------------------- provider accounts
ACCOUNTS = BASE / "providers.json"
KEY_HELP = {
    "nordvpn": "paste a NordVPN access token (Nord Account > NordVPN > Manual setup > Set up NordVPN manually)\n"
               "  - the WireGuard key is fetched for you - or paste the WireGuard private key itself",
    "protonvpn": "paste the path of a ProtonVPN WireGuard .conf (account.protonvpn.com > Downloads > WireGuard;\n"
                 "  enable NAT-PMP port forwarding) or the PrivateKey from it",
}


def load_accounts():
    try:
        return json.loads(ACCOUNTS.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_accounts(acc):
    BASE.mkdir(parents=True, exist_ok=True)
    ACCOUNTS.write_text(json.dumps(acc, indent=2, sort_keys=True) + "\n")
    os.chmod(ACCOUNTS, 0o600)


def valid_wg_key(k):
    import base64
    try:
        return len(k) == 44 and len(base64.b64decode(k, validate=True)) == 32
    except Exception:
        return False


def resolve_key(provider, raw):
    """Turn what the user pasted into a WireGuard private key."""
    raw = raw.strip()
    if valid_wg_key(raw):
        return raw
    path = Path(raw).expanduser()
    if raw and path.is_file():
        m = re.search(r"(?m)^\s*PrivateKey\s*=\s*(\S+)", path.read_text())
        if m and valid_wg_key(m.group(1)):
            return m.group(1)
        raise ValueError("no PrivateKey in that file")
    if provider == "nordvpn" and re.fullmatch(r"[0-9a-fA-F]{40,128}", raw):
        import base64
        req = urllib.request.Request("https://api.nordvpn.com/v1/users/services/credentials")
        req.add_header("Authorization", "Basic " + base64.b64encode(f"token:{raw}".encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                key = json.load(r).get("nordlynx_private_key", "")
        except Exception as e:
            raise ValueError(f"NordVPN rejected the token ({e})")
        if valid_wg_key(key):
            info("WireGuard key fetched from NordVPN")
            return key
        raise ValueError("NordVPN returned no WireGuard key")
    raise ValueError("not a WireGuard key, token or .conf path")


def migrate_accounts(clients):
    """First run: turn the keys already in client .env files into provider accounts."""
    acc = load_accounts()
    changed = False
    for c in clients:
        key = c.env.get("WIREGUARD_PRIVATE_KEY", "")
        name = c.env.get("PROVIDER_ACCOUNT")
        if name and name in acc:
            continue
        if not key or c.provider not in PROVIDERS:
            continue
        hit = next((n for n, a in acc.items() if a["provider"] == c.provider and a["key"] == key), None)
        if not hit:
            hit = c.provider if c.provider not in acc else f"{c.provider}-{sum(a['provider'] == c.provider for a in acc.values()) + 1}"
            acc[hit] = {"provider": c.provider, "key": key, "added": dt.date.today().isoformat(), "imported_from": c.name}
            changed = True
        write_env(c.env_path, {"PROVIDER_ACCOUNT": hit}, backup=False)
        c.reload()
    if changed:
        save_accounts(acc)


def pick_provider(arg=None):
    if arg:
        prov = {"nord": "nordvpn", "nordvpn": "nordvpn", "proton": "protonvpn", "protonvpn": "protonvpn"}.get(arg.lower())
        if not prov:
            fail("provider must be nordvpn or protonvpn")
        return prov
    return choose("Provider", [(k, v) for k, v in PROVIDERS.items()])


def account_add(provider=None, name=None, key=None):
    prov = pick_provider(provider)
    acc = load_accounts()
    name = name or (prov if prov not in acc else f"{prov}-{sum(a['provider'] == prov for a in acc.values()) + 1}")
    if name in acc:
        fail(f"account '{name}' exists - `vpnize provider key {name}` changes its key")
    if key:
        key = resolve_key(prov, key)
    else:
        print(dim("  " + KEY_HELP[prov]))
        key = ask(f"{PROVIDERS[prov]} key", secret=True, check=lambda v: resolve_key(prov, v))
    acc[name] = {"provider": prov, "key": key, "added": dt.date.today().isoformat()}
    save_accounts(acc)
    info(f"provider account {bold(name)} ({PROVIDERS[prov]}) saved")
    return name


def pick_account(arg=None, provider=None):
    acc = load_accounts()
    if arg:
        if arg in acc:
            return arg
        prov = pick_provider(arg)
        mine = [n for n, a in acc.items() if a["provider"] == prov]
        if not mine:
            warn(f"no {PROVIDERS[prov]} account yet - setting one up")
            return account_add(prov)
        return choose(f"{PROVIDERS[prov]} account", [(n, n) for n in mine])
    opts = [(n, f"{n}  {dim(PROVIDERS[a['provider']])}") for n, a in sorted(acc.items())
            if not provider or a["provider"] == provider]
    if not opts:
        warn("no provider set up yet - let's add one")
        return account_add(provider)
    if interactive() and len(opts) > 0:
        opts.append(("+new", "set up another provider account"))
    v = choose("Provider account", opts, default=opts[0][0])
    return account_add(provider) if v == "+new" else v


def cmd_provider(args, clients):
    acc = load_accounts()
    act = args.action or "ls"
    if act in ("ls", "list"):
        if not acc:
            print(dim("no providers yet - `vpnize provider add`"))
            return
        rows = []
        for n, a in sorted(acc.items()):
            used = [str(c.num) for c in clients if c.env.get("PROVIDER_ACCOUNT") == n]
            rows.append([bold(n), PROVIDERS.get(a["provider"], a["provider"]), dim("…" + a["key"][-6:]),
                         ", ".join(used) or dim("-"), dim(a.get("added", ""))])
        table(["ACCOUNT", "PROVIDER", "KEY", "VPNS", "ADDED"], rows)
        return
    if act == "add":
        account_add(args.name, args.as_name, args.key)
        print(dim("  next: `vpnize create`"))
        return
    if not args.name:
        args.name = choose("Account", [(n, n) for n in sorted(acc)])
    if args.name not in acc:
        fail(f"no account '{args.name}' - see `vpnize provider`")
    a = acc[args.name]
    users = [c for c in clients if c.env.get("PROVIDER_ACCOUNT") == args.name]
    if act == "rm":
        if users:
            fail(f"used by VPN {', '.join(str(c.num) for c in users)} - delete or move those first")
        if not confirm(f"Delete provider account {args.name}?", default=bool(args.yes)) and not args.yes:
            fail("cancelled", 0)
        del acc[args.name]
        save_accounts(acc)
        info(f"{args.name} removed")
        return
    if act == "key":
        prov = a["provider"]
        if args.key:
            key = resolve_key(prov, args.key)
        else:
            print(dim("  " + KEY_HELP[prov]))
            key = ask(f"new {PROVIDERS[prov]} key", secret=True, check=lambda v: resolve_key(prov, v))
        a["key"] = key
        save_accounts(acc)
        for c in users:
            write_env(c.env_path, {"WIREGUARD_PRIVATE_KEY": key})
        info(f"key updated for {args.name}" + (f" and VPN {', '.join(str(c.num) for c in users)}" if users else ""))
        live_users = [c for c in users if state_of(inspect([c.container]).get(c.container)) == "healthy"
                      or inspect([c.container]).get(c.container, {}).get("State", {}).get("Running")]
        if live_users and (args.yes or confirm("Restart the running ones now?", default=True)):
            for c in live_users:
                c.reload()
                recreate(c, clients, "restart", new_ip=False)
        return
    fail("action: ls | add | key | rm")


# ---------------------------------------------------------------- clients
class Client:
    def __init__(self, num, path):
        self.num = num
        self.path = path
        self.name = path.name
        self.compose = path / "docker-compose.yml"
        self.compose_text = self.compose.read_text()
        m = re.search(r"VPN_SERVICE_PROVIDER=(\w+)", self.compose_text)
        self.provider = m.group(1) if m else "unknown"
        self.env_path = path / ".env"
        self.env = read_env(self.env_path)
        m = re.search(r"container_name:\s*\$\{GLUETUN_CONTAINER_NAME:-([^}]+)\}", self.compose_text)
        default = m.group(1) if m else None
        if not default:
            m = re.search(r"container_name:\s*([^\s$]+)", self.compose_text)
            default = m.group(1) if m else self.name
        self.container = self.env.get("GLUETUN_CONTAINER_NAME") or default
        self.pf_only = bool(re.search(r"PORT_FORWARD_ONLY=on", self.compose_text))
        self.control = bool(re.search(r"HTTP_CONTROL_SERVER_ADDRESS", self.compose_text))

    @property
    def label(self):
        return f"VPN {self.num} ({self.name})"

    @property
    def country(self):
        return self.env.get("SERVER_COUNTRIES", "")

    @property
    def hostname(self):
        return self.env.get("SERVER_HOSTNAMES", "")

    @property
    def city(self):
        return self.env.get("SERVER_CITIES", "")

    def reload(self):
        self.env = read_env(self.env_path)

    def compose_cmd(self, *args):
        return run(["docker", "compose", *QUIET, *args], cwd=self.path, capture=False)

    def volume(self):
        p = run(["docker", "compose", "config", "--format", "json"], cwd=self.path)
        try:
            vols = json.loads(p.stdout)["volumes"]
            return vols["gluetun-config"]["name"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return f"{self.name}_gluetun-config"


def discover():
    """Clients sorted by their stable VPN_NUMBER (kept in each .env; assigned once if missing)."""
    if not BASE.is_dir():
        return []
    clients = []
    for d in sorted(p for p in BASE.iterdir() if p.is_dir() and not p.name.startswith(".")):
        f = d / "docker-compose.yml"
        if f.exists() and "VPN_SERVICE_PROVIDER" in f.read_text():
            clients.append(Client(0, d))
    taken = set()
    for c in clients:
        n = c.env.get("VPN_NUMBER", "")
        if n.isdigit() and int(n) not in taken:
            c.num = int(n)
            taken.add(c.num)
    for c in clients:
        if not c.num:
            c.num = max(taken, default=0) + 1
            taken.add(c.num)
            if c.env_path.exists():
                write_env(c.env_path, {"VPN_NUMBER": str(c.num)}, backup=False)
                c.reload()
    return sorted(clients, key=lambda c: c.num)


def next_number(clients):
    return max((c.num for c in clients), default=0) + 1


def short_id(c):
    """gluetun-nordvpn1 -> nord1, gluetun-proton1 -> proton1"""
    return re.sub(r"^gluetun-", "", c.name.lower()).replace("vpn", "")


def resolve(clients, ident, allow_all=False):
    if allow_all and ident in (None, "all"):
        return clients
    if ident is None:
        fail("which VPN? give a number, name or 'all'")
    s = str(ident).strip().lower().replace(" ", "")
    m = re.fullmatch(r"(?:vpn)?#?(\d+)", s)
    if m:
        n = int(m.group(1))
        for c in clients:
            if c.num == n:
                return [c]
        fail(f"no VPN {n} (have 1-{len(clients)})")
    exact = [c for c in clients if s in (c.name.lower(), c.container.lower(), short_id(c))]
    if exact:
        return exact[:1]
    part = [c for c in clients if s in c.name.lower() or s in c.container.lower() or s in short_id(c)]
    if len(part) == 1:
        return part
    tail = [c for c in part if c.name.lower().endswith("-" + s) or short_id(c).endswith(s)]
    if len(tail) == 1:
        return tail
    if part:
        fail(f"'{ident}' matches several: {', '.join(c.name for c in part)}")
    fail(f"no VPN matches '{ident}' - see `vpnize ls`")


# ---------------------------------------------------------------- live data
def host_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=10) as r:
            return r.read().decode().strip()
    except Exception:
        return ""


def public_ip(container):
    ip = dexec(container, "wget -qO- -T 10 https://api.ipify.org 2>/dev/null || busybox wget -qO- -T 10 https://api.ipify.org")
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        return ""


def control(container, path):
    out = dexec(container, f"wget -qO- -T 5 http://127.0.0.1:8000{path} 2>/dev/null", timeout=10)
    try:
        value = json.loads(out)
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        return {}


def live(c, obj):
    """Gather IP/location/port-forward for a running client."""
    d = {"ip": "", "location": "", "port": ""}
    if not obj or not obj["State"].get("Running"):
        return d
    d["ip"] = public_ip(c.container)
    if c.control:
        loc = control(c.container, "/v1/publicip/ip")
        d["location"] = ", ".join(x for x in (loc.get("city"), loc.get("country")) if x)
        if c.provider == "protonvpn":
            pf = control(c.container, "/v1/openvpn/portforwarded").get("port")
            d["port"] = str(pf) if pf else ""
    return d


def parse_servers(raw, provider):
    try:
        catalog = json.loads(raw)
    except json.JSONDecodeError:
        fail(f"Invalid or incomplete {provider} server data; refresh the provider's server list and try again")
    provider_data = catalog.get(provider, {}) if isinstance(catalog, dict) else None
    data = provider_data.get("servers", []) if isinstance(provider_data, dict) else None
    if not isinstance(data, list):
        fail(f"Invalid {provider} server catalog format; refresh its server list and try again")
    return [s for s in data if isinstance(s, dict) and s.get("vpn") == "wireguard"]


def servers(c, clients=None):
    """Server list for c's provider (wireguard only): running container, a sibling, or the volume."""
    cands = [c.container] + [o.container for o in (clients or []) if o.provider == c.provider and o is not c]
    objs = inspect(cands)
    raw = ""
    for name in cands:
        if objs.get(name, {}).get("State", {}).get("Running"):
            raw = dexec(name, "cat /gluetun/servers.json", timeout=40)
            if raw:
                break
    if not raw:
        p = run(["docker", "run", "--rm", "--entrypoint", "cat", "-v", f"{c.volume()}:/gluetun:ro",
                 IMAGE, "/gluetun/servers.json"], timeout=120)
        raw = p.stdout if p.returncode == 0 else ""
    if not raw:
        fail(f"no server data for {c.provider} (start a {PROVIDERS.get(c.provider, c.provider)} client first)")
    return parse_servers(raw, c.provider)


def countries_of(srv, pf=False):
    return sorted({s["country"] for s in srv if s.get("country") and (not pf or s.get("port_forward"))})


def match_country_soft(name, available):
    low = {a.lower(): a for a in available}
    n = name.strip().lower()
    if not n:
        raise ValueError("type a country")
    if n in low:
        return low[n]
    hits = [a for a in available if a.lower().startswith(n)] or [a for a in available if n in a.lower()]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise ValueError(f"'{name}' is ambiguous: {', '.join(hits[:8])}")
    close = difflib.get_close_matches(name, available, n=3, cutoff=0.6)
    raise ValueError(f"unknown country '{name}'" + (f" - did you mean {', '.join(close)}?" if close else ""))


def match_country(name, available):
    try:
        return match_country_soft(name, available)
    except ValueError as e:
        fail(str(e))


def print_columns(names, highlight=None):
    if not names:
        return
    w = max(map(len, names)) + 2
    try:
        width = os.get_terminal_size().columns
    except OSError:
        width = 0
    cols = max(1, min(5, (width if width >= 40 else 120) // w))
    for i in range(0, len(names), cols):
        print("".join((cyan(n) if n == highlight else n) + " " * (w - len(n)) for n in names[i:i + cols]).rstrip())


def provider_servers(prov, clients):
    """Wireguard server list for a provider, from any client of it; for NordVPN with no client yet,
    downloaded into a cache volume."""
    sib = [c for c in clients if c.provider == prov]
    if sib:
        return servers(sib[0], clients)
    if prov == "nordvpn":
        vol = "vpnize_nordvpn-servers"
        info("downloading the NordVPN server list ...")
        run(["docker", "run", "--rm", "-v", f"{vol}:/gluetun", IMAGE, "update", "-providers", "nordvpn", "-enduser"], timeout=300)
        p = run(["docker", "run", "--rm", "--entrypoint", "cat", "-v", f"{vol}:/gluetun:ro", IMAGE, "/gluetun/servers.json"])
        if p.returncode == 0:
            return parse_servers(p.stdout, prov)
    return []


def ask_country(prov, srv, default):
    avail = countries_of(srv, pf=(prov == "protonvpn"))
    if interactive() and avail:
        choice = choose("Country", [(n, n) for n in avail] + [("random", "Choose a random country")], default)
        return random.choice(avail) if choice == "random" else choice

    def check(v):
        if v == "?":
            print_columns(avail)
            return None
        if v.lower() == "random":
            return random.choice(avail) if avail else fail("no server list to pick from")
        if not avail:
            return v
        return match_country_soft(v, avail)
    print(dim("  ? = list countries, random = any"))
    return ask("Country", default, check=check)


# ---------------------------------------------------------------- dependents
def dependents_map(containers):
    """gluetun container id -> [containers using network_mode container:<it>]."""
    by_name = {o["Name"].lstrip("/"): o["Id"] for o in containers}
    deps = {}
    for o in containers:
        mode = o["HostConfig"].get("NetworkMode", "")
        if mode.startswith("container:"):
            ref = mode.split(":", 1)[1]
            deps.setdefault(by_name.get(ref, ref), []).append(o)
    return deps


def recreate_dependent(o, gluetun_id):
    name = o["Name"].lstrip("/")
    lab = o["Config"].get("Labels") or {}
    wd = lab.get("com.docker.compose.project.working_dir")
    files = [f for f in (lab.get("com.docker.compose.project.config_files") or "").split(",") if f]
    svc = lab.get("com.docker.compose.service")
    proj = lab.get("com.docker.compose.project")
    if not (wd and files and svc):
        warn(f"{name}: not a Compose container - recreate it by hand so it joins the new VPN container")
        return False
    missing = [f for f in [wd, *files] if not Path(f).exists()]
    if missing:
        warn(f"{name}: Compose files gone ({missing[0]}) - cannot recreate it")
        return False
    cmd = ["docker", "compose", "-p", proj, "--project-directory", wd]
    for f in files:
        cmd += ["-f", f]
    for e in (lab.get("com.docker.compose.project.environment_file") or "").split(","):
        if e and Path(e).exists():
            cmd += ["--env-file", e]
    cmd += ["up", "-d", "--force-recreate", "--no-deps", svc]
    p = run(cmd, cwd=wd)
    if p.returncode != 0:
        warn(f"{name}: recreate failed: {(p.stderr or '').strip().splitlines()[-1:]}")
        return False
    new = inspect([name]).get(name)
    mode = new["HostConfig"].get("NetworkMode", "") if new else ""
    if mode.endswith(gluetun_id):
        info(f"{name}: recreated, attached to the new VPN container")
        return True
    warn(f"{name}: recreated but network_mode is '{mode}' (its compose may point at another VPN)")
    return False


# ---------------------------------------------------------------- state files
def save_state(clients, rows):
    """rows: {name: dict}. Merges into vpn-state.json and rewrites vpn-inventory.md."""
    try:
        old = json.loads(STATE.read_text()) if STATE.exists() else {}
    except json.JSONDecodeError:
        old = {}
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new = {}
    for c in clients:
        prev = old.get(c.name, {}) if isinstance(old.get(c.name), dict) else {}
        r = rows.get(c.name)
        entry = {
            "vpn": c.num, "name": c.name, "container": c.container, "provider": c.provider,
            "country": c.country, "hostname": c.hostname or None,
            "ports": [port_str(p) for p in get_ports(c)], "network_mode": f"container:{c.container}",
            "running": prev.get("running"), "health": prev.get("health"), "ip": prev.get("ip"),
            "location": prev.get("location"), "port_forward": prev.get("port_forward"),
            "checked": prev.get("checked"),
        }
        if r:
            entry.update(running=r["state"] not in ("exited", "missing", "created", "stopped", "dead"),
                         health=r["state"], ip=r.get("ip") or None, location=r.get("location") or None,
                         port_forward=int(r["port"]) if r.get("port") else None, checked=now)
        new[c.name] = entry
    STATE.write_text(json.dumps(new, indent=2) + "\n")
    lines = ["# VPN Inventory (generated by `vpnize`)", "", f"Last updated: {now}", "",
             "| VPN | Project | Provider | Country | Server | State | IP |",
             "|-----|---------|----------|---------|--------|-------|----|"]
    for e in new.values():
        lines.append(f"| {e['vpn']} | {e['name']} | {e['provider']} | {e['country'] or '-'} | "
                     f"{e['hostname'] or 'auto'} | {e['health'] or '-'} | {e['ip'] or '-'} |")
    INVENTORY.write_text("\n".join(lines) + "\n")


def sync_agents(clients, note=None):
    """Keep the 'Current VPN Selections' lines in AGENTS.md in step with each .env.
    note: {name: tail} replaces the text after the server part (e.g. a stop note)."""
    if not AGENTS.exists():
        return
    note = note or {}
    text = AGENTS.read_text()
    lines = text.splitlines()
    by = {c.name: c for c in clients}
    seen = set()
    sec_end = None
    in_sec = False
    for i, line in enumerate(lines):
        if line.startswith("## "):
            if in_sec and sec_end is None:
                sec_end = i
            in_sec = line.strip() == "## Current VPN Selections"
            continue
        m = re.match(r"^- `([^`]+)` \(`[^`]+`\): (.*)$", line)
        if not (in_sec and m and m.group(1) in by):
            continue
        c = by[m.group(1)]
        seen.add(c.name)
        rest = re.match(r"^[^;]*; (?:hostname is not pinned \(automatic \w+ server selection\)|`[^`]*`)(.*)$", m.group(2))
        tail = rest.group(1) if rest else "."
        if c.name in note:
            tail = note[c.name]
        lines[i] = selection_line(c, tail)
    if sec_end is None and in_sec:
        sec_end = len(lines)
    missing = [c for c in clients if c.name not in seen]
    if missing and sec_end is not None:
        at = sec_end
        while at > 0 and lines[at - 1].strip() == "":
            at -= 1
        for c in missing:
            lines.insert(at, selection_line(c, note.get(c.name, ".")))
            at += 1
    new = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    if new != text:
        AGENTS.write_text(new)


def selection_line(c, tail="."):
    if c.hostname:
        server = f"`{c.hostname}`"
    else:
        server = f"hostname is not pinned (automatic {PROVIDERS.get(c.provider, c.provider)} server selection)"
    return f"- `{c.name}` (`{c.container}`): {c.country or 'any country'}; {server}{tail}"


# ---------------------------------------------------------------- core actions
def wait_healthy(c, timeout=HEALTH_TIMEOUT, fast_fail=40):
    """Wait for Docker's healthcheck. Gluetun is normally healthy within ~10s; if it is still
    not healthy after fast_fail seconds and no traffic gets out, give up early."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        st = state_of(inspect([c.container]).get(c.container))
        if st != last and TTY:
            print(f"  {dim(c.container)}: {colour_state(st)}", flush=True)
        last = st
        if st == "healthy":
            return True, int(time.time() - t0)
        if st in ("unhealthy", "exited", "dead", "missing"):
            return False, int(time.time() - t0)
        if fast_fail and time.time() - t0 > fast_fail and not public_ip(c.container):
            return False, int(time.time() - t0)
        time.sleep(3)
    return False, timeout


def bring_up(c, force=True, attempts=3):
    """(Re)create gluetun until healthy. NordVPN: refresh the server list after the first failure,
    then try again (each attempt gets a different random server)."""
    secs = 0
    for n in range(1, attempts + 1):
        args = ["up", "-d", "--quiet-pull"] + (["--force-recreate"] if force or n > 1 else []) + ["gluetun"]
        if c.compose_cmd(*args).returncode != 0:
            warn("docker compose failed")
        ok, secs = wait_healthy(c)
        if ok:
            return True, secs
        if n == attempts:
            break
        if n == 1 and c.provider == "nordvpn":
            warn(f"no connection after {secs}s - refreshing the server list and trying another server")
            refresh_servers(c, quiet=True)
        else:
            warn(f"no connection after {secs}s - trying again ({n + 1}/{attempts})")
    return False, secs


def verify_ip(c, pre_ip, hip, timeout=60):
    """Poll until the container shows an IP that is not the host's (first reply can be the host IP)."""
    t0 = time.time()
    ip = ""
    while time.time() - t0 < timeout:
        ip = public_ip(c.container)
        if ip and ip != hip:
            break
        time.sleep(4)
    if not ip:
        warn("could not read the VPN public IP")
        return False
    if ip == hip:
        warn(f"container IP equals the host IP ({ip}) - traffic is NOT going through the VPN")
        return False
    if pre_ip and ip == pre_ip:
        warn(f"IP unchanged: {ip} (the provider handed out the same exit)")
        return False
    info(f"VPN IP {bold(ip)}" + (f"  (was {pre_ip})" if pre_ip else "") + f"  host {dim(hip or '?')}")
    return True


def recreate(c, clients, reason="recreate", retried=False, new_ip=True):
    """Force-recreate gluetun and every running dependent, then verify the new IP."""
    before = all_containers()
    g = next((o for o in before if o["Name"].lstrip("/") == c.container), None)
    running = bool(g and g["State"].get("Running"))
    pre_ip = public_ip(c.container) if running else ""
    deps = [o for o in dependents_map(before).get(g["Id"], [])] if g else []
    live_deps = [o for o in deps if o["State"].get("Running")]
    hip = host_ip()

    print(bold(f"{reason.capitalize()} {c.label}: {PROVIDERS.get(c.provider, c.provider)} "
               f"{c.country or 'any'} / {c.hostname or 'auto server'}"))
    if pre_ip:
        info(f"current IP {pre_ip}")
    if live_deps:
        names = ", ".join(o["Name"].lstrip("/") for o in live_deps)
        info(f"stopping {len(live_deps)} attached container(s): {names}")
        run(["docker", "stop", *[o["Id"] for o in live_deps]])

    info("recreating gluetun ...")
    ok, secs = bring_up(c)
    if ok:
        info(f"healthy after {secs}s")
    else:
        warn(f"still no connection - last log lines:")
        lg = run(["docker", "logs", "--tail", "15", c.container])
        print(dim(((lg.stdout or "") + (lg.stderr or "")).rstrip()))
        warn(f"try another country/server: `vpnize rotate {c.num} -c random`")

    ip_ok = verify_ip(c, pre_ip if new_ip else "", hip) if ok else False

    new_g = inspect([c.container]).get(c.container)
    dep_ok = True
    if live_deps and new_g:
        info(f"recreating {len(live_deps)} attached container(s) ...")
        for o in live_deps:
            dep_ok &= recreate_dependent(o, new_g["Id"])
    stale = [o["Name"].lstrip("/") for o in deps if not o["State"].get("Running")]
    if stale:
        print(dim(f"  not restarted (were stopped): {', '.join(stale)}"))

    row = {"state": state_of(new_g), "ip": public_ip(c.container) if ok else "", "location": "", "port": ""}
    if ok and c.control:
        row.update({k: v for k, v in live(c, new_g).items() if k != "ip"})
        if row["location"]:
            info(f"exit {row['location']}" + (f", forwarded port {row['port']}" if row["port"] else ""))
    save_state(clients, {c.name: row})
    sync_agents(clients, {c.name: "."})
    return ok and dep_ok and (ip_ok or not running)


# ---------------------------------------------------------------- commands
PORT_RE = re.compile(r"^(?:(?P<ip>\d+\.\d+\.\d+\.\d+):)?(?P<host>\d+)(?::(?P<cont>\d+))?(?:/(?P<proto>tcp|udp))?$")


def parse_port(spec):
    m = PORT_RE.match(spec.strip().strip('"').strip("'"))
    if not m:
        fail(f"bad port '{spec}' - use HOST, HOST:CONTAINER or HOST:CONTAINER/udp")
    host = int(m.group("host"))
    cont = int(m.group("cont") or host)
    for n in (host, cont):
        if not 1 <= n <= 65535:
            fail(f"port {n} out of range")
    return {"ip": m.group("ip") or "", "host": host, "cont": cont, "proto": m.group("proto") or "tcp"}


def port_str(p, short=False):
    base = str(p["host"]) if p["host"] == p["cont"] and short else f"{p['host']}:{p['cont']}"
    if p.get("ip"):
        base = f"{p['ip']}:{base}"
    return base + ("/udp" if p["proto"] == "udp" else "")


def ports_block(text):
    """(start, end, entries) of the gluetun service's ports: block; start=None if absent."""
    lines = text.splitlines(keepends=True)
    in_svc = False
    for i, line in enumerate(lines):
        if re.match(r"^  gluetun:\s*$", line):
            in_svc = True
            continue
        if in_svc and re.match(r"^  \S", line):
            break
        if in_svc and re.match(r"^    ports:\s*(#.*)?$", line):
            j = i + 1
            entries = []
            while j < len(lines) and (re.match(r"^      ", lines[j]) or not lines[j].strip()):
                m = re.match(r"^      -\s*([^#\s]+)\s*(?:#\s*(.*))?$", lines[j].rstrip("\n"))
                if m:
                    e = parse_port(m.group(1))
                    e["note"] = (m.group(2) or "").strip()
                    entries.append(e)
                j += 1
            while j > i + 1 and not lines[j - 1].strip():
                j -= 1
            return i, j, entries
    return None, None, []


def get_ports(c):
    return ports_block(c.compose_text)[2]


def set_ports(c, entries):
    text = c.compose_text
    lines = text.splitlines(keepends=True)
    start, end, _ = ports_block(text)
    keep_comments = [l for l in (lines[start + 1:end] if start is not None else [])
                     if re.match(r"^      #", l)]
    block = []
    if entries:
        block = ["    ports:\n"] + [f'      - "{port_str(e)}"' + (f"  # {e['note']}" if e.get("note") else "") + "\n"
                                     for e in entries] + keep_comments
    if start is not None:
        lines[start:end] = block
    elif block:
        at = next((i for i, l in enumerate(lines) if re.match(r"^    (volumes|healthcheck):", l)), None)
        if at is None:
            fail("could not find where to put ports: in docker-compose.yml")
        lines[at:at] = block
    (c.path / "docker-compose.yml.bak").write_text(text)
    c.compose.write_text("".join(lines))
    c.compose_text = c.compose.read_text()
    if run(["docker", "compose", "config", "-q"], cwd=c.path).returncode != 0:
        c.compose.write_text(text)
        c.compose_text = text
        fail("the edited compose file did not validate - change undone")


def firewall_ports(c):
    raw = c.env.get("GLUETUN_FIREWALL_INPUT_PORTS")
    if raw is None:
        m = re.search(r"GLUETUN_FIREWALL_INPUT_PORTS:-([\d,]*)", c.compose_text)
        raw = m.group(1) if m else ""
    return [int(x) for x in raw.split(",") if x.strip().isdigit()]


def host_ports_in_use(exclude_container, exclude_extra=()):
    used = {}
    for proto, flag in (("tcp", "-ltnH"), ("udp", "-lunH")):
        for line in run(["ss", flag]).stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                port = parts[3].rsplit(":", 1)[-1]
                if port.isdigit():
                    used[(int(port), proto)] = "a host process"
    for line in run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout.splitlines():
        name, _, ports = line.partition("\t")
        for m in re.finditer(r":(\d+)(?:-(\d+))?->[\d-]+/(tcp|udp)", ports):
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            for port in range(lo, hi + 1):
                key = (port, m.group(3))
                if name == exclude_container or name in exclude_extra:
                    if used.get(key) == "a host process":
                        used.pop(key)
                    continue
                used[key] = f"container {name}"
    # our own published ports show up as host listeners via docker-proxy
    for line in run(["docker", "port", exclude_container]).stdout.splitlines():
        m = re.search(r"(\d+)/(tcp|udp) -> .*:(\d+)$", line)
        if m:
            used.pop((int(m.group(3)), m.group(2)), None)
    return used


def listening_in_vpn(c):
    """Ports apps inside the VPN namespace listen on (excluding Gluetun's own)."""
    out = dexec(c.container, "netstat -tlnu 2>/dev/null")
    found = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] in ("tcp", "udp", "tcp6", "udp6"):
            addr = parts[3]
            ip, _, port = addr.rpartition(":")
            if not port.isdigit() or ip.startswith("127.") or ip.startswith("10.") and parts[0].startswith("udp"):
                continue
            if int(port) in (53, 8000, 9999) or ip.startswith("10."):
                continue
            found.add((int(port), parts[0].rstrip("6")))
    return sorted(found)


def cmd_ports(args, clients):
    if args.action in (None, "ls", "list"):
        targets = resolve(clients, args.vpn, allow_all=True)
        objs = inspect([c.container for c in targets])
        doors = vpn_doors(clients)
        for c in targets:
            ents = get_ports(c)
            fw = firewall_ports(c)
            running = bool(objs.get(c.container, {}).get("State", {}).get("Running"))
            listen = listening_in_vpn(c) if running else []
            print(bold(f"{c.num} {c.name}") + dim(f"  firewall input: {','.join(map(str, fw)) or '-'}"))
            pub = {(e["cont"], e["proto"]) for e in ents}
            for e in ents:
                lis = (e["cont"], e["proto"]) in listen
                flag = green("listening") if lis else (dim("nothing listening") if running else dim("stopped"))
                warn_fw = "" if e["cont"] in fw else red("  not in firewall input!")
                print(f"   {cyan(port_str(e)):24} {flag:28} {dim(e.get('note', ''))}{warn_fw}")
            for d in doors.get(c.container, []):
                print(dim(f"   via door {d['door']} ({d['project']}, {d['state']}) - managed by its own compose file:"))
                for p in d["ports"]:
                    lis = (p["target"], p["proto"]) in listen
                    flag = (green("listening") if lis else dim("nothing listening")) if running and p["target"] else ""
                    print(f"   {cyan(door_port_str(p)):24} {flag}")
                    pub.add((p["target"], p["proto"]))
            extra = [x for x in listen if x not in pub and x[1] == "tcp"]
            if extra:
                print(dim("   listening but not published: ") + ", ".join(
                    f"{p}" + ("/udp" if pr == "udp" else "") for p, pr in extra))
            if not ents and not extra and not doors.get(c.container):
                print(dim("   no published ports"))
        return

    c = resolve(clients, args.vpn)[0]
    if not args.ports:
        fail(f"which port? e.g. `vpnize ports {c.num} {args.action} 8080` or 8080:80")
    ents = get_ports(c)
    fw = firewall_ports(c)
    changed = False
    if args.action == "add":
        used = host_ports_in_use(c.container)
        others = {(e["host"], e["proto"]): o.name for o in clients if o is not c for e in get_ports(o)}
        for spec in args.ports:
            p = parse_port(spec)
            p["note"] = args.note or ""
            if any(e["host"] == p["host"] and e["proto"] == p["proto"] for e in ents):
                warn(f"{port_str(p)}: host port {p['host']} already published here - skipped")
                continue
            who = used.get((p["host"], p["proto"])) or (
                f"VPN {others[(p['host'], p['proto'])]}" if (p["host"], p["proto"]) in others else None)
            if who:
                fail(f"host port {p['host']}/{p['proto']} is already used by {who}")
            ents.append(p)
            if p["cont"] not in fw:
                fw.append(p["cont"])
            info(f"publish {cyan(port_str(p))}  (host {p['host']} -> port {p['cont']} inside the VPN)")
            changed = True
    elif args.action in ("rm", "remove", "del"):
        for spec in args.ports:
            p = parse_port(spec)
            hit = [e for e in ents if e["host"] == p["host"] and e["proto"] == p["proto"]]
            if not hit:
                warn(f"{spec} is not published on {c.name}")
                continue
            for e in hit:
                ents.remove(e)
                info(f"unpublish {port_str(e)}")
                if not any(x["cont"] == e["cont"] for x in ents) and e["cont"] in fw and not args.keep_firewall:
                    fw.remove(e["cont"])
            changed = True
    else:
        fail("action is ls, add or rm")
    if not changed:
        return
    set_ports(c, ents)
    write_env(c.env_path, {"GLUETUN_FIREWALL_INPUT_PORTS": ",".join(map(str, fw))})
    c.reload()
    info(f"firewall input ports: {','.join(map(str, fw)) or '-'}")
    running = state_of(inspect([c.container]).get(c.container)) not in ("exited", "missing", "created")
    if args.no_apply or not running:
        print(dim(f"  saved; takes effect on the next `vpnize restart {c.num}` / `vpnize up {c.num}`"))
        sync_ports_note(clients)
        return
    ok = recreate(c, clients, "apply ports to", new_ip=False)
    sys.exit(0 if ok else 1)


def sync_ports_note(clients):
    save_state(clients, {})



# ---------------------------------------------------------------- apps (compose projects routed through a VPN)
APPS_FILE = BASE / "apps.json"
OVERRIDE = "docker-compose.vpn.yml"
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
NET_KEYS = ("networks", "hostname", "dns", "dns_search", "extra_hosts", "links", "mac_address", "domainname")


HIDDEN_FILE = BASE / "hidden-apps.json"


def load_hidden():
    try:
        return set(json.loads(HIDDEN_FILE.read_text()))
    except (OSError, json.JSONDecodeError, TypeError):
        return set()


def save_hidden(names):
    BASE.mkdir(parents=True, exist_ok=True)
    HIDDEN_FILE.write_text(json.dumps(sorted(names), indent=2) + "\n")


def load_apps():
    try:
        return json.loads(APPS_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_apps(apps):
    BASE.mkdir(parents=True, exist_ok=True)
    APPS_FILE.write_text(json.dumps(apps, indent=2, sort_keys=True) + "\n")


def base_files(folder):
    files = [n for n in COMPOSE_NAMES if (folder / n).exists()]
    if not files:
        fail(f"no compose file in {folder}")
    files = files[:1]
    for extra in ("compose.override.yaml", "compose.override.yml",
                  "docker-compose.override.yaml", "docker-compose.override.yml"):
        if (folder / extra).exists():
            files.append(extra)
            break
    return files


def app_config(folder, files):
    cmd = ["docker", "compose", "--project-directory", str(folder)]
    for f in files:
        cmd += ["-f", str(folder / f)]
    p = run(cmd + ["config", "--format", "json"], cwd=folder)
    if p.returncode != 0:
        fail(f"docker compose config failed in {folder}:\n{(p.stderr or '').strip()[-400:]}")
    return json.loads(p.stdout)


def set_compose_file(folder, files, created_env=False):
    """Point plain `docker compose` in that folder at base + our override (via its .env).
    Returns True when the .env did not exist before (so detach can remove it again)."""
    env = folder / ".env"
    if files:
        existed = env.exists()
        write_env(env, {"COMPOSE_FILE": ":".join(files)}, backup=False)
        return not existed
    if env.exists():
        rest = "".join(l for l in env.read_text().splitlines(keepends=True) if not l.startswith("COMPOSE_FILE="))
        if created_env and not rest.strip():
            env.unlink()
        else:
            env.write_text(rest)
    return False


def find_app(apps, ident):
    if ident in apps:
        return ident
    p = str(Path(ident).expanduser().resolve())
    if p in apps:
        return p
    hits = [k for k, v in apps.items() if ident in (v.get("project"), Path(k).name)]
    if len(hits) == 1:
        return hits[0]
    fail(f"'{ident}' is not a managed app - see `vpnize apps`" if not hits else f"'{ident}' is ambiguous")


def app_containers(project):
    out = run(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={project}",
               "--format", "{{.Names}}"]).stdout.split()
    return inspect(out) if out else {}


# "door": a forwarder container (socat, nginx, ...) that publishes host ports for an app inside a VPN.
# It sits on the VPN's network (not inside it), belongs to the same Compose project as a container routed
# through that VPN, and publishes host ports. Targets are read from socat-style commands when possible.
FORWARD_RE = re.compile(r"\b(TCP|UDP)[46]?-LISTEN:(\d+)\S*\s+(?:TCP|UDP)[46]?:([^:\s]+):(\d+)", re.I)


def vpn_doors(clients, cont=None):
    """vpn container -> [{door, project, state, ports: [{host, proto, ip, door_port, target}]}]"""
    cont = all_containers() if cont is None else cont
    by_name = {o["Name"].lstrip("/"): o for o in cont}
    deps = dependents_map(cont)
    out = {}
    for c in clients:
        g = by_name.get(c.container)
        if not g:
            continue
        nets = g["NetworkSettings"].get("Networks") or {}
        names = {c.container, g["Id"][:12], g["Config"].get("Hostname", "")}
        for n in nets.values():
            names |= set(n.get("Aliases") or []) | set(n.get("DNSNames") or []) | {n.get("IPAddress", "")}
        names.discard("")
        projects = {(o["Config"].get("Labels") or {}).get("com.docker.compose.project") for o in deps.get(g["Id"], [])}
        projects.discard(None)
        for o in cont:
            lab = o["Config"].get("Labels") or {}
            bindings = o["HostConfig"].get("PortBindings") or {}
            if (o["Id"] == g["Id"] or not bindings or lab.get("com.docker.compose.project") not in projects
                    or o["HostConfig"].get("NetworkMode", "").startswith("container:")
                    or not set(o["NetworkSettings"].get("Networks") or {}) & set(nets)):
                continue
            cmd = " ".join((o["Config"].get("Entrypoint") or []) + (o["Config"].get("Cmd") or []))
            targets = {(int(m.group(2)), m.group(1).lower()): int(m.group(4))
                       for m in FORWARD_RE.finditer(cmd) if m.group(3) in names}
            ports, seen = [], set()
            for key, binds in sorted(bindings.items(), key=lambda kv: int(kv[0].split("/")[0].split("-")[0])):
                door_port, _, proto = key.partition("/")
                for b in binds or []:
                    hp = (b.get("HostPort") or "").split("-")[0]
                    if not hp.isdigit() or (int(hp), proto) in seen:
                        continue
                    seen.add((int(hp), proto))
                    dp = int(door_port.split("-")[0])
                    ports.append({"host": int(hp), "proto": proto or "tcp", "ip": b.get("HostIp", ""),
                                  "door_port": dp, "target": targets.get((dp, proto or "tcp"))})
            out.setdefault(c.container, []).append({"door": o["Name"].lstrip("/"), "state": state_of(o),
                                                    "project": lab.get("com.docker.compose.project"),
                                                    "ports": ports})
    return out


def door_port_str(p):
    udp = "/udp" if p["proto"] == "udp" else ""
    if p["target"] is None:
        return f"{p['host']}{udp}→?"
    return f"{p['host']}{udp}" if p["target"] == p["host"] else f"{p['host']}→{p['target']}{udp}"


def manual_apps(clients=None, cont=None, hidden=False):
    """Compose projects using network_mode container:<vpn> in their own files (not attached by vpnize).
    -> [{project, dir, vpn (container name or None if gone), services, containers, states}]"""
    clients = discover() if clients is None else clients
    cont = all_containers() if cont is None else cont
    managed = {a["project"] for a in load_apps().values()}
    skip = set() if hidden else load_hidden()
    ids = {o["Id"]: o["Name"].lstrip("/") for o in cont}
    vpns = {c.container for c in clients}
    out = {}
    for ref, lst in dependents_map(cont).items():
        vpn = ids.get(ref, ref if ref in vpns else None)
        for o in lst:
            lab = o["Config"].get("Labels") or {}
            name = o["Name"].lstrip("/")
            project = lab.get("com.docker.compose.project", name)
            if project in managed or project in skip:
                continue
            a = out.setdefault(project, {"project": project, "vpn": vpn, "services": [], "containers": [], "states": [],
                                         "dir": lab.get("com.docker.compose.project.working_dir", "")})
            a["services"].append(lab.get("com.docker.compose.service", name))
            a["containers"].append(name)
            a["states"].append(state_of(o))
    doors = vpn_doors(clients, cont)
    for a in out.values():
        a["doors"] = [d for d in doors.get(a["vpn"], []) if d["project"] == a["project"]]
    return sorted(out.values(), key=lambda a: (a["vpn"] is None, a["project"]))


def cmd_apps(args, clients):
    action, name = getattr(args, "action", None), getattr(args, "name", None)
    if action in ("hide", "unhide"):
        hidden = load_hidden()
        known = {m["project"] for m in manual_apps(clients, hidden=True)}
        if not name:
            fail(f"which app? `vpnize apps {action} <name>`"
                 + (f" (hidden: {', '.join(sorted(hidden))})" if action == "unhide" and hidden else ""))
        if action == "hide":
            if name not in known:
                fail(f"no app '{name}' set up outside vpnize" + (
                    " - apps attached by vpnize leave the list with `vpnize detach`" if any(
                        a["project"] == name for a in load_apps().values()) else ""))
            save_hidden(hidden | {name})
            info(f"{name} hidden from the list (its containers are unchanged; `vpnize apps unhide {name}`)")
        else:
            if name not in hidden:
                fail(f"{name} is not hidden" + (f" (hidden: {', '.join(sorted(hidden))})" if hidden else ""))
            save_hidden(hidden - {name})
            info(f"{name} shown again")
        return
    show_all = getattr(args, "all", False)
    apps = load_apps()
    byc = {c.container: c for c in clients}
    cont = all_containers()
    ids = {o["Id"]: o["Name"].lstrip("/") for o in cont}
    rows, seen = [], set()
    for path, a in sorted(apps.items()):
        c = byc.get(a["vpn"])
        objs = [o for o in cont if (o["Config"].get("Labels") or {}).get("com.docker.compose.project") == a["project"]]
        states = {(o["Config"]["Labels"].get("com.docker.compose.service")): state_of(o) for o in objs}
        for o in objs:
            seen.add(o["Id"])
        svc = " ".join(f"{sv}:{colour_state(states.get(sv, 'missing'))}" for sv in a["services"])
        rows.append([a["project"], f"{c.num} {c.name}" if c else red(a["vpn"] + " (gone)"), svc,
                     " ".join(a.get("ports", [])) or dim("-"), dim(path)])
    hidden = load_hidden()
    for m in manual_apps(clients, cont, hidden=show_all):
        c = byc.get(m["vpn"])
        door = " ".join(door_port_str(p) for d in m["doors"] for p in d["ports"])
        rows.append([m["project"] + dim(" (hidden)" if m["project"] in hidden else " (manual)"),
                     f"{c.num} {c.name}" if c else red("orphan"),
                     " ".join(f"{sv}:{colour_state(st)}" for sv, st in zip(m["services"], m["states"])),
                     (door + dim(" (door)")) if door else dim("-"), dim(m["dir"] or "-")])
    if not rows:
        print(dim("no apps yet - `vpnize attach <compose-folder> <vpn>`"))
        return
    table(["APP", "VPN", "SERVICES", "PORTS", "FOLDER"], rows)
    if any("(door)" in strip_ansi(r[3]) for r in rows):
        print(dim("(door) = published by a forwarder container on the VPN network: host port→port inside the VPN"))
    print(dim("(manual) = network_mode set in its own compose file; `vpnize attach <folder> <vpn>` takes it over"))
    n = len(hidden & {m["project"] for m in manual_apps(clients, cont, hidden=True)})
    if n and not show_all:
        print(dim(f"{n} hidden - `vpnize apps --all` shows them, `vpnize apps unhide <name>` brings one back"))


def plan_attach(folder, c, services, apps):
    files = base_files(folder)
    cfg = app_config(folder, files)
    project = cfg.get("name") or folder.name
    all_svcs = list(cfg.get("services", {}))
    svcs = services or all_svcs
    for sv in svcs:
        if sv not in all_svcs:
            fail(f"no service '{sv}' in {folder} (has: {', '.join(all_svcs)})")
    others = [x for x in all_svcs if x not in svcs]
    over = {"services": {}}
    ports, resets = [], {}
    for sv in svcs:
        sc = cfg["services"][sv]
        entry = {"network_mode": f"container:{c.container}"}
        for p in sc.get("ports") or []:
            if not p.get("published"):
                continue
            for hp in str(p["published"]).split("-")[:1]:
                ports.append({"ip": "" if p.get("host_ip") in (None, "", "0.0.0.0") else p["host_ip"],
                              "host": int(hp), "cont": int(p["target"]), "proto": p.get("protocol", "tcp"),
                              "note": f"app {project}/{sv}"})
        reset = [k for k in ("ports", *NET_KEYS) if sc.get(k) or (k == "networks" and "networks" in sc)]
        resets[sv] = reset
        over["services"][sv] = entry
    return files, cfg, project, svcs, others, over, ports, resets


def write_override(folder, c, over, resets):
    lines = [f"# Managed by `vpnize` ({Path(sys.argv[0]).resolve()}): routes these services through {c.container}.",
             "# Remove with `vpnize detach " + str(folder) + "` - do not edit by hand.", "services:"]
    for sv, entry in over["services"].items():
        lines.append(f"  {sv}:")
        lines.append(f'    network_mode: "{entry["network_mode"]}"')
        for k in resets[sv]:
            lines.append(f"    {k}: !reset " + ("[]" if k in ("ports", "dns", "dns_search", "extra_hosts", "links") else "null"))
    (folder / OVERRIDE).write_text("\n".join(lines) + "\n")


def sync_app_ports(current, previous_keys, desired, firewall):
    """Replace this app's mappings while preserving other mappings and firewall ports."""
    retained = [e for e in current if (e["host"], e["proto"]) not in previous_keys]
    previous = [e for e in current if (e["host"], e["proto"]) in previous_keys]
    entries = retained + desired
    removed_targets = {p["cont"] for p in previous} - {p["cont"] for p in entries}
    fw = [p for p in firewall if p not in removed_targets]
    fw += [p for p in dict.fromkeys(e["cont"] for e in desired) if p not in fw]
    changed = {port_str(e) for e in previous} != {port_str(p) for p in desired}
    return entries, fw, changed


def resolve_target(t):
    """A compose folder, or a container / compose project name -> its compose folder."""
    path = Path(t).expanduser()
    if path.is_dir():
        path = path.resolve()
        if not any((path / n).exists() for n in COMPOSE_NAMES):
            fail(f"{path} has no compose file (compose.yaml / docker-compose.yml)")
        return path
    o = inspect([t]).get(t)
    proj = ((o or {}).get("Config", {}).get("Labels") or {}).get("com.docker.compose.project") if o else t
    if o and not proj:
        fail(f"{t} was not started with docker compose - only compose apps can be vpnized")
    objs = app_containers(proj)
    for x in objs.values():
        wd = (x["Config"].get("Labels") or {}).get("com.docker.compose.project.working_dir")
        if wd and Path(wd).is_dir():
            return Path(wd)
        if wd:
            fail(f"{t}: its compose folder {wd} no longer exists")
    fail(f"'{t}' is not a folder, container or compose project")


def pick_vpn(clients, ident=None):
    if ident:
        return resolve(clients, ident)[0]
    objs = inspect([c.container for c in clients])
    opts = [(c.num, f"{c.name:22} {PROVIDERS.get(c.provider, c.provider):9} {c.country:14} "
                    f"{colour_state(state_of(objs.get(c.container)))}") for c in clients]
    if interactive():
        opts.append(("+new", "create a new VPN client"))
    if not opts:
        fail("no VPN clients yet - `vpnize create`")
    v = choose("Which VPN?", opts)
    if v == "+new":
        ns = argparse.Namespace(account=None, country=None, name=None, no_start=False, up=True)
        return cmd_create(ns, clients)
    return next(c for c in clients if c.num == v)


def cmd_attach(args, clients):
    target = args.folder or ask("Compose folder, container or project to vpnize",
                                check=lambda v: v or None)
    folder = resolve_target(target)
    if folder.is_relative_to(BASE):
        fail("that is a VPN folder itself")
    c = pick_vpn(clients, args.vpn)
    clients = discover()
    c = next(x for x in clients if x.name == c.name)
    apps = load_apps()
    prev = apps.get(str(folder))
    files, cfg, project, svcs, others, over, ports, resets = plan_attach(folder, c, args.service, apps)
    if args.no_ports:
        ports = []

    print(bold(f"Attach {project} -> {c.label}"))
    print(f"  services : {', '.join(svcs)}")
    for sv in svcs:
        if resets[sv]:
            print(dim(f"  {sv}: drops {', '.join(resets[sv])} (not allowed with a shared VPN network)"))
    if ports:
        print("  ports    : " + ", ".join(port_str(p) for p in ports) + dim(f"  (published on {c.container})"))
    if prev and prev["vpn"] == c.container:
        old_specs = set(prev.get("ports", []))
        new_specs = {port_str(p) for p in ports}
        if old_specs - new_specs:
            print("  remove   : " + ", ".join(sorted(old_specs - new_specs)))
        if new_specs - old_specs:
            print("  add      : " + ", ".join(sorted(new_specs - old_specs)))
    if others:
        warn(f"not attached: {', '.join(others)} - attached services reach them only via published "
             f"host ports, not by service name")
    if len(svcs) > 1:
        print(dim("  attached services share one network: they reach each other on localhost, not by name"))

    # port conflicts (ignore this app's own containers and, when moving, ports this app already has)
    mine = set(app_containers(project).keys())
    used = host_ports_in_use(c.container, exclude_extra=mine)
    existing = {(e["host"], e["proto"]) for e in get_ports(c)}
    own_prev = set()
    if prev and prev["vpn"] == c.container:
        own_prev = {(parse_port(x)["host"], parse_port(x)["proto"]) for x in prev.get("ports", [])}
        old_by_key = {(p["host"], p["proto"]): p for p in map(parse_port, prev.get("ports", []))}
        for e in get_ports(c):
            key = (e["host"], e["proto"])
            if key in old_by_key and port_str(e) != port_str(old_by_key[key]):
                fail(f"port {e['host']}/{e['proto']} was changed outside this app; resolve it before syncing")
    moving = set()
    if prev and prev["vpn"] != c.container:
        moving = {(parse_port(x)["host"], parse_port(x)["proto"]) for x in prev.get("ports", [])}
    for p in ports:
        key = (p["host"], p["proto"])
        if key in existing and key not in own_prev:
            fail(f"host port {p['host']} is already published on {c.container} - free it or use --no-ports")
        if key in moving and used.get(key) == f"container {prev['vpn']}":
            continue
        if key in used and key not in own_prev:
            fail(f"host port {p['host']}/{p['proto']} is already used by {used[key]}")
    gl_state = state_of(inspect([c.container]).get(c.container))
    if gl_state in ("exited", "missing", "created") and not args.dry_run:
        info(f"{c.label} is not running - starting it")
        ok, _ = bring_up(c, force=False)
        gl_state = state_of(inspect([c.container]).get(c.container))
        if not ok:
            fail(f"{c.label} did not connect - see `vpnize logs {c.num}`")
    if args.dry_run:
        print(dim("dry run - nothing changed"))
        return

    # move: release ports on the old VPN
    if prev and prev["vpn"] != c.container:
        old = next((o for o in clients if o.container == prev["vpn"]), None)
        if old:
            release_ports(old, prev.get("ports", []), clients, apply=False)
            if state_of(inspect([old.container]).get(old.container)) not in ("exited", "missing", "created"):
                info(f"applying port removal on {old.label}")
                recreate(old, clients, "update ports on", new_ip=False)

    write_override(folder, c, over, resets)
    created_env = set_compose_file(folder, files + [OVERRIDE]) or bool(prev and prev.get("created_env"))
    if run(["docker", "compose", "config", "-q"], cwd=folder).returncode != 0:
        err = run(["docker", "compose", "config", "-q"], cwd=folder).stderr
        (folder / OVERRIDE).unlink()
        set_compose_file(folder, [] if files == base_files(folder)[:1] else files)
        fail(f"override did not validate - undone:\n{err.strip()[-400:]}")

    info(f"stopping {', '.join(svcs)}")
    run(["docker", "compose", "stop", *svcs], cwd=folder)

    ents, fw, ports_changed = sync_app_ports(get_ports(c), own_prev, ports, firewall_ports(c))
    if ports_changed:
        set_ports(c, ents)
        write_env(c.env_path, {"GLUETUN_FIREWALL_INPUT_PORTS": ",".join(map(str, fw))})
        c.reload()
        if gl_state not in ("exited", "missing", "created"):
            if not recreate(c, clients, "sync ports on", new_ip=False):
                fail(f"could not apply port changes on {c.label}")

    apps[str(folder)] = {"project": project, "vpn": c.container, "services": svcs,
                         "ports": [port_str(p) for p in ports], "files": files, "created_env": created_env,
                         "no_ports": bool(args.no_ports),
                         "attached": dt.datetime.now().isoformat(timespec="seconds")}
    save_apps(apps)
    if gl_state in ("exited", "missing", "created"):
        print(dim(f"  saved; `vpnize up {c.num}` then `vpnize app {project} up`"))
        return
    info(f"starting {project} through {c.container}")
    p = run(["docker", "compose", *QUIET, "up", "-d", "--force-recreate", *svcs], cwd=folder, capture=False)
    if p.returncode != 0:
        fail("docker compose up failed - see above")
    check_app(folder, apps[str(folder)], c)


def check_app(folder, a, c):
    g = inspect([c.container]).get(c.container)
    objs = app_containers(a["project"])
    for name, o in objs.items():
        if name != o["Name"].lstrip("/"):
            continue
        sv = (o["Config"].get("Labels") or {}).get("com.docker.compose.service")
        if sv not in a["services"]:
            continue
        ok = g and o["HostConfig"].get("NetworkMode", "").endswith(g["Id"])
        print(f"  {name:30} {colour_state(state_of(o)):20} " + (green("via " + c.container) if ok else red("NOT on the VPN")))


def release_ports(c, port_strs, clients, apply=True):
    if not port_strs:
        return
    drop = {(parse_port(x)["host"], parse_port(x)["proto"]) for x in port_strs}
    ents = [e for e in get_ports(c) if (e["host"], e["proto"]) not in drop]
    removed = [e for e in get_ports(c) if (e["host"], e["proto"]) in drop]
    set_ports(c, ents)
    fw = [p for p in firewall_ports(c) if p not in {e["cont"] for e in removed} or any(x["cont"] == p for x in ents)]
    write_env(c.env_path, {"GLUETUN_FIREWALL_INPUT_PORTS": ",".join(map(str, fw))})
    c.reload()
    info(f"unpublished {', '.join(port_str(e) for e in removed)} from {c.container}")
    if apply and state_of(inspect([c.container]).get(c.container)) not in ("exited", "missing", "created"):
        recreate(c, clients, "update ports on", new_ip=False)


def cmd_detach(args, clients):
    apps = load_apps()
    key = find_app(apps, args.app)
    a = apps[key]
    folder = Path(key)
    c = next((o for o in clients if o.container == a["vpn"]), None)
    print(bold(f"Detach {a['project']} from {a['vpn']}"))
    if args.dry_run:
        print(dim("  would remove the override, restore its own ports/networks and recreate it"))
        return
    if folder.exists():
        run(["docker", "compose", "stop", *a["services"]], cwd=folder)
    if c:
        release_ports(c, a.get("ports", []), clients, apply=False)
    if folder.exists():
        if (folder / OVERRIDE).exists():
            (folder / OVERRIDE).unlink()
        files = a.get("files") or base_files(folder)
        set_compose_file(folder, [], created_env=a.get("created_env", False))
        if len(files) > 1:
            set_compose_file(folder, files)
    del apps[key]
    save_apps(apps)
    if c and state_of(inspect([c.container]).get(c.container)) not in ("exited", "missing", "created") and a.get("ports"):
        recreate(c, clients, "update ports on", new_ip=False)
    if folder.exists() and not args.no_start:
        info(f"starting {a['project']} on its own network again")
        run(["docker", "compose", *QUIET, "up", "-d", "--force-recreate", *a["services"]], cwd=folder, capture=False)
    info(f"{a['project']} is no longer routed through a VPN")


def cmd_app(args, clients):
    apps = load_apps()
    key = find_app(apps, args.app)
    a = apps[key]
    folder = Path(key)
    c = next((o for o in clients if o.container == a["vpn"]), None)
    act = args.action
    dc = lambda *x: run(["docker", "compose", *x], cwd=folder, capture=False).returncode
    if act == "status":
        print(bold(a["project"]) + dim(f"  {folder}  via {a['vpn']}"))
        if c:
            check_app(folder, a, c)
        return
    if act in ("up", "start"):
        if c and state_of(inspect([c.container]).get(c.container)) in ("exited", "missing", "created"):
            fail(f"its VPN is down - `vpnize up {c.num}` first")
        sys.exit(dc("up", "-d"))
    if act in ("down", "stop"):
        sys.exit(dc("stop"))
    if act == "restart":
        sys.exit(dc("up", "-d", "--force-recreate", *a["services"]))
    if act == "update":
        if not c:
            fail(f"VPN {a['vpn']} no longer exists; cannot update its port mappings")
        info(f"syncing {a['project']} configuration and ports ...")
        cmd_attach(argparse.Namespace(folder=key, vpn=c.num, service=a["services"],
                                      no_ports=a.get("no_ports", False), dry_run=False), clients)
        info(f"pulling/building {a['project']} ...")
        if dc("pull", "--ignore-buildable") != 0:
            warn("pull had errors")
        if any("build" in (svc or {}) for svc in app_config(folder, base_files(folder)).get("services", {}).values()):
            dc("build", "--pull")
        rc = dc("up", "-d")
        if c:
            check_app(folder, a, c)
        sys.exit(rc)
    if act == "logs":
        os.execvp("docker", ["docker", "compose", "--project-directory", str(folder), "logs", "--tail", "50"]
                  + (["-f"] if sys.stdout.isatty() else []))
    if act == "ip":
        print(public_ip(c.container) if c else "-")
        return
    fail("action: status | up | down | restart | update | logs | ip")


def network_of(c, obj):
    """Docker network the gluetun container sits on (what sidecars like *-door join)."""
    if obj:
        nets = list((obj.get("NetworkSettings") or {}).get("Networks") or {})
        if nets:
            return nets[0]
    m = re.search(r"(?ms)^networks:\s*\n\s+default:\s*\n(.*?)(?=^\S|\Z)", c.compose_text)
    if m:
        n = re.search(r"^\s+name:\s*(\S+)", m.group(1), re.M)
        if n:
            return n.group(1)
    return f"{c.name}_default"


def cmd_ls(args, clients):
    objs = inspect([c.container for c in clients])
    cont = all_containers()
    deps = dependents_map(cont)
    doors = vpn_doors(clients, cont)
    rows = []
    for c in clients:
        o = objs.get(c.container)
        d = deps.get(o["Id"], []) if o else []
        up = sum(1 for x in d if x["State"].get("Running"))
        rows.append([bold(c.num), c.name, PROVIDERS.get(c.provider, c.provider), c.country or "-",
                     c.hostname or dim("auto"), colour_state(state_of(o)),
                     f"{up}/{len(d)}" if d else dim("-"), cyan(network_of(c, o)),
                     (" ".join(port_str(p, short=True) for p in get_ports(c)) +
                      (dim(f" +{n} via door") if (n := sum(len(d["ports"]) for d in doors.get(c.container, []))) else "")
                      ).strip() or dim("-")])
    table(["#", "PROJECT", "PROVIDER", "COUNTRY", "SERVER", "STATE", "ATTACHED", "NETWORK", "PORTS"], rows)
    print(dim('route a container through a VPN: network_mode: "container:<PROJECT>"  ·  '
              "reach it from other containers: join NETWORK"))


def cmd_status(args, clients):
    from vpnize_wireguard import dependents as wg_dependents
    targets = resolve(clients, args.vpn, allow_all=True)
    objs = inspect([c.container for c in targets])
    deps = dependents_map(all_containers())
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        hf = ex.submit(host_ip)
        lv = {c.name: ex.submit(live, c, objs.get(c.container)) for c in targets}
        hip = hf.result()
        lv = {k: f.result() for k, f in lv.items()}
    rows, save = [], {}
    for c in targets:
        o = objs.get(c.container)
        st = state_of(o)
        d = lv[c.name]
        ip = d["ip"]
        if ip and ip == hip:
            ip = red(f"{ip} (HOST!)")
        elif not ip and o and o["State"].get("Running"):
            ip = red("unreachable")
        attached = [x["Name"].lstrip("/") for x in deps.get(o["Id"], []) if x["State"].get("Running")] if o else []
        rows.append([bold(c.num), c.name, colour_state(st), ip or dim("-"),
                     d["location"] or c.country or "-", c.hostname or dim("auto"),
                     d["port"] or dim("-"), ", ".join(attached) or dim("-"),
                     ", ".join(wg_dependents(BASE, c.container)) or dim("none")])
        save[c.name] = {"state": st, **d}
    table(["#", "PROJECT", "STATE", "IP", "EXIT", "SERVER", "PF PORT", "ATTACHED (running)", "WIREGUARD CLIENTS (assigned)"], rows)
    print(dim(f"host IP {hip or '?'}"))
    save_state(clients, save)


def cmd_ip(args, clients):
    for c in resolve(clients, args.vpn, allow_all=True):
        ip = public_ip(c.container)
        print(f"{c.num}\t{c.name}\t{ip or '-'}" if args.vpn in (None, "all") else (ip or "-"))


def cmd_up(args, clients):
    ok = True
    for c in resolve(clients, args.vpn):
        info(f"starting {c.label}")
        good, secs = bring_up(c, force=False)
        if good:
            ip = public_ip(c.container)
            info(f"healthy after {secs}s, IP {ip or '?'}")
        else:
            ok = False
            warn(f"not healthy after {secs}s - see `vpnize logs {c.num}`")
        g = inspect([c.container]).get(c.container)
        if g:
            stopped = [o["Name"].lstrip("/") for o in dependents_map(all_containers()).get(g["Id"], [])
                       if not o["State"].get("Running")]
            if stopped:
                print(dim(f"  attached but stopped: {', '.join(stopped)} (start them yourself)"))
        save_state(clients, {c.name: {"state": state_of(g), "ip": public_ip(c.container) if good else "",
                                      "location": "", "port": ""}})
        sync_agents(clients, {c.name: "."})
    sys.exit(0 if ok else 1)


def cmd_down(args, clients):
    for c in resolve(clients, args.vpn):
        g = inspect([c.container]).get(c.container)
        if not g or not g["State"].get("Running"):
            info(f"{c.label} is not running")
            continue
        deps = [o for o in dependents_map(all_containers()).get(g["Id"], []) if o["State"].get("Running")]
        names = [o["Name"].lstrip("/") for o in deps]
        from vpnize_wireguard import dependents as wg_dependents
        wg_clients = wg_dependents(BASE, c.container)
        if wg_clients:
            warn("WireGuard clients will lose internet until this VPN returns: " + ", ".join(wg_clients))
        if names:
            warn(f"{len(names)} running container(s) use this VPN and will be stopped: {', '.join(names)}")
        if not args.yes:
            if not sys.stdin.isatty():
                fail("refusing to stop without -y when not interactive")
            if input(f"Stop {c.label}{' and those' if names else ''}? [y/N] ").strip().lower() not in ("y", "yes"):
                fail("cancelled", 0)
        if deps:
            run(["docker", "stop", *[o["Id"] for o in deps]])
        c.compose_cmd("stop", "gluetun")
        info(f"{c.label} stopped (container kept; `vpnize up {c.num}` starts it again)")
        save_state(clients, {c.name: {"state": "exited", "ip": "", "location": "", "port": ""}})
        sync_agents(clients, {c.name: f". Container stopped with `vpnize down` on {dt.date.today()}."})


def plan_rotation(c, clients, country=None, host=None, keep_host=False, auto=False):
    """Work out the .env changes for a rotation. Returns {} when nothing changes."""
    upd = {}
    need_srv = country or host or (c.provider == "protonvpn" and not keep_host and not auto)
    srv = servers(c, clients) if need_srv else []
    if c.pf_only:
        srv = [s for s in srv if s.get("port_forward")]

    if host:
        hit = next((s for s in srv if s["hostname"].lower() == host.lower()), None)
        if not hit:
            fail(f"{host} is not a {'port-forwarding ' if c.pf_only else ''}wireguard server of {c.provider}")
        upd = {"SERVER_COUNTRIES": hit["country"], "SERVER_CITIES": "", "SERVER_HOSTNAMES": hit["hostname"]}
        return upd

    new_country = c.country
    if country:
        avail = countries_of(srv)
        if country.lower() == "random":
            pool = [a for a in avail if a != c.country] or avail
            if not pool:
                fail("No countries are available for this provider/filter; refresh its server list first")
            new_country = random.choice(pool)
            info(f"random country: {new_country}")
        else:
            new_country = match_country(country, avail)
        if new_country != c.country:
            upd.update(SERVER_COUNTRIES=new_country, SERVER_CITIES="")

    if auto:
        if c.hostname:
            upd["SERVER_HOSTNAMES"] = ""
    elif c.provider == "protonvpn" and not keep_host:
        pool = [s["hostname"] for s in srv if s.get("country") == new_country]
        if not pool:
            fail(f"no {'port-forwarding ' if c.pf_only else ''}servers in {new_country}")
        others = sorted(set(pool) - {c.hostname})
        pick = random.choice(others or pool)
        if pick != c.hostname:
            upd["SERVER_HOSTNAMES"] = pick
    elif new_country != c.country and c.hostname:
        upd["SERVER_HOSTNAMES"] = ""  # pinned host belongs to the old country
    return upd


def cmd_rotate(args, clients, keep=False):
    targets = resolve(clients, args.vpn, allow_all=True)
    if len(targets) > 1 and (getattr(args, "host", None)):
        fail("--host needs a single VPN")
    ok = True
    for c in targets:
        if args.vpn in (None, "all"):
            if state_of(inspect([c.container]).get(c.container)) in ("exited", "missing", "created"):
                print(dim(f"skipping {c.label}: not running"))
                continue
        upd = {} if keep else plan_rotation(c, clients, args.country, getattr(args, "host", None),
                                             getattr(args, "keep_host", False), getattr(args, "auto", False))
        if upd:
            for k, v in upd.items():
                old = c.env.get(k, "")
                if old != v:
                    print(f"  {k}: {dim(old or '(empty)')} -> {cyan(v or '(empty)')}")
        if args.dry_run:
            print(dim("dry run - nothing changed"))
            continue
        if upd:
            write_env(c.env_path, upd)
            c.reload()
        ok &= recreate(c, clients, "restart" if keep else "rotate", new_ip=not keep)
        print()
    sys.exit(0 if ok else 1)


def forwarding_filter(c, enabled):
    if enabled and c.provider == "nordvpn":
        warn("NordVPN does not support port forwarding; showing all available servers/countries")
        return False
    return enabled


def cmd_countries(args, clients):
    c = resolve(clients, args.vpn)[0]
    srv = servers(c, clients)
    pf = forwarding_filter(c, args.pf or (c.pf_only and not args.all))
    names = countries_of(srv, pf)
    if not TTY:
        print("\n".join(names))
        return
    print(bold(f"{PROVIDERS[c.provider]}: {len(names)} countries" + (" with port forwarding" if pf else "")))
    if not names:
        warn("No countries match these filters. Check the filters or refresh the provider's server list.")
        return
    print_columns(names, highlight=c.country)


def cmd_servers(args, clients):
    c = resolve(clients, args.vpn)[0]
    srv = servers(c, clients)
    pf = forwarding_filter(c, args.pf)
    country = match_country(args.country, countries_of(srv)) if args.country else c.country
    rows = sorted({(s["hostname"], s.get("city", ""), "yes" if s.get("port_forward") else "")
                   for s in srv if s.get("country") == country and (not pf or s.get("port_forward"))})
    if not rows:
        fail(f"no servers in {country}")
    table(["HOSTNAME", "CITY", "PF"], [[cyan(h) if h == c.hostname else h, ci, pf] for h, ci, pf in rows])


def cmd_deps(args, clients):
    cont = all_containers()
    deps = dependents_map(cont)
    ids = {o["Id"]: o for o in cont}
    for c in resolve(clients, args.vpn, allow_all=True):
        g = next((o for o in cont if o["Name"].lstrip("/") == c.container), None)
        d = deps.get(g["Id"], []) if g else []
        print(bold(f"{c.num} {c.name}") + dim(f"  ({len(d)} attached)"))
        for o in d:
            lab = o["Config"].get("Labels") or {}
            print(f"   {o['Name'].lstrip('/'):32} {colour_state(state_of(o)):20} "
                   f"{dim(lab.get('com.docker.compose.project.working_dir', 'not compose'))}")
        from vpnize_wireguard import dependents as wg_dependents
        for name in wg_dependents(BASE, c.container):
            print(f"   WireGuard client: {name} (per-device route)")
    if args.vpn in (None, "all"):
        orphans = [o for ref, lst in deps.items() if ref not in ids for o in lst]
        if orphans:
            print(bold(red("orphans")) + dim("  (attached to a VPN container that no longer exists)"))
            for o in orphans:
                print(f"   {o['Name'].lstrip('/'):32} {colour_state(state_of(o))}")


def cmd_logs(args, clients):
    c = resolve(clients, args.vpn)[0]
    cmd = ["docker", "logs", "--tail", str(args.n)] + (["-f"] if args.follow else []) + [c.container]
    os.execvp("docker", cmd)


def cmd_update_servers(args, clients):
    for c in resolve(clients, args.vpn):
        if c.provider != "nordvpn":
            warn(f"{c.label}: ProtonVPN server updates need account credentials - Gluetun refreshes them itself")
            continue
        if refresh_servers(c):
            info(f"done - `vpnize restart {c.num}` to use it")


COMPOSE_TEMPLATE = """services:
  gluetun:
    image: {image}
    container_name: ${{GLUETUN_CONTAINER_NAME:-{name}}}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv6.conf.all.disable_ipv6=1
    environment:
      - VPN_SERVICE_PROVIDER={provider}
      - VPN_TYPE=wireguard
      - WIREGUARD_PRIVATE_KEY=${{WIREGUARD_PRIVATE_KEY}}
      - SERVER_COUNTRIES=${{SERVER_COUNTRIES}}
      - SERVER_CITIES=${{SERVER_CITIES}}
      - SERVER_HOSTNAMES=${{SERVER_HOSTNAMES}}
{extra}      - FIREWALL_INPUT_PORTS=${{GLUETUN_FIREWALL_INPUT_PORTS:-}}
      - FIREWALL_OUTBOUND_SUBNETS=${{GLUETUN_FIREWALL_OUTBOUND_SUBNETS:-}}
      - WIREGUARD_MTU=${{WIREGUARD_MTU:-1320}}
      - UPDATER_PERIOD=${{UPDATER_PERIOD:-480h}}
      - TZ=${{TZ}}
      - HEALTH_RESTART_VPN=off
      - HEALTH_SMALL_CHECK_TYPE=dns
    volumes:
      - gluetun-config:/gluetun
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O- http://127.0.0.1:9999 >/dev/null 2>&1 || exit 1"]
      interval: 30s
      timeout: 10s
      retries: 3

volumes:
  gluetun-config:

networks:
  default:
    ipam:
      config:
        - subnet: {subnet}
"""

PROTON_EXTRA = """      - PORT_FORWARD_ONLY=on
      - VPN_PORT_FORWARDING=on
      - HTTP_CONTROL_SERVER_ADDRESS=127.0.0.1:8000
      - HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE={"auth":"none"}
      - DNS_UPSTREAM_RESOLVER_TYPE=plain
      - DNS_UPSTREAM_RESOLVERS=google
"""


def free_subnet(clients):
    used = set()
    for c in clients:
        used.update(re.findall(r"subnet:\s*(\S+)", c.compose_text))
    p = run(["docker", "network", "ls", "-q"])
    if p.stdout.split():
        q = run(["docker", "network", "inspect", "-f",
                 "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *p.stdout.split()])
        used.update(q.stdout.split())
    nets = []
    for u in used:
        try:
            nets.append(ipaddress.ip_network(u, strict=False))
        except ValueError:
            pass
    for i in range(70, 100):
        cand = ipaddress.ip_network(f"10.{i}.0.0/24")
        if not any(cand.overlaps(n) for n in nets) and i != 69:
            return str(cand)
    fail("no free 10.x.0.0/24 subnet found")


def next_name(prov):
    n = 1
    while (BASE / f"gluetun-{SHORT[prov]}{n}").exists():
        n += 1
    return f"gluetun-{SHORT[prov]}{n}"


def pick_location(prov, clients, country, srv=None):
    """Validate/choose a country (and a port-forward server for ProtonVPN)."""
    srv = srv if srv is not None else provider_servers(prov, clients)
    if prov == "protonvpn":
        srv = [x for x in srv if x.get("port_forward")]
    avail = countries_of(srv)
    default = "Switzerland" if prov == "protonvpn" else "Netherlands"
    if not country:
        country = ask_country(prov, srv, default) if interactive() else default
    elif country.lower() == "random":
        country = random.choice(avail) if avail else fail("no server list to pick a random country from")
    elif avail:
        country = match_country(country, avail)
    host = ""
    if prov == "protonvpn" and avail:
        host = random.choice([x["hostname"] for x in srv if x["country"] == country])
    return country, host


def create_client(clients, prov, name, country, host, key, ports="", tz="UTC", note="", account="", lan=None):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", name):
        fail("name may only use a-z 0-9 _ . -")
    d = BASE / name
    if d.exists():
        fail(f"{d} already exists")
    if inspect([name]):
        fail(f"a container named {name} already exists")
    subnet = free_subnet(clients)
    d.mkdir(parents=True)
    (d / "docker-compose.yml").write_text(COMPOSE_TEMPLATE.format(
        image=IMAGE, name=name, provider=prov, subnet=subnet, extra=PROTON_EXTRA if prov == "protonvpn" else ""))
    env = (f"# Container identity\nVPN_NUMBER={next_number(clients)}\nGLUETUN_CONTAINER_NAME={name}\nTZ={tz}\n\n"
           f"# {PROVIDERS[prov]} WireGuard (account '{account}' - change with `vpnize provider key {account}`)\n"
           f"PROVIDER_ACCOUNT={account}\nWIREGUARD_PRIVATE_KEY={key or ''}\n"
           f"SERVER_COUNTRIES={country}\nSERVER_CITIES=\nSERVER_HOSTNAMES={host}\nWIREGUARD_MTU=1320\n\n"
           f"# Firewall input ports allowed by Gluetun for attached services\nGLUETUN_FIREWALL_INPUT_PORTS={ports}\n"
           f"# Local networks attached apps may reach outside the tunnel\n"
           f"GLUETUN_FIREWALL_OUTBOUND_SUBNETS={local_subnets() if lan is None else lan}\n")
    (d / ".env").write_text(env)
    os.chmod(d / ".env", 0o600)
    (d / ".env.example").write_text(re.sub(r"(?m)^WIREGUARD_PRIVATE_KEY=.*$", "WIREGUARD_PRIVATE_KEY=", env))
    (d / ".gitignore").write_text(".env\n.env.bak\n")
    clients = discover()
    new = next(c for c in clients if c.name == name)
    info(f"created {bold(new.label)}: {PROVIDERS[prov]} {country}{' / ' + host if host else ''}, subnet {subnet}")
    sync_agents(clients, {name: note})
    return new, clients


def local_subnets():
    """Private IPv4 networks of the host's LAN interfaces (not Docker/VPN), e.g. 192.168.1.0/24."""
    out = run(["ip", "-4", "-o", "route", "show", "scope", "link"]).stdout
    nets = []
    for line in out.splitlines():
        parts = line.split()
        dev = parts[parts.index("dev") + 1] if "dev" in parts else ""
        if dev.startswith(("docker", "br-", "veth", "tun", "wg", "vpnize", "virbr", "lo")):
            continue
        try:
            net = ipaddress.ip_network(parts[0], strict=False)
        except ValueError:
            continue
        if ("kernel" not in parts or net.prefixlen >= 31 or net.is_link_local
                or not net.is_private or str(net) in nets):
            continue
        nets.append(str(net))
    return ",".join(nets)


def local_tz():
    try:
        return Path("/etc/timezone").read_text().strip() or "UTC"
    except OSError:
        return os.environ.get("TZ", "UTC")


def cmd_create(args, clients):
    account = pick_account(args.account)
    acc = load_accounts()[account]
    prov = acc["provider"]
    country, host = pick_location(prov, clients, args.country)
    name = args.name or next_name(prov)
    new, clients = create_client(clients, prov, name, country, host, acc["key"], account=account, tz=local_tz(),
                                 note=". Created with `vpnize create`.")
    args.up = not args.no_start
    finish_create(args, new, clients, acc["key"])
    return new


def cmd_clone(args, clients):
    src = resolve(clients, args.vpn)[0]
    country, host = (src.country, "")
    if args.country:
        country, host = pick_location(src.provider, clients, args.country)
    elif src.provider == "protonvpn":
        country, host = pick_location(src.provider, clients, src.country)
    key = src.env.get("WIREGUARD_PRIVATE_KEY", "")
    new, clients = create_client(
        clients, src.provider, args.name or next_name(src.provider), country, host, key,
        account=src.env.get("PROVIDER_ACCOUNT", ""),
        ports=src.env.get("GLUETUN_FIREWALL_INPUT_PORTS", ""), tz=src.env.get("TZ", "UTC"),
        lan=src.env.get("GLUETUN_FIREWALL_OUTBOUND_SUBNETS"),
        note=f". Cloned from `{src.name}` with `vpnize clone`" + ("." if args.up else "; not started yet."))
    print(dim("  same account key; published ports and external networks are not copied"))
    finish_create(args, new, clients, key)


def ensure_volume(c):
    vol = c.volume()
    if run(["docker", "volume", "inspect", vol]).returncode != 0:
        run(["docker", "volume", "create", "--label", f"com.docker.compose.project={c.name}",
             "--label", "com.docker.compose.volume=gluetun-config", vol])
    return vol


def refresh_servers(c, quiet=False):
    """NordVPN: download the current server list into the client's volume (no login needed)."""
    vol = ensure_volume(c)
    if not quiet:
        info(f"refreshing NordVPN server list ({vol}) ...")
    p = run(["docker", "run", "--rm", "-v", f"{vol}:/gluetun", IMAGE,
             "update", "-providers", "nordvpn", "-enduser"], timeout=300)
    if p.returncode != 0:
        warn("server update failed: " + ((p.stdout or "") + (p.stderr or "")).strip()[-300:])
    return p.returncode == 0


def seed_servers(new, clients):
    """A fresh volume only has the image's built-in (stale) server list."""
    if new.provider == "nordvpn":
        refresh_servers(new)
        return
    best, best_ts = "", -1
    for c in clients:
        if c is new or c.provider != new.provider:
            continue
        if not inspect([c.container]).get(c.container, {}).get("State", {}).get("Running"):
            continue
        raw = dexec(c.container, "cat /gluetun/servers.json", timeout=40)
        try:
            ts = json.loads(raw).get(new.provider, {}).get("timestamp", 0)
        except json.JSONDecodeError:
            continue
        if ts > best_ts:
            best, best_ts = raw, ts
    if not best:
        warn("no running ProtonVPN client to copy server data from; Gluetun's built-in list will be used")
        return
    p = run(["docker", "run", "--rm", "-i", "--entrypoint", "sh", "-v", f"{ensure_volume(new)}:/gluetun", IMAGE,
             "-c", "cat > /gluetun/servers.json"], input=best, timeout=120)
    if p.returncode == 0:
        info(f"server list copied ({dt.datetime.fromtimestamp(best_ts):%Y-%m-%d})")
    else:
        warn(f"could not seed server data: {(p.stderr or '').strip()[:200]}")


def finish_create(args, new, clients, key):
    seed_servers(new, clients)
    clients[:] = discover()
    if not key:
        warn(f"set WIREGUARD_PRIVATE_KEY in {new.env_path} (or `vpnize edit {new.num}`), then `vpnize up {new.num}`")
    elif args.up:
        args.vpn = str(new.num)
        cmd_up(args, clients)
    else:
        print(dim(f"  start it with `vpnize up {new.num}`"))


def cmd_rm(args, clients):
    c = resolve(clients, args.vpn)[0]
    from vpnize_wireguard import dependents as wg_dependents
    wg_clients = wg_dependents(BASE, c.container)
    if wg_clients:
        fail("move or remove these WireGuard clients before deleting this VPN: " + ", ".join(wg_clients))
    cont = all_containers()
    g = next((o for o in cont if o["Name"].lstrip("/") == c.container), None)
    deps = dependents_map(cont).get(g["Id"], []) if g else []
    running = [o["Name"].lstrip("/") for o in deps if o["State"].get("Running")]
    print(bold(f"Delete {c.label}") + f"  {PROVIDERS.get(c.provider, c.provider)} {c.country}, container {colour_state(state_of(g))}")
    if deps:
        warn(f"attached containers: {', '.join(o['Name'].lstrip('/') for o in deps)}"
             + (f" ({len(running)} running - they lose network)" if running else ""))
        if running and not args.force:
            fail("containers are still using this VPN; stop/move them first or pass --force")
    trash = BASE / ".trash" / f"{c.name}-{dt.datetime.now():%Y%m%d-%H%M%S}"
    print(f"  removes the container{' and its config volume' if args.volumes else ''}; "
          f"folder moves to {dim(trash)}")
    if not args.yes:
        if not sys.stdin.isatty():
            fail("refusing to delete without -y when not interactive")
        if input(f"Type the project name ({c.name}) to confirm: ").strip() != c.name:
            fail("cancelled", 0)
    if running:
        run(["docker", "stop", *running])
    down = ["down", "--remove-orphans"] + (["-v"] if args.volumes else [])
    if c.compose_cmd(*down).returncode != 0:
        fail("docker compose down failed - folder left in place")
    trash.parent.mkdir(exist_ok=True)
    c.path.rename(trash)
    rest = discover()
    if AGENTS.exists():
        text = AGENTS.read_text()
        AGENTS.write_text(re.sub(rf"(?m)^- `{re.escape(c.name)}` \(`[^`]+`\):.*\n", "", text))
    sync_agents(rest)
    try:
        st = json.loads(STATE.read_text())
        st.pop(c.name, None)
        STATE.write_text(json.dumps(st, indent=2) + "\n")
    except (OSError, json.JSONDecodeError):
        pass
    save_state(rest, {})
    info(f"{c.name} deleted (folder kept in {trash})")


def cmd_edit(args, clients):
    c = resolve(clients, args.vpn)[0]
    os.execvp(os.environ.get("EDITOR", "nano"), [os.environ.get("EDITOR", "nano"), str(c.env_path)])


# ---------------------------------------------------------------- cli
# ---------------------------------------------------------------- install
SELF = Path(__file__).resolve()


def _command():
    """The executable to link globally: the checkout's launcher, else the one pip or pipx made."""
    places = [SELF.parent, Path(sysconfig.get_path("scripts")), Path(site.getuserbase()) / "bin"]
    return next((d / "vpnize" for d in places if (d / "vpnize").is_file()), SELF.with_name("vpnize"))


COMMAND = _command()
GLOBAL_LINK = Path("/usr/local/bin/vpnize")
WG_UNIT = "vpnize-wireguard.service"
UNIT_FILE = Path("/etc/systemd/system") / WG_UNIT


def sudo(*cmd, input=None, check=True):
    sys.stdout.flush()
    pre = [] if os.geteuid() == 0 else ["sudo"] + ([] if interactive() else ["-n"])
    r = subprocess.run(pre + [str(x) for x in cmd], input=input, text=True,
                       stdout=subprocess.DEVNULL if input is not None else None)
    if check and r.returncode:
        fail(f"failed: {' '.join(map(str, cmd))}" + ("" if interactive() else " (needs sudo)"))
    return r.returncode == 0


def systemctl_state(verb):
    if not shutil.which("systemctl"):
        return "no systemd"
    return subprocess.run(["systemctl", verb, WG_UNIT], capture_output=True, text=True).stdout.strip() or "unknown"


def wg_configured():
    return (BASE / "wireguard" / "config.json").exists()


def global_state():
    if COMMAND == GLOBAL_LINK:
        return "package"  # pip put the command itself there
    if GLOBAL_LINK.is_symlink() and GLOBAL_LINK.resolve() == COMMAND.resolve():
        return "installed"
    return "other" if GLOBAL_LINK.exists() or GLOBAL_LINK.is_symlink() else "no"


def wg_peers_online():
    """WireGuard devices with a handshake in the last 3 minutes."""
    r = subprocess.run(["sudo", "-n", "wg", "show", "vpnize-wg", "latest-handshakes"], capture_output=True, text=True)
    now = time.time()
    return [l.split()[0][:8] for l in r.stdout.splitlines() if len(l.split()) == 2 and now - int(l.split()[1]) < 180]


def print_install_status():
    g = global_state()
    print(bold("data folder    ") + str(BASE))
    print_requirements()
    print(bold("global command ") + (green(f"{GLOBAL_LINK} -> {COMMAND}") if g == "installed" else
          green(f"{GLOBAL_LINK} (installed by pip)") if g == "package" else
          yellow(f"{GLOBAL_LINK} exists but is not this vpnize") if g == "other" else dim("not installed")))
    users = [p for p in (Path.home() / ".local/bin/vpnize", Path.home() / ".local/bin/vpn") if p.is_symlink()]
    if users:
        print(bold("user command   ") + ", ".join(str(p) for p in users) + dim("  (only for " + os.environ.get("USER", "you") + ")"))
    if UNIT_FILE.exists():
        en, act = systemctl_state("is-enabled"), systemctl_state("is-active")
        print(bold("service        ") + f"{WG_UNIT}: " + (green if act == "active" else yellow)(f"{en}, {act}"))
    else:
        print(bold("service        ") + dim(f"{WG_UNIT} not installed") +
              ("" if wg_configured() else dim("  (WireGuard server not configured: vpnize wireguard create)")))


# command -> (what for, group, {package manager: package}); group "wireguard" = only the WireGuard server
IPROUTE = {"apt-get": "iproute2", "dnf": "iproute", "yum": "iproute", "pacman": "iproute2", "zypper": "iproute2", "apk": "iproute2"}
REQUIREMENTS = {
    "ip": ("network/subnet detection", "core", IPROUTE),
    "ss": ("host port conflict checks", "core", IPROUTE),
    "sudo": ("WireGuard server, install", "wireguard", {m: "sudo" for m in IPROUTE}),
    "wg": ("WireGuard keys and server", "wireguard", {m: "wireguard-tools" for m in IPROUTE}),
    "iptables": ("WireGuard routing and kill switch", "wireguard", {m: "iptables" for m in IPROUTE}),
    "iptables-restore": ("WireGuard routing and kill switch", "wireguard", {m: "iptables" for m in IPROUTE}),
    "nsenter": ("WireGuard gateways into VPN containers", "wireguard",
                {**{m: "util-linux" for m in IPROUTE}, "apk": "util-linux-misc"}),
    "qrencode": ("QR codes for phones (optional)", "wireguard", {**{m: "qrencode" for m in IPROUTE}, "apk": "libqrencode-tools"}),
}
PKG_INSTALL = {"apt-get": ["apt-get", "install", "-y"], "dnf": ["dnf", "install", "-y"], "yum": ["yum", "install", "-y"],
               "pacman": ["pacman", "-S", "--needed", "--noconfirm"], "zypper": ["zypper", "--non-interactive", "install"],
               "apk": ["apk", "add"]}
DOCKER_DOCS = "https://docs.docker.com/engine/install/"


def package_manager():
    return next((m for m in PKG_INSTALL if shutil.which(m)), None)


def docker_problem():
    """None if Docker + Compose are usable by this user, else a hint."""
    if not shutil.which("docker"):
        return f"Docker is not installed: {DOCKER_DOCS}"
    if run(["docker", "compose", "version"]).returncode:
        return f"the Docker Compose plugin is missing (docker compose): {DOCKER_DOCS}"
    p = run(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=20)
    if p.returncode:
        if "permission denied" in (p.stderr or "").lower():
            return f"no access to Docker: sudo usermod -aG docker {os.environ.get('USER', '$USER')} (then log in again)"
        return "the Docker daemon is not running: sudo systemctl start docker"
    return None


def missing_requirements(group):
    return [c for c, (_, g, _) in REQUIREMENTS.items() if g == group and not shutil.which(c)]


def print_requirements():
    docker = docker_problem()
    print(bold("docker         ") + (red(docker) if docker else green("ok")))
    for group, label in (("core", "tools"), ("wireguard", "wireguard")):
        miss = missing_requirements(group)
        print(bold(f"{label:<15}") + (yellow("missing " + ", ".join(miss)) if miss else green("ok")))


def install_requirements(args):
    """Offer to install missing tools with the system package manager (Docker itself only gets a link)."""
    docker = docker_problem()
    if docker:
        warn(docker)
    mgr = package_manager()
    for group, why in (("core", "used by vpnize"), ("wireguard", "needed only for the WireGuard server (vpnize wireguard)")):
        miss = missing_requirements(group)
        if not miss:
            continue
        for c in miss:
            print(f"  {yellow('missing')} {c:<17} {dim(REQUIREMENTS[c][0])}")
        if not mgr:
            warn(f"no supported package manager found; install {', '.join(miss)} yourself")
            continue
        pkgs = list(dict.fromkeys(REQUIREMENTS[c][2][mgr] for c in miss))
        wanted = args.deps or group == "core" or wg_configured()
        if args.yes or not interactive():
            if not wanted:
                print(dim(f"  skipped ({why}); install with: vpnize install --deps"))
                continue
        elif not confirm(f"Install {' '.join(pkgs)} with {mgr}? ({why})", wanted):
            print(dim(f"  skipped; later: sudo {' '.join(PKG_INSTALL[mgr] + pkgs)}"))
            continue
        if mgr == "apt-get":
            sudo("apt-get", "update", "-qq", check=False)
        sudo(*PKG_INSTALL[mgr], *pkgs)
        still = [c for c in miss if not shutil.which(c)]
        (warn if still else info)(f"still missing: {', '.join(still)}" if still else f"installed {' '.join(pkgs)}")


def install_parts(args, verb):
    """Which parts to act on: flags, or ask for each when interactive."""
    if args.glob or args.service:
        return args.glob, args.service
    if getattr(args, "deps", False):
        return False, False
    if args.yes or not interactive():
        return True, True
    g = confirm(f"{verb} the global command ({GLOBAL_LINK})?", True)
    s = confirm(f"{verb} the WireGuard service ({WG_UNIT})?", verb == "Install" or UNIT_FILE.exists())
    return g, s


def remember_home():
    local = SELF.with_name("vpnize.local")
    if BASE != Path.home() / ".local" / "share" / "vpnize" or local.exists():
        if not local.exists() or f"home={BASE}" not in local.read_text().splitlines():
            local.write_text(f"# written by `vpnize install`: data folder used by every user, sudo and cron\nhome={BASE}\n")
            info(f"data folder {BASE} saved in {local}")


def cmd_install(args, clients):
    if args.status:
        return print_install_status()
    remember_home()
    if args.deps or not (args.glob or args.service):
        install_requirements(args)
    do_global, do_service = install_parts(args, "Install")
    if do_global:
        g = global_state()
        if g in ("installed", "package"):
            info(f"global command already installed: {GLOBAL_LINK}")
        elif g == "other" and not (args.yes or confirm(f"{GLOBAL_LINK} already exists ({GLOBAL_LINK.resolve()}); replace it?", False)):
            warn("global command skipped")
        else:
            sudo("ln", "-sfn", COMMAND, GLOBAL_LINK)
            info(f"global command installed: {GLOBAL_LINK} -> {COMMAND}  (on PATH everywhere, incl. sudo and cron)")
    if do_service:
        if not wg_configured():
            warn("service skipped: the WireGuard server is not configured yet (vpnize wireguard create)")
        elif not shutil.which("systemctl"):
            warn("service skipped: this system does not use systemd")
        elif UNIT_FILE.exists():  # keep the existing unit (and the Python it was written with)
            if systemctl_state("is-enabled") != "enabled":
                sudo("systemctl", "enable", WG_UNIT)
            if systemctl_state("is-active") != "active":
                sudo("systemctl", "start", WG_UNIT)
            info(f"service {WG_UNIT} already installed: {systemctl_state('is-enabled')}, {systemctl_state('is-active')}")
        else:
            import vpnize_wireguard as wg
            if not os.access("/etc/systemd/system", os.W_OK):
                sudo("true")  # ask for the password once; wg.install uses sudo -n
            try:
                wg.install(BASE)
            except (RuntimeError, OSError, subprocess.SubprocessError) as e:
                fail(f"service install failed: {e}")
            sudo("systemctl", "start", WG_UNIT)
            act = systemctl_state("is-active")
            (info if act == "active" else warn)(f"service {WG_UNIT}: enabled at boot, {act}")
    print()
    print_install_status()


def cmd_uninstall(args, clients):
    if args.status:
        return print_install_status()
    if not args.yes and not interactive():
        fail("uninstall needs a terminal to confirm, or -y")
    do_global, do_service = install_parts(args, "Uninstall")
    if do_global:
        g = global_state()
        if g == "no":
            info("global command not installed")
        elif g == "package":
            info("the command belongs to the pip package; remove it with: pip uninstall vpnize")
        elif g == "other":
            warn(f"{GLOBAL_LINK} is not a link to this vpnize; left alone")
        elif args.yes or confirm(f"remove {GLOBAL_LINK}? (~/.local/bin/vpnize keeps working for you)", True):
            sudo("rm", "-f", GLOBAL_LINK)
            info(f"global command removed: {GLOBAL_LINK}")
    if do_service:
        if not UNIT_FILE.exists():
            info(f"service {WG_UNIT} not installed")
        else:
            online = wg_peers_online() if systemctl_state("is-active") == "active" else []
            if online:
                warn(f"{len(online)} WireGuard device(s) connected right now; they lose their connection")
            if args.yes or confirm(f"stop and remove {WG_UNIT}? (WireGuard config is kept)", not online):
                sudo("systemctl", "disable", "--now", WG_UNIT)
                sudo("rm", "-f", UNIT_FILE)
                sudo("systemctl", "daemon-reload")
                info(f"service removed: {WG_UNIT}  (reinstall: vpnize install --service)")
            else:
                warn("service kept")
    print()
    print_install_status()


EPILOG = """getting started:
  vpnize provider add          1. set up NordVPN / ProtonVPN (asks for the key or token)
  vpnize create                2. create a VPN client (asks provider + country, does the rest)
  vpnize ~/www/myapp           3. vpnize an app: compose folder, container or project name

everyday:
  vpnize                       arrow-key interface (non-terminal: list VPN clients)
  vpnize menu                  full-screen device and VPN manager
  vpnize status                live state, public IP, exit location, attached containers
  vpnize apps                  apps routed through VPNs
  vpnize rotate 1 [-c japan|random]   new IP / other country; attached apps are restarted
  vpnize rotate all            rotate every running client
  vpnize restart 4 | up 2 | down 2 | logs 1 -f | deps
  vpnize ports [4] [add 8080 | add 7866:3000 --note x | rm 8080]
  vpnize app myapp update      sync ports, pull/build + recreate (also: status up down restart logs ip)
  vpnize wireguard client ls   WireGuard devices and their selected VPNs
  vpnize attach myapp 1        move an app to another VPN
  vpnize detach myapp          back to its own network and ports
  vpnize countries 1 | servers 4 Japan --pf
  vpnize clone 1 -c Japan      copy a client
  vpnize rm 5                  delete a client (folder kept in .trash/)
  vpnize provider [add | key nordvpn | rm x]
  vpnize install [--deps|--global|--service]   missing tools, global command, WireGuard service

A VPN is its number (1, vpn1), a short name (nord1, proton1), a project/container
name or a unique part of one. Numbers are fixed (VPN_NUMBER in each .env).
Rotations recreate every running container attached with network_mode: container:<vpn>."""


def main():
    ap = argparse.ArgumentParser(prog="vpnize", description="vpnize anything: route Docker Compose apps through "
                                 "NordVPN / ProtonVPN (Gluetun clients in " + str(BASE) + ")",
                                 epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-V", "--version", action="version", version=f"vpnize {__version__}")
    sub = ap.add_subparsers(dest="cmd", metavar="<command>")
    from vpnize_wireguard import add_parser as add_wireguard_parser
    add_wireguard_parser(sub, globals())
    def interactive_menu(args, clients):
        from vpnize_menu import run_menu
        try:
            run_menu(ap, globals())
        except ValueError as e:
            fail(str(e))
    sub.add_parser("menu", help="full-screen device and VPN manager (arrow keys)").set_defaults(fn=interactive_menu)

    def add(name, fn, help_, vpn="?", aliases=()):
        p = sub.add_parser(name, help=help_, aliases=list(aliases))
        if vpn:
            p.add_argument("vpn", **({} if vpn == 1 else {"nargs": vpn}), help="VPN number/name" + (" or 'all'" if vpn == "?" else ""))
        p.set_defaults(fn=fn)
        return p

    add("ls", cmd_ls, "list clients from config + container state", vpn=None, aliases=["list"])
    add("status", cmd_status, "live status with public IPs", aliases=["st"])
    add("ip", cmd_ip, "print public IP(s)")
    p = add("up", cmd_up, "start a client", vpn=1, aliases=["start"])
    p = add("down", cmd_down, "stop a client (and the containers using it)", vpn=1, aliases=["stop"])
    p.add_argument("-y", "--yes", action="store_true", help="do not ask")
    for name, keep, h in (("rotate", False, "get a new IP (optionally switch country/server)"),
                          ("restart", True, "recreate with the same settings")):
        p = add(name, (lambda a, c, k=keep: cmd_rotate(a, c, keep=k)), h)
        p.add_argument("-n", "--dry-run", action="store_true", help="show the change only")
        if not keep:
            p.add_argument("-c", "--country", help="country name (partial ok) or 'random'")
            p.add_argument("-H", "--host", help="pin a specific server hostname")
            p.add_argument("-k", "--keep-host", action="store_true", help="ProtonVPN: keep the pinned server")
            p.add_argument("-a", "--auto", action="store_true", help="unpin the server; let Gluetun choose")
        else:
            p.set_defaults(country=None)
    p = add("countries", cmd_countries, "countries the provider offers", vpn=1)
    p.add_argument("--pf", action="store_true", help="only with port forwarding")
    p.add_argument("--all", action="store_true", help="include non port-forwarding (ProtonVPN)")
    p = add("servers", cmd_servers, "servers in a country (default: current)", vpn=1)
    p.add_argument("country", nargs="?")
    p.add_argument("--pf", action="store_true", help="only port-forwarding servers")
    add("deps", cmd_deps, "containers attached to each VPN")
    p = sub.add_parser("apps", help="compose apps routed through VPNs: ls | hide | unhide")
    p.add_argument("action", nargs="?", choices=["ls", "hide", "unhide"])
    p.add_argument("name", nargs="?", help="hide/unhide: app (Compose project) name")
    p.add_argument("--all", action="store_true", help="include hidden apps")
    p.set_defaults(fn=cmd_apps)
    p = sub.add_parser("attach", help="vpnize a compose app: folder, container or project (or move it)")
    p.add_argument("folder", nargs="?", help="compose folder, container or project name (asked if omitted)")
    p.add_argument("vpn", nargs="?", help="VPN number/name (asked if omitted)")
    p.add_argument("-s", "--service", action="append", help="only this service (repeatable; default all)")
    p.add_argument("--no-ports", action="store_true", help="do not publish its ports on the VPN")
    p.add_argument("-n", "--dry-run", action="store_true")
    p.set_defaults(fn=cmd_attach)
    p = sub.add_parser("detach", help="take a compose app off its VPN (restores its own network/ports)")
    p.add_argument("app", help="app name or folder")
    p.add_argument("--no-start", action="store_true", help="leave it stopped")
    p.add_argument("-n", "--dry-run", action="store_true")
    p.set_defaults(fn=cmd_detach)
    p = sub.add_parser("app", help="manage an attached app: status|up|down|restart|update|logs|ip")
    p.add_argument("app")
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "up", "start", "down", "stop", "restart", "update", "logs", "ip"])
    p.set_defaults(fn=cmd_app)
    p = sub.add_parser("ports", help="published ports: ls | add | rm", aliases=["port"])
    p.add_argument("vpn", nargs="?", help="VPN number/name or 'all'")
    p.add_argument("action", nargs="?", choices=["ls", "list", "add", "rm", "remove", "del"])
    p.add_argument("ports", nargs="*", help="HOST, HOST:CONTAINER, add /udp for UDP")
    p.add_argument("--note", help="comment written next to the port in docker-compose.yml")
    p.add_argument("--no-apply", action="store_true", help="save only; do not recreate the VPN now")
    p.add_argument("--keep-firewall", action="store_true", help="rm: keep the port in the firewall input list")
    p.set_defaults(fn=cmd_ports)
    p = add("logs", cmd_logs, "gluetun logs", vpn=1)
    p.add_argument("-f", "--follow", action="store_true")
    p.add_argument("-n", type=int, default=50, help="lines (default 50)")
    add("update-servers", cmd_update_servers, "refresh NordVPN server data (fixes stale servers)", vpn=1)
    p = sub.add_parser("provider", help="provider accounts: ls | add | key | rm", aliases=["providers"])
    p.add_argument("action", nargs="?", choices=["ls", "list", "add", "key", "rm"])
    p.add_argument("name", nargs="?", help="add: nordvpn|protonvpn; key/rm: account name")
    p.add_argument("--as", dest="as_name", help="add: account name (default: the provider)")
    p.add_argument("--key", help="key, NordVPN token or ProtonVPN .conf path (asked if omitted)")
    p.add_argument("-y", "--yes", action="store_true")
    p.set_defaults(fn=cmd_provider)
    p = sub.add_parser("create", help="create a VPN client (asks only what it needs)", aliases=["new", "add"])
    p.add_argument("account", nargs="?", help="provider account or provider (nordvpn/protonvpn)")
    p.add_argument("-c", "--country", help="country (partial ok) or 'random'")
    p.add_argument("--name", help="folder/container name (default gluetun-<provider><n>)")
    p.add_argument("--no-start", action="store_true", help="do not start it")
    p.set_defaults(fn=cmd_create)
    p = add("clone", cmd_clone, "copy a client into a new folder (same account)", vpn=1, aliases=["cp"])
    p.add_argument("--name", help="new folder/container name")
    p.add_argument("-c", "--country", help="country for the copy (default: same; 'random' ok)")
    p.add_argument("--up", action="store_true", help="start it right away")
    p = add("rm", cmd_rm, "delete a client (container, network; folder goes to .trash)", vpn=1, aliases=["delete"])
    p.add_argument("-y", "--yes", action="store_true", help="do not ask")
    p.add_argument("-f", "--force", action="store_true", help="even if containers still use it")
    p.add_argument("-v", "--volumes", action="store_true", help="also delete the server-data volume")
    add("edit", cmd_edit, "open a client's .env in $EDITOR", vpn=1)
    sub.add_parser("help", help="show this help").set_defaults(fn=lambda a, c: ap.print_help())

    for name, h in (("install", "make vpnize a global command and install the WireGuard service"),
                    ("uninstall", "remove the global command and/or the WireGuard service")):
        p = sub.add_parser(name, help=h)
        p.add_argument("--global", dest="glob", action="store_true", help="only the global command (" + str(GLOBAL_LINK) + ")")
        p.add_argument("--service", action="store_true", help="only the systemd unit (" + WG_UNIT + ")")
        if name == "install":
            p.add_argument("--deps", action="store_true",
                           help="only install missing tools (iproute2, wireguard-tools, iptables, util-linux, qrencode)")
        else:
            p.set_defaults(deps=False)
        p.add_argument("--status", action="store_true", help="show what is installed and exit")
        p.add_argument("-y", "--yes", action="store_true", help="do not ask")
        p.set_defaults(fn=cmd_install if name == "install" else cmd_uninstall)
    known = set(sub.choices) | {"-h", "--help", "-V", "--version"}
    if len(sys.argv) > 1 and sys.argv[1] not in known and (Path(sys.argv[1]).expanduser().is_dir()
                                                           or inspect([sys.argv[1]])):
        sys.argv.insert(1, "attach")  # `vpnize <folder|container> [vpn]`
    globals()["_MENU_PARSER"] = ap
    args = ap.parse_args()
    clients = discover()
    migrate_accounts(clients)
    if not getattr(args, "fn", None):
        if interactive():
            return interactive_menu(args, clients)
        if not clients and not load_accounts():
            print(bold("vpnize") + " - nothing set up yet.\n  1. vpnize provider add\n  2. vpnize create\n  3. vpnize <compose-folder>")
            return
        return cmd_ls(args, clients)
    try:
        args.fn(args, clients)
    except KeyboardInterrupt:
        print()
        sys.exit(130)


if __name__ == "__main__":
    main()
