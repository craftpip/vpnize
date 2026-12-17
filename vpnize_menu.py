"""Object-centered terminal interface for VPNize (stdlib curses, no UI dependencies)."""
import argparse
import copy
import curses
import functools
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time


def read_json(path, default):
    try:
        value = json.loads(Path(path).read_text())
        return value if isinstance(value, type(default)) else default
    except (OSError, ValueError):
        return default


def provider_name(provider):
    return {"nordvpn": "NordVPN", "protonvpn": "ProtonVPN"}.get(provider, provider)


def device_name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", value):
        raise ValueError("Use letters, numbers, hyphens or underscores")
    return value


def friendly_error(error):
    text = str(error)
    if "LAN DNS requires" in text:
        return "This DNS server needs home LAN access. Change DNS before turning LAN off."
    if "LAN-only DNS" in text:
        return "LAN-only needs automatic DNS or a home LAN DNS address. Change DNS first."
    if "Configure home LAN subnets first" in text:
        return "Set your home LAN networks on the WireGuard server page first."
    return text


STATE_LABELS = {"healthy": "● Up", "running": "◐ Starting", "starting": "◐ Starting", "restarting": "◐ Restarting",
                "unhealthy": "✗ Unhealthy", "missing": "○ Not created", "created": "○ Stopped",
                "exited": "○ Stopped", "stopped": "○ Stopped", "dead": "✗ Dead", "paused": "○ Paused"}


def state_label(state):
    return STATE_LABELS.get(state, state or "status unknown")


def sorted_devices(cfg):
    """(name, settings) of each WireGuard device, A to Z."""
    return sorted(cfg.get("clients", {}).items(), key=lambda item: item[0].lower())


INFO = "__info__"  # identity of read-only rows


def size(count):
    for unit in ("B", "KB", "MB", "GB"):
        if count < 1024:
            return f"{count:.0f} {unit}" if unit == "B" or count >= 100 else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.2f} TB"


def duration(seconds):
    minutes = int(max(0, seconds)) // 60
    if minutes < 1:
        return f"{int(max(0, seconds))}s"
    if minutes < 60:
        return f"{minutes}m"
    if minutes < 1440:
        return f"{minutes // 60}h {minutes % 60}m"
    return f"{minutes // 1440}d {minutes % 1440 // 60}h"


def clock(stamp):
    same_day = time.strftime("%F", time.localtime(stamp)) == time.strftime("%F")
    return time.strftime("%H:%M" if same_day else "%d %b %H:%M", time.localtime(stamp))


def live_devices(base):
    """Connection records written by the WireGuard service, or None when it is not reporting."""
    data = read_json(Path(base) / "wireguard/devices.json", {})
    return data.get("clients", {}) if time.time() - data.get("updated", 0) < 30 else None


def last_seen(d):
    seen = max(d.get("last_data") or 0, d.get("handshake") or 0)
    return f"Last seen {duration(time.time() - seen)} ago" if seen else "Never connected"


def live_line(d):
    """One device as a line of the live status table."""
    if not d or not d["connected"]:
        return "○ " + last_seen(d or {})
    speed = f"↓ {size(d['down_rate'])}/s  ↑ {size(d['up_rate'])}/s" if d["down_rate"] or d["up_rate"] else "idle"
    return (f"● {duration(time.time() - d['since']):<9}{size(d['down'] - d['start_down']):>9}"
            f"{size(d['up'] - d['start_up']):>11}   {speed}")


def home_line(d, label):
    """Exit label with the connection state in front, when the service reports it."""
    if d is None:
        return label
    return f"● {duration(time.time() - d['since'])} · {label}" if d["connected"] else f"○ {label}"


def connection_rows(d):
    """Read-only connection details for the device page."""
    if not d:
        return [(None, "CONNECTION", ""), (INFO, "Status", "No live data · the WireGuard service is not reporting")]
    now = time.time()
    rows = [(None, "CONNECTION", "")]
    down, up = d["down"] - d["start_down"], d["up"] - d["start_up"]
    if d["connected"]:
        rows += [(INFO, "Status", f"● Connected for {duration(now - d['since'])} · since {clock(d['since'])}"),
                 (INFO, "Speed now", f"↓ {size(d['down_rate'])}/s   ↑ {size(d['up_rate'])}/s"),
                 (INFO, "This connection", f"↓ {size(down)}   ↑ {size(up)}")]
        if d["last_data"]:
            rows.append((INFO, "Last activity", f"{duration(now - d['last_data'])} ago"))
    else:
        rows.append((INFO, "Status", "○ Not connected · " + last_seen(d)))
        if d["since"]:
            ended = d["ended"] or d["since"]
            rows.append((INFO, "Last connection", f"{clock(d['since'])} to {clock(ended)} · ↓ {size(down)}   ↑ {size(up)}"))
    rows.append((INFO, "Total", f"↓ {size(d['down'])}   ↑ {size(d['up'])} · since {clock(d['first_tracked'])}"))
    if d["endpoint"]:
        rows.append((INFO, "Connected from" if d["connected"] else "Last address", d["endpoint"]))
    return rows


def exit_label(peer, clients):
    mode = peer.get("mode", "vpn")
    if mode == "lan":
        return "Device internet (LAN-only)"
    if mode == "direct":
        return "Home internet"
    client = next((c for c in clients if c.container == peer.get("vpn")), None)
    return f"{provider_name(client.provider)} / {client.country}" if client else peer.get("vpn", "No VPN selected")


def device_rows(peer, clients, cfg, applied=""):
    import vpnize_wireguard as wg
    return [("exit", "Internet exit", exit_label(peer, clients)),
            ("lan", "Home LAN access", "On" if wg.lan_enabled(peer) else "Off"),
            ("dns", "DNS server", wg.dns_label(cfg, peer)),
            ("apply", "Apply settings", applied or "Reconnect this device's open connections now"),
            (None, "DEVICE PROFILE", ""),
            ("qr" if peer.get("private_key") else None, "Show QR code", "Scan with WireGuard" if peer.get("private_key") else "Private key not imported"),
            ("export" if peer.get("private_key") else None, "Export profile", "Save a .conf file" if peer.get("private_key") else "Keep your existing profile"),
            ("revoke", "Revoke device", "Remove its WireGuard access")]


def save_device(base, name, changes):
    """Save only the edited fields; keep other devices and this device's identity."""
    import vpnize_wireguard as wg
    cfg = wg.load(base)
    old = copy.deepcopy(cfg["clients"][name])
    peer = cfg["clients"][name]
    peer.update(changes)
    if peer.get("dns") == "auto":
        peer.pop("dns", None)
    if peer.get("mode", "vpn") == "vpn":
        wg.vpn_slot(cfg, peer["vpn"])
    wg.validate(cfg)
    needs_import = wg.profile(cfg, old) != wg.profile(cfg, peer) if peer.get("private_key") else True
    wg.save(base, cfg)
    wg.write_exports(base, cfg)
    return needs_import


class Terminal:
    def __init__(self, screen):
        self.screen = screen
        self.positions = {}
        self.trail = []  # titles of the open pages, outermost first; see page()
        self.notice = ""
        screen.keypad(True)
        curses.set_escdelay(25)
        curses.curs_set(0)
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_WHITE, curses.COLOR_BLUE)
        self.accent = curses.color_pair(1) if curses.has_colors() else curses.A_BOLD
        self.selected = (curses.color_pair(2) | curses.A_BOLD) if curses.has_colors() else curses.A_REVERSE

    def put(self, y, x, text, attr=0):
        height, width = self.screen.getmaxyx()
        if 0 <= y < height and 0 <= x < width - 1:
            try:
                self.screen.addnstr(y, x, str(text).replace("\n", " "), width - x - 1, attr)
            except curses.error:
                pass

    def key(self):
        key = self.screen.get_wch()
        # Handle both normal and application-cursor escape sequences.
        if key == "\x1b":
            self.screen.timeout(60)
            try:
                prefix = self.screen.get_wch()
                if prefix not in ("[", "O"):
                    curses.unget_wch(prefix)
                    return "\x1b"
                suffix = self.screen.get_wch() if prefix in ("[", "O") else None
                if isinstance(suffix, str) and suffix.isdigit():  # such as ESC [ 4 ~ for End
                    while (more := self.screen.get_wch()) != "~":
                        suffix += str(more)
                    return {"1": curses.KEY_HOME, "7": curses.KEY_HOME, "4": curses.KEY_END, "8": curses.KEY_END,
                            "3": curses.KEY_DC, "5": curses.KEY_PPAGE, "6": curses.KEY_NPAGE}.get(suffix, "")
                return {"A": curses.KEY_UP, "B": curses.KEY_DOWN, "C": curses.KEY_RIGHT, "D": curses.KEY_LEFT,
                        "H": curses.KEY_HOME, "F": curses.KEY_END}.get(suffix, "\x1b")
            except curses.error:
                return "\x1b"
            finally:
                self.screen.timeout(-1)
        return key

    def breadcrumb(self, title, width):
        """Draw the path to this screen: open pages dimmed, the current one highlighted."""
        if self.trail and self.trail[-1] is None:
            self.trail[-1] = title
        parents = [t for t in self.trail if t]
        if parents and parents[-1] == title:
            parents.pop()
        path = "".join(t + " › " for t in parents)
        while parents and 3 + len(path) + len(title) > width - 2:
            # Too narrow: drop the outermost pages first, the current one matters most.
            parents.pop(0)
            path = "… › " + "".join(t + " › " for t in parents)
        self.put(1, 3, path, curses.A_DIM)
        self.put(1, 3 + len(path), title, self.accent | curses.A_BOLD)

    def frame(self, title, subtitle=""):
        self.screen.erase()
        height, width = self.screen.getmaxyx()
        self.breadcrumb(title, width)
        self.put(2, 3, subtitle, curses.A_DIM)
        self.put(3, 3, "─" * max(0, width - 7), curses.A_DIM)
        self.put(height - 3, 3, self.notice, self.accent)
        self.put(height - 1, 3, "↑ ↓ move   Enter select   Esc back   / search   q quit/back", curses.A_DIM)

    def busy(self, message):
        """Show a progress message at once, while the next screen is not drawn yet."""
        height, width = self.screen.getmaxyx()
        self.put(height - 3, 3, " " * max(0, width - 5))
        self.put(height - 3, 3, message, self.accent | curses.A_BOLD)
        self.screen.refresh()

    def choose(self, title, rows, subtitle="", default=None, live=None):
        # Rows are (identity, human label, current value); None identities are headings and
        # INFO ones are read-only. live() returns fresh rows and is called every two seconds.
        all_rows = list(rows)
        query = ""
        back = ("__back__", "Back" if title != "VPNize" else "Quit", "")
        def visible():
            shown = [r for r in all_rows if r[0] not in (None, INFO)
                     and query.lower() in (r[1] + " " + r[2]).lower()] if query else all_rows
            shown = shown + [back]
            return shown, [i for i, r in enumerate(shown) if r[0] not in (None, INFO)]
        rows, selectable = visible()
        previous = default if default is not None else self.positions.get(title)
        index = next((i for i in selectable if rows[i][0] == previous), selectable[0])
        while True:
            self.frame(title, subtitle)
            height, width = self.screen.getmaxyx()
            count = max(1, height - 8)
            offset = max(0, min(index - count + 1, max(0, len(rows) - count)))
            for relative, (identity, label, value) in enumerate(rows[offset:offset + count]):
                line = relative + 5
                selected = offset + relative == index
                attr = self.selected if selected else self.accent if identity is None else 0
                if selected:
                    self.put(line, 2, " " * (width - 4), attr)
                column = min(36, max(18, width // 2))
                limit = column - 4 if value else width - 8
                label = label if len(label) <= limit else label[:max(0, limit - 1)] + "…"
                self.put(line, 3, ("› " if selected else "  ") + label, attr)
                self.put(line, column + 3, value, attr if selected else curses.A_DIM)
            if len(rows) > count:
                self.put(height - 4, 3, f"{index + 1} / {len(rows)}", curses.A_DIM)
            self.screen.refresh()
            if live:
                self.screen.timeout(2000)
            try:
                key = self.key()
            except curses.error:
                if not live:
                    raise
                current, all_rows = rows[index][0], list(live())
                rows, selectable = visible()
                index = next((i for i in selectable if rows[i][0] == current), selectable[0])
                continue
            finally:
                if live:
                    self.screen.timeout(-1)
            pos = selectable.index(index)
            if key in (curses.KEY_UP, "k"):
                index = selectable[(pos - 1) % len(selectable)]
            elif key in (curses.KEY_DOWN, "j", "\t"):
                index = selectable[(pos + 1) % len(selectable)]
            elif key == curses.KEY_HOME:
                index = selectable[0]
            elif key == curses.KEY_END:
                index = selectable[-1]
            elif key == curses.KEY_NPAGE:
                index = selectable[min(len(selectable) - 1, pos + count)]
            elif key == curses.KEY_PPAGE:
                index = selectable[max(0, pos - count)]
            elif key in ("\n", "\r", curses.KEY_ENTER, curses.KEY_RIGHT):
                self.positions[title] = rows[index][0]
                return None if rows[index][0] == "__back__" else rows[index][0]
            elif key in ("\x1b", "q", curses.KEY_LEFT):
                return None
            elif key == "/":
                depth = len(self.trail)
                if self.trail[-1:] != [title]:
                    self.trail.append(title)
                answer = self.text("Search", "")
                del self.trail[depth:]
                if answer is not None:
                    query = answer
                    rows, selectable = visible()
                    index = selectable[0]

    def text(self, title, value="", secret=False, check=None):
        value = str(value or "")
        cursor = len(value)
        error = ""
        try:
            curses.curs_set(1)
            while True:
                self.frame(title, "Enter to save · Esc to cancel · Ctrl+U to clear")
                height, width = self.screen.getmaxyx()
                self.put(height - 1, 3, " " * max(0, width - 5))
                self.put(height - 1, 3, "← → cursor   Enter save   Esc cancel   Ctrl+U clear", curses.A_DIM)
                if height < 12 or width < 40:
                    self.put(4, 1, "Resize terminal to at least 40 × 12")
                    self.screen.refresh()
                    if self.key() == "\x1b":
                        return None
                    continue
                start = max(0, cursor - max(1, width - 10))
                shown = "•" * len(value) if secret else value
                self.put(6, 4, shown[start:], self.selected)
                self.put(8, 4, error, self.accent)
                self.screen.move(6, min(width - 2, 4 + cursor - start))
                self.screen.refresh()
                key = self.key()
                if key == "\x1b":
                    return None
                if key in ("\n", "\r", curses.KEY_ENTER):
                    try:
                        result = check(value.strip()) if check else value.strip()
                        if result is not None:
                            return result
                        error = "Enter a valid value"
                    except ValueError as e:
                        error = str(e)
                elif key in (curses.KEY_BACKSPACE, "\x7f", "\b") and cursor:
                    value, cursor = value[:cursor - 1] + value[cursor:], cursor - 1
                elif key == curses.KEY_DC:
                    value = value[:cursor] + value[cursor + 1:]
                elif key == "\x15":
                    value, cursor = "", 0
                elif key == curses.KEY_LEFT:
                    cursor = max(0, cursor - 1)
                elif key == curses.KEY_RIGHT:
                    cursor = min(len(value), cursor + 1)
                elif key == curses.KEY_HOME:
                    cursor = 0
                elif key == curses.KEY_END:
                    cursor = len(value)
                elif isinstance(key, str) and key.isprintable():
                    value, cursor = value[:cursor] + key + value[cursor:], cursor + 1
        finally:
            curses.curs_set(0)

    def view(self, title, text):
        """Scrollable read-only text."""
        source = [re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).expandtabs() for line in text.splitlines()] or ["(no output)"]
        top = 0
        while True:
            self.frame(title)
            height, width = self.screen.getmaxyx()
            count, room = max(1, height - 8), max(10, width - 6)
            lines = [line[i:i + room] for line in source for i in range(0, max(1, len(line)), room)]
            last = max(0, len(lines) - count)
            top = max(0, min(top, last))
            for i, line in enumerate(lines[top:top + count]):
                self.put(i + 5, 3, line)
            self.put(height - 1, 3, " " * max(0, width - 5))
            position = f"   {top + 1}-{min(len(lines), top + count)} of {len(lines)}" if last else ""
            self.put(height - 1, 3, "↑ ↓ PgUp PgDn scroll   Esc back" + position, curses.A_DIM)
            self.screen.refresh()
            key = self.key()
            if key in (curses.KEY_UP, "k"):
                top -= 1
            elif key in (curses.KEY_DOWN, "j"):
                top += 1
            elif key == curses.KEY_PPAGE:
                top -= count
            elif key in (curses.KEY_NPAGE, " "):
                top += count
            elif key == curses.KEY_HOME:
                top = 0
            elif key == curses.KEY_END:
                top = last
            elif key in ("\x1b", "q", "\n", "\r", curses.KEY_ENTER, curses.KEY_LEFT):
                return

    def external(self, function):
        curses.def_prog_mode()
        curses.endwin()
        try:
            result = function()
        except KeyboardInterrupt:
            print("\nCancelled.")
            result = None
        finally:
            try:
                input("\nPress Enter to return to VPNize…")
            except (KeyboardInterrupt, EOFError):
                pass
            curses.reset_prog_mode()
            self.screen.clear()
            self.screen.refresh()
        return result


# These hooks make prompts in existing CLI operations use arrows too.
def standalone_choose(prompt, options, default=None):
    if os.environ.get("TERM", "dumb") == "dumb":
        os.environ["TERM"] = "xterm-256color"
    result = curses.wrapper(lambda screen: Terminal(screen).choose(prompt, [(k, v, "") for k, v in options], default=default))
    if result is None:
        raise KeyboardInterrupt
    return result


def standalone_text(prompt, default=None, secret=False, check=None):
    if os.environ.get("TERM", "dumb") == "dumb":
        os.environ["TERM"] = "xterm-256color"
    result = curses.wrapper(lambda screen: Terminal(screen).text(prompt, default or "", secret, check))
    if result is None:
        raise KeyboardInterrupt
    return result


LABELS = {"vpn": "VPN connection", "folder": "Application folder", "app": "Application",
          "account": "Provider account", "country": "Country", "host": "Server hostname",
          "keep_host": "Keep pinned server", "auto": "Automatic server selection",
          "dry_run": "Preview changes only", "yes": "Skip confirmation", "force": "Allow attached dependents",
          "volumes": "Delete server-data volume", "no_start": "Leave stopped", "up": "Start immediately",
          "name": "Connection name", "as_name": "Account name", "service": "Services (optional)",
          "no_ports": "Do not publish app ports", "ports": "Port mappings", "note": "Description",
          "no_apply": "Save without reconnecting", "keep_firewall": "Keep firewall permission",
          "pf": "Forwarding-capable only", "all": "Include all servers", "n": "Log lines",
          "follow": "Follow live logs", "endpoint": "Public hostname or IP", "port": "UDP port",
          "subnet": "WireGuard server address", "dns": "DNS server", "lan_subnet": "Home LAN networks",
          "import_config": "Import existing server", "clients_dir": "Existing client profiles"}


VIEWS = {"ls": "VPN overview", "status": "Connection status", "deps": "Connected apps & devices",
         "apps": "Application overview", "help": "Command-line reference", "countries": "Available countries",
         "servers": "Servers", "logs": "Connection logs", "ip": "Public IP"}


def view_title(args):
    """Title for commands that only print something, which are shown inside the menu; else None."""
    if args[0] == "app":
        return {"status": "Status", "logs": "Application logs", "ip": "Internet IP"}.get(args[2])
    if args[0] == "wireguard":
        return "Server logs" if args[1:] == ["logs"] else None
    if args[0] == "logs" and ("-f" in args or "--follow" in args):
        return None  # runs until Ctrl+C
    return VIEWS.get(args[0])


def find_parser(parser, prefix):
    for name in prefix:
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        parser = sub.choices[name]
    return parser


def build_args(parser, values):
    args = []
    for action in parser._actions:
        if action.dest not in values or values[action.dest] in (None, "", []):
            continue
        value = values[action.dest]
        if action.option_strings:
            flag = next((s for s in action.option_strings if s.startswith("--")), action.option_strings[0])
            if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
                args += [flag] if value else []
            elif isinstance(action, argparse._AppendAction):
                for item in value:
                    args += [flag, str(item)]
            else:
                args += [flag] + ([str(v) for v in value] if isinstance(value, list) else [str(value)])
        else:
            args += [str(v) for v in value] if isinstance(value, list) else [str(value)]
    return args


def page(method):
    """Mark an App method as a menu page. The first screen it shows names it in the breadcrumb."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        if not isinstance(getattr(self.ui, "trail", None), list):
            self.ui.trail = []
        trail = self.ui.trail
        depth = len(trail)
        trail.append(None)
        try:
            return method(self, *args, **kwargs)
        finally:
            del trail[depth:]
    return wrapper


class App:
    def __init__(self, ui, parser, api, runner=None):
        self.ui, self.parser, self.api = ui, parser, api
        self.base = Path(api["BASE"])
        self.applied = {}
        self.runner = runner

    def clients(self):
        return self.api["discover"]()

    def cfg(self):
        import vpnize_wireguard as wg
        return wg.load(self.base)

    def execute(self, args):
        if self.runner:
            return self.runner(args)
        env = dict(os.environ, VPNIZE_TUI="1")
        command = [sys.executable, str(Path(self.api["__file__"]).resolve()), *args]
        title = view_title(args)
        if args == ["wireguard", "logs"] and subprocess.run(["sudo", "-n", "true"], stdin=subprocess.DEVNULL,
                                                           stderr=subprocess.DEVNULL).returncode:
            title = None  # sudo has to ask for a password, which needs the terminal
        if title:
            self.ui.busy("Loading…")
            width = self.ui.screen.getmaxyx()[1]
            p = subprocess.run(command, env=dict(env, NO_COLOR="1", COLUMNS=str(width - 6)), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            self.ui.view(title, p.stdout)
            return p.returncode
        code = self.ui.external(lambda: subprocess.run(command, env=env).returncode)
        return 130 if code is None else code

    def vpn_states(self, clients):
        """Live Docker state of each VPN container: healthy, starting, exited, missing…"""
        inspect, state_of = self.api.get("inspect"), self.api.get("state_of")
        if not (inspect and state_of):
            return {}
        try:
            found = inspect([c.container for c in clients])
        except Exception:
            return {}
        return {c.container: state_of(found.get(c.container)) for c in clients}

    def vpn_status(self, clients):
        """Status text per VPN container: live state plus its current exit IP when up."""
        states = self.vpn_states(clients)
        dexec = self.api.get("dexec")
        up = [c for c in clients if states.get(c.container) in ("healthy", "unhealthy")]
        ips = {}
        if dexec and up:
            from concurrent.futures import ThreadPoolExecutor
            # Gluetun records its public IP here; reading it is fast and needs no internet lookup.
            with ThreadPoolExecutor(max_workers=8) as pool:
                found = pool.map(lambda c: dexec(c.container, "cat /tmp/gluetun/ip", timeout=5), up)
                ips = {c.container: ip for c, ip in zip(up, found) if ip}
        return {name: state_label(state) + (f" · {ips[name]}" if name in ips else "")
                for name, state in states.items()}

    def pick_vpn(self, title="Internet exit", current=None):
        rows = [(c.container, f"{provider_name(c.provider)} · {c.country}", f"VPN {c.num} / {c.container}") for c in self.clients()]
        return self.ui.choose(title, rows, default=current)

    def location(self, field, values):
        clients = self.clients()
        client = next((c for c in clients if c.container == values.get("vpn")), None)
        account = self.api["load_accounts"]().get(values.get("account"), {})
        provider = client.provider if client else account.get("provider")
        if not provider:
            self.ui.notice = "Choose a provider account first, then select a country."
            return
        self.ui.notice = "Loading available servers…"
        if hasattr(self.ui, "frame"):
            self.ui.frame("Available locations", "Reading provider server data")
            self.ui.screen.refresh()
        try:
            servers = self.api["servers"](client, clients) if client else self.api["provider_servers"](provider, clients)
        except (OSError, ValueError, SystemExit) as e:
            self.ui.notice = f"Could not load server data: {e}"
            return
        if provider == "protonvpn" and values.get("pf", client.pf_only if client else True):
            servers = [s for s in servers if s.get("port_forward")]
        if not servers:
            self.ui.notice = "No servers match this provider/filter. Adjust the filter or refresh the server list."
            return
        self.ui.notice = ""
        if field == "country":
            countries = sorted({s["country"] for s in servers if s.get("country")})
            choice = self.ui.choose("Country", [("__current__", "Keep current country", client.country if client else "Use provider default"),
                ("random", "Random country", "")] + [(n, n, "") for n in countries],
                "Use / to search for a country", default=values.get("country") or "__current__")
            if choice == "__current__":
                values.pop("country", None)
                values.pop("host", None)
            elif choice:
                values["country"] = choice
                values.pop("host", None)
        else:
            country = values.get("country") or (client.country if client else None)
            if country == "random":
                self.ui.notice = "Choose a specific country before pinning a server, or leave server selection automatic."
                return
            candidates = {s["hostname"]: s for s in servers if s.get("hostname") and (not country or s.get("country") == country)}
            if not candidates:
                self.ui.notice = "No servers found for this country. Choose another country or refresh the server list."
                return
            choice = self.ui.choose("VPN server", [("__auto__", "Automatic selection", "Let Gluetun select a server")]
                + [(n, n, s.get("city", "") or s.get("country", "")) for n, s in sorted(candidates.items())],
                "Use / to search by hostname or location", default=values.get("host") or "__auto__")
            if choice == "__auto__":
                values.pop("host", None)
                values["auto"] = True
            elif choice:
                values["host"] = choice
                values.pop("auto", None)

    @page
    def form(self, title, prefix, fixed=None, verb="Save changes", only=None):
        parser = find_parser(self.parser, prefix)
        fixed = fixed or {}
        values = dict(fixed)
        client = next((c for c in self.clients() if c.container == fixed.get("vpn")), None)
        unsupported = {"pf", "all"} if prefix in (["countries"], ["servers"]) and client and client.provider == "nordvpn" else set()
        if prefix in (["countries"], ["servers"]) and client and client.provider == "protonvpn":
            values["pf"] = bool(client.pf_only)
            if prefix == ["countries"]:
                unsupported.add("all")
                values["all"] = not values["pf"]
        actions = [a for a in parser._actions if a.dest not in ("help", "key")
                   and not isinstance(a, argparse._SubParsersAction) and a.dest not in fixed
                   and a.dest not in unsupported
                   and (only is None or a.dest in only)]
        while True:
            rows = []
            for action in actions:
                value = values.get(action.dest)
                if value is None:
                    value = action.default if action.default not in (None, argparse.SUPPRESS) else "Not set"
                shown = "On" if value is True else "Off" if value is False else str(value)
                rows.append((action.dest, LABELS.get(action.dest, action.dest.replace("_", " ").capitalize()), shown))
            selected = self.ui.choose(title, rows + [(None, "", ""), ("__save__", verb, "")], "Change a field, then choose the action below")
            if selected is None:
                return False
            if selected == "__save__":
                positional = [a for a in parser._actions if not a.option_strings and not isinstance(a, argparse._SubParsersAction)]
                last = max((i for i, a in enumerate(positional) if values.get(a.dest)), default=-1)
                missing = next((a for i, a in enumerate(positional) if not values.get(a.dest) and (a.nargs not in ("?", "*") or i < last)), None)
                if not missing and prefix == ["ports"] and not values.get("ports"):
                    missing = next(a for a in parser._actions if a.dest == "ports")
                if missing:
                    self.ui.notice = f"Set {LABELS.get(missing.dest, missing.dest)} first."
                    continue
                code = self.execute(prefix + build_args(parser, values))
                if code not in (0, None):
                    self.ui.notice = "Action did not complete. Review its output, then adjust the settings or go back."
                    continue
                return True
            action = next(a for a in actions if a.dest == selected)
            value = values.get(selected)
            if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
                values[selected] = not bool(value)
                if selected == "pf" and prefix == ["countries"]:
                    values["all"] = not values["pf"]
            elif selected in ("country", "host"):
                self.location(selected, values)
            elif action.choices:
                choice = self.ui.choose(LABELS.get(selected, selected), [(str(v), str(v), "") for v in action.choices], default=value)
                if choice is not None:
                    values[selected] = choice
            elif selected in ("vpn", "account"):
                if selected == "vpn":
                    choice = self.pick_vpn(current=value)
                else:
                    accounts = self.api["load_accounts"]()
                    choice = self.ui.choose("Provider account", [(n, n, a["provider"]) for n, a in accounts.items()], default=value)
                if choice is not None:
                    values[selected] = choice
            else:
                multiple = isinstance(action, argparse._AppendAction) or action.nargs in ("*", "+")
                initial = " ".join(map(shlex.quote, value)) if isinstance(value, list) else value or ""
                check = (lambda v: shlex.split(v)) if multiple else (lambda v: action.type(v) if action.type and v else v)
                choice = self.ui.text(LABELS.get(selected, selected) + (" (space-separated)" if multiple else ""), initial, check=check)
                if choice is not None:
                    values[selected] = choice

    def wait_applied(self, name, timeout=8):
        """Wait until the WireGuard service has applied the saved config (it reconciles every 2 s)."""
        folder = Path(self.base) / "wireguard"
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                saved = (folder / "config.json").stat().st_mtime
                status = json.loads((folder / "status.json").read_text())
                if status.get("config_mtime", 0) >= saved:
                    return status["clients"].get(name, {})
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(0.25)
        return None

    def update_device(self, name, changes):
        try:
            needs_import = save_device(self.base, name, changes)
        except ValueError as e:
            self.ui.notice = friendly_error(e)
            return
        if hasattr(self.ui, "busy"):
            self.ui.busy("Applying settings…")
        status = self.wait_applied(name)
        stamp = time.strftime("%H:%M:%S")
        if status is None:
            self.applied[name] = f"✗ Not applied ({stamp}): service not running"
            self.ui.notice = "Saved · the WireGuard service is not running; it applies these settings when it starts"
        elif status.get("routing") != "ready":
            self.applied[name] = f"! Applied {stamp} · exit unavailable"
            self.ui.notice = "Applied · but the internet exit is unavailable right now (traffic is blocked until it is back)"
        else:
            self.applied[name] = f"✓ Applied {stamp}"
            self.ui.notice = f"✓ Applied at {stamp} · open connections were reset" + (" · re-import the updated device profile" if needs_import else "")

    @page
    def device(self, name):
        import vpnize_wireguard as wg
        while True:
            cfg = self.cfg()
            if name not in cfg["clients"]:
                return
            peer = cfg["clients"][name]
            clients = self.clients()
            settings = device_rows(peer, clients, cfg, self.applied.get(name, ""))
            if peer.get("mode", "vpn") == "vpn":
                status = self.vpn_status([c for c in clients if c.container == peer.get("vpn")]).get(peer.get("vpn"))
                if status:
                    settings[0] = (settings[0][0], settings[0][1], f"{settings[0][2]} · {status}")
            def rows():
                return settings + connection_rows((live_devices(self.base) or {}).get(name))
            selected = self.ui.choose(name, rows(), f"WireGuard device · {peer['address']} · Enter a setting to change it", live=rows)
            if selected is None:
                return
            self.ui.notice = ""
            if selected == "exit":
                choices = [(("lan", None), "Device internet", "WireGuard for home LAN only"),
                           (("direct", None), "Home internet", "Use this server's normal connection")]
                status = self.vpn_status(clients)
                choices += [(("vpn", c.container), f"VPN {c.num} · {provider_name(c.provider)} · {c.country}",
                             status.get(c.container, f"VPN {c.num} / {c.container}")) for c in clients]
                choice = self.ui.choose("Internet exit", choices, default=(peer.get("mode", "vpn"), peer.get("vpn") if peer.get("mode", "vpn") == "vpn" else None))
                if choice:
                    mode, vpn = choice
                    changes = {"mode": mode, "lan_access": mode == "lan" or wg.lan_enabled(peer)}
                    if vpn:
                        changes["vpn"] = vpn
                    self.update_device(name, changes)
            elif selected == "lan":
                if peer.get("mode") == "lan":
                    self.ui.notice = "LAN-only needs LAN access. Change Internet exit to use an internet tunnel."
                else:
                    self.update_device(name, {"lan_access": not wg.lan_enabled(peer)})
            elif selected == "dns":
                current = peer.get("dns")
                choice = self.ui.choose("DNS server", [("auto", "Automatic", "Device DNS for LAN-only; server default otherwise"),
                                                      ("vpn", "VPN's DNS", "Encrypted resolver inside the VPN connection (needs a VPN internet exit)"),
                                                      ("custom", "Custom / Pi-hole", current if current and current != wg.VPN_DNS else "Enter an IPv4 address")],
                                        default="vpn" if current == wg.VPN_DNS else "custom" if current else "auto")
                if choice:
                    custom = current if current and current != wg.VPN_DNS else ""
                    value = choice if choice in ("auto", "vpn") else self.ui.text("DNS server IPv4 address", custom, check=lambda v: str(ipaddress.IPv4Address(v)))
                    if value is not None:
                        changes = {"dns": value}
                        on_lan = value not in ("auto", "vpn") and any(ipaddress.ip_address(value) in ipaddress.ip_network(n) for n in cfg.get("lan_subnets", []))
                        if on_lan and not wg.lan_enabled(peer):
                            permit = self.ui.choose("Pi-hole needs home LAN access", [(True, "Enable LAN access", "Reach this DNS through your home network"), (False, "Cancel", "")])
                            if not permit:
                                continue
                            changes["lan_access"] = True
                        self.update_device(name, changes)
            elif selected == "apply":
                self.update_device(name, {"reset": time.time()})
            elif selected == "qr":
                text = wg.profile(cfg, peer)
                self.ui.external(lambda: subprocess.run(["qrencode", "-t", "ANSIUTF8"], input=text, text=True))
            elif selected == "export":
                output = self.ui.text("Save WireGuard profile", str(Path.home() / f"{name}.conf"))
                if output:
                    wg.private_write(Path(output).expanduser(), wg.profile(cfg, peer))
                    self.ui.notice = f"Profile saved to {output}"
            elif selected == "revoke":
                if self.ui.choose(f"Revoke {name}?", [(False, "Keep device", ""), (True, "Revoke access", "Its saved profile will stop connecting")]):
                    self.execute(["wireguard", "client", "rm", name])
                    return

    @page
    def devices(self, name=None):
        if name:
            return self.device(name)
        while True:
            try:
                cfg = self.cfg()
            except ValueError:
                self.form("Set up WireGuard", ["wireguard", "create"], verb="Create WireGuard server")
                return
            clients = self.clients()
            def rows():
                live = live_devices(self.base) or {}
                return [(n, n, home_line(live.get(n), exit_label(p, clients))) for n, p in sorted_devices(cfg)] + [
                    ("__add__", "Add a device", "Phone, laptop or tablet")]
            selected = self.ui.choose("Your devices", rows(), live=rows)
            if selected is None:
                return
            if selected == "__add__":
                name = self.ui.text("New device name", check=device_name)
                if name:
                    exit_ = self.ui.choose("Internet exit", [(("lan", None), "Device internet", "Home LAN only"), (("direct", None), "Home internet", "")] + [(("vpn", c.container), f"{provider_name(c.provider)} · {c.country}", c.container) for c in self.clients()])
                    if exit_:
                        mode, vpn = exit_
                        args = ["wireguard", "client", "add", name, "--mode", mode]
                        if vpn:
                            args += ["--vpn", vpn]
                        self.execute(args)
                        if name in self.cfg()["clients"]:
                            self.device(name)
            else:
                self.device(selected)

    @page
    def live_status(self):
        """Every device with its connection time and traffic, refreshed while open."""
        while True:
            cfg = self.cfg()
            def rows():
                live = live_devices(self.base)
                if live is None:
                    return [(INFO, "No live data", "The WireGuard service is not reporting; start or restart it")]
                return [(None, "DEVICE", f"{'CONNECTED':<11}{'DOWNLOAD':>9}{'UPLOAD':>11}   SPEED NOW")] + [
                    (n, n, live_line(live.get(n))) for n, _ in sorted_devices(cfg)]
            selected = self.ui.choose("Live status", rows(), "Traffic of the current connection · updates every 2 seconds · Enter for details", live=rows)
            if selected is None:
                return
            self.device(selected)

    @page
    def vpn(self, container):
        while True:
            c = next((c for c in self.clients() if c.container == container), None)
            if not c:
                return
            self.ui.trail[-1] = None  # the title changes when the country does
            selected = self.ui.choose(f"{provider_name(c.provider)} · {c.country}", [
                ("status", "Connection status", "Live IP and location"),
                ("rotate", "Change IP / country", "Reconnect through another server"),
                ("restart", "Reconnect", "Keep the current settings"),
                ("up", "Connect", "Start this VPN"), ("down", "Disconnect", "Stop this VPN"),
                ("ports", "Published ports", "Manage access to your applications"),
                ("deps", "Connected apps & devices", "Show dependents"),
                ("logs", "Connection logs", "View recent logs or follow live"),
                ("servers", "Browse servers", "Country, hostname and forwarding"),
                ("countries", "Available countries", ""), ("clone", "Create a copy", "New independent VPN connection"),
                ("update-servers" if c.provider == "nordvpn" else None,
                 "Refresh server list" if c.provider == "nordvpn" else "Server updates",
                 "Update provider data" if c.provider == "nordvpn" else "Managed automatically by Gluetun"),
                ("edit", "Edit advanced VPN settings", "Open its environment file"),
                ("rm", "Remove VPN connection", "")], c.container)
            if selected is None:
                return
            if selected == "ports":
                self.ports(c)
            elif selected in ("rotate", "restart", "logs", "servers", "countries", "clone", "rm"):
                self.form({"rotate": "Change VPN exit", "restart": "Reconnect VPN", "logs": "Connection logs", "servers": "Browse servers", "countries": "Browse countries", "clone": "Copy VPN connection", "rm": "Remove VPN"}[selected], [selected], {"vpn": c.container}, verb={"rotate": "Reconnect with these settings", "rm": "Remove connection", "clone": "Create connection", "logs": "Open logs"}.get(selected, "Continue"))
            else:
                self.execute([selected, c.container] + (["--yes"] if selected == "down" else []))

    @page
    def ports(self, c):
        while True:
            entries = self.api["get_ports"](c)
            rows = [(self.api["port_str"](p), self.api["port_str"](p), p.get("note", "")) for p in entries]
            for d in self.api["vpn_doors"](self.clients()).get(c.container, []):
                rows += [("__door__", self.api["door_port_str"](p), f"via {d['door']} · set by its own compose file")
                         for p in d["ports"]]
            selected = self.ui.choose("Published ports", rows + [("__add__", "Publish a port", "Host port → application port")], c.container)
            if selected is None:
                return
            if selected == "__door__":
                continue
            if selected == "__add__":
                self.form("Publish a port", ["ports"], {"vpn": c.container, "action": "add"}, "Publish port", only={"ports", "note", "no_apply"})
            else:
                self.form("Remove published port", ["ports"], {"vpn": c.container, "action": "rm", "ports": [selected]}, "Remove port", only={"no_apply", "keep_firewall"})
            c = next((x for x in self.clients() if x.container == c.container), c)

    @page
    def apps(self):
        while True:
            apps = self.api["load_apps"]()
            manual = {"manual:" + m["project"]: m for m in self.api["manual_apps"](self.clients())}
            rows = [(path, a["project"], a["vpn"]) for path, a in apps.items()]
            rows += [(key, m["project"], (m["vpn"] + " · set up in its own compose file") if m["vpn"]
                      else "VPN container gone · not connected") for key, m in manual.items()]
            hidden = self.api["load_hidden"]() & {m["project"] for m in self.api["manual_apps"](self.clients(), hidden=True)}
            extra = [("__attach__", "Attach an application", "Route a Compose app through a VPN")]
            if hidden:
                extra.append(("__hidden__", f"Hidden applications ({len(hidden)})", "Show them in this list again"))
            selected = self.ui.choose("Your applications", rows + extra)
            if selected is None:
                return
            if selected == "__hidden__":
                name = self.ui.choose("Hidden applications", [(n, n, "Show in the list again") for n in sorted(hidden)])
                if name:
                    self.api["save_hidden"](self.api["load_hidden"]() - {name})
                continue
            if selected == "__attach__":
                self.form("Attach an application", ["attach"], verb="Attach application")
            elif selected in manual:
                self.manual_application(manual[selected])
            else:
                self.application(selected)

    @page
    def manual_application(self, m):
        """An app whose own compose file routes it through a VPN: restart, logs, or hand it to vpnize."""
        names = m["containers"]
        sub = (f"Routed through {m['vpn']} by its own compose file" if m["vpn"] else
               "Its VPN container no longer exists; the app has no network until it is attached again")
        door_ports = ", ".join(self.api["door_port_str"](p) for d in m.get("doors", []) for p in d["ports"])
        if door_ports:
            sub += f" · ports {door_ports} via {', '.join(d['door'] for d in m['doors'])}"
        rows = ([("restart", "Restart", ", ".join(names))] if m["vpn"] else []) + [("logs", "View logs", "")]
        if m["dir"] and Path(m["dir"]).is_dir():
            rows.append(("adopt", "Manage with vpnize", "Preview, then attach its folder through vpnize"))
        rows.append(("hide", "Remove from list", "Only hides it here; containers and files are not changed"))
        while True:
            selected = self.ui.choose(m["project"], rows, sub)
            if selected is None:
                return
            if selected == "restart":
                self.ui.external(lambda: subprocess.run(["docker", "restart", *names]).returncode)
            elif selected == "logs":
                self.ui.busy("Loading…")
                self.ui.view("Application logs", "\n\n".join(f"== {n} ==\n" + subprocess.run(
                    ["docker", "logs", "--tail", "60", n], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, errors="replace").stdout for n in names))
            elif selected == "hide":
                self.api["save_hidden"](self.api["load_hidden"]() | {m["project"]})
                return
            elif selected == "adopt":
                vpn = m["vpn"] or self.pick_vpn("Attach to which VPN?")
                if not vpn:
                    continue
                self.execute(["attach", m["dir"], vpn, "--dry-run"])
                if self.ui.choose(f"Attach {m['project']} to {vpn} through vpnize?",
                                  [("yes", "Attach", "Recreates the app's containers"), ("no", "Cancel", "")]) == "yes":
                    self.execute(["attach", m["dir"], vpn])
                    return

    @page
    def application(self, path):
        while True:
            app = self.api["load_apps"]().get(path)
            if not app:
                return
            selected = self.ui.choose(app["project"], [("vpn", "VPN connection", app["vpn"]), ("update", "Update application", "Sync ports and pull/build images"),
                ("status", "Status", ""), ("up", "Start", ""), ("down", "Stop", ""), ("restart", "Restart", ""),
                ("logs", "View logs", ""), ("ip", "Internet IP", ""), ("attach", "Services & port settings", ""), ("detach", "Remove VPN routing", "Restore the app's own network")], path)
            if selected is None:
                return
            if selected == "vpn":
                vpn = self.pick_vpn(current=app["vpn"])
                if vpn:
                    self.execute(["attach", path, vpn])
            elif selected == "attach":
                self.form("Application networking", ["attach"], {"folder": path, "vpn": app["vpn"]}, "Apply networking")
            elif selected == "detach":
                self.form("Restore application networking", ["detach"], {"app": path}, "Detach application")
            else:
                self.execute(["app", path, selected])

    @page
    def providers(self):
        while True:
            accounts = self.api["load_accounts"]()
            selected = self.ui.choose("Provider accounts", [(n, n, provider_name(a["provider"])) for n, a in accounts.items()] + [("__add__", "Add provider account", "NordVPN or ProtonVPN")])
            if selected is None:
                return
            if selected == "__add__":
                provider = self.ui.choose("VPN provider", [("nordvpn", "NordVPN", "Access token or WireGuard key"), ("protonvpn", "ProtonVPN", "WireGuard configuration or key")])
                if provider:
                    self.form("Add provider account", ["provider"], {"action": "add", "name": provider}, "Add account", only={"as_name"})
            else:
                self.provider_account(selected)

    @page
    def provider_account(self, name):
        action = self.ui.choose(name, [("create", "Create VPN connection", ""), ("key", "Update credentials", ""), ("rm", "Remove account", "")])
        if action == "create":
            self.form("Create VPN connection", ["create"], {"account": name}, "Create connection")
        elif action:
            self.execute(["provider", action, name])

    @page
    def server(self):
        import vpnize_wireguard as wg
        while True:
            try:
                cfg = self.cfg()
            except ValueError:
                self.form("Set up WireGuard server", ["wireguard", "create"], verb="Create WireGuard server")
                return
            selected = self.ui.choose("WireGuard server", [("devices", "Devices", f"{len(cfg['clients'])} configured"),
                ("dns", "Default DNS", cfg["dns"]), ("lan", "Home LAN networks", ", ".join(cfg.get("lan_subnets", [])) or "Not set"),
                ("status", "Live status", "Connected devices, time, traffic and speed"), ("up", "Start server", "Enable at boot"),
                ("down", "Stop server", "Disable autostart"), ("logs", "Server logs", "")], f"{cfg['endpoint']}:{cfg['port']}")
            if selected is None:
                return
            if selected == "devices":
                self.devices()
            elif selected == "status":
                self.live_status()
            elif selected in ("dns", "lan"):
                value = self.ui.text("Default DNS IPv4 address" if selected == "dns" else "Home LAN networks (space-separated)", cfg["dns"] if selected == "dns" else " ".join(cfg.get("lan_subnets", [])))
                if value:
                    candidate = copy.deepcopy(cfg)
                    try:
                        if selected == "dns":
                            candidate["dns"] = str(ipaddress.IPv4Address(value))
                        else:
                            candidate["lan_subnets"] = [str(ipaddress.IPv4Network(n)) for n in value.split()]
                        wg.validate(candidate)
                        wg.save(self.base, candidate)
                        wg.write_exports(self.base, candidate)
                        self.ui.notice = "Saved · updated profiles are in wireguard/clients/"
                    except ValueError as e:
                        self.ui.notice = friendly_error(e)
            else:
                self.execute(["wireguard", selected])

    @page
    def home(self):
        while True:
            clients = self.clients()
            cfg = read_json(self.base / "wireguard/config.json", {})
            state = read_json(self.base / "vpn-state.json", {})
            live = self.vpn_status(clients)
            def device_list():
                peers = sorted_devices(cfg)
                online = live_devices(self.base)
                top = [(None, "YOUR DEVICES", "")]
                top += [(("device", n), n, home_line((online or {}).get(n), exit_label(p, clients))) for n, p in peers]
                if peers:
                    count = sum(1 for n, _ in peers if (online or {}).get(n, {}).get("connected"))
                    top.append((("live", None), "Live status", "Not available" if online is None
                                else f"{count} of {len(peers)} connected · time, traffic and speed"))
                return top
            rows = [(('devices', None), "Manage devices", "Add a phone or computer"), (None, "VPN CONNECTIONS", "")]
            rows += [(("vpn", c.container), f"VPN {c.num} · {provider_name(c.provider)} · {c.country}",
                      live[c.container] if c.container in live
                      else state.get(c.name, {}).get('state', 'status not checked')) for c in clients]
            rows += [(('create', None), "Create VPN connection", ""), (None, "MANAGE", ""),
                     (("apps", None), "Applications", "Attach, move and update"), (("providers", None), "Provider accounts", ""),
                     (("server", None), "WireGuard server", "LAN, DNS and service settings"), (("tools", None), "Overview & tools", "")]
            selected = self.ui.choose("VPNize", device_list() + rows, "Your devices and their internet connections · settings open with Enter",
                                      live=lambda: device_list() + rows)
            if selected is None:
                return
            action, value = selected
            try:
                if action == "device": self.device(value)
                elif action == "vpn": self.vpn(value)
                elif action == "devices": self.devices()
                elif action == "live": self.live_status()
                elif action == "apps": self.apps()
                elif action == "providers": self.providers()
                elif action == "server": self.server()
                elif action == "create": self.form("Create VPN connection", ["create"], verb="Create connection")
                elif action == "tools": self.tools()
            except (ValueError, OSError) as e:
                self.ui.notice = friendly_error(e)

    @page
    def tools(self):
        tool = self.ui.choose("Overview & tools", [("ls", "VPN overview", "Recorded configuration and container state"), ("status", "Refresh live VPN status", "Public IPs and exit locations"),
            ("rotate", "Rotate all running VPNs", ""), ("deps", "All connected applications", ""), ("apps", "Application overview", ""),
            ("help", "Command-line reference", ""), ("install", "Install", "Global vpnize command and WireGuard service"), ("uninstall", "Uninstall", "Remove the global command or service")])
        if tool:
            if tool == "rotate": self.form("Rotate all running VPNs", ["rotate"], {"vpn": "all"}, "Rotate connections")
            else: self.execute([tool])


def run_menu(parser, api, prefix=None, runner=None):
    if not api["interactive"]():
        raise ValueError("Open VPNize in a terminal to use the arrow-key interface")
    if os.environ.get("TERM", "dumb") == "dumb":
        os.environ["TERM"] = "xterm-256color"
    root = api.get("_MENU_PARSER", parser)
    def start(screen):
        app = App(Terminal(screen), root, api, runner)
        if prefix and prefix[:1] == ["wireguard"]:
            return app.devices() if len(prefix) > 1 else app.server()
        return app.home()
    try:
        curses.wrapper(start)
    except KeyboardInterrupt:
        pass


def device_menu(args, base, api):
    if not api["interactive"]():
        raise ValueError("Open the device menu in an interactive terminal")
    if os.environ.get("TERM", "dumb") == "dumb":
        os.environ["TERM"] = "xterm-256color"
    try:
        curses.wrapper(lambda screen: App(Terminal(screen), api.get("_MENU_PARSER"), api).devices(getattr(args, "name", None)))
    except KeyboardInterrupt:
        pass
