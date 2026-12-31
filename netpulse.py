"""
NetWidget v5  -  taskbar bandwidth sparkline + Wireshark/GlassWire-style inspector

Install:   pip install psutil pywin32 scapy pillow
Packets:   install Npcap (https://npcap.com) for packet capture / per-app bandwidth.
           Without scapy/Npcap the widget, graph and Connections tab still work.

Widget:    fully transparent when idle; hover = highlight + padlock button
           left-click  = open / close inspector
           drag        = move (blue outline = will dock; drop elsewhere = floats)
           padlock     = lock/unlock position (locked = drag disabled, click still works)
           right-click = menu (dock, lock, alert threshold, reset, exit)
"""
import ctypes
import ipaddress
import json
import hashlib
import os
import subprocess
import sys
import queue
import socket
import threading
import time
import tkinter as tk
from collections import Counter, defaultdict, deque, namedtuple
from pathlib import Path
from tkinter import messagebox, ttk

import psutil
import win32api
import win32con
import win32event
import win32gui
import winerror
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageTk

try:  # crisp rendering on scaled displays (must run before Tk is created)
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

try:
    from scapy.all import (AsyncSniffer, DNS, DNSRR, ICMP, IP, IPv6, TCP, UDP, conf)
    conf.verb = 0
    SCAPY_OK = True
except Exception:  # scapy missing or Npcap not installed
    SCAPY_OK = False

# ================= CONFIG =================
CFG_PATH = Path.home() / ".netwidget.json"
POSITION_PATH = Path.home() / ".netwidget_position.json"  # kept separate from general settings
DEFAULTS = dict(
    docked=True, dxr=325, dy=None,        # docked: offset from taskbar's right edge / top
    fx=200, fy=200,                       # floating position
    alert_kbps=500,                       # sustained download above this lights a red dot
    locked=False,                         # locked = can't be dragged by accident
    theme="win11",                        # classic | win11 | neon | terminal
    autocapture=True,                     # start packet capture when inspector first opens
    win_geom="1150x740+120+60",
    blocked_paths=[],
)
HIST = 300               # seconds of history in the inspector graph
GRAPH_POINTS = 60        # seconds shown in the inspector graph (up to HIST); fewer = bolder peaks
WIDGET_POINTS = 30       # seconds shown in the taskbar widget
MIN_SCALE_KBPS = 256     # smallest widget y-scale, so small background downloads are visible
MAX_ROWS = 3000
THEMES = dict(classic="Classic", win11="Windows 11", neon="Neon", terminal="Terminal")
WIDTHS = dict(classic=230, win11=200, neon=300, terminal=300)   # widget width before DPI scaling
# colours of the two dark "panel" themes
PANELS = dict(
    neon=dict(top=(6, 32, 68), bottom=(10, 62, 112), grid=(38, 86, 140), down=(45, 232, 240),
              up=(255, 170, 45), fill=(30, 235, 225), panel=(12, 36, 68), edge=(56, 130, 190),
              arrow=(74, 222, 128), rim="#7dd3fc", text="#ffffff", dim="#9cc3e8", glow=True),
    terminal=dict(top=(4, 12, 6), bottom=(8, 24, 12), grid=(24, 72, 36), down=(57, 255, 106),
                  up=(255, 191, 0), fill=(40, 220, 90), panel=(6, 20, 10), edge=(36, 120, 58),
                  arrow=(57, 255, 106), rim="#22a34a", text="#7dff9b", dim="#4fbf6c", glow=True),
)
# inspector graph only (the Windows 11 widget has its own flat renderer)
GRAPH_WIN11 = dict(top=(255, 255, 255), bottom=(250, 252, 254), grid=(229, 233, 238),
                   down=(0, 103, 192), up=(202, 110, 8), fill=(0, 103, 192),
                   text="#1b1b1b", dim="#5f6368", glow=False)
TCP_FLAGS = dict(F="FIN", S="SYN", R="RST", P="PSH", A="ACK", U="URG", E="ECE", C="CWR")

Pkt = namedtuple("Pkt", "no t src dst proto length proc pid host info out sport dport")


# ================= HELPERS =================
def load_cfg():
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(CFG_PATH.read_text()))
    except Exception:
        pass
    if not isinstance(cfg.get("blocked_paths"), list):
        cfg["blocked_paths"] = []
    return cfg


def save_cfg(cfg):
    try:
        CFG_PATH.write_text(json.dumps(cfg, indent=2))
    except Exception:
        pass


def load_position():
    """Load only a position that the user explicitly confirmed."""
    try:
        data = json.loads(POSITION_PATH.read_text(encoding="utf-8"))
        if data.get("confirmed") is True:
            return {
                "docked": bool(data.get("docked", True)),
                "dxr": int(data.get("dxr", DEFAULTS["dxr"])),
                "dy": None if data.get("dy") is None else int(data["dy"]),
                "fx": int(data.get("fx", DEFAULTS["fx"])),
                "fy": int(data.get("fy", DEFAULTS["fy"])),
            }
    except Exception:
        pass
    return None


def save_position(position):
    """Persist placement independently of the main settings file."""
    try:
        payload = dict(position)
        payload["confirmed"] = True
        POSITION_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return True
    except Exception:
        return False


def fmt_rate(kbps):
    return f"{kbps / 1024:.2f} MB/s" if kbps >= 1024 else f"{kbps:.1f} KB/s"


def fmt_bytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.2f} TB"


def nice_max(v):
    for s in (64, 128, 256, 512, 1024, 2048, 5120, 10240, 20480, 51200,
              102400, 204800, 512000, 1024000):
        if v <= s:
            return s
    return v


def taskbar_is_light():
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                           r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        return winreg.QueryValueEx(k, "SystemUsesLightTheme")[0] == 1
    except Exception:
        return True


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def matches(flt, h):
    """Filter syntax: free text, or proc:  proto:  ip:  host:  port:  (all must match)."""
    for tok in flt.lower().split():
        k, _, v = tok.partition(":")
        if v and k in ("proc", "proto", "ip", "host", "port"):
            if v not in h.get(k, ""):
                return False
        elif tok not in h["all"]:
            return False
    return True


def hay_pkt(p):
    d = dict(proc=p.proc.lower(), proto=p.proto.lower(), ip=f"{p.src} {p.dst}".lower(),
             host=p.host.lower(), port=f"{p.sport} {p.dport}")
    d["all"] = " ".join(d.values()) + " " + p.info.lower()
    return d


def hay_conn(c, host):
    d = dict(proc=c["proc"].lower(), proto=c["proto"].lower(),
             ip=f'{c["local"]} {c["remote"]}'.lower(), host=host.lower(),
             port=f'{c["local"]} {c["remote"]}'.lower())
    d["all"] = " ".join(d.values()) + " " + c["state"].lower()
    return d


def render_graph(w, h, plot, down, up, ymax, points, p):
    """Logo-style chart background: navy grid, glowing lines, gradient fill, end dot."""
    k = 2  # draw at 2x, then shrink, for smooth edges
    L, T, pw, ph = (v * k for v in plot)
    size = (w * k, h * k)

    def vgrad(top, bottom, y0, y1):
        col = Image.new("RGBA", (1, size[1]))
        for y in range(size[1]):
            f = min(max((y - y0) / max(y1 - y0, 1), 0), 1)
            col.putpixel((0, y), tuple(int(a + (b - a) * f) for a, b in zip(top, bottom)))
        return col.resize(size)

    img = vgrad(p["top"] + (255,), p["bottom"] + (255,), 0, size[1])
    d = ImageDraw.Draw(img)
    for i in range(5):
        y = T + ph * i / 4
        d.line([(L, y), (L + pw, y)], fill=p["grid"] + (255,), width=k)
    cols = max(1, round(pw / (ph / 4)))  # roughly square cells, as in the logo
    for i in range(cols + 1):
        x = L + pw * i / cols
        d.line([(x, T), (x, T + ph)], fill=p["grid"] + (255,), width=k)

    step = pw / (points - 1)

    def xy(arr):
        n = len(arr)
        return [(L + pw - (n - 1 - i) * step, T + ph - min(v / ymax, 1) * ph)
                for i, v in enumerate(arr)]

    def glow_line(pts, color, width):
        nonlocal img
        if not p["glow"]:
            ImageDraw.Draw(img).line(pts, fill=color + (255,), width=max(1, width // 2) * k,
                                     joint="curve")
            return
        halo = Image.new("RGBA", size, color + (0,))
        ImageDraw.Draw(halo).line(pts, fill=color + (230,), width=width * 3 * k, joint="curve")
        img = Image.alpha_composite(img, halo.filter(ImageFilter.GaussianBlur(5 * k)))
        pen = ImageDraw.Draw(img)
        pen.line(pts, fill=color + (255,), width=width * k, joint="curve")
        core = tuple((c + 255) // 2 for c in color)
        pen.line(pts, fill=core + (255,), width=k, joint="curve")

    if len(down) >= 2:
        pts = xy(down)
        mask = Image.new("L", size, 0)
        ImageDraw.Draw(mask).polygon([(pts[0][0], T + ph)] + pts + [(pts[-1][0], T + ph)], fill=255)
        fill = vgrad(p["fill"] + (170 if p["glow"] else 60,), p["fill"] + (15,), T, T + ph)
        fill.putalpha(ImageChops.multiply(fill.getchannel("A"), mask))
        img = Image.alpha_composite(img, fill)
        glow_line(xy(up), p["up"], 2)
        glow_line(pts, p["down"], 4)
        if not p["glow"]:
            return img.resize((w, h), Image.LANCZOS)
        x, y = pts[-1]
        halo = Image.new("RGBA", size, (190, 255, 255, 0))
        ImageDraw.Draw(halo).ellipse([x - 11 * k, y - 11 * k, x + 11 * k, y + 11 * k],
                                     fill=(190, 255, 255, 230))
        img = Image.alpha_composite(img, halo.filter(ImageFilter.GaussianBlur(4 * k)))
        ImageDraw.Draw(img).ellipse([x - 5 * k, y - 5 * k, x + 5 * k, y + 5 * k], fill="white")
    return img.resize((w, h), Image.LANCZOS)


def render_widget(w, h, s, down, up, ymax, points, bg, hover_bg, light):
    """Windows 11 style: flat on the taskbar, arrows on the left, slim sparkline on the right."""
    k = 4  # draw large, then shrink, for smooth edges
    s4 = s * k
    img = Image.new("RGB", (w * k, h * k), bg)
    d = ImageDraw.Draw(img)
    if hover_bg:
        d.rounded_rectangle([0, 2 * s4, w * k - 1, (h - 2 * s) * k], radius=5 * s4, fill=hover_bg)
    blue, orange, green = (((0, 103, 192), (202, 110, 8), (15, 123, 15)) if light
                           else ((76, 194, 255), (255, 180, 84), (108, 203, 95)))
    for cy, sign, color in ((15 * s4, 1, green), (31 * s4, -1, orange)):
        x, half = 11 * s4, 4 * s4 * sign
        d.line([(x, cy - half), (x, cy + half), (x - 3 * s4, cy + half - 3 * s4 * sign)],
               fill=color, width=round(1.4 * s4), joint="curve")
        d.line([(x, cy + half), (x + 3 * s4, cy + half - 3 * s4 * sign)],
               fill=color, width=round(1.4 * s4))

    left, right, top, bottom = 84 * s4, (w - 7 * s) * k, 9 * s4, (h - 9 * s) * k
    step = (right - left) / (points - 1)

    def xy(arr):
        n = len(arr)
        return [(right - (n - 1 - i) * step, bottom - min(v / ymax, 1) * (bottom - top))
                for i, v in enumerate(arr)]

    if len(down) >= 2:
        pts = xy(down)
        area = Image.new("L", img.size, 0)
        ImageDraw.Draw(area).polygon([(pts[0][0], bottom)] + pts + [(pts[-1][0], bottom)], fill=38)
        img.paste(Image.new("RGB", img.size, blue), (0, 0), area)
        d = ImageDraw.Draw(img)
        d.line(xy(up), fill=orange, width=round(1.2 * s4), joint="curve")
        d.line(pts, fill=blue, width=round(1.5 * s4), joint="curve")
    return img.resize((w, h), Image.BOX)


def render_panel(w, h, s, down, up, ymax, points, rim, key, p):
    """The icon in miniature: speed readout pill on the left, glowing graph on the right."""
    k = 2
    plot = (89 * s * k, 5 * s * k, (w - 95 * s) * k, (h - 11 * s) * k)
    img = render_graph(w * k, h * k, plot, down, up, ymax, points, p).resize((w, h), Image.LANCZOS)
    d = ImageDraw.Draw(img)
    # cover the graph's grid and glow behind the readout column
    d.rounded_rectangle([3 * s, 3 * s, 83 * s, h - 4 * s], radius=6 * s,
                        fill=p["panel"], outline=p["edge"])
    d.line([(9 * s, h / 2), (77 * s, h / 2)], fill=p["edge"])
    x = 11 * s
    for cy, sign, color in ((13 * s, 1, p["arrow"]), (h - 13 * s, -1, p["up"])):
        d.line([(x, cy - 5 * s * sign), (x, cy)], fill=color, width=max(2, round(2.5 * s)))
        d.polygon([(x - 4 * s, cy), (x + 4 * s, cy), (x, cy + 5 * s * sign)], fill=color)
    d.rounded_rectangle([0, 0, w - 1, h - 1], radius=9 * s, outline=rim, width=max(1, round(1.5 * s)))
    # Tk can only make one exact colour transparent, so the corner mask must be hard-edged
    mask = Image.new("L", (w, h), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, w - 1, h - 1], radius=9 * s, fill=255)
    return Image.composite(img.convert("RGB"), Image.new("RGB", (w, h), key), mask)


# ================= CAPTURE / CONNECTION TRACKING =================
class Capture:
    def __init__(self):
        self.sniffer = None
        self.running = False
        self.error = None
        self.started = 0.0
        self.packets = deque(maxlen=20000)          # UI drains this
        self.lock = threading.Lock()
        self.count = 0
        self.t0 = time.time()
        self.local_ips = set()
        self.dns = {}                                # ip -> hostname
        self.tried = set()
        self.rq = queue.Queue()
        self.port_map = {}                           # (tcp|udp, port) -> (pid, name)
        self.conns = []
        self.name_cache = {}
        self._nc_t = time.time()
        self.proc_bytes = defaultdict(lambda: [0, 0])  # name -> [up, down]
        threading.Thread(target=self._resolver, daemon=True).start()

    # ---- process / connection table ----
    def pname(self, pid):
        n = self.name_cache.get(pid)
        if n is None:
            try:
                n = psutil.Process(pid).name()
            except Exception:
                n = f"pid {pid}"
            self.name_cache[pid] = n
        return n

    def refresh_local_ips(self):
        ips = set()
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(a.address.split("%")[0])
        self.local_ips = ips

    def scan(self):
        if time.time() - self._nc_t > 30:
            self.name_cache.clear()
            self._nc_t = time.time()
            self.refresh_local_ips()
        try:
            raw = psutil.net_connections(kind="inet")
        except Exception:
            return
        m, conns = {}, []
        for c in raw:
            pid = c.pid or 0
            name = self.pname(pid) if pid else "—"
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            if c.laddr:
                m[(proto.lower(), c.laddr.port)] = (pid, name)
            if c.raddr:
                self.request_resolve(c.raddr.ip)
            conns.append(dict(
                proc=name, pid=pid, proto=proto,
                local=f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                remote=f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                rip=c.raddr.ip if c.raddr else "",
                state=c.status if proto == "TCP" else ""))
        self.port_map, self.conns = m, conns

    # ---- reverse DNS (background) ----
    def request_resolve(self, ip):
        if ip in self.tried:
            return
        self.tried.add(ip)
        try:
            a = ipaddress.ip_address(ip)
            if a.is_private or a.is_loopback or a.is_multicast or a.is_link_local:
                return
        except ValueError:
            return
        self.rq.put(ip)

    def _resolver(self):
        while True:
            ip = self.rq.get()
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                name = ""
            if name and ip not in self.dns:
                self.dns[ip] = name

    # ---- packet capture ----
    def start(self):
        if not SCAPY_OK:
            self.error = ("Packet capture needs scapy and Npcap.\n\n"
                          "pip install scapy\nInstall Npcap from https://npcap.com")
            return False
        try:
            self.refresh_local_ips()
            self.scan()
            self.t0 = time.time()
            self.count = 0
            self.error = None
            self.sniffer = AsyncSniffer(prn=self._on_packet, store=False)
            self.sniffer.start()
            self.running = True
            self.started = time.time()
            return True
        except Exception as e:
            self.running = False
            self.error = f"Could not start capture:\n{e}"
            return False

    def stop(self):
        self.running = False
        try:
            if self.sniffer is not None and self.sniffer.running:
                self.sniffer.stop()
        except Exception:
            pass

    def check(self):
        """Detect a sniffer thread that died (e.g. Npcap missing)."""
        s = self.sniffer
        if self.running and s is not None and time.time() - self.started > 2:
            th = getattr(s, "thread", None)
            if th is not None and not th.is_alive():
                self.running = False
                self.error = f"Capture stopped: {getattr(s, 'exception', None) or 'unknown error'}"

    @staticmethod
    def _iter_rr(x):
        if x is None:
            return
        if isinstance(x, list):
            yield from x
            return
        while x is not None and isinstance(x, DNSRR):
            yield x
            x = x.payload

    def _dns(self, d):
        qd = d.qd
        if isinstance(qd, list):
            qd = qd[0] if qd else None
        q = ""
        try:
            q = qd.qname.decode(errors="ignore").rstrip(".") if qd is not None else ""
        except Exception:
            pass
        if d.qr == 0:
            return f"Standard query {q}"
        ips = []
        for rr in self._iter_rr(d.an):
            if getattr(rr, "type", 0) in (1, 28):
                ip = str(rr.rdata)
                self.dns[ip] = q
                ips.append(ip)
        return f"Standard query response {q} " + " ".join(ips[:4])

    def _on_packet(self, pkt):
        try:
            if pkt.haslayer(IP):
                ip = pkt[IP]
            elif pkt.haslayer(IPv6):
                ip = pkt[IPv6]
            else:
                return
            src, dst, length = ip.src, ip.dst, len(pkt)
            proto, l4, sport, dport, info = "IP", "ip", 0, 0, ""
            if pkt.haslayer(TCP):
                t = pkt[TCP]
                proto, l4, sport, dport = "TCP", "tcp", t.sport, t.dport
                names = [TCP_FLAGS[c] for c in str(t.flags) if c in TCP_FLAGS]
                info = (f"{sport} → {dport} [{', '.join(names)}] "
                        f"Seq={t.seq} Ack={t.ack} Len={len(t.payload)}")
            elif pkt.haslayer(UDP):
                u = pkt[UDP]
                proto, l4, sport, dport = "UDP", "udp", u.sport, u.dport
                info = f"{sport} → {dport} Len={len(u.payload)}"
                if pkt.haslayer(DNS):
                    proto = "DNS"
                    info = self._dns(pkt[DNS])
            elif pkt.haslayer(ICMP):
                proto = "ICMP"
                info = f"Type {pkt[ICMP].type} Code {pkt[ICMP].code}"
            out = src in self.local_ips
            remote = dst if out else src
            lport = sport if out else dport
            pid, name = self.port_map.get((l4, lport), (0, "—"))
            self.request_resolve(remote)
            self.count += 1
            self.packets.append(Pkt(self.count, time.time() - self.t0, src, dst, proto, length,
                                    name, pid, self.dns.get(remote, ""), info, out, sport, dport))
            with self.lock:
                self.proc_bytes[name][0 if out else 1] += length
        except Exception:
            pass


# ================= INSPECTOR (Wireshark-style, light) =================
class Inspector(tk.Toplevel):
    PKT_COLS = [("no", "No.", 60, "e"), ("time", "Time", 85, "e"), ("dir", "", 28, "center"),
                ("src", "Source", 150, "w"), ("dst", "Destination", 150, "w"),
                ("proto", "Protocol", 65, "w"), ("len", "Length", 65, "e"),
                ("proc", "Process", 130, "w"), ("host", "Host", 200, "w"), ("info", "Info", 500, "w")]
    CON_COLS = [("proc", "Process", 170, "w"), ("pid", "PID", 70, "e"), ("proto", "Proto", 60, "w"),
                ("local", "Local address", 200, "w"), ("remote", "Remote address", 200, "w"),
                ("host", "Remote host", 300, "w"), ("state", "State", 110, "w")]
    APP_COLS = [("app", "Application", 220, "w"), ("down", "↓ Download", 110, "e"),
                ("up", "↑ Upload", 110, "e"), ("tdown", "Total ↓", 110, "e"),
                ("tup", "Total ↑", 110, "e"), ("conns", "Connections", 100, "e")]

    def __init__(self, app):
        super().__init__(app.root)
        self.app, self.cap = app, app.cap
        self.title("NetPulse  |  Network Monitor")
        self.geometry(app.cfg.get("win_geom", DEFAULTS["win_geom"]))
        self.configure(bg="#eef3f8")
        self.protocol("WM_DELETE_WINDOW", self.hide)
        self.visible = False
        self.graph_points = GRAPH_POINTS
        self.first_open = True
        self.rows = deque(maxlen=5000)
        self.by_no = {}
        self.flt = ""
        self.sort = {"ct": ("proc", False), "at": ("down", True)}
        self.prev, self.prev_t = {}, 0.0
        self.geo = None
        self._style()
        self._build()
        self.apply_graph_theme()
        self.withdraw()
        self.after(400, self.fast)
        self.after(1000, self.slow)

    # ---- look ----
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        # Tkinter has no native Acrylic blur; emulate a frosted-glass look with
        # layered whites, soft blue surfaces, fine borders and subtle contrast.
        bg, panel, fg, muted, accent = "#eef3f8", "#ffffff", "#243247", "#718096", "#168acb"
        s.configure(".", background=bg, foreground=fg, font=("Segoe UI", 9))
        s.configure("TFrame", background=bg)
        s.configure("TLabelframe", background=bg, bordercolor="#dce5ef", relief="solid")
        s.configure("TLabelframe.Label", background=bg, foreground=fg)
        s.configure("TLabel", background=bg, foreground=fg)
        s.configure("Hint.TLabel", background=bg, foreground=muted)
        s.configure("Err.TLabel", background=bg, foreground="#c2414b")
        s.configure("TButton", background="#ffffff", foreground="#334155",
                    padding=(10, 6), borderwidth=1, relief="solid")
        s.map("TButton", background=[("active", "#e8f3fb"), ("pressed", "#d8ebf8")],
              foreground=[("disabled", "#a0aab7")])
        s.configure("Accent.TButton", background="#168acb", foreground="white",
                    padding=(11, 6), borderwidth=0, relief="flat")
        s.map("Accent.TButton", background=[("active", "#0878b7"), ("pressed", "#06689f")])
        s.configure("Treeview", background="#ffffff", fieldbackground="#ffffff",
                    foreground="#26364a", rowheight=29, borderwidth=0,
                    font=("Segoe UI", 9))
        s.configure("Treeview.Heading", background="#e6edf5", foreground="#34465c",
                    relief="flat", font=("Segoe UI", 9, "bold"), padding=(7, 8))
        s.map("Treeview", background=[("selected", "#d9efff")],
              foreground=[("selected", "#155b87")])
        s.map("Treeview.Heading", background=[("active", "#dbe8f4")])
        s.configure("TNotebook", background=bg, borderwidth=0, tabmargins=(2, 4, 2, 0))
        s.configure("TNotebook.Tab", background="#e4ebf3", foreground="#65758a",
                    padding=(16, 10), borderwidth=0)
        s.map("TNotebook.Tab", background=[("selected", "#ffffff"), ("active", "#f7fbff")],
              foreground=[("selected", "#1678b5"), ("active", "#334155")])
        s.configure("TEntry", fieldbackground="#ffffff", foreground=fg,
                    insertcolor=fg, bordercolor="#d4dfeb", padding=7)
        s.configure("TCheckbutton", background=bg, foreground=fg)
        s.map("TCheckbutton", background=[("active", bg)])

    def _tree(self, parent, cols, sortname=None):
        f = ttk.Frame(parent)
        t = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for i, (k, title, w, a) in enumerate(cols):
            t.heading(k, text=title,
                      command=(lambda k=k: self.set_sort(sortname, k)) if sortname else "")
            t.column(k, width=w, anchor=a, stretch=(i == len(cols) - 1))
        vs = ttk.Scrollbar(f, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=vs.set)
        vs.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        for tag, bg, color in (
                ("tcp", "#edf4ff", "#315b91"), ("udp", "#eaf7fb", "#23677d"),
                ("dns", "#e8f7f2", "#24745d"), ("icmp", "#f4effb", "#70519a"),
                ("rst", "#fff0ef", "#b54747"), ("ip", "#f5f8fb", "#526174")):
            t.tag_configure(tag, background=bg, foreground=color)
        t.tag_configure("listen", foreground="#8291a3")
        return f, t

    def _build(self):
        tb = ttk.Frame(self, padding=(12, 10))
        tb.pack(fill="x")
        self.btn_cap = ttk.Button(tb, text="▶ Start capture", command=self.toggle_capture)
        self.btn_cap.pack(side="left")
        ttk.Button(tb, text="Clear", command=self.clear).pack(side="left", padx=4)
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Label(tb, text="Filter:").pack(side="left")
        self.flt_var = tk.StringVar()
        e = ttk.Entry(tb, textvariable=self.flt_var, width=38)
        e.pack(side="left", padx=4)
        e.bind("<Return>", lambda _e: self.apply_filter())
        ttk.Button(tb, text="Apply", command=self.apply_filter).pack(side="left")
        ttk.Button(tb, text="✕", width=3,
                   command=lambda: (self.flt_var.set(""), self.apply_filter())).pack(side="left", padx=2)
        self.autoscroll = tk.BooleanVar(value=True)
        self.pause = tk.BooleanVar(value=False)
        ttk.Checkbutton(tb, text="Auto-scroll", variable=self.autoscroll).pack(side="left", padx=(12, 0))
        ttk.Checkbutton(tb, text="Pause list", variable=self.pause).pack(side="left", padx=6)
        ttk.Label(tb, style="Hint.TLabel",
                  text="e.g.  proc:chrome   ip:1.2.3.4   host:microsoft   proto:tcp   port:443"
                  ).pack(side="right")

        self.status = ttk.Label(self, anchor="w", padding=(10, 4), relief="sunken")
        self.status.pack(side="bottom", fill="x")

        pw = ttk.PanedWindow(self, orient="vertical")
        pw.pack(fill="both", expand=True, padx=6, pady=(0, 4))

        # graph
        gf = ttk.Frame(pw)
        self.g = tk.Canvas(gf, bg="#ffffff", height=220, highlightthickness=1,
                           highlightbackground="#dce5ef")
        self.g.pack(fill="both", expand=True)
        self.g.bind("<Motion>", self.on_hover)
        self.g.bind("<Leave>", lambda _e: self.g.delete("hover"))
        self.g.bind("<Configure>", lambda _e: self.draw_graph())
        pw.add(gf, weight=1)

        # tabs
        self.nb = ttk.Notebook(pw)
        self.pf, self.pt = self._tree(self.nb, self.PKT_COLS)
        self.cf, self.ct = self._tree(self.nb, self.CON_COLS, "ct")
        af = ttk.Frame(self.nb)
        self.apps_hint = ttk.Label(af, style="Hint.TLabel", padding=(6, 4))
        self.apps_hint.pack(fill="x")
        self.af_tree_frame, self.at = self._tree(af, self.APP_COLS, "at")
        self.af_tree_frame.pack(fill="both", expand=True)
        self.nb.add(self.pf, text="Packets")
        self.nb.add(self.cf, text="Connections")
        self.nb.add(af, text="Applications")
        fw = ttk.Frame(self.nb, padding=12)
        fw_top = ttk.Frame(fw)
        fw_top.pack(fill="x", pady=(0, 8))
        ttk.Label(fw_top, text="Application internet access",
                  font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(fw_top, text="↻ Refresh", command=self.refresh_firewall).pack(side="right")
        ttk.Label(fw, text="Create outbound Windows Defender Firewall rules for individual .exe files. "
                           "Administrator permission is required.",
                  style="Hint.TLabel").pack(anchor="w", pady=(0, 10))
        self.fw_frame, self.fw_tree = self._tree(
            fw, [("app", "Application", 220, "w"), ("pid", "PID", 70, "e"),
                 ("path", "Executable path", 520, "w"), ("status", "Firewall", 110, "center")])
        self.fw_frame.pack(fill="both", expand=True)
        fw_actions = ttk.Frame(fw)
        fw_actions.pack(fill="x", pady=(10, 0))
        ttk.Button(fw_actions, text="Block selected app", style="Accent.TButton",
                   command=self.block_selected).pack(side="left")
        ttk.Button(fw_actions, text="Allow selected app",
                   command=self.unblock_selected).pack(side="left", padx=8)
        if not is_admin():
            ttk.Button(fw_actions, text="Restart as administrator",
                       command=self.restart_as_admin).pack(side="left", padx=2)
        ttk.Label(fw_actions, text="Rules affect outbound network access for the selected executable.",
                  style="Hint.TLabel").pack(side="right")
        self.fw_iid_paths = {}
        self.nb.add(fw, text="App Firewall")
        self.nb.bind("<<NotebookTabChanged>>", self._tab_changed)
        pw.add(self.nb, weight=3)
        self.pt.bind("<<TreeviewSelect>>", self.on_select)

        # details
        df = ttk.Frame(pw)
        self.detail = tk.Text(df, height=8, bg="#ffffff", fg="#26364a",
                              insertbackground="#26364a", relief="flat", font=("Consolas", 9),
                              highlightthickness=1, highlightbackground="#dce5ef",
                              padx=10, pady=8, state="disabled")
        self.detail.pack(fill="both", expand=True)
        pw.add(df, weight=1)
        self.refresh_btn()

    # ---- show / hide ----
    def show(self):
        self.deiconify()
        self.lift()
        self.focus_force()
        self.visible = True
        self.app.inspector_open = True
        if self.first_open:
            self.first_open = False
            if self.app.cfg["autocapture"] and not self.cap.running:
                if not self.cap.start():
                    self.nb.select(self.cf)
            self.refresh_btn()
        self.draw_graph()

    def hide(self):
        self.app.cfg["win_geom"] = self.geometry()
        save_cfg(self.app.cfg)
        self.withdraw()
        self.visible = False
        self.app.inspector_open = False

    def toggle(self):
        if self.visible and self.state() == "normal":
            self.hide()
        else:
            self.show()

    # ---- capture controls ----
    def refresh_btn(self):
        self.btn_cap.configure(text="■ Stop capture" if self.cap.running else "▶ Start capture")

    def toggle_capture(self):
        if self.cap.running:
            self.cap.stop()
        elif not self.cap.start():
            messagebox.showwarning("Capture unavailable", self.cap.error, parent=self)
        self.refresh_btn()

    def clear(self):
        self.pt.delete(*self.pt.get_children())
        self.rows.clear()
        self.by_no.clear()
        self.cap.packets.clear()
        self.cap.count = 0
        self.cap.t0 = time.time()
        with self.cap.lock:
            self.cap.proc_bytes.clear()
        self.prev = {}
        self.set_detail("")

    def apply_filter(self):
        self.flt = self.flt_var.get().strip()
        self.pt.delete(*self.pt.get_children())
        for p in list(self.rows)[-MAX_ROWS:]:
            if not self.flt or matches(self.flt, hay_pkt(p)):
                self._insert_pkt(p)

    # ---- packets tab ----
    def _insert_pkt(self, p):
        tag = "rst" if "RST" in p.info[:60] else p.proto.lower()
        if tag not in ("tcp", "udp", "dns", "icmp", "rst"):
            tag = "ip"
        self.pt.insert("", "end", iid=str(p.no), tags=(tag,), values=(
            p.no, f"{p.t:.6f}", "↑" if p.out else "↓", p.src, p.dst, p.proto,
            p.length, p.proc, p.host, p.info))

    def fast(self):
        try:
            if self.visible and not self.pause.get():
                n, added = 0, False
                while n < 500:
                    try:
                        p = self.cap.packets.popleft()
                    except IndexError:
                        break
                    n += 1
                    self.rows.append(p)
                    self.by_no[p.no] = p
                    if not self.flt or matches(self.flt, hay_pkt(p)):
                        self._insert_pkt(p)
                        added = True
                if len(self.by_no) > 8000:
                    self.by_no = {q.no: q for q in self.rows}
                kids = self.pt.get_children()
                if len(kids) > MAX_ROWS:
                    self.pt.delete(*kids[:500])
                    kids = self.pt.get_children()
                if added and self.autoscroll.get() and kids:
                    self.pt.see(kids[-1])
        except Exception as e:
            print("fast:", e)
        self.after(400, self.fast)

    def on_select(self, _e):
        sel = self.pt.selection()
        p = self.by_no.get(int(sel[0])) if sel else None
        if not p:
            return
        lport = p.sport if p.out else p.dport
        self.set_detail(
            f"Frame {p.no}: {p.length} bytes on wire\n"
            f"  Arrival: {p.t:.6f} s since capture start\n"
            f"Process: {p.proc} (PID {p.pid})\n"
            f"Direction: {'Upload (outgoing)' if p.out else 'Download (incoming)'}  "
            f"local port {lport}\n"
            f"Source:      {p.src}{':' + str(p.sport) if p.sport else ''}\n"
            f"Destination: {p.dst}{':' + str(p.dport) if p.dport else ''}\n"
            f"Remote host: {p.host or '(unknown)'}\n"
            f"Protocol: {p.proto}\n"
            f"Info: {p.info}")

    def set_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    # ---- sorting ----
    def set_sort(self, name, key):
        k, rev = self.sort[name]
        self.sort[name] = (key, not rev) if k == key else (key, name == "at" and key != "app")

    def sorted_rows(self, name, rows):
        key, rev = self.sort[name]
        return sorted(rows, key=lambda r: r[key] if isinstance(r[key], (int, float))
                      else str(r[key]).lower(), reverse=rev)

    # ---- connections / apps ----
    def refresh_conns(self):
        rows = []
        for c in self.cap.conns:
            host = self.cap.dns.get(c["rip"], "")
            if self.flt and not matches(self.flt, hay_conn(c, host)):
                continue
            rows.append(dict(c, host=host))
        yv = self.ct.yview()[0]
        self.ct.delete(*self.ct.get_children())
        for r in self.sorted_rows("ct", rows):
            tag = r["proto"].lower()
            tags = (tag, "listen") if r["state"] == "LISTEN" else (tag,)
            self.ct.insert("", "end", tags=tags, values=(
                r["proc"], r["pid"], r["proto"], r["local"], r["remote"], r["host"], r["state"]))
        self.ct.yview_moveto(yv)

    def compute_apps(self, now):
        cap = self.cap
        with cap.lock:
            snap = {k: tuple(v) for k, v in cap.proc_bytes.items()}
        dt = max(now - self.prev_t, 0.001) if self.prev_t else 1.0
        counts = Counter(c["proc"] for c in cap.conns if c["remote"])
        rows = []
        for name in set(snap) | set(counts):
            up, dn = snap.get(name, (0, 0))
            pu, pd = self.prev.get(name, (up, dn))
            rows.append(dict(app=name, down=max(0, dn - pd) / 1024 / dt, up=max(0, up - pu) / 1024 / dt,
                             tdown=dn, tup=up, conns=counts.get(name, 0)))
        self.prev, self.prev_t = snap, now
        return rows

    def refresh_apps(self, rows):
        live = self.cap.running
        self.apps_hint.configure(
            text="" if live else "Per-app bandwidth needs packet capture – press ▶ Start capture.")
        if self.flt:
            rows = [r for r in rows if matches(self.flt, dict(proc=r["app"].lower(),
                                                              all=r["app"].lower()))]
        yv = self.at.yview()[0]
        self.at.delete(*self.at.get_children())
        for r in self.sorted_rows("at", rows):
            self.at.insert("", "end", values=(
                r["app"], fmt_rate(r["down"]) if live else "–", fmt_rate(r["up"]) if live else "–",
                fmt_bytes(r["tdown"]), fmt_bytes(r["tup"]), r["conns"]))
        self.at.yview_moveto(yv)

    def slow(self):
        try:
            if self.visible:
                now = time.time()
                self.cap.check()
                self.refresh_btn()
                self.draw_graph()
                sel = self.nb.select()
                rows = self.compute_apps(now)
                if sel == str(self.cf):
                    self.refresh_conns()
                elif sel == str(self.nb.tabs()[2]):
                    self.refresh_apps(rows)
                elif sel == str(self.nb.tabs()[-1]) and not self.fw_tree.get_children():
                    self.refresh_firewall()      # only fill an empty list, never disturb a filled one
                self.update_status()
        except Exception as e:
            print("slow:", e)
        self.after(1000, self.slow)

    def _tab_changed(self, _event=None):
        if self.nb.select() == str(self.nb.tabs()[-1]):
            self.refresh_firewall()

    @staticmethod
    def _firewall_rule_name(path):
        digest = hashlib.sha1(os.path.normcase(path).encode("utf-8", errors="ignore")).hexdigest()[:12]
        return f"NetWidget App Block {digest}"

    def refresh_firewall(self):
        if not hasattr(self, "fw_tree"):
            return
        found = {}
        for c in self.cap.conns:
            pid = c.get("pid") or 0
            if not pid:
                continue
            try:
                proc = psutil.Process(pid)
                proc_name = proc.name()
                # Avoid offering core Windows process hosts as one-click targets.
                if proc_name.lower() in {
                        "svchost.exe", "services.exe", "lsass.exe", "wininit.exe",
                        "winlogon.exe", "csrss.exe", "smss.exe", "system"}:
                    continue
                path = proc.exe()
                if path and path.lower().endswith(".exe"):
                    found[path] = (proc_name, pid)
            except (psutil.Error, OSError):
                continue
        for path in self.app.cfg.get("blocked_paths", []):
            found.setdefault(path, (Path(path).name, "—"))
        # keep the selected app listed and selected, even if it just closed its connections
        selected = self._selected_firewall_path()
        if selected:
            found.setdefault(selected, (Path(selected).name, "—"))
        scroll = self.fw_tree.yview()[0]
        self.fw_tree.delete(*self.fw_tree.get_children())
        self.fw_iid_paths.clear()
        blocked = {os.path.normcase(p) for p in self.app.cfg.get("blocked_paths", [])}
        for i, (path, (name, pid)) in enumerate(sorted(found.items(), key=lambda x: x[1][0].lower())):
            iid = f"fw{i}"
            is_blocked = os.path.normcase(path) in blocked
            self.fw_iid_paths[iid] = path
            self.fw_tree.insert("", "end", iid=iid,
                                values=(name, pid, path, "Blocked" if is_blocked else "Allowed"),
                                tags=("blocked" if is_blocked else "ip",))
        self.fw_tree.tag_configure("blocked", foreground="#b42335", background="#fff0f1")
        for iid, path in self.fw_iid_paths.items():
            if path == selected:
                self.fw_tree.selection_set(iid)
        self.fw_tree.yview_moveto(scroll)

    def _selected_firewall_path(self):
        sel = self.fw_tree.selection()
        return self.fw_iid_paths.get(sel[0]) if sel else None

    def restart_as_admin(self):
        try:
            # an exe is its own program; a .py needs the script path passed to Python
            args = sys.argv[1:] if getattr(sys, "frozen", False) else list(sys.argv)
            if "--restarted" not in args:
                args.append("--restarted")
            params = subprocess.list2cmdline(args)
            os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"   # fresh unpack for a one-file exe
            result = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1)
            if result > 32:
                self.app.quit()
            else:
                messagebox.showerror("Elevation cancelled",
                                     "Windows did not start the administrator session.", parent=self)
        except Exception as exc:
            messagebox.showerror("Could not restart as administrator", str(exc), parent=self)

    def block_selected(self):
        path = self._selected_firewall_path()
        if not path:
            messagebox.showinfo("Select an application", "Select an application from the list first.", parent=self)
            return
        if not is_admin():
            messagebox.showwarning("Administrator permission required",
                                   "Run NetWidget as Administrator to create Windows Firewall rules.",
                                   parent=self)
            return
        if not messagebox.askyesno("Block internet access",
                f"Block outbound network access for this executable?\n\n{path}\n\n"
                "This may stop the application from syncing or updating.", parent=self):
            return
        if os.path.normcase(path) in {
                os.path.normcase(p) for p in self.app.cfg.get("blocked_paths", [])}:
            messagebox.showinfo("Already blocked", "A NetWidget block rule is already recorded for this app.",
                                parent=self)
            return
        rule = self._firewall_rule_name(path)
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule}", "dir=out", "action=block", f"program={path}",
             "enable=yes", "profile=any"],
            capture_output=True, text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode == 0:
            paths = self.app.cfg.setdefault("blocked_paths", [])
            if path not in paths:
                paths.append(path)
            save_cfg(self.app.cfg)
            self.refresh_firewall()
        else:
            details = (result.stderr or result.stdout or "Windows could not create the rule.").strip()
            messagebox.showerror("Firewall rule failed",
                                 f"Windows could not create the outbound rule.\\n\\n{details}",
                                 parent=self)

    def unblock_selected(self):
        path = self._selected_firewall_path()
        if not path:
            messagebox.showinfo("Select an application", "Select an application from the list first.", parent=self)
            return
        if not is_admin():
            messagebox.showwarning("Administrator permission required",
                                   "Run NetWidget as Administrator to remove Windows Firewall rules.",
                                   parent=self)
            return
        rule = self._firewall_rule_name(path)
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"],
            capture_output=True, text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode == 0:
            self.app.cfg["blocked_paths"] = [
                p for p in self.app.cfg.get("blocked_paths", [])
                if os.path.normcase(p) != os.path.normcase(path)]
            save_cfg(self.app.cfg)
            self.refresh_firewall()
        else:
            messagebox.showerror("Firewall update failed", result.stderr or result.stdout or
                                 "Windows could not remove the rule.", parent=self)

    def update_status(self):
        a = self.app
        d = a.down_h[-1] if a.down_h else 0
        u = a.up_h[-1] if a.up_h else 0
        if self.cap.running:
            cap = f"capturing – {self.cap.count} packets"
        elif self.cap.error:
            cap = self.cap.error.splitlines()[0]
        else:
            cap = "capture stopped"
        self.status.configure(
            text=f"  ↓ {fmt_rate(d)}   ↑ {fmt_rate(u)}   |   Session ↓ {fmt_bytes(a.sess_down)}  "
                 f"↑ {fmt_bytes(a.sess_up)}   |   {cap}   |   {len(self.cap.conns)} sockets"
                 f"   |   {'admin' if is_admin() else 'not admin'}",
            style="Err.TLabel" if (self.cap.error and not self.cap.running) else "TLabel")

    # ---- graph ----
    def apply_graph_theme(self):
        bg = dict(classic="#ffffff", win11="#ffffff", neon="#08264a", terminal="#06140a")
        self.g.configure(bg=bg[self.app.theme])
        self.draw_graph()

    def draw_classic_graph(self):
        g = self.g
        g.delete("all")
        w, h = g.winfo_width(), g.winfo_height()
        if w < 120 or h < 70:
            return
        L, R, T, B = 74, 14, 12, 24
        pw, ph = w - L - R, h - T - B
        d, u = list(self.app.down_h), list(self.app.up_h)
        n = len(d)
        ymax = nice_max(max(max(d, default=0), max(u, default=0), 64) * 1.15)
        for i in range(5):
            y = T + ph * i / 4
            g.create_line(L, y, L + pw, y, fill="#263244")
            g.create_text(L - 8, y, text=fmt_rate(ymax * (1 - i / 4)), anchor="e",
                          fill="#8796a8", font=("Segoe UI", 8))
        step = pw / (HIST - 1)
        for s in range(0, HIST + 1, 60):
            x = L + pw - s * step
            g.create_line(x, T, x, T + ph, fill="#1b2738")
            g.create_text(x, T + ph + 11, text="now" if s == 0 else f"-{s // 60}m",
                          fill="#8796a8", font=("Segoe UI", 8))
        self.geo = (L, pw, T, ph, ymax, step)
        if n >= 2:
            def pts(arr):
                out = []
                for i, v in enumerate(arr):
                    out += [L + pw - (n - 1 - i) * step, T + ph - min(v / ymax, 1) * ph]
                return out
            dp, up = pts(d), pts(u)
            g.create_polygon([dp[0], T + ph] + dp + [dp[-2], T + ph], fill="#9bd3a8",
                             outline="", stipple="gray50")
            g.create_line(dp, fill="#1a8a3a", width=4)
            g.create_line(up, fill="#e8890c", width=4)
        g.create_rectangle(L + 8, T + 6, L + 20, T + 14, fill="#1a8a3a", outline="")
        g.create_text(L + 26, T + 10, anchor="w", text=f"Download  {fmt_rate(d[-1] if d else 0)}",
                      font=("Segoe UI", 9, "bold"), fill="#166534")
        g.create_rectangle(L + 190, T + 6, L + 202, T + 14, fill="#e8890c", outline="")
        g.create_text(L + 208, T + 10, anchor="w", text=f"Upload  {fmt_rate(u[-1] if u else 0)}",
                      font=("Segoe UI", 9, "bold"), fill="#b45309")

    def draw_graph(self):
        if self.app.theme == "classic":
            self.graph_points = HIST
            self.draw_classic_graph()
            return
        self.graph_points = GRAPH_POINTS
        p = PANELS.get(self.app.theme, GRAPH_WIN11)
        g = self.g
        g.delete("all")
        w, h = g.winfo_width(), g.winfo_height()
        if w < 120 or h < 70:
            return
        L, R, T, B = 74, 18, 40, 24
        pw, ph = w - L - R, h - T - B
        d, u = list(self.app.down_h)[-GRAPH_POINTS:], list(self.app.up_h)[-GRAPH_POINTS:]
        ymax = nice_max(max(max(d, default=0), max(u, default=0), 64) * 1.15)
        step = pw / (GRAPH_POINTS - 1)
        self.geo = (L, pw, T, ph, ymax, step)
        # keep a reference on self, or Tk garbage-collects the picture
        self.graph_img = ImageTk.PhotoImage(
            render_graph(w, h, (L, T, pw, ph), d, u, ymax, GRAPH_POINTS, p), master=g)
        g.create_image(0, 0, image=self.graph_img, anchor="nw")
        for i in range(5):
            g.create_text(L - 8, T + ph * i / 4, text=fmt_rate(ymax * (1 - i / 4)), anchor="e",
                          fill=p["dim"], font=("Segoe UI", 8))
        for i in range(5):
            s = round((GRAPH_POINTS - 1) * i / 4)
            g.create_text(L + pw - s * step, T + ph + 12, text="now" if s == 0 else f"-{s}s",
                          fill=p["dim"], font=("Segoe UI", 8))
        for x, arrow, color, val in ((L, "⬇", "#%02x%02x%02x" % p["down"], d),
                                  (L + 160, "⬆", "#%02x%02x%02x" % p["up"], u)):
            g.create_text(x, 20, anchor="w", text=arrow, fill=color, font=("Segoe UI", 14, "bold"))
            g.create_text(x + 26, 20, anchor="w", text=fmt_rate(val[-1] if val else 0),
                          fill=p["text"], font=("Segoe UI", 13))

    def on_hover(self, e):
        g = self.g
        g.delete("hover")
        if not self.geo:
            return
        L, pw, T, ph, ymax, step = self.geo
        d, u = list(self.app.down_h)[-self.graph_points:], list(self.app.up_h)[-self.graph_points:]
        n = len(d)
        if n < 2 or not (L <= e.x <= L + pw):
            return
        i = n - 1 - round((L + pw - e.x) / step)
        if not 0 <= i < n:
            return
        x = L + pw - (n - 1 - i) * step
        g.create_line(x, T, x, T + ph, fill="#8a94a6", dash=(3, 3), tags="hover")
        txt = f"{n - 1 - i}s ago   ↓ {fmt_rate(d[i])}   ↑ {fmt_rate(u[i])}"
        tx = min(max(x, L + 90), L + pw - 90)
        g.create_rectangle(tx - 95, T + 22, tx + 95, T + 42, fill="#0b2545", outline="#38bdf8",
                           tags="hover")
        g.create_text(tx, T + 32, text=txt, font=("Segoe UI", 8), fill="#ffffff",
                      tags="hover")


# ================= TASKBAR WIDGET =================
class App:
    def __init__(self):
        self.cfg = load_cfg()
        self.saved_position = load_position()
        self.position_confirmed = self.saved_position is not None
        if self.saved_position:
            self.cfg.update(self.saved_position)
        else:
            # Ignore legacy position fields in .netwidget.json until the user confirms.
            self.cfg.update(docked=True, dxr=DEFAULTS["dxr"], dy=None,
                            fx=DEFAULTS["fx"], fy=DEFAULTS["fy"])
        self.root = tk.Tk()
        r = self.root
        self.scale = r.winfo_fpixels("1i") / 96
        self.H = int(46 * self.scale)
        self.theme = self.cfg.get("theme") if self.cfg.get("theme") in THEMES else "win11"
        r.overrideredirect(True)
        self.cv = tk.Canvas(r, height=self.H, highlightthickness=0, bd=0)
        self.cv.pack(fill="both", expand=True)
        self.apply_theme()

        # keep out of Alt-Tab, never steal focus
        r.update_idletasks()
        self.hwnd = win32gui.GetParent(r.winfo_id()) or r.winfo_id()
        ex = win32gui.GetWindowLong(self.hwnd, win32con.GWL_EXSTYLE)
        win32gui.SetWindowLong(self.hwnd, win32con.GWL_EXSTYLE,
                               ex | win32con.WS_EX_TOOLWINDOW | win32con.WS_EX_NOACTIVATE)

        self.cap = Capture()
        self.inspector_open = False
        self.up_h, self.down_h = deque(maxlen=HIST), deque(maxlen=HIST)
        n = psutil.net_io_counters()
        self.ls, self.lr, self.lt = n.bytes_sent, n.bytes_recv, time.time()
        self.sess_up = self.sess_down = 0
        self.top = MIN_SCALE_KBPS
        self.hot, self.alerting = 0, False
        self.moved, self._p, self._last_tb = False, None, None
        self.hover, self.near, self._lock_click = False, False, False

        self.cv.bind("<ButtonPress-1>", self._press)
        self.cv.bind("<B1-Motion>", self._drag)
        self.cv.bind("<ButtonRelease-1>", self._release)
        self.cv.bind("<Button-3>", self._menu)

        self.inspector = Inspector(self)
        self.place()
        self._ticks = 0
        self.sample()
        self.watch()
        self.poll_hover()
        threading.Thread(target=self._scan_loop, daemon=True).start()

    # ---- themes ----
    def apply_theme(self):
        light = taskbar_is_light()
        if self.theme == "classic":
            self.light = light
            self.key, self.hover_bg, self.hover_edge, self.fg = (
                ("#FFFFFF", "#E9EAEC", "#C9CCD1", "#000000") if light
                else ("#010101", "#2E2E2E", "#4A4A4A", "#FFFFFF"))
        elif self.theme == "win11":
            rgb = (232, 239, 244) if light else (32, 32, 32)   # until the taskbar is sampled
            self.key = "#%02x%02x%02x" % rgb
            self._set_theme(light, rgb)
        else:
            self.light, self.key = False, "#FF00FE"
            self.hover_bg = self.hover_edge = self.fg = "#ffffff"
        self.W = int(WIDTHS[self.theme] * self.scale)
        self.root.configure(bg=self.key)
        self.root.attributes("-transparentcolor", self.key)
        self.cv.configure(bg=self.key, width=self.W)

    def set_theme(self, name):
        self.theme = self.cfg["theme"] = name
        save_cfg(self.cfg)
        self.apply_theme()
        self.place()
        self.root.update_idletasks()
        if name == "win11":
            try:
                self.sync_colors()
            except Exception:
                pass
        self.draw_widget()
        self.inspector.apply_graph_theme()

    # ---- background scanning of sockets ----
    def _scan_loop(self):
        while True:
            if self.cap.running or self.inspector_open:
                self.cap.scan()
                time.sleep(1.5)
            else:
                time.sleep(1)

    # ---- placement / docking ----
    def tb_rect(self):
        h = win32gui.FindWindow("Shell_TrayWnd", None)
        if h:
            return win32gui.GetWindowRect(h)
        sw, sh = win32api.GetSystemMetrics(0), win32api.GetSystemMetrics(1)
        return (0, sh - 48, sw, sh)

    def place(self):
        l, t, r, b = self.tb_rect()
        c = self.cfg
        if c["docked"]:
            dy = c["dy"] if c["dy"] is not None else (b - t - self.H) // 2
            x = max(l, min(r - self.W - c["dxr"], r - self.W))
            y = max(t, min(t + dy, b - self.H))
        else:
            x, y = c["fx"], c["fy"]
        self.root.geometry(f"{self.W}x{self.H}+{int(x)}+{int(y)}")
        self._last_tb = (l, t, r, b)

    def _near(self, x, y, m=40):
        """True if the widget at (x, y) is within snap distance of the taskbar."""
        l, t, r, b = self.tb_rect()
        return x + self.W > l - m and x < r + m and y + self.H > t - m and y < b + m

    def _lock_rect(self):
        s = self.scale
        return (self.W - 20 * s, self.H - 24 * s, self.W, self.H)

    def toggle_lock(self):
        self.cfg["locked"] = not self.cfg["locked"]
        save_cfg(self.cfg)
        self.cv.configure(cursor="arrow" if self.cfg["locked"] else "fleur")
        self.draw_widget()

    def _press(self, e):
        self._p = (e.x_root, e.y_root, self.root.winfo_x(), self.root.winfo_y())
        self.moved = False
        x0, y0, x1, y1 = self._lock_rect()
        self._lock_click = x0 <= e.x <= x1 and y0 <= e.y <= y1

    def _drag(self, e):
        if not self._p or self._lock_click or self.cfg["locked"]:
            return
        dx, dy = e.x_root - self._p[0], e.y_root - self._p[1]
        if not self.moved and abs(dx) + abs(dy) < 5:
            return
        self.moved = True
        nx, ny = self._p[2] + dx, self._p[3] + dy
        self.root.geometry(f"+{nx}+{ny}")
        near = self._near(nx, ny)
        if near != self.near:          # blue outline = "will dock to taskbar"
            self.near = near
            self.draw_widget()

    def _release(self, _e):
        self._p = None
        if self._lock_click:
            self._lock_click = False
            self.toggle_lock()
            return
        if not self.moved:
            self.inspector.toggle()
            return
        self.near = False
        x, y = self.root.winfo_x(), self.root.winfo_y()
        l, t, r, b = self.tb_rect()
        near = self._near(x, y)
        c = self.cfg
        if near:
            x = max(l, min(x, r - self.W))
            y = max(t, min(y, b - self.H))
            c.update(docked=True, dxr=int(r - self.W - x), dy=int(y - t))
        else:
            c.update(docked=False, fx=int(x), fy=int(y))
        save_cfg(c)
        self.moved = False
        self.place()
        save_cfg(self.cfg)

    def _current_position_data(self):
        """Read the widget's actual on-screen coordinates and encode dock/floating state."""
        x, y = self.root.winfo_x(), self.root.winfo_y()
        l, t, r, b = self.tb_rect()
        if self._near(x, y):
            x = max(l, min(x, r - self.W))
            y = max(t, min(y, b - self.H))
            return {"docked": True, "dxr": int(r - self.W - x),
                    "dy": int(y - t), "fx": int(x), "fy": int(y)}
        return {"docked": False, "dxr": int(self.cfg.get("dxr", DEFAULTS["dxr"])),
                "dy": self.cfg.get("dy"), "fx": int(x), "fy": int(y)}

    def _save_confirmed_position(self):
        data = self._current_position_data()
        if not save_position(data):
            messagebox.showerror(
                "NetWidget", f"Could not save the position to:\n{POSITION_PATH}",
                parent=self.root)
            return False
        self.cfg.update(data)
        self.position_confirmed = True
        return True

    def show_position_confirmation(self):
        """First-run helper: user can move the widget, then explicitly save its position."""
        if self.position_confirmed or not self.root.winfo_exists():
            return
        win = tk.Toplevel(self.root)
        win.title("Save NetWidget position")
        win.resizable(False, False)
        win.attributes("-topmost", True)
        win.configure(bg="#172033")
        win.transient(self.root)
        win.geometry("360x150")
        win.update_idletasks()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"+{max(20, (sw-360)//2)}+{max(20, (sh-150)//2)}")

        tk.Label(win, text="Choose your widget position",
                 bg="#172033", fg="#f8fafc",
                 font=("Segoe UI", 12, "bold")).pack(pady=(16, 6))
        tk.Label(win,
                 text="Drag the network widget to your preferred spot.\nThen click Save Position below.",
                 bg="#172033", fg="#cbd5e1",
                 font=("Segoe UI", 9), justify="center").pack(pady=4)

        def confirm():
            if self._save_confirmed_position():
                win.destroy()

        tk.Button(win, text="Save Position", command=confirm,
                  bg="#0891b2", fg="white", activebackground="#0e7490",
                  activeforeground="white", relief="flat",
                  font=("Segoe UI", 9, "bold"), padx=18, pady=7).pack(pady=(8, 12))
        win.protocol("WM_DELETE_WINDOW", win.destroy)

    def save_current_position(self):
        """Save the widget's current on-screen placement as the user's restore point."""
        self.root.update_idletasks()
        data = self._current_position_data()
        if not save_position(data):
            messagebox.showerror(
                "NetWidget",
                f"Couldn't save the position. Check file permissions for:\\n{POSITION_PATH}",
                parent=self.root,
            )
            return
        self.cfg.update(data)
        self.position_confirmed = True
        self.saved_position = dict(data)
        save_cfg(self.cfg)
        messagebox.showinfo(
            "Position saved",
            "Current widget position has been saved. Use 'Reset to saved position' "
            "to restore it later.",
            parent=self.root,
        )

    def reset_position(self):
        """Restore the explicitly saved position, not an unrelated hard-coded default."""
        saved = load_position()
        if saved is None:
            messagebox.showinfo(
                "No saved position",
                "Move the widget where you want it, then right-click and choose "
                "'Save current position'.",
                parent=self.root,
            )
            return
        self.cfg.update(saved)
        self.saved_position = dict(saved)
        self.position_confirmed = True
        self.place()
        self.root.update_idletasks()
        save_cfg(self.cfg)

    def reset_default_position(self):
        """Move to the default dock location and make that the new saved position."""
        self.cfg.update(
            docked=True,
            dxr=DEFAULTS["dxr"],
            dy=None,
            fx=DEFAULTS["fx"],
            fy=DEFAULTS["fy"],
        )
        self.place()
        self.root.update_idletasks()
        data = self._current_position_data()
        self.cfg.update(data)
        save_position(data)
        self.saved_position = dict(data)
        self.position_confirmed = True
        save_cfg(self.cfg)

    # ---- context menu ----
    def _menu(self, e):
        c = self.cfg
        m = tk.Menu(self.root, tearoff=0)
        m.add_command(label="Open inspector", command=self.inspector.toggle)
        m.add_separator()
        docked = tk.BooleanVar(value=c["docked"])

        def set_dock():
            if docked.get():
                self.reset_position()
            else:
                c.update(docked=False, fx=self.root.winfo_x(), fy=self.root.winfo_y() - 60)
                save_cfg(c)
                self.place()
        m.add_checkbutton(label="Dock to taskbar", variable=docked, command=set_dock)
        locked = tk.BooleanVar(value=c["locked"])
        m.add_checkbutton(label="Lock position", variable=locked, command=self.toggle_lock)
        themes = tk.Menu(m, tearoff=0)
        chosen = tk.StringVar(value=self.theme)
        for key, label in THEMES.items():
            themes.add_radiobutton(label=label, value=key, variable=chosen,
                                   command=lambda k=key: self.set_theme(k))
        m.add_cascade(label="Theme", menu=themes)
        sub = tk.Menu(m, tearoff=0)
        alert = tk.IntVar(value=c["alert_kbps"])
        for v in (100, 250, 500, 1000, 2500, 5000):
            sub.add_radiobutton(label=f"{fmt_rate(v)} sustained 5 s", value=v, variable=alert,
                                command=lambda v=v: (c.update(alert_kbps=v), save_cfg(c)))
        m.add_cascade(label="Red-dot alert threshold", menu=sub)
        m.add_command(label="Save current position", command=self.save_current_position)
        m.add_command(
            label="Reset to saved position",
            command=self.reset_position,
            state="normal" if load_position() is not None else "disabled",
        )
        m.add_command(label="Reset to default position", command=self.reset_default_position)
        m.add_separator()
        m.add_command(label="Windows data usage settings…",
                      command=lambda: __import__("os").startfile("ms-settings:datausage"))
        m.add_separator()
        m.add_command(label="Exit", command=self.quit)
        try:
            m.tk_popup(e.x_root, e.y_root)
        finally:
            m.grab_release()

    # ---- sampling + drawing ----
    def sample(self):
        now = time.time()
        n = psutil.net_io_counters()
        dt = max(now - self.lt, 0.001)
        ds, dr = max(0, n.bytes_sent - self.ls), max(0, n.bytes_recv - self.lr)
        self.ls, self.lr, self.lt = n.bytes_sent, n.bytes_recv, now
        self.sess_up += ds
        self.sess_down += dr
        up, down = ds / 1024 / dt, dr / 1024 / dt
        if self._ticks % 3 == 0:
            try:
                if self.root.state() != "withdrawn":
                    self.sync_colors()
            except Exception:
                pass
        self._ticks += 1
        self.up_h.append(up)
        self.down_h.append(down)
        self.hot = self.hot + 1 if down > self.cfg["alert_kbps"] else 0
        self.alerting = self.hot >= 5
        self.draw_widget()
        self.root.after(1000, self.sample)

    def draw_widget(self):
        if self.theme == "classic":
            self.draw_classic()
        elif self.theme == "win11":
            self.draw_win11()
        else:
            self.draw_panel()

    def draw_win11(self):
        c, W, H, s = self.cv, self.W, self.H, self.scale
        c.delete("all")
        ups = list(self.up_h)[-WIDGET_POINTS:]
        downs = list(self.down_h)[-WIDGET_POINTS:]
        cur = max(max(ups, default=0), max(downs, default=0))
        if cur > self.top * 0.9:
            self.top = int(cur * 1.5)
        elif cur < self.top * 0.5:
            self.top = max(MIN_SCALE_KBPS, int(self.top * 0.95))
        hover_bg = None
        if self.hover or self._p is not None:
            hover_bg = self.hover_bg
        if self.near and self.moved:
            hover_bg = self.hover_edge       # darker highlight = "will dock to taskbar"
        self.widget_img = ImageTk.PhotoImage(render_widget(
            W, H, s, downs, ups, self.top, WIDGET_POINTS, self.key, hover_bg, self.light), master=c)
        c.create_image(0, 0, image=self.widget_img, anchor="nw")

        f = ("Segoe UI", -int(12 * s))       # negative size = pixels
        for y, arr in ((15 * s, downs), (31 * s, ups)):
            c.create_text(19 * s, y, text=fmt_rate(arr[-1] if arr else 0),
                          anchor="w", font=f, fill=self.fg)
        if self.alerting:
            r = 2.5 * s
            c.create_oval(1 * s, H / 2 - r, 1 * s + 2 * r, H / 2 + r, fill="#c42b1c", outline="")
        if self.hover and self._p is None or self._lock_click:
            self.draw_lock()

    def sync_colors(self):
        """Match the key colour to the real taskbar, so smooth edges blend with no halo."""
        if self.theme != "win11" or not self.cfg["docked"]:
            return
        l, t, r, b = self.tb_rect()
        hdc = win32gui.GetDC(0)
        try:
            found = Counter(win32gui.GetPixel(hdc, x, t + 3)
                            for x in range(l + 10, r - 10, max(1, (r - l) // 24)))
        finally:
            win32gui.ReleaseDC(0, hdc)
        v = found.most_common(1)[0][0]        # Windows order is 0x00BBGGRR
        if v < 0 or v > 0xFFFFFF:
            return
        rgb = (v & 255, (v >> 8) & 255, (v >> 16) & 255)
        key = "#%02x%02x%02x" % rgb
        if key == self.key:
            return
        self.key = key
        self._set_theme(0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2] > 128, rgb)
        self.root.configure(bg=key)
        self.cv.configure(bg=key)
        self.root.attributes("-transparentcolor", key)
        self.draw_widget()

    def _set_theme(self, light, rgb):
        def shade(amount):
            return "#%02x%02x%02x" % tuple(max(0, min(255, c + amount)) for c in rgb)
        self.light = light
        self.fg = "#1b1b1b" if light else "#ffffff"
        self.hover_bg = shade(14 if light else 18)
        self.hover_edge = shade(-14 if light else 34)

    def draw_classic(self):
        c, W, H = self.cv, self.W, self.H
        c.delete("all")
        if self.hover or self._p is not None:
            # idle = fully transparent; this only exists while hovered/dragged so it can be clicked
            edge = "#2563eb" if (self.near and self.moved) else self.hover_edge
            c.create_rectangle(1, 1, W - 1, H - 1, fill=self.hover_bg, outline=edge,
                               width=2 if edge == "#2563eb" else 1)
        ups = list(self.up_h)[-WIDGET_POINTS:]
        downs = list(self.down_h)[-WIDGET_POINTS:]
        cur = max(max(ups, default=0), max(downs, default=0))
        if cur > self.top * 0.9:
            self.top = int(cur * 1.5)
        elif cur < self.top * 0.5:
            self.top = max(MIN_SCALE_KBPS, int(self.top * 0.95))
        step = W / (WIDGET_POINTS - 1)

        def line(arr, color):
            n = len(arr)
            if n < 2:
                return
            pts = []
            for i, v in enumerate(arr):
                pts += [W - (n - 1 - i) * step, H - 2 - min(v / self.top, 1) * (H - 6)]
            c.create_line(pts, fill=color, width=max(2, int(2 * self.scale))) #linewidth chart
        line(ups, "#f39c12")
        line(downs, "#16a34a")

        f = ("Segoe UI", 7)
        x0 = int(4 * self.scale)
        if self.alerting:
            r = 3 * self.scale
            c.create_oval(x0, 4 * self.scale, x0 + 2 * r, 4 * self.scale + 2 * r,
                          fill="#dc2626", outline="")
            x0 += int(2 * r + 4 * self.scale)
        for i, (txt, col) in enumerate((("Upload KB/s", "#f39c12"), ("Download KB/s", "#16a34a"))):
            y = (6 + i * 11) * self.scale
            c.create_line(x0, y, x0 + 14 * self.scale, y, fill=col, width=2)
            c.create_text(x0 + 18 * self.scale, y, text=txt, anchor="w", font=f, fill=self.fg)
        c.create_text(W - 3, 4 * self.scale, text=fmt_rate(self.top), anchor="ne", font=f, fill=self.fg)
        if self.hover and self._p is None or self._lock_click:
            self.draw_lock()

    def draw_panel(self):
        c, W, H, s = self.cv, self.W, self.H, self.scale
        c.delete("all")
        ups = list(self.up_h)[-WIDGET_POINTS:]
        downs = list(self.down_h)[-WIDGET_POINTS:]
        cur = max(max(ups, default=0), max(downs, default=0))
        if cur > self.top * 0.9:
            self.top = int(cur * 1.5)
        elif cur < self.top * 0.5:
            self.top = max(MIN_SCALE_KBPS, int(self.top * 0.95))
        p = PANELS[self.theme]
        rim = p["rim"]
        if self.near and self.moved:
            rim = "#ffffff"          # white outline = "will dock to taskbar"
        elif self.hover:
            rim = "#d5f3ff"
        self.widget_img = ImageTk.PhotoImage(render_panel(
            W, H, s, downs, ups, self.top, WIDGET_POINTS, rim, self.key, p), master=c)
        c.create_image(0, 0, image=self.widget_img, anchor="nw")

        f = ("Segoe UI", -int(11 * s), "bold")   # negative size = pixels
        for y, arr in ((13 * s, downs), (H - 13 * s, ups)):
            c.create_text(19 * s, y, text=fmt_rate(arr[-1] if arr else 0),
                          anchor="w", font=f, fill=p["text"])
        c.create_text(W - 6 * s, 3 * s, text=fmt_rate(self.top), anchor="ne",
                      font=("Segoe UI", -int(8 * s)), fill=p["dim"])
        if self.alerting:
            r = 3 * s
            c.create_oval(90 * s, 5 * s, 90 * s + 2 * r, 5 * s + 2 * r, fill="#ef4444", outline="")
        if self.hover and self._p is None or self._lock_click:
            self.draw_lock()

    def draw_lock(self):
        c, s = self.cv, self.scale
        col = "#5f6368" if self.light else "#c8c8c8"
        if self.theme == "classic":
            col = "#374151" if self.light else "#E5E7EB"
        locked = self.cfg["locked"]
        x, y = self.W - 15 * s, self.H - 13 * s          # top-left of padlock body
        bw, bh = 10 * s, 8 * s
        top = y - (0 if locked else 4 * s)               # open shackle sits higher
        c.create_arc(x + 2 * s, top - 7 * s, x + bw - 2 * s, top + 1 * s, start=0, extent=180,
                     style="arc", outline=col, width=max(1.5, 1.5 * s))
        c.create_line(x + 2 * s, top - 3 * s, x + 2 * s, y, fill=col, width=max(1.5, 1.5 * s))
        if locked:
            c.create_line(x + bw - 2 * s, top - 3 * s, x + bw - 2 * s, y, fill=col,
                          width=max(1.5, 1.5 * s))
        c.create_rectangle(x, y, x + bw, y + bh, fill=col, outline=col)

    def poll_hover(self):
        """Window is colour-key transparent (click-through), so detect hover by polling the cursor."""
        try:
            if self.root.state() != "withdrawn":
                cx, cy = win32gui.GetCursorPos()
                rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
                inside = rx <= cx < rx + self.W and ry <= cy < ry + self.H
                if inside != self.hover:
                    self.hover = inside
                    self.cv.configure(cursor="arrow" if self.cfg["locked"] else "fleur")
                    self.draw_widget()
        except Exception:
            pass
        self.root.after(40, self.poll_hover)

    # ---- housekeeping ----
    def fullscreen_active(self):
        fg = win32gui.GetForegroundWindow()
        if not fg or win32gui.GetClassName(fg) in ("Progman", "WorkerW", "Shell_TrayWnd"):
            return False
        l, t, r, b = win32gui.GetWindowRect(fg)
        return (l <= 0 and t <= 0 and r >= win32api.GetSystemMetrics(0)
                and b >= win32api.GetSystemMetrics(1))

    def watch(self):
        try:
            if not self.moved and self.tb_rect() != self._last_tb:
                self.place()
            win32gui.SetWindowPos(self.hwnd, win32con.HWND_TOPMOST, 0, 0, 0, 0,
                                  win32con.SWP_NOMOVE | win32con.SWP_NOSIZE | win32con.SWP_NOACTIVATE)
            hide = self.fullscreen_active()
            st = self.root.state()
            if hide and st != "withdrawn":
                self.root.withdraw()
            elif not hide and st == "withdrawn":
                self.root.deiconify()
        except Exception:
            pass
        self.root.after(200, self.watch)

    def quit(self):
        # Persist the actual final location, including floating placements.
        if not self.moved:
            x, y = self.root.winfo_x(), self.root.winfo_y()
            if self.cfg.get("docked"):
                l, t, r, b = self.tb_rect()
                self.cfg.update(dxr=max(0, int(r - self.W - x)), dy=max(0, int(y - t)))
            else:
                self.cfg.update(fx=int(x), fy=int(y))
        if self.position_confirmed:
            save_position(self._current_position_data())
        save_cfg(self.cfg)
        self.cap.stop()
        self.root.destroy()

    def run(self):
        if load_position() is not None:
            self.reset_position()
        self.root.mainloop()


if __name__ == "__main__":
    # after "Restart as administrator", give the old copy up to 10 s to close
    tries = 50 if "--restarted" in sys.argv else 1
    for attempt in range(tries):
        mutex = win32event.CreateMutex(None, False, "NetWidgetV5Singleton")
        if win32api.GetLastError() != winerror.ERROR_ALREADY_EXISTS:
            break
        mutex.Close()          # holding this handle would keep the old lock alive
        if attempt == tries - 1:
            raise SystemExit("NetWidget is already running.")
        time.sleep(0.2)
    App().run()
