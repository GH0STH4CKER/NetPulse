<p align="center">
  <img src="https://github.com/user-attachments/assets/34dba6e3-580d-44c0-a03a-17a813c66c0e" alt="NetPulse Logo" width="160">
</p>

<h1 align="center">📊 NetPulse</h1>

<p align="center">
  <strong>Monitor Your Bandwidth. Control Your Network.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PLATFORM-WINDOWS-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform: Windows">
  <img src="https://img.shields.io/badge/PYTHON-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.13">
  <img src="https://img.shields.io/badge/UI-TKINTER%20%2B%20PILLOW-2ECC71?style=for-the-badge" alt="UI: Tkinter + Pillow">
  <img src="https://img.shields.io/badge/VERSION-1.2-00A8E8?style=for-the-badge" alt="Version: 1.2">
  <img src="https://img.shields.io/badge/CONFIG-LOCAL%20JSON-0B3C5D?style=for-the-badge&logo=json&logoColor=white" alt="Config: Local JSON">
</p>

---

**NetPulse** is a lightweight, single-file Windows taskbar bandwidth sparkline paired with a Wireshark/GlassWire-style network inspector. It tracks your live upload and download speeds directly on your taskbar, lets you inspect real-time packets and active sockets, and gives you one-click outbound firewall control—all **100% locally** with no accounts and no cloud.

> 🔒 **Lightweight & Private:** Runs with normal user rights for bandwidth monitoring, live graphs, and connection tracking. Administrator privileges are only needed when adding or removing outbound rules in the **App Firewall** tab.

---

## ✨ Features

- **📈 Taskbar Bandwidth Widget**
  - Four switchable visual themes (from the right-click menu):
    - **Windows 11** *(default)* — Flat taskbar-native design that samples your actual Windows taskbar color for halo-free blending, with live download/upload numeric readouts and a slim sparkline.
    - <img width="250" height="57" alt="Screenshot 2026-12-31 131847" src="https://github.com/user-attachments/assets/1e68e71b-1bf0-4de3-86c6-1d06e1f5683f" />
    - **Neon** — Dark navy grid panel with glowing cyan/amber lines, gradient fill, and a glowing end dot.
    - <img width="375" height="57" alt="Screenshot 2026-12-31 131853" src="https://github.com/user-attachments/assets/3788b986-20e8-450c-a99b-0e747828f778" />
    - **Terminal** — Dark green matrix-style panel with glowing phosphor green/amber lines.
    - <img width="375" height="57" alt="Screenshot 2026-12-31 131901" src="https://github.com/user-attachments/assets/2e45e040-bf9e-4c92-9d2a-4461287b76a3" />
    - **Classic** — Fully transparent idle sparkline that adapts to Windows light/dark themes.
    - <img width="287" height="57" alt="Screenshot 2026-12-31 131816" src="https://github.com/user-attachments/assets/35194add-4df6-48ac-9f1b-156b38c08a16" />
  - Hover to reveal the highlight frame, scale readout, and padlock button.
  - Drag to reposition: snaps and docks to the taskbar (outline indicator) or floats anywhere on screen.
  - Sustained download alert indicator (red dot) with configurable thresholds (`100 KB/s` to `5 MB/s`).
  - Automatically hides when a full-screen application is active.
  - Single-instance enforcement via Windows mutex (with graceful handoff when restarting as administrator).
- **🔍 Network Inspector** *(click the widget to open/close)*
  - **Live Graph**: Theme-matched bandwidth history rendered with smooth anti-aliasing (60-second bold-peak view for Windows 11, Neon, and Terminal themes; 5-minute rolling history for Classic) plus hover tooltips showing exact upload/download rates at any second.
  - **Packets Tab**: Real-time packet capture with protocol color-coding (`TCP`, `UDP`, `DNS`, `ICMP`, `RST`), direction indicators, reverse DNS hostname lookup, process mapping, and a detailed packet inspection pane.
  - **Connections Tab**: Live table of active TCP/UDP sockets with PID, process name, local/remote addresses, resolved hostnames, and connection states.
  - **Applications Tab**: Per-app live download/upload rates, session totals, and active connection counts (requires packet capture).
  - **App Firewall Tab**: One-click creation and removal of outbound Windows Defender Firewall block rules for individual `.exe` files (requires Administrator privileges; core Windows system processes are excluded from one-click targeting). Preserves list selection and scroll position across refreshes.
- **🎯 Filtering**
  - Filter packets, connections, and apps using free text or structured tokens:
    - `proc:chrome`
    - `ip:1.2.3.4`
    - `host:microsoft`
    - `proto:tcp`
    - `port:443`

---

## 📋 Requirements

- **OS:** Windows 10 / 11
- **Python:** 3.x with `tkinter`
- **Python Packages:**
  - `psutil`
  - `pywin32`
  - `pillow` *(required for smooth anti-aliased graph and panel rendering)*
  - `scapy` *(optional, required for packet capture and per-app bandwidth)*
- **Packet Capture Driver:** [Npcap](https://npcap.com) *(optional, required alongside `scapy` for live packet capture and per-app bandwidth)*

> 💡 Without `scapy`/Npcap, the taskbar widget, live graph, and Connections tab still work normally.

---


## ⚙️ Installation

1. Clone or download the repository containing `netpulse.py`.
2. Install the required Python packages:
   - `pip install psutil pywin32 pillow scapy`
3. *(Optional)* Install [Npcap](https://npcap.com) if you want live packet capture and per-application bandwidth tracking.
4. *(Optional)* Build a standalone Windows executable with PyInstaller:
   - `pyinstaller --onefile --noconsole --icon=netpulse.ico netpulse.py`

---

## 🚀 Usage

Run the script from your terminal:

- `python netpulse.py`

### 🖱️ Widget Controls

| Action | Behavior |
| :--- | :--- |
| **Left-click** | Open or close the Inspector window |
| **Drag** | Move the widget (outline highlight = will dock to taskbar; drop elsewhere to float) |
| **Padlock icon** *(on hover)* | Lock or unlock widget position (disables dragging while locked; clicking still works) |
| **Right-click** | Context menu (Open inspector, Dock to taskbar, Lock position, Theme, Red-dot alert threshold, Save/Reset position, Windows data usage settings, Exit) |

---

## 🛠️ Configuration

Settings and widget placement are persisted automatically in your user home directory:

- `~/.netwidget.json` — General settings (selected theme, lock state, alert threshold, auto-capture, inspector window geometry, and blocked firewall executable paths).
- `~/.netwidget_position.json` — Saved dock/floating widget position, stored separately from general settings.

---

## 🛡️ Permissions

- Standard user privileges are sufficient for bandwidth monitoring, connection viewing, and packet capture (with Npcap configured accordingly).
- **Administrator privileges are required to block or unblock a process's internet access** via outbound Windows Defender Firewall rules in the **App Firewall** tab. You can use the built-in **Restart as administrator** button directly inside that tab when running without elevation (works for both `netpulse.py` and packaged PyInstaller `.exe` builds).
