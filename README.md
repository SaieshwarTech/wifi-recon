<h1 align="center">📡 wifi-recon</h1>

<p align="center">
  <b>A live 802.11 Wi-Fi airspace monitor & wireless-security recon dashboard.</b><br/>
  Sniffs real Wi-Fi frames in monitor mode and streams discovered access points,
  clients, probe requests and deauth activity to a dashboard in real time.
</p>

<p align="center">
  <img alt="Python"  src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="scapy"   src="https://img.shields.io/badge/scapy-2.8-ff6f00">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white">
  <img alt="React"   src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black">
  <img alt="Vite"    src="https://img.shields.io/badge/Vite-5-646CFF?logo=vite&logoColor=white">
  <img alt="tests"   src="https://img.shields.io/badge/tests-8%2F8%20passing-3fb950">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center">
  <img src="docs/dashboard.png" alt="wifi-recon dashboard" width="900">
  <br><em>Dashboard preview (sample data). Live captures render identically.</em>
</p>

> ⚠️ **Use only on networks and devices you own or are explicitly authorised to
> test.** This is a learning / defensive wireless-recon tool.

---

## ✨ Features

- 📶 **Access-point discovery** — SSID (including hidden), BSSID, channel, live
  signal strength (RSSI), and security: `OPEN` / `WEP` / `WPA` / `WPA2` / `WPA2·WPA3`.
- 💻 **Client tracking** — which station is associated with which AP.
- 🔎 **Probe-request capture** — the networks nearby devices are actively looking
  for (a classic privacy leak, great to see on your own phone/laptop).
- 🚨 **Deauth / disassoc detection** — flags the signature of a deauth attack in
  your airspace.
- ⚡ **Real-time dashboard** — FastAPI + WebSocket streaming, React + Vite UI.
- ✅ **No synthetic data** — every row traces back to a genuinely captured frame.
  The parser is validated by **8/8 unit tests** against real 802.11 frame structure.

## 🏗️ Architecture

```
capture/   Pure 802.11 parsing engine (scapy) + live monitor with channel hopping.
           Fully unit-tested WITHOUT root by feeding it crafted frames.
backend/   FastAPI + WebSocket, localhost-only, thin layer over the engine.
frontend/  React + Vite recon dashboard, consumes real data over /api + /ws.
scripts/   setup_monitor.sh (privileged mode switch) · run_backend.py
```

## 🚀 Quick start

```bash
# 0. Python deps (isolated venv, Python 3.12)
uv venv --python 3.12 .venv
VIRTUAL_ENV=.venv uv pip install scapy fastapi "uvicorn[standard]"

# 1. Monitor mode on your capture adapter (keeps your other card online)
sudo scripts/setup_monitor.sh up <iface>

# 2. Capture backend (needs root for raw sockets + channel hopping)
sudo WIFI_RECON_IFACE=<iface> .venv/bin/python scripts/run_backend.py

# 3. Dashboard -> http://localhost:5173
cd frontend && pnpm install && pnpm dev

# When done, restore the adapter:
sudo scripts/setup_monitor.sh down <iface>
```

Want to see the UI without capturing? Run the backend with `WIFI_RECON_DEMO=1`
for a clearly-labelled sample-data preview.

## 🧪 Tests

```bash
.venv/bin/python -m pytest -q    # engine parsing — no root needed
```

## 🛠️ Built with

[Python](https://www.python.org) ·
[Scapy](https://scapy.net) ·
[FastAPI](https://fastapi.tiangolo.com) ·
[Uvicorn](https://www.uvicorn.org) ·
[React](https://react.dev) ·
[Vite](https://vitejs.dev)

## 🙏 Acknowledgements

Stands on the shoulders of the open-source wireless community — the
[aircrack-ng](https://www.aircrack-ng.org) suite, the Linux `iw`/`nl80211`
tooling, and the [Scapy](https://scapy.net) project, which make raw 802.11
capture and parsing possible.

## 🤝 Get involved

New contributors are genuinely welcome — this project is small and easy to get
into. A great first step:

1. Read the [Contributing guide](CONTRIBUTING.md).
2. Pick a [**`good first issue`**](https://github.com/SaieshwarTech/wifi-recon/labels/good%20first%20issue) —
   each one has context, where to start, and acceptance criteria.
3. Open a PR. Questions welcome in the issue first.

Ideas on the board right now: OUI→vendor lookup, 5 GHz channel hopping, pcap
export, per-channel activity graph, lock-to-channel mode.

## 👥 Contributors

Everyone who has contributed code to wifi-recon. This grid is generated from
GitHub's official [contributor graph](https://github.com/SaieshwarTech/wifi-recon/graphs/contributors) —
it only ever shows people whose pull requests have actually been merged.

<a href="https://github.com/SaieshwarTech/wifi-recon/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=SaieshwarTech/wifi-recon" alt="wifi-recon contributors" />
</a>

_Want your avatar here? [Send a PR](CONTRIBUTING.md) — that's the only way in,
and it's open to anyone._

## ⚖️ Legal & ethics

Passive monitoring of frames around you is a legal grey area in many
jurisdictions, and deauth / packet injection against networks you don't own is
illegal. Keep this to your own lab, your own AP, your own devices.

## 📄 License

MIT — see [LICENSE](LICENSE).
