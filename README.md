# wifi-recon

A live **802.11 airspace monitor** — sniffs real Wi-Fi management/data frames in
monitor mode and streams discovered access points, clients, probe requests and
deauth activity to a dashboard in real time.

Built as a learning / defensive wireless-recon tool. **Use it only on networks
and devices you own or are explicitly authorised to test.**

## What it does
- Discovers **access points**: SSID (incl. hidden), BSSID, channel, live signal
  (RSSI), and security (OPEN / WEP / WPA / WPA2 / WPA2·WPA3).
- Tracks **clients** and which AP they're associated with.
- Captures **probe requests** — the networks nearby devices are actively looking
  for (a classic privacy leak worth seeing on your own devices).
- Flags **deauth / disassociation** frames — the signature of a deauth attack.

Everything shown traces back to a real captured frame. No synthetic data.

## Architecture
```
capture/   pure 802.11 parsing engine (scapy) + live monitor. Fully unit-tested
           without root by feeding it crafted frames.
backend/   FastAPI + WebSocket, localhost-only, thin layer over the engine.
frontend/  React + Vite recon dashboard, consumes real data over /api + /ws.
scripts/   setup_monitor.sh (privileged mode switch), run_backend.py
```

## Hardware (this machine)
Two monitor-capable adapters: internal MediaTek **MT7921** (`wlp46s0`) and a
USB **MT7601U** (`wlp0s20f0u3`). Put the **USB dongle** in monitor mode so the
internal card stays online for internet.

## Run
```bash
# 1. monitor mode on the USB dongle (keeps your other card online)
sudo scripts/setup_monitor.sh up wlp0s20f0u3

# 2. capture backend (needs root for raw sockets + channel hopping)
sudo WIFI_RECON_IFACE=wlp0s20f0u3 .venv/bin/python scripts/run_backend.py

# 3. dashboard (separate terminal) -> http://localhost:5173
cd frontend && pnpm dev

# when done, restore the dongle:
sudo scripts/setup_monitor.sh down wlp0s20f0u3
```

## Tests
```bash
.venv/bin/python -m pytest -q    # engine parsing, no root needed
```

## Legal / ethics
Passive monitoring of frames around you sits in a grey area in many
jurisdictions, and deauth/injection is illegal against networks you don't own.
Keep this to your own lab, your own AP, your own devices.
