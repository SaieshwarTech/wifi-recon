# PROJECT_STATE.md

_Last updated: 2026-12-21_

## What this is
Live 802.11 airspace monitor (WiFi recon dashboard). Replaces the shelved
NEURON-X direction — Sai wanted signal-capture / cybersecurity, laptop-only.

## Current state — v0.1 scaffold COMPLETE, live capture UNVERIFIED
- `capture/engine.py` — scapy 802.11 parser (beacons, probe req/resp, data,
  deauth/disassoc) + `LiveMonitor` with channel hopping via `iw`. Encryption
  classified from parsed RSN/WPA layers (OPEN/WEP/WPA/WPA2/WPA2·WPA3).
- `capture/models.py` — AccessPoint / Client / Event dataclasses.
- `backend/app.py` — FastAPI, localhost-only, REST `/api/status` +
  `/api/snapshot`, WebSocket `/ws/activity` (1 Hz). Boots clean; serves honest
  empty snapshot when no interface is set. **Verified via curl.**
- `frontend/` — React+Vite dashboard: signal bars, AP table, probe-request
  panel, deauth event feed, stat tiles. **Production build passes.**
- `scripts/setup_monitor.sh` — per-interface monitor mode (doesn't kill the
  other card's internet, unlike `airmon-ng check kill`). `scripts/run_backend.py`.
- **8/8 engine tests pass** (crafted frames, no root).

## NOT yet done
- Live end-to-end capture run (needs `sudo` + monitor mode on wlp0s20f0u3).
  This is the next step and must be run by Sai.
- No persistence yet (SQLite history), no channel-activity graph, no 5GHz
  channel list, no vendor/OUI lookup, no GPS/wardrive, no pcap export.

## Hardware
- USB dongle wlp0s20f0u3 (MT7601U) → monitor/sniffing.
- Internal wlp46s0 (MT7921) → stays on the iPhone 11 hotspot for internet.

## Next ideas
- OUI → vendor name lookup for BSSIDs/clients.
- Per-channel activity sparkline; lock-to-channel mode.
- SQLite session history + pcap export.
- 5 GHz channel hopping (dongle is 2.4 GHz only; internal card can do 5 GHz).
