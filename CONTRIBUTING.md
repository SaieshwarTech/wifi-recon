# Contributing to wifi-recon

Thanks for your interest! 🎉 This is an open, beginner-friendly project — small,
focused PRs are very welcome, and **good-first-issues** are labelled on the
[issue tracker](https://github.com/SaieshwarTech/wifi-recon/issues).

## Ground rules

- **Only test on networks and devices you own or are authorised to test.** No
  attacks against networks you don't control. Keep contributions on the
  monitoring / defensive side.
- **No synthetic data in the real capture path.** Every value the UI shows must
  come from a genuinely captured frame. Sample data belongs only in
  `capture/demo.py`, behind the `WIFI_RECON_DEMO` flag.
- Keep the capture **engine** (`capture/`) free of web/UI imports.

## Project layout

```
capture/   802.11 parsing engine (scapy) + live monitor   <- pure, unit-tested
backend/   FastAPI + WebSocket, localhost-only
frontend/  React + Vite dashboard
scripts/   monitor-mode setup, backend launcher
tests/     pytest (no root required)
```

## Dev setup

```bash
# Python (isolated venv, 3.12)
uv venv --python 3.12 .venv
VIRTUAL_ENV=.venv uv pip install scapy fastapi "uvicorn[standard]" pytest

# Frontend
cd frontend && pnpm install
```

See the [README](README.md) for how to run a live capture.

## Before you open a PR

1. **Add/extend tests** for any engine change. The parser is tested with crafted
   scapy frames (`tests/test_engine.py`) — no root needed:
   ```bash
   .venv/bin/python -m pytest -q
   ```
2. Keep the diff focused on one thing.
3. Describe what you changed and how you verified it. If it affects capture,
   say what hardware/driver you tested on.

## Good first contributions

Look for the [`good first issue`](https://github.com/SaieshwarTech/wifi-recon/labels/good%20first%20issue)
label. Examples: OUI→vendor lookup, 5 GHz channel hopping, pcap export,
per-channel activity graph.

## Commit style

Short imperative subject line (e.g. `Add OUI vendor lookup`), with a brief body
explaining the why if it isn't obvious.
