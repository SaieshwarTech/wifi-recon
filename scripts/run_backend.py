#!/usr/bin/env python
"""Launch the wifi-recon backend (localhost only).

Needs root for raw-socket capture + channel hopping. Set the monitor-mode
interface first with scripts/setup_monitor.sh, then:

    sudo WIFI_RECON_IFACE=<mon_iface> .venv/bin/python scripts/run_backend.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import uvicorn  # noqa: E402

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("warning: not running as root -- raw capture will likely fail.",
              file=sys.stderr)
    if not os.environ.get("WIFI_RECON_IFACE"):
        print("warning: WIFI_RECON_IFACE not set -- backend will serve an "
              "empty snapshot (no capture).", file=sys.stderr)
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, log_level="info")
