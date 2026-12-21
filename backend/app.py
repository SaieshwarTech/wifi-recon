"""FastAPI backend: a thin layer over the capture engine.

Serves a live snapshot over REST and streams it over a WebSocket. Binds to
localhost only. The sniff loop runs in a daemon thread; the whole process
needs root (raw sockets + channel hopping), so launch via scripts/run_backend.py.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from capture.engine import LiveMonitor, DEFAULT_CHANNELS

IFACE = os.environ.get("WIFI_RECON_IFACE", "")
HOP = float(os.environ.get("WIFI_RECON_HOP", "0.5"))
_LOCK = os.environ.get("WIFI_RECON_CHANNEL", "")
LOCK_CHANNEL = int(_LOCK) if _LOCK.strip() else None
DEMO = os.environ.get("WIFI_RECON_DEMO", "") not in ("", "0", "false")

app = FastAPI(title="wifi-recon")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

monitor: LiveMonitor | None = None
_sniff_thread: threading.Thread | None = None
_demo_processor = None


@app.on_event("startup")
def _startup() -> None:
    global monitor, _sniff_thread, _demo_processor
    if DEMO:
        # Preview-only: serve isolated sample data (see capture/demo.py).
        from capture.demo import build_demo_processor
        _demo_processor = build_demo_processor()
        return
    if not IFACE:
        # No interface configured: serve an empty, honest snapshot so the UI
        # loads and clearly shows "no capture running" rather than faking data.
        return
    monitor = LiveMonitor(IFACE, hop_interval=HOP, lock_channel=LOCK_CHANNEL)
    _sniff_thread = threading.Thread(target=monitor.start, daemon=True)
    _sniff_thread.start()


@app.on_event("shutdown")
def _shutdown() -> None:
    if monitor:
        monitor.stop()


def _empty_snapshot() -> dict:
    return {"aps": [], "clients": [], "events": [],
            "stats": {"frames": 0, "ap_count": 0, "client_count": 0, "uptime": 0}}


def _current_snapshot() -> dict:
    if _demo_processor is not None:
        return _demo_processor.snapshot()
    if monitor is not None:
        return monitor.processor.snapshot()
    return _empty_snapshot()


@app.get("/api/status")
def status() -> dict:
    return {
        "iface": IFACE or None,
        "capturing": monitor is not None,
        "demo": DEMO,
        "current_channel": monitor.current_channel if monitor else None,
        "channels": DEFAULT_CHANNELS,
        "hop_interval": HOP,
        "locked_channel": LOCK_CHANNEL,
    }


@app.get("/api/snapshot")
def snapshot() -> dict:
    return _current_snapshot()


@app.websocket("/ws/activity")
async def ws_activity(ws: WebSocket) -> None:
    await ws.accept()
    try:
        while True:
            await ws.send_text(json.dumps(_current_snapshot()))
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        pass
