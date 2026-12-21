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

app = FastAPI(title="wifi-recon")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

monitor: LiveMonitor | None = None
_sniff_thread: threading.Thread | None = None


@app.on_event("startup")
def _startup() -> None:
    global monitor, _sniff_thread
    if not IFACE:
        # No interface configured: serve an empty, honest snapshot so the UI
        # loads and clearly shows "no capture running" rather than faking data.
        return
    monitor = LiveMonitor(IFACE, hop_interval=HOP)
    _sniff_thread = threading.Thread(target=monitor.start, daemon=True)
    _sniff_thread.start()


@app.on_event("shutdown")
def _shutdown() -> None:
    if monitor:
        monitor.stop()


def _empty_snapshot() -> dict:
    return {"aps": [], "clients": [], "events": [],
            "stats": {"frames": 0, "ap_count": 0, "client_count": 0, "uptime": 0}}


@app.get("/api/status")
def status() -> dict:
    return {
        "iface": IFACE or None,
        "capturing": monitor is not None,
        "current_channel": monitor.current_channel if monitor else None,
        "channels": DEFAULT_CHANNELS,
        "hop_interval": HOP,
    }


@app.get("/api/snapshot")
def snapshot() -> dict:
    return monitor.processor.snapshot() if monitor else _empty_snapshot()


@app.websocket("/ws/activity")
async def ws_activity(ws: WebSocket) -> None:
    await ws.accept()
    try:
        while True:
            snap = monitor.processor.snapshot() if monitor else _empty_snapshot()
            await ws.send_text(json.dumps(snap))
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        pass
