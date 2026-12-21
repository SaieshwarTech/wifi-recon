"""802.11 capture engine.

`FrameProcessor` holds all parsing/state logic and is pure Python + scapy
packet objects -- it needs no root and no live card, so it is fully unit
testable by feeding it crafted Dot11 frames.

`LiveMonitor` wraps a processor with scapy's live sniff loop and a channel
hopper; that part needs a monitor-mode interface and root.
"""
from __future__ import annotations

import subprocess
import threading
import time
from collections import deque
from typing import Callable

from scapy.all import (
    Dot11,
    Dot11Beacon,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Dot11Deauth,
    Dot11Disas,
    Dot11Elt,
    Dot11EltRSN,
    Dot11EltMicrosoftWPA,
    RadioTap,
    sniff,
)

AKM_SAE = 8  # SAE authentication key management suite => WPA3

from capture.models import AccessPoint, Client, Event

BROADCAST = "ff:ff:ff:ff:ff:ff"

# Standard 2.4GHz channels; most adapters cover 1-13.
DEFAULT_CHANNELS = [1, 6, 11, 2, 7, 3, 8, 4, 9, 5, 10, 12, 13]


def _rssi(pkt) -> int | None:
    """Extract signal strength (dBm) from the RadioTap header, if present."""
    try:
        if pkt.haslayer(RadioTap):
            val = pkt[RadioTap].dBm_AntSignal
            if val is not None:
                return int(val)
    except Exception:
        pass
    return None


def _iter_elts(pkt):
    """Yield every Dot11Elt information element in a management frame."""
    if not pkt.haslayer(Dot11Elt):
        return
    elt = pkt.getlayer(Dot11Elt)
    while isinstance(elt, Dot11Elt):
        yield elt
        elt = elt.payload.getlayer(Dot11Elt)


def _parse_ssid(pkt) -> str | None:
    for elt in _iter_elts(pkt):
        if elt.ID == 0:  # SSID
            if elt.len == 0:
                return None  # hidden
            try:
                return elt.info.decode("utf-8", "replace")
            except Exception:
                return elt.info.decode("latin-1", "replace")
    return None


def _parse_channel(pkt) -> int | None:
    for elt in _iter_elts(pkt):
        if elt.ID == 3 and elt.info:  # DS Parameter Set
            return elt.info[0]
    return None


def _privacy_bit(pkt) -> bool:
    """True if the beacon/probe-resp capability advertises Privacy (encrypted)."""
    for layer in (Dot11Beacon, Dot11ProbeResp):
        if pkt.haslayer(layer):
            try:
                return "privacy" in pkt[layer].cap
            except Exception:
                return False
    return False


def _parse_encryption(pkt) -> str:
    """Classify AP security.

    Primary path uses scapy's parsed RSN/WPA layers (what real frames become);
    the generic-element scan is a fallback for frames scapy leaves unparsed.
    """
    has_rsn = pkt.haslayer(Dot11EltRSN)
    has_wpa = pkt.haslayer(Dot11EltMicrosoftWPA)
    has_sae = False
    if has_rsn:
        rsn = pkt[Dot11EltRSN]
        for akm in getattr(rsn, "akm_suites", None) or []:
            if getattr(akm, "suite", None) == AKM_SAE:
                has_sae = True

    if not (has_rsn or has_wpa):  # fallback for unparsed elements
        for elt in _iter_elts(pkt):
            info = bytes(elt.info) if elt.info else b""
            if elt.ID == 48:
                has_rsn = True
                if b"\x00\x0f\xac\x08" in info:
                    has_sae = True
            elif elt.ID == 221 and info[:4] == b"\x00\x50\xf2\x01":
                has_wpa = True

    if has_rsn and has_sae:
        return "WPA2/WPA3"
    if has_rsn:
        return "WPA2"
    if has_wpa:
        return "WPA"
    return "WEP" if _privacy_bit(pkt) else "OPEN"


class FrameProcessor:
    """Accumulates wireless state from individual 802.11 frames."""

    def __init__(self, max_events: int = 200):
        self.aps: dict[str, AccessPoint] = {}
        self.clients: dict[str, Client] = {}
        self.events: deque[Event] = deque(maxlen=max_events)
        self.frame_count = 0
        self.started = time.time()
        self._lock = threading.Lock()

    # -- per-frame entry point --------------------------------------------
    def process(self, pkt) -> None:
        if not pkt.haslayer(Dot11):
            return
        with self._lock:
            self.frame_count += 1
            if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                self._handle_ap(pkt)
            elif pkt.haslayer(Dot11ProbeReq):
                self._handle_probe_req(pkt)
            elif pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
                self._handle_attack(pkt)
            elif pkt.type == 2:  # data frame -> association evidence
                self._handle_data(pkt)

    # -- handlers ----------------------------------------------------------
    def _handle_ap(self, pkt) -> None:
        bssid = (pkt.addr3 or pkt.addr2 or "").lower()
        if not bssid or bssid == BROADCAST:
            return
        ap = self.aps.get(bssid)
        if ap is None:
            ap = AccessPoint(bssid=bssid)
            self.aps[bssid] = ap
        ssid = _parse_ssid(pkt)
        if ssid is not None:
            ap.ssid = ssid
        ch = _parse_channel(pkt)
        if ch is not None:
            ap.channel = ch
        ap.encryption = _parse_encryption(pkt)
        if pkt.haslayer(Dot11Beacon):
            ap.beacons += 1
        ap.touch(_rssi(pkt))

    def _handle_probe_req(self, pkt) -> None:
        mac = (pkt.addr2 or "").lower()
        if not mac or mac == BROADCAST:
            return
        cli = self._client(mac)
        cli.touch(_rssi(pkt))
        ssid = _parse_ssid(pkt)
        if ssid:
            cli.probes.add(ssid)

    def _handle_data(self, pkt) -> None:
        src = (pkt.addr2 or "").lower()
        dst = (pkt.addr1 or "").lower()
        bssid = (pkt.addr3 or "").lower()
        rssi = _rssi(pkt)
        # Whichever of src/dst is not the BSSID is treated as the client.
        for mac in (src, dst):
            if not mac or mac == BROADCAST or mac == bssid:
                continue
            cli = self._client(mac)
            cli.touch(rssi)
            if bssid and bssid != BROADCAST:
                cli.bssid = bssid
                ap = self.aps.get(bssid)
                if ap:
                    ap.clients.add(mac)

    def _handle_attack(self, pkt) -> None:
        kind = "deauth" if pkt.haslayer(Dot11Deauth) else "disassoc"
        self.events.append(
            Event(
                kind=kind,
                ts=time.time(),
                source=(pkt.addr2 or "?").lower(),
                dest=(pkt.addr1 or "?").lower(),
                bssid=(pkt.addr3 or None),
                detail=f"{kind} frame observed",
            )
        )

    def _client(self, mac: str) -> Client:
        cli = self.clients.get(mac)
        if cli is None:
            cli = Client(mac=mac)
            self.clients[mac] = cli
        return cli

    # -- snapshot ----------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "aps": [a.to_dict() for a in self.aps.values()],
                "clients": [c.to_dict() for c in self.clients.values()],
                "events": [e.to_dict() for e in self.events],
                "stats": {
                    "frames": self.frame_count,
                    "ap_count": len(self.aps),
                    "client_count": len(self.clients),
                    "uptime": time.time() - self.started,
                },
            }


class LiveMonitor:
    """Drives a FrameProcessor from a live monitor-mode interface."""

    def __init__(self, iface: str, channels: list[int] | None = None,
                 hop_interval: float = 0.5,
                 lock_channel: int | None = None):
        self.iface = iface
        self.lock_channel = lock_channel
        self.channels = channels or DEFAULT_CHANNELS
        self.hop_interval = hop_interval
        self.processor = FrameProcessor()
        self.current_channel: int | None = None
        self._stop = threading.Event()
        self._hopper: threading.Thread | None = None

    def _set_channel(self, ch: int) -> None:
        try:
            subprocess.run(["iw", "dev", self.iface, "set", "channel", str(ch)],
                           check=False, capture_output=True)
            self.current_channel = ch
        except Exception:
            pass

    def _hop_loop(self) -> None:
        i = 0
        while not self._stop.is_set():
            self._set_channel(self.channels[i % len(self.channels)])
            i += 1
            self._stop.wait(self.hop_interval)

    def start(self) -> None:
        if self.lock_channel is not None:
            # Pin the interface to one channel and skip the hop loop.
            self._set_channel(self.lock_channel)
        else:
            self._hopper = threading.Thread(target=self._hop_loop, daemon=True)
            self._hopper.start()
        sniff(
            iface=self.iface,
            prn=self.processor.process,
            store=False,
            stop_filter=lambda _: self._stop.is_set(),
        )

    def stop(self) -> None:
        self._stop.set()
