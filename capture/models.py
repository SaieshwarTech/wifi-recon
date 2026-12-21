"""Data models for discovered wireless entities.

Pure data only -- no scapy imports here so the models stay trivially
serialisable and testable.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field


def _now() -> float:
    return time.time()


@dataclass
class AccessPoint:
    bssid: str
    ssid: str | None = None          # None = hidden/not yet seen in a beacon
    vendor: str | None = None        # resolved from the BSSID's OUI
    channel: int | None = None
    rssi: int | None = None          # most recent signal, dBm
    rssi_best: int | None = None     # strongest seen, dBm
    encryption: str = "?"            # OPEN / WEP / WPA / WPA2 / WPA3 / WPA2/WPA3
    beacons: int = 0
    clients: set[str] = field(default_factory=set)
    first_seen: float = field(default_factory=_now)
    last_seen: float = field(default_factory=_now)

    def touch(self, rssi: int | None) -> None:
        self.last_seen = _now()
        if rssi is not None:
            self.rssi = rssi
            if self.rssi_best is None or rssi > self.rssi_best:
                self.rssi_best = rssi

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "vendor": self.vendor,
            "channel": self.channel,
            "rssi": self.rssi,
            "rssi_best": self.rssi_best,
            "encryption": self.encryption,
            "beacons": self.beacons,
            "clients": sorted(self.clients),
            "client_count": len(self.clients),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class Client:
    mac: str
    bssid: str | None = None         # AP it is associated with, if known
    vendor: str | None = None        # resolved from the MAC's OUI
    rssi: int | None = None
    packets: int = 0
    probes: set[str] = field(default_factory=set)   # SSIDs it has probed for
    first_seen: float = field(default_factory=_now)
    last_seen: float = field(default_factory=_now)

    def touch(self, rssi: int | None) -> None:
        self.last_seen = _now()
        self.packets += 1
        if rssi is not None:
            self.rssi = rssi

    def to_dict(self) -> dict:
        return {
            "mac": self.mac,
            "bssid": self.bssid,
            "vendor": self.vendor,
            "rssi": self.rssi,
            "packets": self.packets,
            "probes": sorted(self.probes),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class Event:
    """A noteworthy / suspicious frame worth surfacing (e.g. deauth floods)."""
    kind: str                        # e.g. "deauth", "disassoc"
    ts: float
    source: str
    dest: str
    bssid: str | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "ts": self.ts,
            "source": self.source,
            "dest": self.dest,
            "bssid": self.bssid,
            "detail": self.detail,
        }
