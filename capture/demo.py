"""Demo data for UI previews / screenshots ONLY.

This module exists solely so the dashboard can be shown populated in docs
without a live capture. It is isolated here and gated behind the
WIFI_RECON_DEMO env var -- the real capture path (LiveMonitor) never uses it,
so the live tool stays strictly synthetic-data-free.

The frames are built with scapy and fed through the SAME FrameProcessor as
real traffic, so the preview reflects genuine parsing, not hand-written rows.
"""
from __future__ import annotations

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11Deauth, Dot11Elt,
    Dot11EltRSN,
)
from scapy.layers.dot11 import AKMSuite

from capture.engine import FrameProcessor


def _rt(rssi):
    return RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi)


def _wire(pkt):
    return RadioTap(bytes(pkt))


def _beacon(bssid, ssid, channel, rssi, cap="ESS+privacy", akm=None):
    p = (_rt(rssi) /
         Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
               addr2=bssid, addr3=bssid) /
         Dot11Beacon(cap=cap) /
         Dot11Elt(ID=0, info=ssid.encode()) /
         Dot11Elt(ID=3, info=bytes([channel])))
    if akm is not None:
        p = p / Dot11EltRSN(akm_suites=[AKMSuite(suite=akm)])
    return _wire(p)


def _probe(mac, ssid, rssi):
    return _wire(_rt(rssi) /
                 Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff",
                       addr2=mac, addr3="ff:ff:ff:ff:ff:ff") /
                 Dot11ProbeReq() /
                 Dot11Elt(ID=0, info=ssid.encode()))


def _data(client, bssid, rssi):
    return _wire(_rt(rssi) /
                 Dot11(type=2, subtype=0, FCfield="to_DS",
                       addr1=bssid, addr2=client, addr3=bssid))


def _deauth(bssid, target):
    return _wire(_rt(-44) /
                 Dot11(type=0, subtype=12, addr1=target, addr2=bssid,
                       addr3=bssid) /
                 Dot11Deauth(reason=7))


def build_demo_processor() -> FrameProcessor:
    fp = FrameProcessor()
    aps = [
        # bssid, ssid, channel, rssi, cap, akm
        ("a4:2b:b0:11:22:33", "Malkarnekar_5G", 11, -48, "ESS+privacy", 8),
        ("f8:1a:67:aa:bb:cc", "Airtel_9821", 6, -61, "ESS+privacy", 2),
        ("00:1d:aa:44:55:66", "JioFiber-2.4", 1, -72, "ESS+privacy", 2),
        ("de:ad:be:ef:00:11", "", 9, -58, "ESS+privacy", 2),          # hidden
        ("c0:ff:ee:12:34:56", "CafeFree_WiFi", 3, -80, "ESS"),        # open
        ("12:34:56:78:9a:bc", "OldRouter", 6, -77, "ESS+privacy"),    # WEP
    ]
    for ap in aps:
        for _ in range(5):  # multiple beacons for realistic counts
            fp.process(_beacon(*ap))

    clients = [
        ("b8:27:eb:01:02:03", "a4:2b:b0:11:22:33", -52),
        ("3c:5a:b4:de:ad:01", "a4:2b:b0:11:22:33", -55),
        ("ac:de:48:00:11:22", "f8:1a:67:aa:bb:cc", -64),
    ]
    for mac, bssid, rssi in clients:
        for _ in range(3):
            fp.process(_data(mac, bssid, rssi))

    fp.process(_probe("5e:aa:bb:cc:dd:01", "Malkarnekar_5G", -59))
    fp.process(_probe("5e:aa:bb:cc:dd:01", "Starbucks WiFi", -59))
    fp.process(_probe("72:11:22:33:44:55", "iPhone 11", -70))
    fp.process(_probe("72:11:22:33:44:55", "GOA-AIRPORT-FREE", -70))

    fp.process(_deauth("f8:1a:67:aa:bb:cc", "ac:de:48:00:11:22"))
    fp.process(_deauth("f8:1a:67:aa:bb:cc", "ac:de:48:00:11:22"))
    return fp
