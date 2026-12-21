"""OUI -> vendor lookup.

The first three octets of a MAC address are the Organisationally Unique
Identifier (OUI), assigned by the IEEE to a hardware manufacturer. Resolving
it makes the dashboard far more readable ("Raspberry Pi Foundation" beats
`b8:27:eb:...`).

This ships a small curated table of common OUIs so the feature works with zero
setup and no network calls. For full coverage, drop the IEEE registry as a CSV
at `capture/data/oui.csv` (columns: `oui,vendor`, OUI like `B8:27:EB` or
`B827EB`) and it will be merged in at import time. The file is optional and
git-ignored.
"""
from __future__ import annotations

import csv
import os

# Curated, well-known OUIs. Values are the registered organisation names.
_COMMON: dict[str, str] = {
    # Apple
    "001B63": "Apple, Inc.", "A483E7": "Apple, Inc.", "F01898": "Apple, Inc.",
    "001CB3": "Apple, Inc.", "000393": "Apple, Inc.", "3C15C2": "Apple, Inc.",
    # Raspberry Pi
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Trading Ltd",
    "D83ADD": "Raspberry Pi Trading Ltd", "E45F01": "Raspberry Pi Trading Ltd",
    # Google
    "001A11": "Google, Inc.", "3C5AB4": "Google, Inc.", "F4F5E8": "Google, Inc.",
    # Cisco
    "00000C": "Cisco Systems, Inc", "FCFBFB": "Cisco Systems, Inc",
    # TP-Link
    "F81A67": "TP-LINK Technologies Co., Ltd.",
    "50C7BF": "TP-LINK Technologies Co., Ltd.",
    # Samsung
    "0012FB": "Samsung Electronics", "E8508B": "Samsung Electronics",
    "5CF6DC": "Samsung Electronics",
    # Intel
    "001E67": "Intel Corporate", "A0A8CD": "Intel Corporate",
    # MediaTek
    "0025A6": "MediaTek Inc.", "00262D": "MediaTek Inc.",
    # Virtualisation
    "005056": "VMware, Inc.", "000C29": "VMware, Inc.",
    "080027": "PCS Systemtechnik GmbH (VirtualBox)",
    "525400": "QEMU/KVM (locally administered)",
    # Amazon / Espressif (IoT)
    "FCA667": "Amazon Technologies Inc.",
    "240AC4": "Espressif Inc.", "A4CF12": "Espressif Inc.",
}


def _normalise(mac: str) -> str | None:
    """Return the 6-hex-digit OUI (uppercase) from a MAC, or None if unparsable."""
    if not mac:
        return None
    hexes = mac.replace(":", "").replace("-", "").replace(".", "").upper()
    if len(hexes) < 6:
        return None
    oui = hexes[:6]
    if not all(c in "0123456789ABCDEF" for c in oui):
        return None
    return oui


def _load_registry_file() -> dict[str, str]:
    path = os.path.join(os.path.dirname(__file__), "data", "oui.csv")
    out: dict[str, str] = {}
    if not os.path.exists(path):
        return out
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) < 2:
                    continue
                oui = _normalise(row[0])
                if oui and row[1].strip():
                    out[oui] = row[1].strip()
    except Exception:
        pass  # a malformed optional file must never break capture
    return out


# Curated table first, then let an optional full registry override/extend it.
_TABLE: dict[str, str] = {**_COMMON, **_load_registry_file()}


def lookup(mac: str) -> str | None:
    """Resolve a MAC's vendor from its OUI, or None if unknown.

    Locally-administered / randomised addresses (the 2nd-least-significant bit
    of the first octet is set) are reported as 'Randomised (local)', since they
    deliberately carry no real vendor -- common on modern phones probing.
    """
    oui = _normalise(mac)
    if oui is None:
        return None
    vendor = _TABLE.get(oui)
    if vendor:
        return vendor
    # Detect locally-administered addresses (bit 0x02 of the first octet).
    try:
        if int(oui[:2], 16) & 0x02:
            return "Randomised (local)"
    except ValueError:
        pass
    return None
