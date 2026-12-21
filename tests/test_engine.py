"""Unit tests for the frame-parsing engine.

All frames are crafted in scapy -- no root, no live card needed. This is the
project's honesty guarantee: the parser is validated against real 802.11
frame structure, not mocks.
"""
from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq,
    Dot11Deauth, Dot11Elt, Dot11EltRSN,
)
from scapy.layers.dot11 import AKMSuite

from capture.engine import FrameProcessor

AP = "00:11:22:33:44:55"
CLIENT = "aa:bb:cc:dd:ee:ff"
# Valid RSN information elements built with scapy's own layer, so they parse
# back exactly as a real frame would. CCMP AKM 2 = WPA2-PSK; AKM 8 = SAE/WPA3.
RSN_WPA2 = Dot11EltRSN(akm_suites=[AKMSuite(suite=2)])
RSN_WPA3 = Dot11EltRSN(akm_suites=[AKMSuite(suite=8)])


def _rt(rssi):
    """RadioTap header carrying a signal reading (present flag set so it
    survives serialisation, exactly like a frame off the air)."""
    return RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi)


def _wire(pkt):
    """Round-trip through bytes so the frame matches what sniff() delivers."""
    return RadioTap(bytes(pkt))


def beacon(bssid=AP, ssid=b"HomeNet", channel=6, rssi=-42, cap="ESS+privacy",
           rsn=None):
    p = (_rt(rssi) /
         Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
               addr2=bssid, addr3=bssid) /
         Dot11Beacon(cap=cap) /
         Dot11Elt(ID=0, info=ssid) /
         Dot11Elt(ID=3, info=bytes([channel])))
    if rsn is not None:
        p = p / rsn
    return _wire(p)


def probe_req(mac=CLIENT, ssid=b"Starbucks", rssi=-60):
    return _wire(_rt(rssi) /
                 Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff",
                       addr2=mac, addr3="ff:ff:ff:ff:ff:ff") /
                 Dot11ProbeReq() /
                 Dot11Elt(ID=0, info=ssid))


def data_frame(client=CLIENT, bssid=AP, rssi=-50):
    # client -> AP (toDS): addr1=bssid, addr2=client, addr3=bssid
    return _wire(_rt(rssi) /
                 Dot11(type=2, subtype=0, FCfield="to_DS",
                       addr1=bssid, addr2=client, addr3=bssid))


def deauth(bssid=AP, target=CLIENT):
    return _wire(_rt(-40) /
                 Dot11(type=0, subtype=12, addr1=target, addr2=bssid,
                       addr3=bssid) /
                 Dot11Deauth(reason=7))


def test_beacon_discovers_ap():
    fp = FrameProcessor()
    fp.process(beacon())
    assert AP in fp.aps
    ap = fp.aps[AP]
    assert ap.ssid == "HomeNet"
    assert ap.channel == 6
    assert ap.rssi == -42
    assert ap.beacons == 1


def test_open_vs_wep_vs_wpa2_vs_wpa3():
    fp = FrameProcessor()
    fp.process(beacon(bssid="00:00:00:00:00:01", cap="ESS"))          # open
    fp.process(beacon(bssid="00:00:00:00:00:02", cap="ESS+privacy"))  # WEP
    fp.process(beacon(bssid="00:00:00:00:00:03", cap="ESS+privacy", rsn=RSN_WPA2))
    fp.process(beacon(bssid="00:00:00:00:00:04", cap="ESS+privacy", rsn=RSN_WPA3))
    assert fp.aps["00:00:00:00:00:01"].encryption == "OPEN"
    assert fp.aps["00:00:00:00:00:02"].encryption == "WEP"
    assert fp.aps["00:00:00:00:00:03"].encryption == "WPA2"
    assert fp.aps["00:00:00:00:00:04"].encryption == "WPA2/WPA3"


def test_hidden_ssid_is_none():
    fp = FrameProcessor()
    fp.process(beacon(ssid=b"", channel=1))
    assert fp.aps[AP].ssid is None


def test_rssi_best_tracks_strongest():
    fp = FrameProcessor()
    fp.process(beacon(rssi=-70))
    fp.process(beacon(rssi=-45))
    fp.process(beacon(rssi=-60))
    ap = fp.aps[AP]
    assert ap.rssi == -60        # most recent
    assert ap.rssi_best == -45   # strongest


def test_probe_request_records_client_and_ssid():
    fp = FrameProcessor()
    fp.process(probe_req())
    assert CLIENT in fp.clients
    assert "Starbucks" in fp.clients[CLIENT].probes


def test_data_frame_associates_client_with_ap():
    fp = FrameProcessor()
    fp.process(beacon())
    fp.process(data_frame())
    assert CLIENT in fp.clients
    assert fp.clients[CLIENT].bssid == AP
    assert CLIENT in fp.aps[AP].clients


def test_deauth_raises_event():
    fp = FrameProcessor()
    fp.process(deauth())
    assert len(fp.events) == 1
    assert fp.events[0].kind == "deauth"


def test_snapshot_shape():
    fp = FrameProcessor()
    fp.process(beacon())
    fp.process(probe_req())
    snap = fp.snapshot()
    assert set(snap) == {"aps", "clients", "events", "stats"}
    assert snap["stats"]["ap_count"] == 1
    assert snap["stats"]["frames"] == 2
