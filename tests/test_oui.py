"""Tests for OUI -> vendor resolution."""
from capture import oui


def test_known_oui_resolves():
    assert oui.lookup("b8:27:eb:01:02:03") == "Raspberry Pi Foundation"
    assert oui.lookup("F8:1A:67:AA:BB:CC") == "TP-LINK Technologies Co., Ltd."


def test_case_and_separator_insensitive():
    assert oui.lookup("b827eb010203") == "Raspberry Pi Foundation"
    assert oui.lookup("B8-27-EB-01-02-03") == "Raspberry Pi Foundation"


def test_unknown_global_oui_is_none():
    # 00:11:22 is not in the curated table and is a globally-administered OUI.
    assert oui.lookup("00:11:22:33:44:55") is None


def test_locally_administered_flagged():
    # 0x02 bit set in the first octet => randomised/local address.
    assert oui.lookup("5e:aa:bb:cc:dd:01") == "Randomised (local)"
    assert oui.lookup("72:11:22:33:44:55") == "Randomised (local)"


def test_malformed_input_is_none():
    assert oui.lookup("") is None
    assert oui.lookup("zz:zz:zz") is None
    assert oui.lookup("12:34") is None


def test_normalise_helper():
    assert oui._normalise("AC:DE:48:00:11:22") == "ACDE48"
    assert oui._normalise("xx") is None
