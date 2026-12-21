"""LiveMonitor can pin one channel instead of hopping."""
from unittest import mock

from capture import engine
from capture.engine import LiveMonitor


def _run(mon):
    with mock.patch.object(engine, "sniff"), \
            mock.patch.object(mon, "_set_channel", wraps=None) as setc:
        mon.start()
    return setc


def test_lock_channel_pins_and_does_not_hop():
    mon = LiveMonitor("wlan0", lock_channel=6)
    setc = _run(mon)
    setc.assert_called_once_with(6)
    assert mon._hopper is None


def test_default_still_hops():
    mon = LiveMonitor("wlan0", hop_interval=0.01)
    with mock.patch.object(engine, "sniff"), mock.patch.object(mon, "_set_channel"):
        mon.start()
        assert mon._hopper is not None
        mon.stop()
