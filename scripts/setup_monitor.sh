#!/usr/bin/env bash
# Put a wireless interface into (or out of) monitor mode WITHOUT disturbing
# your other adapter's internet connection.
#
# Usage:
#   sudo scripts/setup_monitor.sh up   wlp0s20f0u3   # enable monitor mode
#   sudo scripts/setup_monitor.sh down wlp0s20f0u3   # restore managed mode
#
# Unlike `airmon-ng check kill`, this only touches the named interface, so your
# second card stays online. It keeps the same interface name (no mon0 rename).
set -euo pipefail

ACTION="${1:-}"
IFACE="${2:-}"

if [[ -z "$ACTION" || -z "$IFACE" ]]; then
  echo "usage: sudo $0 {up|down} <interface>" >&2
  exit 1
fi
if [[ $EUID -ne 0 ]]; then
  echo "error: must run as root (use sudo)." >&2
  exit 1
fi
if ! iw dev "$IFACE" info >/dev/null 2>&1; then
  echo "error: no such wireless interface: $IFACE" >&2
  exit 1
fi

case "$ACTION" in
  up)
    echo "[*] releasing $IFACE from NetworkManager..."
    nmcli device set "$IFACE" managed no 2>/dev/null || \
      echo "    (nmcli not available or already unmanaged)"
    echo "[*] setting $IFACE to monitor mode..."
    ip link set "$IFACE" down
    iw dev "$IFACE" set type monitor
    ip link set "$IFACE" up
    echo "[+] done. $IFACE is now in monitor mode:"
    iw dev "$IFACE" info | grep -E "Interface|type|channel"
    echo
    echo "    next: sudo WIFI_RECON_IFACE=$IFACE .venv/bin/python scripts/run_backend.py"
    ;;
  down)
    echo "[*] restoring $IFACE to managed mode..."
    ip link set "$IFACE" down
    iw dev "$IFACE" set type managed
    ip link set "$IFACE" up
    nmcli device set "$IFACE" managed yes 2>/dev/null || true
    echo "[+] done. $IFACE back in managed mode."
    ;;
  *)
    echo "error: unknown action '$ACTION' (use up|down)" >&2
    exit 1
    ;;
esac
