#!/bin/bash
# Installs the Umbra VPN helper as a root systemd service (Linux).
# Usage (the app runs this for you with pkexec):  install-helper-linux.sh <runtime> <vpn-helper.js> <username>
#   runtime = a root-owned Node.js, or the Umbra app binary from the .deb (/opt/Umbra/...)
set -euo pipefail
RUNTIME="$1"; HELPER="$2"; USERNAME="$3"
if ! command -v wg-quick >/dev/null 2>&1; then
  echo "WireGuard tools are missing. Install them first:  sudo apt install wireguard-tools   (Fedora: sudo dnf install wireguard-tools)"; exit 2
fi
# prefer a system Node.js; otherwise the Umbra binary, which must not be writable by the user
if command -v node >/dev/null 2>&1 && [ "$(stat -c %u "$(command -v node)")" = 0 ]; then RUNTIME="$(command -v node)"; NODEENV=""
else
  [ "$(stat -c %u "$RUNTIME")" = 0 ] || { echo "Install Umbra system-wide with the .deb package (the AppImage can't run the VPN helper), or install Node.js."; exit 3; }
  NODEENV="Environment=ELECTRON_RUN_AS_NODE=1"
fi
GROUP="$(id -gn "$USERNAME")"
install -d -m 755 /opt/umbra-vpn-helper
install -m 644 "$HELPER" /opt/umbra-vpn-helper/vpn-helper.js
cat > /etc/systemd/system/umbra-vpn-helper.service <<UNIT
[Unit]
Description=Umbra VPN helper (switches traffic into WireGuard tunnels)
After=network-online.target

[Service]
$NODEENV
ExecStart="$RUNTIME" /opt/umbra-vpn-helper/vpn-helper.js /run/umbra-vpn.sock $GROUP
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable umbra-vpn-helper
# (restart, not just start: when this is an update, the helper that is running is the old one.
# Its tunnel goes down with it; a kill switch that is on stays on, and the new helper keeps it)
systemctl restart umbra-vpn-helper
if ! command -v nft >/dev/null 2>&1; then
  echo "Note: nftables (the nft command) is not installed. The VPN works without it, on routes alone;"
  echo "with it the helper adds a firewall: the kill switch blocks from the moment it is turned on,"
  echo "DNS stays inside the tunnel, and a network cannot route traffic around it."
  echo "Install it:  sudo apt install nftables   (Fedora: sudo dnf install nftables)"
fi
echo "Umbra VPN helper installed."
