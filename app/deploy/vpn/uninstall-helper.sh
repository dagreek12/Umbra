#!/bin/bash
# Removes the Umbra VPN helper (Linux or macOS). Run with sudo.
set -u
if [ "$(uname)" = Darwin ]; then
  launchctl bootout system/org.umbra.vpnhelper 2>/dev/null; rm -f /Library/LaunchDaemons/org.umbra.vpnhelper.plist; rm -rf "/Library/Application Support/UmbraVPN"
else
  systemctl disable --now umbra-vpn-helper 2>/dev/null; rm -f /etc/systemd/system/umbra-vpn-helper.service; rm -rf /opt/umbra-vpn-helper; systemctl daemon-reload
fi
echo "Umbra VPN helper removed."
