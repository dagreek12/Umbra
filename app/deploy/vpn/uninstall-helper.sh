#!/bin/bash
# Removes the Umbra VPN helper (Linux or macOS). Run with sudo.
set -u
if [ "$(uname)" = Darwin ]; then
  launchctl bootout system/org.umbra.vpnhelper 2>/dev/null; rm -f /Library/LaunchDaemons/org.umbra.vpnhelper.plist; rm -rf "/Library/Application Support/UmbraVPN"
else
  systemctl disable --now umbra-vpn-helper 2>/dev/null; rm -f /etc/systemd/system/umbra-vpn-helper.service; rm -rf /opt/umbra-vpn-helper; systemctl daemon-reload
  # the helper's firewall, if a kill switch left it on: with the helper gone nothing would take it off before a reboot
  if command -v nft >/dev/null 2>&1; then nft delete table inet umbra_guard 2>/dev/null; fi
  rm -f /run/umbra-vpn-helper.json /etc/wireguard/umbra-guard.nft
fi
echo "Umbra VPN helper removed."
