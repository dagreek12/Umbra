#!/bin/bash
# Installs the Umbra VPN helper as a root launchd daemon (macOS).
# Usage (the app runs this for you with an administrator prompt): install-helper-macos.sh <runtime> <vpn-helper.js> <username>
set -euo pipefail
RUNTIME="$1"; HELPER="$2"; USERNAME="$3"
BREW_BIN=/opt/homebrew/bin; [ -d "$BREW_BIN" ] || BREW_BIN=/usr/local/bin
if [ ! -x "$BREW_BIN/wg-quick" ]; then echo "WireGuard tools are missing. Install them first:  brew install wireguard-tools"; exit 2; fi
if [ -x "$BREW_BIN/node" ]; then RUNTIME="$BREW_BIN/node"; RUNASNODE=""; else RUNASNODE="<key>ELECTRON_RUN_AS_NODE</key><string>1</string>"; fi
GROUP="$(id -gn "$USERNAME")"
install -d -m 755 /Library/Application\ Support/UmbraVPN
install -m 644 "$HELPER" "/Library/Application Support/UmbraVPN/vpn-helper.js"
cat > /Library/LaunchDaemons/org.umbra.vpnhelper.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>org.umbra.vpnhelper</string>
  <key>ProgramArguments</key><array>
    <string>$RUNTIME</string><string>/Library/Application Support/UmbraVPN/vpn-helper.js</string><string>/var/run/umbra-vpn.sock</string><string>$GROUP</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>$BREW_BIN:/usr/bin:/bin:/usr/sbin:/sbin</string>$RUNASNODE</dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PLIST
launchctl bootout system/org.umbra.vpnhelper 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/org.umbra.vpnhelper.plist
echo "Umbra VPN helper installed."
