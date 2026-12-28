#!/bin/bash
# Assembles the three downloadable packages from the source in this repository:
#
#   dist/umbra-app     the desktop app (customer edition)
#   dist/umbra-wallet  the command-line wallet
#   dist/umbra-node    the node and webhost kit for servers (the full app, founder edition)
#
# and puts their zips, with checksums, in dist/downloads/. (The website is kept outside
# this repository; copy the folder's contents into its downloads/ folder to publish them.)
#
#   bash scripts/build.sh            build all three and their zips
#   bash scripts/build.sh --no-zip   only assemble dist/ (used by the release workflow)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
rm -rf "$DIST" && mkdir -p "$DIST"

copy_app() { # everything in app/ except installed packages and local data
  mkdir -p "$2"
  (cd "$ROOT/app" && tar --exclude=node_modules --exclude=dist --exclude=./src/zk/native/build --exclude='*.keystore.json' --exclude='.v*pass' -cf - .) | (cd "$2" && tar -xf -)
}

# node and webhost kit: the app as it is
copy_app "$ROOT/app" "$DIST/umbra-node"

# desktop app: the same code plus the customer edition's files
copy_app "$ROOT/app" "$DIST/umbra-app"
# One version everywhere: an app that calls itself by an old number offers its own release as an update.
for e in customer wallet-cli; do
  a="$(grep -m1 '"version"' "$ROOT/app/package.json")"
  b="$(grep -m1 '"version"' "$ROOT/editions/$e/package.json")"
  [ "$a" = "$b" ] || { echo "editions/$e/package.json has $b, app/package.json has $a" >&2; exit 1; }
done
cp "$ROOT/editions/customer/edition.json" "$ROOT/editions/customer/package.json" "$ROOT/editions/customer/README.md" "$DIST/umbra-app/"
# the network it joins out of the box (mainnet umbra-5): its genesis and a light-wallet network.json
for f in genesis.json network.json; do [ -f "$ROOT/editions/customer/$f" ] && cp "$ROOT/editions/customer/$f" "$DIST/umbra-app/"; done

# command-line wallet: the shared code it needs, plus its own files
W="$DIST/umbra-wallet"
mkdir -p "$W/scripts/lib" "$W/deploy"
(cd "$ROOT/app" && tar --exclude=src/zk/native/build -cf - src) | (cd "$W" && tar -xf -) # (the native checker is built where it is installed)
cp "$ROOT/app/scripts/wallet.js" "$ROOT/app/scripts/vpn-helper.js" "$W/scripts/"
cp -a "$ROOT/app/scripts/lib/." "$W/scripts/lib/"
cp -a "$ROOT/app/deploy/vpn" "$W/deploy/vpn"
cp "$ROOT/editions/wallet-cli/"{README.md,package.json,network.example.json,umbra-wallet} "$W/"
for f in genesis.json network.json; do [ -f "$ROOT/editions/wallet-cli/$f" ] && cp "$ROOT/editions/wallet-cli/$f" "$W/"; done
chmod +x "$W/umbra-wallet" "$W/scripts/"*.js "$W/deploy/vpn/"*.sh
chmod +x "$DIST"/umbra-{app,node}/scripts/*.js "$DIST"/umbra-{app,node}/deploy/*/*.sh 2>/dev/null || true

if [ "${1:-}" = "--no-zip" ]; then echo "Assembled dist/umbra-app, dist/umbra-wallet, dist/umbra-node"; exit 0; fi

DL="$DIST/downloads"
mkdir -p "$DL"
for p in umbra-app umbra-wallet umbra-node; do (cd "$DIST" && zip -qr -X "$DL/$p.zip" "$p"); done
(cd "$DL" && sha256sum *.zip > SHA256SUMS.txt)
echo "Built dist/downloads:"; (cd "$DL" && ls -l *.zip SHA256SUMS.txt | awk '{print "  " $5 "\t" $9}')
