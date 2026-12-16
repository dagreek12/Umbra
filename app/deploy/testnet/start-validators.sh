#!/bin/bash
# Umbra testnet validators on one server: start, stop and check them.
#
#   ./start-validators.sh            start all validators (same as "start")
#   ./start-validators.sh stop       stop them
#   ./start-validators.sh restart    stop, then start
#   ./start-validators.sh status     running or not, height and peers
#   ./start-validators.sh find       only show what it found; starts nothing
#
# It finds everything itself, under your home folder:
#   - the newest app folder containing scripts/node.js
#   - the genesis.json of the chain (default umbra-o-1)
#   - each validator's data folder: the one holding its keystore, preferring
#     the one that already has the chain stored (so nothing restarts from zero)
#   - the passphrase file that unlocks each keystore (~/.v1pass ... ~/.v4pass, ~/.valpass)
#
# Override any of them if needed, for example:
#   CHAIN=umbra-o-1 UMBRA_APP=~/Umbra/founder-app GENESIS=~/testnet/genesis.json ./start-validators.sh
# Optional:  API_PORT=8080 (explorer and map API on validator 1)   REGION=US (country, for the map)
#            BASE_PORT=7447   THREADS=1
#            KEEP_SIGNATURES=1000 (newest blocks that keep transaction signatures)   ARCHIVE=1 (keep them all)
#            COVER=spam (cover traffic: off, low, medium, high or spam; spam = most decoys, contacts and chaff)
set -euo pipefail

CHAIN="${CHAIN:-umbra-o-1}"
BASE_PORT="${BASE_PORT:-7447}"
THREADS="${THREADS:-1}"            # signature threads per validator; 4 validators share this server
API_PORT="${API_PORT:-}"
KEEP_SIGNATURES="${KEEP_SIGNATURES:-}"
ARCHIVE="${ARCHIVE:-}"
COVER="${COVER:-}"
REGION="${REGION:-}"                # two-letter country code, shown on the website's traffic map
LOGS="$HOME/umbra-logs"
STATE="$LOGS/validators.tsv"       # index, address, data folder, passphrase file, port, pid
mkdir -p "$LOGS"

find_app() {
  if [ -n "${UMBRA_APP:-}" ]; then echo "$UMBRA_APP"; return; fi
  find "$HOME" -maxdepth 6 -path '*/node_modules' -prune -o -path '*/scripts/node.js' -print 2>/dev/null \
    | grep -v -e backup -e wallet-cli -e customer-app | xargs -r -d '\n' ls -td 2>/dev/null | head -1 | sed 's#/scripts/node.js$##'
}

stop_all() {
  local n=0
  if [ -f "$STATE" ]; then
    while IFS=$'\t' read -r i addr dir pass port pid; do
      if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid"; n=$((n+1)); fi
    done < "$STATE"
  fi
  sleep 1
  # also any validator started some other way
  for pid in $(pgrep -f 'scripts/node.js .*--genesis' || true); do kill "$pid" 2>/dev/null && n=$((n+1)) || true; done
  for _ in $(seq 1 20); do pgrep -f 'scripts/node.js .*--genesis' >/dev/null || break; sleep 0.5; done
  echo "Stopped $n validator process(es)."
}

status_all() {
  [ -f "$STATE" ] || { echo "Not started by this script yet."; return; }
  while IFS=$'\t' read -r i addr dir pass port pid; do
    local log="$LOGS/validator-$i.log"
    local last; last=$(grep -E 'Block #|height|peers' "$log" 2>/dev/null | tail -1 | cut -c1-110 || true)
    if kill -0 "$pid" 2>/dev/null; then echo "validator $i  running  port $port  ${addr:0:16}…  ${last}"
    else echo "validator $i  STOPPED  port $port  (last lines: tail -n 20 $log)"; fi
  done < "$STATE"
}

APP="$(find_app)"
[ -n "$APP" ] && [ -f "$APP/scripts/node.js" ] || { echo "Can't find the Umbra app (a folder with scripts/node.js). Set UMBRA_APP=/path/to/founder-app"; exit 1; }

case "${1:-start}" in
  stop) stop_all; exit 0 ;;
  status) status_all; exit 0 ;;
  restart) stop_all ;;
  start|find) ;;
  *) echo "usage: $0 [start|stop|restart|status|find]"; exit 1 ;;
esac

if [ "${1:-start}" != "find" ] && pgrep -f 'scripts/node.js .*--genesis' >/dev/null; then
  echo "Validators are already running. Use: $0 restart   (or: $0 status)"; exit 1
fi

command -v node >/dev/null || { echo "node is not installed"; exit 1; }
major=$(node -p 'process.versions.node.split(".")[0]')
[ "$major" -ge 20 ] || { echo "Node $(node -v) is too old; install Node 24 (see LAUNCH.md)"; exit 1; }
[ "$major" -ge 24 ] || echo "Note: Node $(node -v) works, but Node 24 has post-quantum crypto built in and runs validators several times faster."

[ -d "$APP/node_modules/@noble/post-quantum" ] || { echo "Installing packages in $APP …"; (cd "$APP" && npm install --omit=dev --no-audit --no-fund >/dev/null); }

echo "App:    $APP"
# Find genesis, data folders and passphrases (in Node, so JSON is read properly
# and each passphrase is actually tried against its keystore).
FOUND="$(cd "$APP" && CHAIN="$CHAIN" GENESIS="${GENESIS:-}" node -e '
const fs = require("fs"), path = require("path"), os = require("os");
const home = os.homedir();
const skip = new Set(["node_modules", ".cache", ".npm", ".git", "snap", ".local", "proc"]);
const files = [];
(function walk(d, depth) {
  if (depth > 7) return;
  let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
  for (const e of ents) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) { if (!skip.has(e.name)) walk(p, depth + 1); }
    else if (e.name === "genesis.json" || e.name === "founder.keystore.json") files.push(p);
  }
})(home, 0);
const read = (f) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (_) { return null; } };
let gfile = process.env.GENESIS;
if (gfile) { if (!read(gfile)) { console.error("cannot read " + gfile); process.exit(1); } }
else {
  const gs = files.filter((f) => f.endsWith("genesis.json")).map((f) => ({ f, g: read(f) })).filter((x) => x.g && x.g.chainId === process.env.CHAIN && Array.isArray(x.g.bootstrap));
  if (!gs.length) { console.error("No genesis.json for chain " + process.env.CHAIN + " under " + home + ". Set GENESIS=/path/to/genesis.json (or CHAIN=<id>)."); process.exit(1); }
  const hashes = new Set(gs.map((x) => x.g.hash));
  if (hashes.size > 1) { console.error("Found genesis files for " + process.env.CHAIN + " with DIFFERENT hashes:\n" + gs.map((x) => "  " + x.f + "  " + x.g.hash.slice(0, 16)).join("\n") + "\nSet GENESIS=<the one your validators used>."); process.exit(1); }
  gfile = gs[0].f;
}
const g = read(gfile);
// bytes of blocks a data folder holds: db/blocks/*.log (or db/blocks.log, the oldest layout)
const blocksIn = (dir) => {
  let n = -1;
  try { n = fs.statSync(path.join(dir, "db", "blocks.log")).size; } catch (_) {}
  try { for (const f of fs.readdirSync(path.join(dir, "db", "blocks"))) if (f.endsWith(".log")) n = Math.max(n, 0) + fs.statSync(path.join(dir, "db", "blocks", f)).size; } catch (_) {}
  return n;
};
const kss = files.filter((f) => f.endsWith("founder.keystore.json")).map((f) => ({ dir: path.dirname(f), k: read(f) })).filter((x) => x.k && x.k.address);
const passFiles = fs.readdirSync(home).filter((n) => /^\.(v\d+pass|valpass)$/.test(n)).map((n) => path.join(home, n));
(async () => {
  const C = require("./src/core/crypto"); await C.init();
  const { Keystore } = require("./src/core/wallet");
  const out = [];
  for (let i = 0; i < g.bootstrap.length; i++) {
    const addr = g.bootstrap[i].address;
    const dirs = kss.filter((x) => x.k.address === addr).map((x) => x.dir).filter((d) => !/backup/.test(d)).sort((a, b) => blocksIn(b) - blocksIn(a));
    if (!dirs.length) { out.push([i + 1, addr, "", "", "no keystore found"]); continue; }
    const dir = dirs[0];
    const tries = [path.join(home, ".v" + (i + 1) + "pass"), ...passFiles].filter((f, j, a) => fs.existsSync(f) && a.indexOf(f) === j);
    let pass = "";
    for (const f of tries) { try { new Keystore(dir).unlock(fs.readFileSync(f, "utf8").replace(/\r?\n$/, "")); pass = f; break; } catch (_) {} }
    out.push([i + 1, addr, dir, pass, pass ? (blocksIn(dir) > 0 ? "chain stored" : "no chain stored yet") : "no passphrase file unlocks it"]);
  }
  console.log("GENESIS\t" + gfile);
  for (const r of out) console.log(r.join("\t"));
})().catch((e) => { console.error(e.message); process.exit(1); });
' 2>&1 | grep -v '^\[umbra\]')" || { echo "$FOUND"; exit 1; }

GEN="$(echo "$FOUND" | awk -F'\t' '$1=="GENESIS"{print $2}')"
[ -n "$GEN" ] || { echo "$FOUND"; exit 1; }
echo "Genesis: $GEN  (chain $CHAIN)"
ROWS="$(echo "$FOUND" | awk -F'\t' '$1!="GENESIS"')"
COUNT=$(echo "$ROWS" | grep -c . || true)
problems=0
while IFS=$'\t' read -r i addr dir pass note; do
  printf '  validator %s  %s…  %s\n      data: %s\n      passphrase: %s\n' "$i" "${addr:0:18}" "$note" "${dir:-—}" "${pass:-—}"
  if [ -z "$dir" ] || [ -z "$pass" ]; then problems=$((problems+1)); fi
done <<< "$ROWS"
if [ "$problems" -gt 0 ]; then
  echo
  echo "$problems validator(s) can't start (see above). Put each validator's passphrase in ~/.v<N>pass"
  echo "(one line, e.g.  printf '%s\n' 'the passphrase' > ~/.v1pass && chmod 600 ~/.v1pass ) and run again."
  exit 1
fi
[ "${1:-start}" = "find" ] && exit 0

# ports BASE_PORT, BASE_PORT+1, …; each validator dials all the others
: > "$STATE"
while IFS=$'\t' read -r i addr dir pass note; do
  port=$((BASE_PORT + i - 1))
  seeds=""
  for j in $(seq 1 "$COUNT"); do [ "$j" -ne "$i" ] && seeds="${seeds:+$seeds,}127.0.0.1:$((BASE_PORT + j - 1))"; done
  extra=()
  if [ "$i" = "1" ] && [ -n "$API_PORT" ]; then extra+=(--api-port "$API_PORT"); fi
  if [ -n "$REGION" ]; then extra+=(--region "$REGION"); fi
  if [ -n "$KEEP_SIGNATURES" ]; then extra+=(--keep-signatures "$KEEP_SIGNATURES"); fi
  if [ "$ARCHIVE" = "1" ]; then extra+=(--archive); fi
  if [ -n "$COVER" ]; then extra+=(--cover "$COVER"); fi
  log="$LOGS/validator-$i.log"
  echo "=== start $(date) ===" >> "$log"
  nohup node "$APP/scripts/node.js" --data "$dir" --genesis "$GEN" --port "$port" --seeds "$seeds" \
    --passphrase-file "$pass" --verify-threads "$THREADS" "${extra[@]}" >> "$log" 2>&1 &
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$i" "$addr" "$dir" "$pass" "$port" "$!" >> "$STATE"
done <<< "$ROWS"

echo
echo "Started $COUNT validators (ports $BASE_PORT-$((BASE_PORT + COUNT - 1))). Logs: $LOGS/validator-N.log"
sleep 12
status_all
echo
echo "Check again any time with: $0 status      Stop with: $0 stop"
