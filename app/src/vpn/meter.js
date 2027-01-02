'use strict';
/**
 * What the app's VPN page shows about the tunnel: how much goes through it at this moment,
 * how much has gone through it, of what kind, how many packets were stopped before they
 * could leave outside it, and where this computer's traffic left from in the last half hour.
 *
 * Counts only. The figures are the tunnel interface's own counters, which the system keeps
 * for every network interface (bytes, packets, dropped, errors), and the counters of the
 * helper's firewall (scripts/vpn-helper.js: by kind, and what was stopped). No packet is
 * opened here, no address and no port of anything this computer talks to is seen or kept,
 * nothing is written to disk and nothing is sent anywhere. It is this computer's own tunnel:
 * a webhost has no such view of its customers.
 *
 * Everything is held in memory, for as long as the app runs: totals since the VPN was last
 * turned on, one minute of rates, and thirty minutes of "where it left from".
 */
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { EventEmitter } = require('events');

const IFACE = 'umbra0';
const SAMPLE_MS = 1000;
const HISTORY = 60; // samples of the rate that are kept: one minute
const TRAIL_MS = 30 * 60 * 1000;
const TRAIL_MAX = 240; // segments kept, whatever their length
const WATCHED_MS = 5000; // someone is looking at the page if it asked this recently
const HELPER_WATCHED_MS = 2000; // how often the helper is asked while someone looks
const HELPER_IDLE_MS = 20_000; // and while nobody does
const HELPER_OLD_MS = 60_000; // a helper that cannot count is asked again this often (it may have been installed anew)
const KINDS = ['tcp', 'udp', 'dns', 'other'];
const FIELDS = ['rxBytes', 'txBytes', 'rxPackets', 'txPackets', 'rxDropped', 'txDropped', 'rxErrors', 'txErrors'];
const SYS = {
  rxBytes: 'rx_bytes',
  txBytes: 'tx_bytes',
  rxPackets: 'rx_packets',
  txPackets: 'tx_packets',
  rxDropped: 'rx_dropped',
  txDropped: 'tx_dropped',
  rxErrors: 'rx_errors',
  txErrors: 'tx_errors',
};

const count = (s) => (/^\d{1,16}$/.test(String(s).trim()) ? Number(String(s).trim()) : null);

/** Linux: the interface's counters as the kernel publishes them (anyone may read these). */
async function readLinux(name, root = '/sys/class/net') {
  if (!/^[a-z0-9]{1,15}$/.test(name)) return null;
  const dir = path.join(root, name);
  const one = async (f) => count(await fs.promises.readFile(path.join(dir, f), 'utf8'));
  try {
    const vals = await Promise.all([...FIELDS.map((f) => one(path.join('statistics', SYS[f]))), one('mtu')]);
    if (vals.slice(0, FIELDS.length).some((v) => v === null)) return null;
    const out = { name, mtu: vals[FIELDS.length] };
    FIELDS.forEach((f, i) => (out[f] = vals[i]));
    return out;
  } catch (_) {
    return null; // no such interface at this moment
  }
}

/** The figures of two interfaces together (either may be missing): named after the first that is there. */
function sum(a, b) {
  if (!a || !b) return a || b;
  const out = { ...a };
  for (const f of FIELDS) out[f] = a[f] + b[f];
  return out;
}

/**
 * macOS: the line netstat prints for the interface itself ("<Link#n>"), read by the names in
 * its heading. The address column is empty for a tunnel, so the figures are taken from the
 * right. (Drops are not in this table: they stay at zero.)
 */
function parseNetstat(text, name) {
  const lines = String(text).split('\n');
  const head = (lines[0] || '').trim().split(/\s+/);
  if (head[0] !== 'Name') return null;
  for (const line of lines.slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f[0] !== name || !/^<Link#\d+>$/.test(f[2] || '')) continue;
    const at = (col) => {
      const i = head.indexOf(col);
      return i < 0 ? null : count(f[f.length - (head.length - i)]);
    };
    const out = {
      name,
      mtu: count(f[1]),
      rxBytes: at('Ibytes'),
      txBytes: at('Obytes'),
      rxPackets: at('Ipkts'),
      txPackets: at('Opkts'),
      rxDropped: 0,
      txDropped: 0,
      rxErrors: at('Ierrs'),
      txErrors: at('Oerrs'),
    };
    return FIELDS.some((k) => out[k] === null) ? null : out;
  }
  return null;
}

function readDarwin(name) {
  return new Promise((resolve) => {
    if (!/^utun\d{1,4}$/.test(String(name))) {
      resolve(null);
      return;
    }
    execFile('/usr/sbin/netstat', ['-ibn', '-I', name], { timeout: 4000 }, (err, out) => {
      resolve(err ? null : parseNetstat(out, name));
    });
  });
}

async function readWindows(vpn, name) {
  if (!vpn.routing) return null;
  try {
    const { iface: f } = await vpn.helper.handle({ op: 'stats' });
    if (!f || f.name !== name) return null;
    const out = { name, mtu: count(f.mtu) };
    for (const k of FIELDS) out[k] = count(f[k]);
    return FIELDS.some((k) => out[k] === null) ? null : out;
  } catch (_) {
    return null;
  }
}

const zero = () => ({
  down: 0,
  up: 0,
  packetsIn: 0,
  packetsOut: 0,
  droppedIn: 0,
  droppedOut: 0,
  errorsIn: 0,
  errorsOut: 0,
});
const pair = () => ({ bytes: 0, packets: 0 });

/**
 * Where traffic to the internet leaves from in a state of the VPN: through the tunnel, from
 * this computer's own address ("direct"), or not at all ("nowhere": the kill switch).
 */
function leavesBy(info, routing) {
  if (!info || !info.enabled) return info && info.state === 'error' && routing ? 'nowhere' : 'direct';
  if (info.state === 'connected') return 'tunnel';
  if (info.state === 'blocked' || info.state === 'switching') return 'nowhere';
  // waiting for the first tunnel, or after a change that failed: blocked where the firewall
  // or the tunnel's routes still hold it, open otherwise
  return (info.firewall && info.firewall.on) || routing ? 'nowhere' : 'direct';
}

class TunnelMeter extends EventEmitter {
  /**
   * @param {object} o
   * @param {any} o.vpn the VpnController whose tunnel is metered
   * @param {(name: string) => Promise<object|null>} [o.read] the interface's counters (tests replace it)
   * @param {() => number} [o.now]
   * @param {string} [o.platform]
   */
  constructor({ vpn, read = null, now = Date.now, platform = process.platform }) {
    super();
    this.vpn = vpn;
    this.now = now;
    this.platform = platform;
    // (Windows: the helper gives the interface's figures with its own answer)
    this.read =
      read ||
      (platform === 'darwin' ? readDarwin : platform === 'win32' ? (name) => readWindows(vpn, name) : readLinux);
    this.timer = null;
    this.busy = false;
    this.asked = 0; // when the page last asked
    this.ifname = platform === 'darwin' ? null : IFACE; // (macOS: the helper says which utun it is)
    /** @type {{leaves: string, state: string, via: string|null, country: string|null, from: number, to: number|null}[]} */
    this.trail = [];
    this.info = vpn.info();
    this._segment(this.info);
    this._reset();
    this.onStatus = (info) => this._status(info);
    vpn.on('status', this.onStatus);
  }

  /** Forget the totals: the VPN was turned on anew. (The trail stays: it is about the last half hour.) */
  _reset() {
    this.since = this.now();
    this.total = zero(); // since the VPN was turned on
    this.tunnelBase = zero(); // the totals when the tunnel of this moment came up
    this.tunnelSince = null;
    this.peak = { down: 0, up: 0 };
    this.rate = { down: 0, up: 0 };
    this.hist = []; // [{down, up}] bytes per second, oldest first
    this.last = null; // the counters as last read, and when
    this.iface = null;
    this.helperState = 'unasked'; // 'ok' | 'old' | 'missing' | 'unasked'
    this.helperAt = 0;
    this.helperVersion = null;
    this.handshake = null;
    this.countLast = null; // the firewall's counters as the helper last gave them
    this.counts = null; // and what they have grown by since the VPN was turned on
    this.counting = false; // whether the helper gave counts when last asked
    this.keptAt = null; // when a stopped packet was last seen
    // whether this session saw the interface come up: then all it has carried belongs to the
    // session (always so when this app turned the VPN on: there is no interface before a tunnel)
    this.seenDown = !this.vpn.routing;
  }

  /**
   * Read the counters once a second for as long as the VPN is on. (With it off there is
   * nothing to read, and no timer runs.) Tests leave this out and call tick() themselves.
   */
  start() {
    this.auto = true;
    this._timer();
  }

  _timer() {
    const want = !!this.auto && !!this.info.enabled;
    if (want && !this.timer) {
      this.timer = setInterval(() => {
        this.tick().catch(() => {});
      }, SAMPLE_MS);
      this.timer.unref?.();
    } else if (!want && this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  stop() {
    this.auto = false;
    this._timer();
    this.vpn.removeListener('status', this.onStatus);
  }

  _segment(info) {
    const at = this.now();
    const leaves = leavesBy(info, this.vpn.routing);
    const next = {
      leaves,
      state: info.enabled || info.state === 'error' ? info.state : 'off',
      via: leaves === 'tunnel' ? info.via || null : null,
      country: leaves === 'tunnel' ? info.country || null : null,
      from: leaves === 'tunnel' && info.since ? info.since : at,
      to: null,
    };
    const cur = this.trail[this.trail.length - 1];
    if (
      cur &&
      cur.leaves === next.leaves &&
      cur.state === next.state &&
      cur.via === next.via &&
      (leaves !== 'tunnel' || cur.from === next.from)
    )
      return;
    if (cur) cur.to = Math.max(cur.from, Math.min(at, next.from));
    this.trail.push(next);
    this._trim(at);
  }

  _trim(at) {
    while (this.trail.length > 1 && this.trail[0].to !== null && this.trail[0].to < at - TRAIL_MS) this.trail.shift();
    while (this.trail.length > TRAIL_MAX) this.trail.shift();
  }

  _status(info) {
    const was = this.info;
    this.info = info;
    if (info.enabled && !was.enabled) this._reset();
    if (!info.enabled) {
      // turned off: there is no tunnel to have a speed (the half hour of where traffic left from stays)
      this.last = null;
      this.iface = null;
      this.rate = { down: 0, up: 0 };
      this.peak = { down: 0, up: 0 };
      this.hist = [];
    }
    this._timer();
    this._segment(info);
    if (info.state === 'connected' && info.since !== this.tunnelSince) {
      // a new tunnel: its own totals start here, and the helper is asked soon (the handshake)
      this.tunnelSince = info.since;
      this.tunnelBase = { ...this.total };
      this.handshake = null;
      this.helperAt = 0;
    } else if (info.state !== 'connected') {
      this.tunnelSince = null;
      this.handshake = null;
    }
  }

  /** One reading of the counters. Called once a second by start(); tests call it themselves. */
  async tick() {
    if (this.busy) return;
    this.busy = true;
    try {
      const at = this.now();
      this._trim(at);
      if (!this.info.enabled) {
        this.last = null;
        this.iface = null;
        this.rate = { down: 0, up: 0 };
        return;
      }
      await this._helper(at);
      // (Linux: two tunnels may take turns, on umbra0 and umbra1: what both carried)
      const cur = !this.ifname
        ? null
        : this.platform === 'linux' && this.ifname === IFACE
          ? sum(await this.read(IFACE), await this.read('umbra1'))
          : await this.read(this.ifname);
      this._take(cur, this.now());
    } finally {
      this.busy = false;
    }
  }

  _take(cur, at) {
    let d = null;
    if (cur && this.last) {
      const p = this.last.c;
      // (an interface that was taken down and brought up again counts from zero)
      const fresh = FIELDS.some((f) => cur[f] < p[f]);
      d = {};
      for (const f of FIELDS) d[f] = fresh ? cur[f] : cur[f] - p[f];
    } else if (cur) {
      // first sight of the interface: what it has carried so far counts if it came up in this session
      d = {};
      for (const f of FIELDS) d[f] = this.seenDown ? cur[f] : 0;
    }
    if (!cur) {
      this.seenDown = true;
      // (macOS: the tunnel may have come back under another name; the helper knows which)
      if (this.platform === 'darwin' && this.vpn.routing && this.helperState === 'ok')
        this.helperAt = Math.min(this.helperAt, at - HELPER_WATCHED_MS);
    }
    const secs = this.last ? Math.max(0.2, (at - this.last.at) / 1000) : SAMPLE_MS / 1000;
    if (d) {
      const t = this.total;
      t.down += d.rxBytes;
      t.up += d.txBytes;
      t.packetsIn += d.rxPackets;
      t.packetsOut += d.txPackets;
      t.droppedIn += d.rxDropped;
      t.droppedOut += d.txDropped;
      t.errorsIn += d.rxErrors;
      t.errorsOut += d.txErrors;
    }
    this.rate = cur && d && this.last ? { down: d.rxBytes / secs, up: d.txBytes / secs } : { down: 0, up: 0 };
    this.peak = { down: Math.max(this.peak.down, this.rate.down), up: Math.max(this.peak.up, this.rate.up) };
    this.hist.push({ down: Math.round(this.rate.down), up: Math.round(this.rate.up) });
    if (this.hist.length > HISTORY) this.hist.shift();
    this.iface = cur;
    this.last = cur ? { c: cur, at } : null;
  }

  /** Ask the helper for its counts when it is time to: often while someone looks, seldom otherwise. */
  async _helper(at) {
    const watched = at - this.asked < WATCHED_MS;
    const every =
      this.helperState === 'old' || this.helperState === 'missing'
        ? HELPER_OLD_MS
        : watched || !this.helperAt
          ? HELPER_WATCHED_MS
          : HELPER_IDLE_MS;
    if (this.helperAt && at - this.helperAt < every) return;
    this.helperAt = at;
    let r;
    try {
      r = await this.vpn.helper.handle({ op: 'stats' });
    } catch (e) {
      // a helper from before 1.9.0 does not know the question; one that is not there cannot answer
      this.helperState = /unknown/i.test(String(e && e.message)) ? 'old' : 'missing';
      return;
    }
    if (!r || typeof r !== 'object' || !(r.version >= 3)) {
      this.helperState = 'old';
      return;
    }
    this.helperState = 'ok';
    this.helperVersion = r.version;
    if (this.platform === 'darwin')
      this.ifname = typeof r.ifname === 'string' && /^utun\d{1,4}$/.test(r.ifname) ? r.ifname : null;
    this.handshake = Number.isSafeInteger(r.handshake) && r.handshake > 0 ? r.handshake * 1000 : null;
    // (no counts: no firewall is loaded, or its counters cannot be read at this moment. What
    // was counted so far is kept for when they can be read again, and not shown meanwhile.)
    const c = r.counts && typeof r.counts === 'object' ? r.counts : null;
    this.counting = !!c;
    if (!c) return;
    const get = (name) => {
      const x = c[name];
      return x && Number.isSafeInteger(x.packets) && Number.isSafeInteger(x.bytes) && x.packets >= 0 && x.bytes >= 0
        ? { packets: x.packets, bytes: x.bytes }
        : pair();
    };
    const now = { kept: get('kept') };
    for (const k of KINDS) {
      now['in_' + k] = get('in_' + k);
      now['out_' + k] = get('out_' + k);
    }
    // What the counters have grown by since they were last read is added to the session's own
    // figures. The first reading adds nothing (it is where the session starts), and neither
    // does one in which a counter went down: the helper was started again and counts anew.
    const last = this.countLast;
    const anew =
      !last || Object.keys(now).some((k) => now[k].packets < last[k].packets || now[k].bytes < last[k].bytes);
    const since = {};
    for (const k of Object.keys(now)) {
      const had = this.counts ? this.counts[k] : pair();
      since[k] = anew
        ? { ...had }
        : { packets: had.packets + now[k].packets - last[k].packets, bytes: had.bytes + now[k].bytes - last[k].bytes };
    }
    if (this.counts && since.kept.packets > this.counts.kept.packets) this.keptAt = at;
    this.counts = since;
    this.countLast = now;
  }

  /** Everything the page shows, as plain data. Asking marks the page as being looked at. */
  snapshot() {
    const at = this.now();
    this.asked = at;
    const info = this.info;
    const t = this.total;
    const b = this.tunnelBase;
    const connected = info.enabled && info.state === 'connected';
    const from = at - TRAIL_MS;
    return {
      at,
      enabled: !!info.enabled,
      state: info.enabled || info.state === 'error' ? info.state : 'off',
      // (circuits, 1.17.0: how many tunnels at once, and how many have one now)
      circuits: Number.isInteger(info.circuits) ? info.circuits : 1,
      circuitsUp: Number.isInteger(info.circuitsUp) ? info.circuitsUp : connected ? 1 : 0,
      circuitsWanted: Number.isInteger(info.circuitsWanted) ? info.circuitsWanted : 1,
      circuitList: Array.isArray(info.circuitList)
        ? info.circuitList.map((c) => ({ up: !!c.up, path: (c.path || []).map((x) => String(x).slice(0, 2)) }))
        : [],
      circuitsWhy: typeof info.circuitsWhy === 'string' ? info.circuitsWhy : null,
      leaves: leavesBy(info, this.vpn.routing),
      killSwitch: !!info.killSwitch,
      tunnel: connected
        ? {
            via: info.via || null,
            country: info.country || null,
            host: info.webhostHost || null,
            ip: info.webhostIp || null,
            hostAddr: info.webhostAddr || null,
            ...(info.entry ? { entry: info.entry } : {}), // (two hops: ip and host above are the entry's, country and hostAddr the exit's)
            ...(info.middle ? { middle: info.middle } : {}), // (three hops: the one between, and its country)
            since: info.since || null,
            expires: info.expires || null,
            handshake: this.handshake,
            down: t.down - b.down,
            up: t.up - b.up,
            packetsIn: t.packetsIn - b.packetsIn,
            packetsOut: t.packetsOut - b.packetsOut,
          }
        : null,
      rate: {
        down: Math.round(this.rate.down),
        up: Math.round(this.rate.up),
        peakDown: Math.round(this.peak.down),
        peakUp: Math.round(this.peak.up),
      },
      history: this.hist.slice(),
      session: info.enabled ? { since: this.since, ...t } : null,
      iface: info.enabled && this.iface ? { ...this.iface } : null,
      kinds:
        info.enabled && this.counts && this.counting
          ? Object.fromEntries(
              KINDS.map((k) => [k, { down: { ...this.counts['in_' + k] }, up: { ...this.counts['out_' + k] } }]),
            )
          : null,
      kept: info.enabled && this.counts && this.counting ? { ...this.counts.kept, last: this.keptAt } : null,
      // why there are no counts by kind, when there are none: 'ok' with kinds === null means the
      // helper has no firewall loaded here (macOS, or a system without nftables)
      helper: this.helperState,
      trailMs: TRAIL_MS,
      trail: this.trail
        .filter((s) => s.to === null || s.to > from)
        .map((s) => ({ ...s, from: Math.max(s.from, from) })),
    };
  }
}

module.exports = { TunnelMeter, parseNetstat, readLinux, leavesBy, IFACE, TRAIL_MS, HISTORY };
