'use strict';
/**
 * Network traffic reports, for the website's live map.
 *
 * Once a minute each validator or webhost sends a small signed summary of its own
 * traffic: bytes sent and received on its peer links, VPN tunnel bytes it relayed,
 * and how many bytes it sent to peers in each country (as the peers declared it
 * with --region). Nodes that set no region are counted but not placed on the map.
 *
 * Privacy: wallets never report, so customers never appear. Regions are
 * self-declared and country-level. Reports carry no IP addresses. Cells of the private
 * route (network/route.js) are left out of every figure: a report is public and by the
 * minute, and a cell is large enough to show in it, so with them counted anyone could read
 * off the reports which webhost passed a cell to which, and when.
 *
 * Version 2 reports add the node's cover traffic: decoy website visits (`cover`) and the
 * padding and chaff on its disguised links (`chaff`), so the website can show how much of
 * the network's traffic is cover and whether private traffic is covered. Version 1
 * reports (older nodes) still count, as nodes with no cover.
 *
 * Trust: a report is signed by the node's key and tied to its staked wallet the same
 * way the node proves it in its handshake; reports from wallets that are not staked
 * validators or webhosts are ignored. Figures are still self-reported: a staked
 * operator could exaggerate its own numbers, so the map is a picture, not a proof.
 */
const C = require('../core/crypto');
const { canonical, verifySig, PARAMS } = require('../core/chain');

const REPORT_EVERY_MS = 60_000;
const KEEP_MS = 3 * 60_000; // a node that stops reporting drops off after this
const MAX_NODES = 2000;
const HISTORY_POINTS = 1440; // one per minute: 24 hours
const REGION_RE = /^[A-Z]{2}$/;
const MAX_BYTES = 1e13;
const MAX_VIA = 80; // peers named in one report
const NODE_RE = /^umb1[0-9a-f]{40}$/; // a node ID (the address of its network key)

const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(String(s), 'base64'));
const bodyOf = (r) => {
  const b = {
    v: r.v,
    chainId: r.chainId,
    node: r.node,
    wallet: r.wallet,
    region: r.region,
    t: r.t,
    window: r.window,
    up: r.up,
    down: r.down,
    tunnel: r.tunnel,
    tunnels: r.tunnels,
    peers: r.peers,
    links: r.links,
  };
  if (r.v >= 2) {
    b.cover = r.cover;
    b.chaff = r.chaff;
  }
  if (r.v === 3) b.via = r.via;
  return b;
};
const msgOf = (body) => C.hash('umbra-netstat:' + canonical(body));

/** Builds this node's report from the change in its peer-link counters since the last one. */
class Reporter {
  /** coverBytes(): this node's decoy website bytes so far (core/cover-traffic stats) */
  /**
   * isOperator(wallet): whether a wallet is a staked validator or a webhost. Bytes to a peer
   * whose country this node doesn't know are listed by that peer's node ID (`via`) when the
   * peer is such an operator, so the API node can place both ends (it has the country
   * database; the reporting node needs none). Operators report themselves anyway, so this
   * names no one new. Any other peer (a customer's wallet app) is never named: its bytes
   * count under '??'.
   */
  constructor({ chainId, p2p, wallet, region, tunnelsOpen = () => 0, coverBytes = () => 0, isOperator = () => false }) {
    Object.assign(this, {
      chainId,
      p2p,
      wallet,
      region: REGION_RE.test(region || '') ? region : null,
      tunnelsOpen,
      coverBytes,
      isOperator,
    });
    this.prevCover = coverBytes();
    this.prev = new Map(); // peer id -> counters at the last report
    this.last = Date.now();
    this.walletSig = null;
  }

  report(now = Date.now()) {
    const window = Math.max(1, Math.round((now - this.last) / 1000));
    this.last = now;
    let up = 0;
    let down = 0;
    let tunnel = 0;
    let chaff = 0;
    const links = {};
    let via = {};
    const seen = new Map();
    for (const p of this.p2p.peers.values()) {
      const was = this.prev.get(p.id) || { i: 0, o: 0, ti: 0, to: 0, co: 0, sock: p };
      const fresh = was.sock !== p; // reconnected: counters restarted
      // (without the cells of the private route: see the top of this file)
      const bytesIn = p.bytesIn - (p.cellIn || 0);
      const bytesOut = p.bytesOut - (p.cellOut || 0);
      const d = {
        // (never below zero: a cell that was still arriving when the last report was made is
        // taken off in full once it is in)
        i: Math.max(0, bytesIn - (fresh ? 0 : was.i)),
        o: Math.max(0, bytesOut - (fresh ? 0 : was.o)),
        ti: p.tunnelIn - (fresh ? 0 : was.ti),
        to: p.tunnelOut - (fresh ? 0 : was.to),
        co: (p.coverOut || 0) - (fresh ? 0 : was.co || 0),
      };
      up += d.o;
      down += d.i;
      tunnel += d.ti + d.to;
      chaff += d.co;
      const cc = p.region || p.country || null; // declared, or from its address (network/geoip.js)
      if (cc) links[cc] = (links[cc] || 0) + d.o;
      else if (p.wallet && NODE_RE.test(p.id || '') && p.id !== this.p2p.id && this.isOperator(p.wallet))
        via[p.id] = (via[p.id] || 0) + d.o;
      else links['??'] = (links['??'] || 0) + d.o;
      seen.set(p.id, { i: bytesIn, o: bytesOut, ti: p.tunnelIn, to: p.tunnelOut, co: p.coverOut || 0, sock: p });
    }
    this.prev = seen;
    // at most MAX_VIA peers by name: the busiest; the rest count as unplaced
    const named = Object.entries(via).filter(([, b]) => b > 0);
    if (named.length > MAX_VIA) {
      named.sort((a, b) => b[1] - a[1]);
      for (const [, b] of named.slice(MAX_VIA)) links['??'] = (links['??'] || 0) + b;
    }
    via = Object.fromEntries(named.slice(0, MAX_VIA));
    const coverNow = this.coverBytes();
    const cover = Math.max(0, coverNow - this.prevCover);
    this.prevCover = coverNow;
    const body = {
      v: 3,
      chainId: this.chainId,
      node: this.p2p.id,
      wallet: this.wallet.address,
      region: this.region,
      t: now,
      window,
      up,
      down,
      tunnel,
      tunnels: this.tunnelsOpen(),
      peers: this.p2p.peers.size,
      links,
      cover,
      chaff: Math.min(chaff, up),
      via,
    };
    if (!this.walletSig)
      this.walletSig = b64(C.provider().dsa.sign(this.wallet.secretKey, C.hash('umbra-node-wallet:' + this.p2p.id)));
    return {
      ...body,
      dsaPub: b64(this.p2p.identity.publicKey),
      walletSig: this.walletSig,
      sig: b64(C.provider().dsa.sign(this.p2p.identity.secretKey, msgOf(body))),
    };
  }
}

/** Checks a report: shape, both signatures, and that its wallet is a staked operator. */
function checkReport(r, { chainId, state, now = Date.now() }) {
  if (!r || typeof r !== 'object' || ![1, 2, 3].includes(r.v) || r.chainId !== chainId) return false;
  const num = (x) => Number.isFinite(x) && x >= 0 && x <= MAX_BYTES;
  if (r.v >= 2 && (!num(r.cover) || !num(r.chaff) || r.chaff > r.up)) return false;
  if (r.v === 3) {
    if (!r.via || typeof r.via !== 'object' || Array.isArray(r.via)) return false;
    const ids = Object.keys(r.via);
    if (ids.length > MAX_VIA || !ids.every((k) => NODE_RE.test(k) && k !== r.node && num(r.via[k]))) return false;
  }
  if (
    ![r.up, r.down, r.tunnel].every(num) ||
    !Number.isInteger(r.tunnels) ||
    r.tunnels < 0 ||
    r.tunnels > 1e6 ||
    !Number.isInteger(r.peers) ||
    r.peers < 0 ||
    r.peers > 10_000
  )
    return false;
  if (
    !Number.isInteger(r.window) ||
    r.window < 1 ||
    r.window > 900 ||
    !Number.isInteger(r.t) ||
    Math.abs(now - r.t) > 5 * 60_000
  )
    return false;
  if (r.region !== null && !(typeof r.region === 'string' && REGION_RE.test(r.region))) return false;
  if (!r.links || typeof r.links !== 'object' || Array.isArray(r.links)) return false;
  const keys = Object.keys(r.links);
  if (keys.length > 80 || !keys.every((k) => (k === '??' || REGION_RE.test(k)) && num(r.links[k]))) return false;
  if (
    typeof r.dsaPub !== 'string' ||
    typeof r.sig !== 'string' ||
    typeof r.walletSig !== 'string' ||
    r.dsaPub.length > 8000 ||
    r.sig.length > 8000 ||
    r.walletSig.length > 8000
  )
    return false;
  // a staked validator or webhost, whose key the chain already knows
  const walletKey = state.pubkeys.get(r.wallet);
  if (!walletKey) return false;
  if (state.stake(r.wallet) < (state.minStake ?? PARAMS.MIN_VALIDATOR_STAKE) && !state.webhosts.has(r.wallet))
    return false;
  try {
    const dsaPub = unb64(r.dsaPub);
    if (C.addressFromPub(dsaPub) !== r.node) return false;
    if (!verifySig(C.fromHex(walletKey), C.hash('umbra-node-wallet:' + r.node), unb64(r.walletSig))) return false;
    return verifySig(dsaPub, msgOf(bodyOf(r)), unb64(r.sig));
  } catch (_) {
    return false;
  }
}

/** Latest report per node, plus a per-minute history of total throughput. */
class TrafficBook {
  constructor() {
    this.latest = new Map(); // node -> report
    this.history = []; // {t, bps, tunnelBps, coverBps, nodes}
  }

  add(r) {
    const old = this.latest.get(r.node);
    if (old && old.t >= r.t) return false;
    this.latest.set(r.node, bodyOf(r));
    if (this.latest.size > MAX_NODES) {
      // (the oldest report: one pass, not a sort of all of them)
      let oldest = null;
      for (const x of this.latest.values()) if (!oldest || x.t < oldest.t) oldest = x;
      this.latest.delete(oldest.node);
    }
    return true;
  }

  _fresh(now) {
    for (const [k, r] of this.latest) if (now - r.t > KEEP_MS) this.latest.delete(k);
    return [...this.latest.values()];
  }

  /** Called once a minute: one point of history. */
  tick(now = Date.now()) {
    const rs = this._fresh(now);
    const bps = rs.reduce((t, r) => t + r.up / r.window, 0);
    const tunnelBps = rs.reduce((t, r) => t + r.tunnel / 2 / r.window, 0);
    const c = coverOf(rs);
    this.history.push({
      t: now,
      bps: Math.round(bps),
      tunnelBps: Math.round(tunnelBps),
      coverBps: Math.round(c.coverBps),
      totalBps: Math.round(c.totalBps),
      nodes: rs.length,
    });
    if (this.history.length > HISTORY_POINTS) this.history.splice(0, this.history.length - HISTORY_POINTS);
  }

  /**
   * What the website's map shows. Bytes are per second, averaged over each node's last minute.
   * placeOf(node): a country for a node whose report has none (from its address, when this
   * node knows it: network/geoip.js); only the code is used, never the address.
   */
  snapshot(now = Date.now(), placeOf = null) {
    const rs = this._fresh(now);
    const regions = new Map();
    const links = new Map();
    let unplaced = 0;
    let tunnels = 0;
    // every report's country first (declared, or from this node's link to it), so a link
    // named by node ID (`via`) can be placed at both ends
    const placed = rs.map((r0) => {
      const guess = !r0.region && placeOf ? placeOf(r0.node) : null;
      return guess && REGION_RE.test(guess) ? { ...r0, region: guess } : r0;
    });
    const regionOf = new Map(placed.filter((r) => r.region).map((r) => [r.node, r.region]));
    const addLink = (a, b, bps) => {
      const key = a < b ? a + '-' + b : b + '-' + a; // both directions on one line
      links.set(key, (links.get(key) || 0) + bps);
    };
    for (const r of placed) {
      tunnels += r.tunnels;
      if (!r.region) {
        unplaced++;
      } else {
        const g = regions.get(r.region) || { cc: r.region, nodes: 0, upBps: 0, downBps: 0, tunnelBps: 0 };
        g.nodes++;
        g.upBps += r.up / r.window;
        g.downBps += r.down / r.window;
        g.tunnelBps += r.tunnel / 2 / r.window;
        regions.set(r.region, g);
        for (const [cc, bytes] of Object.entries(r.links)) {
          if (cc === '??' || !bytes) continue;
          addLink(r.region, cc, bytes / r.window);
        }
        for (const [id, bytes] of Object.entries(r.via || {})) {
          if (!bytes) continue;
          const g = placeOf ? placeOf(id) : null;
          const cc = regionOf.get(id) || (g && REGION_RE.test(g) ? g : null);
          if (cc) addLink(r.region, cc, bytes / r.window);
        }
      }
    }
    const round = (x) => Math.round(x);
    const day = this.history.filter((h) => now - h.t <= 24 * 3600_000);
    const c = coverOf(rs);
    return {
      updated: now,
      window: 60,
      totals: {
        bps: round(rs.reduce((t, r) => t + r.up / r.window, 0)),
        tunnelBps: round(rs.reduce((t, r) => t + r.tunnel / 2 / r.window, 0)),
        bytes24h: round(day.reduce((t, h) => t + h.bps * 60, 0)),
        nodes: rs.length,
        placed: rs.length - unplaced,
        unplaced,
        tunnels,
      },
      cover: {
        coverBps: round(c.coverBps),
        decoyBps: round(c.decoyBps),
        chaffBps: round(c.chaffBps),
        privateBps: round(c.privateBps),
        chainBps: round(c.chainBps),
        totalBps: round(c.totalBps),
        share: c.totalBps ? +(c.coverBps / c.totalBps).toFixed(4) : 0, // cover's part of all traffic
        perPrivate: c.privateBps ? +(c.coverBps / c.privateBps).toFixed(2) : null, // cover bytes per private byte
        status:
          c.privateBps === 0
            ? c.coverBps > 0
              ? 'covered'
              : 'idle'
            : c.coverBps >= c.privateBps
              ? 'covered'
              : c.coverBps >= c.privateBps / 4
                ? 'partly'
                : 'uncovered',
        reporting: c.v2, // nodes whose reports include their cover (newer versions)
        coverDay: round(day.reduce((t, h) => t + (h.coverBps || 0) * 60, 0)),
        totalDay: round(day.reduce((t, h) => t + (h.totalBps || h.bps) * 60, 0)),
      },
      regions: [...regions.values()]
        .map((g) => ({ ...g, upBps: round(g.upBps), downBps: round(g.downBps), tunnelBps: round(g.tunnelBps) }))
        .sort((a, b) => b.upBps - a.upBps),
      links: [...links.entries()]
        .map(([k, bps]) => {
          const [a, b] = k.split('-');
          return { a, b, bps: round(bps) };
        })
        .filter((l) => l.bps > 0)
        .sort((x, y) => y.bps - x.bps)
        .slice(0, 300),
      history: this.history.slice(-120),
      note: 'Self-reported once a minute by staked validators and webhosts. Wallets never report. Countries are declared by node operators.',
    };
  }
}

/**
 * The network's traffic split into cover and the rest, bytes per second:
 *   decoy   = decoy website visits      chaff = padding and chaff on disguised links
 *   private = VPN tunnel traffic        chain = the rest of the peer traffic
 *   total   = everything nodes sent: peer links plus decoy visits
 */
function coverOf(rs) {
  let decoy = 0;
  let chaff = 0;
  let priv = 0;
  let up = 0;
  let v2 = 0;
  for (const r of rs) {
    const w = r.window;
    up += r.up / w;
    priv += r.tunnel / 2 / w;
    if (r.v >= 2) {
      v2++;
      decoy += r.cover / w;
      chaff += r.chaff / w;
    }
  }
  const chain = Math.max(0, up - chaff - priv);
  return {
    decoyBps: decoy,
    chaffBps: chaff,
    coverBps: decoy + chaff,
    privateBps: priv,
    chainBps: chain,
    totalBps: up + decoy,
    v2,
  };
}

module.exports = { Reporter, checkReport, TrafficBook, coverOf, msgOf, bodyOf, REPORT_EVERY_MS, REGION_RE };
