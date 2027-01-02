'use strict';
/**
 * Client side of the system-wide VPN. Talks to the privileged helper over its local
 * socket (or directly to an in-process helper in tests / when already root).
 *
 *  enable(): turn the system VPN mode on; tunnels from now on carry all traffic
 *  onTunnel(): a chance tunnel opened - route traffic through that webhost
 *  onTunnelClosed(): block traffic until the next tunnel; without the kill switch for a
 *                    minute at most, then take the interface down so traffic goes direct
 *
 * While a tunnel is exchanged for the next one, nothing leaves around them: the interface, its
 * routes and the firewall stay, and only the peer behind the interface changes. In the moment
 * without a peer a packet is dropped, not sent another way.
 *
 * What stays outside the tunnel: Umbra's own links. The tunnel is for the computer's other
 * traffic. A node shows its peers which wallet runs it, and a public payment shows its
 * sender to everyone: either of them coming out of a webhost's VPN would tell whoever sees
 * it there which wallet is browsing through that webhost at that moment, and tie everything
 * else leaving the same exit to it. So the addresses of this node's peers are routed around
 * the tunnel, and the controller can say at any moment which addresses those are:
 *
 *  inside(host)       whether traffic to host goes into the tunnel now (vpn/outside.js asks
 *                     this before a link says who it is, and per payment)
 *  keepOutside(hosts) route more addresses around the tunnel while it is up
 *  'routes' event     the addresses that will be outside after the change that is about to
 *                     be made: links to any other address are closed before it is made
 *
 * The answers lean one way. While a change of routes is being made, or after one has failed
 * partway, an address counts as outside only if it is outside both before and after.
 *
 * The firewall (Linux: nftables; macOS from helper version 4: pf; Windows: the Windows Filtering
 * Platform, deploy/vpn/windows). Routes decide where a packet
 * goes; the helper's firewall decides whether it may leave at all (scripts/vpn-helper.js):
 * into the tunnel, to the local network, or to an Umbra node this node is linked to, by
 * address and port. It goes on with the tunnel, and with the kill switch it goes on at once
 * and stays: before the first tunnel, between tunnels, until the VPN is turned off.
 *
 *  guarded            whether the firewall is loaded now
 *  permits            set by vpn/outside.js: the links it must let through, asked for
 *                     whenever the helper is told about the firewall
 *  permit()           tell the helper that those links have changed
 *  tidy()             at start: clear away what an earlier run of this app left behind
 *
 * With an older helper there is no firewall and everything works as it did:
 * on routes alone. info().firewall says which it is, and why.
 */
const net = require('net');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');
const wg = require('./wireguard');
const { resolve4, known } = require('../p2p/dns-cache');

// The kill switch goes on as soon as this many nodes can be found without DNS. (Every moment until then
// traffic goes out as it did before: with the addresses known from before there is none.)
const FIRST_NAMES = 4;

const SOCKS = { darwin: '/var/run/umbra-vpn.sock', win32: '\\\\.\\pipe\\umbra-vpn' }; // (Windows: a named pipe)
const DEFAULT_SOCK = process.env.UMBRA_VPN_SOCK || SOCKS[process.platform] || '/run/umbra-vpn.sock';

const HOLD_MS = 60_000; // without the kill switch: how long traffic waits for the next tunnel before it goes out directly

class SocketHelper {
  constructor(sockPath = DEFAULT_SOCK) {
    this.sockPath = sockPath;
  }
  handle(cmd) {
    return new Promise((resolve, reject) => {
      const s = net.connect(this.sockPath);
      let buf = '';
      const t = setTimeout(() => {
        s.destroy();
        reject(new Error('VPN helper did not answer'));
      }, 25_000);
      s.on('connect', () => s.write(JSON.stringify(cmd) + '\n'));
      s.on('data', (d) => {
        buf += d;
        const i = buf.indexOf('\n');
        if (i < 0) return;
        clearTimeout(t);
        s.end();
        const r = JSON.parse(buf.slice(0, i));
        r.ok ? resolve(r) : reject(new Error(r.error));
      });
      s.on('error', (e) => {
        clearTimeout(t);
        reject(e.code === 'ENOENT' || e.code === 'ECONNREFUSED' ? new Error('helper-missing') : e);
      });
    });
  }
}

/** IPv4 text -> number. */
const num = (ip) => ip.split('.').reduce((n, o) => n * 256 + +o, 0);

/**
 * Whether an IPv4 address is this computer itself or on a network it is attached to directly
 * (loopback, the home or office network). Traffic to those never enters the tunnel: their own
 * routes are narrower than any route the tunnel gets, as long as no address inside such a
 * network is ever routed around the tunnel one by one, which is why these are never put on
 * that list.
 */
let nets = { at: 0, list: [] };
function attached(ip) {
  if (ip.startsWith('127.')) return true;
  const now = Date.now();
  if (now - nets.at > 2000) {
    const list = [];
    for (const addrs of Object.values(os.networkInterfaces()))
      for (const a of addrs || []) {
        if (a.family !== 'IPv4' || !a.cidr) continue;
        const [base, len] = a.cidr.split('/');
        list.push([num(base), 2 ** (32 - +len)]);
      }
    nets = { at: now, list };
  }
  const n = num(ip);
  return nets.list.some(([base, size]) => Math.floor(n / size) === Math.floor(base / size));
}

/**
 * A name for an app's data folder, for the helper to keep with what that app turns on. It is
 * the same on every run with that folder and different for another one, which is all that
 * is asked of it: nothing depends on it being secret.
 */
const ownerOf = (dataDir) =>
  nodeCrypto
    .createHash('sha256')
    .update('umbra-vpn-owner\0' + path.resolve(String(dataDir)))
    .digest('hex')
    .slice(0, 16);

class VpnController extends EventEmitter {
  /**
   * @param {{helper?: any, dnsServer?: string, local?: (ip: string) => boolean}} [o]
   *   local: which addresses never enter a tunnel (tests replace it)
   */
  constructor({
    helper = new SocketHelper(),
    dnsServer = '1.1.1.1',
    local = attached,
    owner = null,
    firewall = true,
    holdMs = HOLD_MS,
    names = null,
    platform = process.platform,
    circuits = 1,
  } = {}) {
    super();
    this.helper = helper;
    this.dnsServer = dnsServer;
    this.local = local;
    // a name for this app's data folder (hex): the helper keeps it with what this app turns
    // on, so that the next run can tell its own leftovers from another Umbra app's tunnel
    this.owner = owner;
    this.names = names; // this app's own DNS server (vpn/dns.js), or null: DNS goes to the webhost's choice of server
    this.platform = platform;
    this.ownDns = false; // whether this computer's DNS ends there now
    this.dnsWhy = null; // why not, where that is known
    this.firewall = firewall !== false; // false: never ask the helper for its firewall
    // the helper's firewall as the helper last described it
    this.fw = { available: false, on: false, reason: null, dnsBy: null };
    this.armed = false; // the firewall was asked to stay without a tunnel (kill switch)
    /** @type {() => {nodes: string[], inbound: string[]}} */
    this.permits = () => ({ nodes: [], inbound: [] });
    this.permitted = null; // the lists the helper has, as text
    /** @type {Promise<boolean>|null} */
    this.tidying = null; // tidy() under way
    this.holdMs = holdMs;
    this.holding = null; // the timer of that wait
    this.stood = false; // the interface is up, with a tunnel behind it or between two
    this.taking = 0; // onTunnel() under way: a tunnel that closes meanwhile is the one before
    this.enabled = false;
    this.killSwitch = false;
    this.keys = wg.genKeypair(); // the tunnel's WireGuard key: a new one for each tunnel (onTunnel)
    this.helperVersion = null; // what the helper said it is
    this.helperTurns = false; // the helper keeps two tunnels side by side ("take", Linux, version 7)
    this.helperCircuits = 1; // how many circuits the helper can run at once (Linux with nftables: 3; 1.17.0)
    this.wantCircuits = Number.isInteger(circuits) ? Math.max(1, Math.min(circuits, 5)) : 1; // how many tunnels at once (network.json "vpnCircuits")
    this.lanes = []; // per circuit after the first: { up, label, allowed } (the first is this object's own state)
    this.shareKey = nodeCrypto.randomBytes(32); // which circuit each block of addresses goes through: drawn anew each time the VPN turns on
    // two webhosts to a tunnel (network/net-mesh.js, "Two hops"): the entry sees this computer,
    // the exit sees the traffic
    this.twoHop = false;
    this.threeHop = false; // three webhosts (network/net-mesh.js, "Three hops"): entry, middle, exit
    this.pad = false; // padding against traffic patterns (network/front.js)
    this.why = null; // why no tunnel can open right now, where that is known
    this.status = { state: 'off', via: null, since: null, error: null };
    this.routing = false; // the tunnel interface is up, or may be: its routes decide what goes where
    this.excluded = []; // IPv4 addresses that are certainly routed around the tunnel while it is
    this.peer = null; // the tunnel's WireGuard peer as last given to the helper
    this.changing = Promise.resolve(); // changes of routes, one after another
    this.turning = Promise.resolve(); // on and off, one after another: the last one asked for is what stays
  }

  /**
   * Whether traffic to this address goes into the tunnel right now, or (kill switch, between
   * two tunnels) nowhere. False while the tunnel interface is down: then everything goes out
   * directly.
   */
  inside(host) {
    if (!this.routing) return false;
    // (a name is judged by the address it last resolved to; one that never resolved, and any
    // IPv6 address, counts as inside: only IPv4 addresses are ever routed around the tunnel)
    const ip = known(String(host || ''));
    if (!ip) return true;
    return !this.local(ip) && !this.excluded.includes(ip);
  }

  /** Whether the helper's firewall is loaded: then a link needs its say-so as well as a route. */
  get guarded() {
    return this.fw.on;
  }

  /** Take what the helper said about its firewall (every answer of a helper that has one says). */
  _note(r) {
    if (!r) return r;
    if (r.guard)
      this.fw = {
        available: !!r.guard.available,
        on: !!r.guard.on,
        reason: r.guard.error || r.guard.reason || null,
        dnsBy: r.dnsBy !== undefined ? r.dnsBy : this.fw.dnsBy,
      };
    return r;
  }

  /**
   * Send the helper a command that sets up or changes the firewall, with the lists of links
   * it must let through (when the helper has a firewall to put them in), and remember what
   * it has been given once it has answered.
   */
  async _send(cmd) {
    let lists = {};
    let key = null;
    if (this.firewall && this.fw.available) {
      lists = this.permits();
      key = JSON.stringify(lists);
    }
    const r = this._note(await this.helper.handle({ ...cmd, ...lists }));
    if (key !== null) this.permitted = key;
    return r;
  }

  /**
   * The links this node has, or is about to open, have changed: tell the firewall. Resolves
   * true once it lets exactly those through (or there is no firewall to tell), false when
   * the helper could not be told, and the caller then leaves the new link alone.
   */
  permit() {
    const run = async () => {
      if (!this.guarded) return true;
      const l = this.permits();
      const key = JSON.stringify(l);
      if (key === this.permitted) return true;
      this._note(await this.helper.handle({ op: 'nodes', ...l }));
      this.permitted = key;
      return true;
    };
    const p = this.changing.then(run, run).catch(() => false);
    this.changing = p;
    return p;
  }

  /**
   * What an earlier run of this app left in the helper when it ended without turning the VPN
   * off (it crashed, or was killed): a tunnel that leads nowhere, or a firewall that blocks
   * everything, with the app saying "off". Cleared away once, at start. Another Umbra app's
   * tunnel is left alone: only what carries this app's name, or was left by a helper that
   * was itself killed and belongs to nobody.
   */
  tidy() {
    const run = async () => {
      if (this.enabled || !this.platformSupported()) return false;
      let st;
      try {
        st = this._note(await this.helper.handle({ op: 'status' }));
      } catch (_) {
        return false;
      }
      const g = st.guard || {};
      if (!st.up && !g.on) return false;
      if (st.owner ? st.owner !== this.owner : !g.adopted) return false;
      if (this.enabled) return false;
      this._note(await this.helper.handle({ op: 'down', disarm: true }));
      return true;
    };
    // (enable() waits for this: a clearing-away still under way must not take down what is turned on next)
    this.tidying = run();
    return this.tidying;
  }

  /** Whether this address is outside a tunnel whose list of addresses routed around it is `list` (as given with 'routes'). */
  outsideWith(list, host) {
    const ip = known(String(host || ''));
    return !!ip && (this.local(ip) || list.includes(ip));
  }

  /**
   * Route these hosts around the tunnel from now on (this node is about to open a link to
   * them). Resolves true once every one of them is outside; false when that can't be done
   * right now (no room left in the list, or the kill switch is waiting for its next tunnel),
   * and the caller then leaves the link alone.
   */
  keepOutside(hosts) {
    const run = async () => {
      const ips = [];
      for (const h of hosts) {
        const ip = await resolve4(h);
        if (this.inside(ip) && !ips.includes(ip)) ips.push(ip);
      }
      if (!ips.length) return true;
      if (this.status.state !== 'connected' || !this.peer) return false;
      if (this.excluded.length + ips.length > wg.MAX_EXCLUDED) return false;
      const excluded = [...this.excluded, ...ips];
      // (until the helper has answered, the new addresses still count as inside)
      await this._send({ op: 'set-peer', peer: { ...this.peer, allowed: wg.allowedExcludingAll(excluded) } });
      this.excluded = excluded;
      this._set({ ...this.status, outside: excluded.length });
      return true;
    };
    const p = this.changing.then(run, run).catch(() => false);
    this.changing = p;
    return p;
  }

  platformSupported() {
    return ['linux', 'darwin', 'win32'].includes(process.platform);
  }

  async probe() {
    if (!this.platformSupported()) return { helper: false, reason: 'unsupported-os' };
    try {
      const st = await this.helper.handle({ op: 'status' });
      this.helperVersion = st.version || 1;
      this.helperTurns = !!st.turns;
      this.helperCircuits = Number.isInteger(st.circuits) && st.circuits > 0 ? st.circuits : 1;
      if (st.guard) this._note(st);
      // (a helper from before the firewall: it works as it always did, and can be installed again for the rest)
      else this.fw = { available: false, on: false, reason: 'old-helper', dnsBy: null };
      // (Windows: the helper is there, and WireGuard, which the person installs, is not)
      return { helper: true, version: st.version || 1, ...(st.wireguard === false ? { wireguard: false } : {}) };
    } catch (e) {
      return { helper: false, reason: e.message };
    }
  }

  /**
   * hosts: the Umbra nodes this node may turn to (seeds, webhosts). With the kill switch
   * their names are looked up now, while that is still possible: once the firewall is on
   * and no tunnel is up there is no DNS, and the wallet has to find its first webhost by
   * the addresses it remembers (p2p/dns-cache.js).
   */
  /** The firewall was put up for this controller before it was there (src/app/always-on.js). */
  takeOver() {
    this.fw = { ...this.fw, available: true, on: true, reason: null };
    this.armed = true;
  }
  /** Look up the names that are not known yet; over as soon as `enough` of all of them are, or after ms. */
  _learn(names, enough, ms) {
    const have = () => names.filter((h) => known(h)).length;
    const need = Math.min(enough, names.length);
    if (have() >= need) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ms);
      const done = () => {
        clearTimeout(timer);
        resolve(undefined);
      };
      const asked = names
        .filter((h) => !known(h))
        .map((h) =>
          resolve4(h)
            .then(() => have() >= need && done())
            .catch(() => {}),
        );
      Promise.all(asked).then(done);
    });
  }
  /** One step on the way, in words, for the app's console. */
  _say(text, bad = false) {
    this.emit('step', text, bad);
  }
  _turn(run) {
    const p = this.turning.then(run);
    this.turning = p.catch(() => {});
    return p;
  }
  enable(o) {
    return this._turn(() => this._enable(o));
  }
  disable() {
    this.enabled = false; // (at once: no tunnel that opens now is taken)
    return this._turn(() => this._disable());
  }
  async _enable({ killSwitch = false, twoHop = false, threeHop = false, pad = false, circuits = this.wantCircuits, hosts = [] } = {}) {
    if (!this.platformSupported()) throw new Error('The system-wide VPN works on Windows, macOS and Linux');
    if (this.tidying) await this.tidying.catch(() => {});
    const p = await this.probe();
    if (!p.helper) throw new Error('helper-missing');
    if (p.wireguard === false)
      throw new Error(
        'WireGuard for Windows is not installed. Get it from wireguard.com/install, then turn the VPN on again',
      );
    this.enabled = true;
    this.killSwitch = !!killSwitch;
    this.twoHop = !!twoHop;
    this.wantCircuits = Number.isInteger(circuits) ? Math.max(1, Math.min(circuits, 5)) : 1;
    this.lanes = [];
    this.shareKey = nodeCrypto.randomBytes(32);
    this.threeHop = !!twoHop && !!threeHop;
    this.pad = pad === 'off' ? 'off' : !!pad; // (light padding unless 'off'; true: stronger)
    this.why = null;
    this._say(
      `Turning the VPN on: ${this.threeHop ? 'three hops' : this.twoHop ? 'two hops' : 'one hop'}, kill switch ${this.killSwitch ? 'on' : 'off'}`,
    );
    if (this.killSwitch && this.firewall && this.fw.available) {
      const names = [...new Set(hosts)].filter(Boolean).slice(0, 64);
      await this._learn(names, FIRST_NAMES, 4000);
      try {
        await this._send({ op: 'guard', on: true, ...(this.owner ? { owner: this.owner } : {}) });
        this.armed = this.fw.on;
        if (this.armed) this._say('Kill switch is up: nothing leaves this computer around the tunnel');
      } catch (e) {
        this._say(`The firewall did not come up, so the kill switch holds between tunnels only: ${e.message}`, true);
        // (no firewall after all: the kill switch works on routes, between tunnels, as it did)
        this.fw = { available: false, on: false, reason: e.message, dnsBy: null };
      }
    }
    this._set({ state: 'waiting', via: null, since: null, error: null });
    return this.info();
  }

  /** Take the tunnel interface down. Whether it is down afterwards is what the helper says, not what was hoped. */
  async _down() {
    // (disarm: the firewall goes too, unless the kill switch is holding it between two tunnels)
    const disarm = !this.enabled || !this.killSwitch;
    try {
      this._note(await this.helper.handle({ op: 'down', disarm }));
      this.routing = false;
      this.stood = false;
      if (disarm) this.armed = false;
    } catch (e) {
      try {
        this.routing = !!(await this.helper.handle({ op: 'status' })).up;
      } catch (_) {
        /* the helper cannot be asked: whatever was true still is */
      }
      if (this.routing) throw e;
    }
    this.excluded = [];
    this.peer = null;
  }

  async _disable() {
    this.enabled = false;
    this._release();
    await this.changing;
    this._say('Turning the VPN off');
    try {
      await this._down();
      this.ownDns = false;
      if (this.names) this.names.stop(); // (and the names it remembers are forgotten)
      this._say('The VPN is off: traffic goes out directly again');
      this._set({ state: 'off', via: null, since: null, error: null });
    } catch (e) {
      // still up: its routes still decide what goes where, and inside() keeps saying so
      this._set({ state: 'error', via: null, since: null, error: `could not turn the VPN off: ${e.message}` });
    }
    return this.info();
  }

  /**
   * wgInfo from the webhost: {pub, port, ip, dns, relay}; psk derived locally from the ML-KEM secret.
   * relayEndpoint: "127.0.0.1:<port>", the local end of WireGuard riding inside the link to
   * the webhost. keep: the other Umbra nodes this node is linked to or may turn to next.
   * Every route except the webhost's own address and those goes into the tunnel.
   * about: what the app's VPN page shows of this tunnel and nothing else uses: the country
   * the webhost says it is in, its Umbra address, and when the tunnel will be changed; with two
   * webhosts to the tunnel these are the exit's, and about.entry has the entry's.
   * keys: the WireGuard key pair this tunnel was opened with.
   */
  async onTunnel(t, lane = 0) {
    this.taking++;
    try {
      if (lane > 0) await this._onLane(t, lane);
      else await this._onTunnel(t);
    } finally {
      this.taking--;
    }
  }
  /**
   * A tunnel for a circuit after the first: on its own interfaces, with its share of the addresses.
   * Its webhost is outside every circuit, as the first's is; where it was not yet, every circuit's
   * routes are cut around it first. Its failure is its own: the other circuits go on.
   */
  async _onLane({ label, host, wgInfo, psk, relayEndpoint, keep = [], keys = null, about = {} }, lane) {
    if (!this.enabled) return;
    const L = (this.lanes[lane] = this.lanes[lane] || { up: false });
    try {
      if (!relayEndpoint) throw new Error('that webhost does not carry the VPN inside its link');
      if (!this.routing || !this.peer || !this.excluded) throw new Error('the first circuit is not up yet');
      const ip = known(host) || (await resolve4(host));
      await this._learn(keep, keep.length, 1500);
      await this.changing;
      if (!this.enabled) return;
      const all = [...this.excluded];
      for (const x of [ip, ...keep.map((h) => known(h))]) if (x && !all.includes(x) && !this.local(x)) all.push(x);
      const exclude = all.slice(0, wg.MAX_EXCLUDED);
      if (exclude.length > this.excluded.length) await this._recut(exclude);
      const allowed = this._share(wg.allowedExcludingAll(exclude), lane);
      const pair = keys || this.keys;
      const begun = Date.now();
      const said = await this._send({
        op: 'take',
        circuit: lane,
        peer: { publicKey: wgInfo.pub, psk, endpoint: relayEndpoint, allowed },
        privateKey: pair.privateKey,
        address: wgInfo.ip,
      });
      Object.assign(L, { up: true, label, allowed, path: pathOf(about) });
      this._say(
        `Circuit ${lane + 1}: WireGuard is set up to ${label} (${Date.now() - begun} ms${said && said.turned ? ', beside the tunnel before' : ''})`,
      );
      this._set({ circuitsUp: this._upCount() });
    } catch (e) {
      L.up = false;
      this._say(`Circuit ${lane + 1}: no tunnel through ${label}: ${e.message}`);
      this._set({ circuitsUp: this._upCount() });
    }
  }
  /** Every circuit for the VPN page: whether it has a tunnel, and the countries of its webhosts in order. */
  _circuitList() {
    const n = this.circuits;
    const first = this.status.state === 'connected';
    const s = this.status;
    const list = [
      {
        up: first,
        path: first ? pathOf({ country: s.country, entry: s.entry, middle: s.middle }) : [],
      },
    ];
    for (let i = 1; i < n; i++) {
      const L = this.lanes[i];
      list.push({ up: !!(L && L.up), path: L && L.up ? L.path || [] : [] });
    }
    return list;
  }
  /** Why fewer circuits run than the network asks for, in a few words, or null. */
  _circuitsWhy() {
    if (this.wantCircuits <= 1 || this.circuits >= this.wantCircuits || !this.enabled) return null;
    if (this.platform !== 'linux') return 'Three circuits run on Linux for now; here the VPN runs one.';
    return 'Install the VPN helper again (VPN page) for three circuits: this one runs one.';
  }
  _upCount() {
    let n = this.status.state === 'connected' ? 1 : 0;
    for (let i = 1; i < this.circuits; i++) if (this.lanes[i] && this.lanes[i].up) n++;
    return n;
  }
  /** Another address to keep outside every tunnel: each circuit's routes cut around it, in one step each. */
  async _recut(exclude) {
    const full = wg.allowedExcludingAll(exclude);
    this.emit('routes', exclude);
    if (this.peer) {
      const peer = { ...this.peer, allowed: this._share(full, 0) };
      await this._send({ op: 'set-peer', peer });
      this.peer = peer;
    }
    for (let i = 1; i < this.circuits; i++)
      await this._send({ op: 'reroute', circuit: i, allowed: this._share(full, i) });
    this.excluded = exclude;
  }
  async _onTunnel({ label, host, wgInfo, psk, relayEndpoint, keep = [], about = {}, keys = null }) {
    if (!this.enabled) return;
    this._release();
    try {
      // Only a tunnel that rides inside the link to the webhost: its routes can leave Umbra's
      // own links outside, and to the internet provider it is the same HTTPS as before. (A
      // tunnel straight to the webhost's WireGuard port would take every link with it, and
      // show as WireGuard.)
      if (!relayEndpoint) throw new Error('that webhost does not carry the VPN inside its link');
      const ip = known(host) || (await resolve4(host));
      // keep = other Umbra nodes (seeds, peers): their links stay outside the tunnel, also so
      // that the wallet can always reach the next webhost, even with the kill switch on
      // (what is known is not asked again: before the first tunnel no DNS server can be reached, and
      // each name would take seconds to fail)
      const all = [ip];
      await this._learn(keep, keep.length, 1500);
      for (const h of keep) {
        const x = known(h);
        if (x && !all.includes(x)) all.push(x);
      }
      await this.changing; // (a change of routes still running belongs to the tunnel before this one)
      if (!this.enabled) return;
      // (addresses this computer is attached to directly are outside as they are, and take no room)
      const exclude = all.filter((x) => !this.local(x)).slice(0, wg.MAX_EXCLUDED);
      // (its share only, where there are circuits: the others' lead nowhere until they are up)
      const peer = { publicKey: wgInfo.pub, psk, endpoint: relayEndpoint, allowed: this._share(wg.allowedExcludingAll(exclude), 0) };
      // From here until the helper has answered, only what is outside both before and after
      // counts as outside. Links to anything else are closed first ('routes' listeners).
      const before = this.routing ? this.excluded : null;
      this.emit('routes', exclude);
      this.excluded = before ? exclude.filter((x) => before.includes(x)) : exclude;
      this.routing = true;
      this.peer = null;
      this._say(`Setting up WireGuard to ${label}`);
      const begun = Date.now();
      const st = await this.helper.handle({ op: 'status' });
      // (with the firewall: the links that are left, by address and port, in the same step)
      const pair = keys || this.keys;
      const address = wgInfo.ip;
      const own = await this._startNames(st);
      const dns = (own && own.dns) || wgInfo.dns || this.dnsServer;
      const dnsPort = own && own.dnsPort ? { dnsPort: own.dnsPort } : {};
      let said;
      if (st.up && st.address && (st.version || 1) < 4 && (st.address !== address || pair !== this.keys)) {
        // A helper that cannot give the interface the new webhost's address: nothing would come
        // back. Where its firewall holds, the interface is made anew; without one that would
        // open a gap the kill switch promises not to have.
        if (!this.guarded)
          throw new Error(
            'the VPN helper on this computer is too old to change webhosts with the kill switch on: update it',
          );
        said = await this._send({
          op: 'up',
          privateKey: pair.privateKey,
          address,
          dns,
          ...dnsPort,
          peer,
          killSwitch: this.killSwitch,
          ...(this.owner ? { owner: this.owner } : {}),
        });
      } else if (st.up)
        // (a helper that keeps two tunnels side by side: the next one beside this one, and new
        // connections move to it once it has shaken hands; those that are open stay where they are)
        said = await this._send({
          op: st.turns ? 'take' : 'set-peer',
          peer,
          privateKey: pair.privateKey,
          address,
          dns,
          ...dnsPort,
        });
      else
        said = await this._send({
          op: 'up',
          privateKey: pair.privateKey,
          address,
          dns,
          ...dnsPort,
          peer,
          killSwitch: this.killSwitch,
          ...(this.owner ? { owner: this.owner } : {}),
          ...(this.firewall ? {} : { guard: false }),
          ...(this.circuits > 1 ? { hold: this._holds(wg.allowedExcludingAll(exclude)) } : {}),
        });
      this.ownDns = !!own && (this.platform === 'win32' || !!(said && said.ownDns));
      if (own && !this.ownDns) this.dnsWhy = 'the helper could not send DNS to this app';
      this.excluded = exclude;
      this.peer = peer;
      this.stood = true;
      this.keys = pair;
      this.why = null;
      this._say(
        said && said.turned
          ? `WireGuard is set up to ${label} beside the tunnel before (${Date.now() - begun} ms${said.shook ? `, handshake after ${said.shakeMs} ms` : ', no handshake yet'}): new connections go to it, open ones finish where they are`
          : `WireGuard is set up to ${label} (${Date.now() - begun} ms)`,
      );
      this._set({
        state: 'connected',
        circuits: this.circuits,
        circuitsUp: 1 + this.lanes.filter((x, i) => i > 0 && x && x.up).length,
        via: label,
        since: Date.now(),
        error: null,
        disguised: true,
        webhostIp: ip,
        outside: this.excluded.length,
        // (for the VPN page: a name only where the link was dialled by name)
        webhostHost: typeof host === 'string' && host !== ip && /^[A-Za-z0-9.-]{1,253}$/.test(host) ? host : null,
        webhostAddr: typeof about.address === 'string' ? about.address : null,
        country: typeof about.country === 'string' && /^[A-Z]{2}$/.test(about.country) ? about.country : null,
        expires: Number.isFinite(about.expires) ? about.expires : null,
        entry: about.entry
          ? {
              via: about.entry.label,
              address: about.entry.address,
              country: /^[A-Z]{2}$/.test(about.entry.country || '') ? about.entry.country : null,
              exitIp: wg.isIPv4(about.entry.exitIp) ? about.entry.exitIp : null,
            }
          : null,
        middle:
          about.middle && typeof about.middle.address === 'string'
            ? {
                address: about.middle.address,
                country: /^[A-Z]{2}$/.test(about.middle.country || '') ? about.middle.country : null,
              }
            : null,
      });
    } catch (e) {
      await this._failed(e);
    }
  }

  /**
   * This app's own DNS server, for the tunnel that is about to come up: what to tell the
   * helper about it, or null where it can't be used. Windows lets the app listen on port 53
   * itself; on Linux the helper's firewall, on macOS the helper hands the questions over.
   */
  async _startNames(st) {
    this.dnsWhy = null;
    if (!this.names) return null;
    const v = st.version || 1;
    const win = this.platform === 'win32';
    if (!win && v < 5) this.dnsWhy = 'the VPN helper is too old for it: update it';
    else if (this.platform === 'linux' && (!this.firewall || (st.guard && !st.guard.available)))
      this.dnsWhy = 'it needs the firewall (nftables)';
    if (this.dnsWhy) return null;
    try {
      const port = await this.names.start();
      return win ? { dns: '127.0.0.1' } : { dnsPort: port };
    } catch (e) {
      this.dnsWhy =
        e.code === 'EADDRINUSE'
          ? 'another program on this computer answers DNS already'
          : `it could not start: ${e.message}`;
      return null;
    }
  }

  /**
   * Circuits (1.17.0): how many tunnels the VPN runs at once (network/net-mesh.js "lanes"), as many as
   * were asked for where the helper can (Linux with nftables), else one.
   */
  get circuits() {
    return this.enabled ? Math.min(this.wantCircuits, this.helperCircuits) : this.wantCircuits;
  }
  /** Whether a circuit has its tunnel. */
  laneUp(i) {
    if (!i) return this.status.state === 'connected';
    return !!(this.lanes[i] && this.lanes[i].up);
  }
  /**
   * A circuit's share of the internet: the allowed ranges cut at /8 (what is smaller stays as it is),
   * and each /8 to one circuit by a keyed hash, the key drawn anew each time the VPN turns on. A
   * destination keeps its circuit, and no exit sees more than about its share of where this computer goes.
   */
  _share(allowed, i, n = this.circuits) {
    if (n <= 1) return allowed;
    const lane = (octet) => nodeCrypto.createHmac('sha256', this.shareKey).update(String(octet)).digest().readUInt32BE(0) % n;
    const out = [];
    for (const c of allowed) {
      if (c === '::/0') {
        if (i === 0) out.push(c);
        continue;
      }
      const [ip, bits] = c.split('/');
      const first = +ip.split('.')[0];
      if (+bits >= 8) {
        if (lane(first) === i) out.push(c);
      } else for (let o = first; o < first + 2 ** (8 - bits); o++) if (lane(o) === i) out.push(`${o}.0.0.0/8`);
    }
    return out.length ? out : ['0.0.0.0/32'];
  }
  /** The shares of every circuit but the first, by circuit: led nowhere until each has its tunnel. */
  _holds(allowed) {
    const h = {};
    for (let i = 1; i < this.circuits; i++) h[i] = this._share(allowed, i);
    return h;
  }

  /**
   * Whether a tunnel that has been taken over can be kept for the connections it has: the helper
   * keeps two side by side (network/net-mesh.js then ends it when they are done, with dropOld).
   */
  turns() {
    return this.enabled && this.helperTurns;
  }

  /** The tunnel before is done with: its connections have ended, or it has. Only that one goes. */
  dropOld(use, lane = 0) {
    if (!this.helperTurns || !use || !use.wgInfo || !wg.isIPv4(use.wgInfo.ip) || !wg.isKey(use.wgInfo.pub))
      return Promise.resolve(false);
    const run = async () => {
      if (!this.routing) return false;
      const r = this._note(
        await this.helper.handle({
          op: 'drop',
          address: use.wgInfo.ip,
          publicKey: use.wgInfo.pub,
          ...(lane > 0 ? { circuit: lane } : {}),
        }),
      );
      if (r && r.dropped) this._say(`The tunnel through ${use.label} is closed: the connections in it are done`);
      return !!(r && r.dropped);
    };
    const p = this.changing.then(run, run).catch(() => false);
    this.changing = p;
    return p;
  }

  async onTunnelClosed(lane = 0) {
    if (lane > 0) {
      // (a circuit after the first: its share leads nowhere until its next tunnel; the others go on)
      const L = this.lanes[lane];
      if (!this.enabled || !L || !L.up) return;
      L.up = false;
      try {
        await this.changing;
        if (this.routing) await this.helper.handle({ op: 'clear-peer', circuit: lane });
        this._say(`Circuit ${lane + 1}: no tunnel; its share waits for the next one`);
      } catch (_) {
        /* (the helper may be gone with the VPN) */
      }
      this._set({ circuitsUp: this._upCount() });
      return;
    }
    if (!this.enabled || this.taking) return;
    try {
      await this.changing;
      this.peer = null;
      if (!this.routing) return void this._set({ state: 'waiting', via: null, since: null, error: null });
      // (the interface and its routes stay: what was outside still is, and nothing else gets out)
      this._note(await this.helper.handle({ op: 'clear-peer' }));
      this._say(
        this.killSwitch
          ? 'No tunnel: the kill switch holds everything back until the next one'
          : 'No tunnel: everything waits for the next one, for a minute at most',
      );
      if (!this.killSwitch) this._hold();
      this._set({ state: this.killSwitch ? 'blocked' : 'switching', via: null, since: null, error: null });
    } catch (e) {
      await this._failed(e);
    }
  }

  /** Without the kill switch: traffic waits for the next tunnel, but not for ever. */
  _hold() {
    this._release();
    this.holding = setTimeout(async () => {
      this.holding = null;
      if (!this.enabled || this.killSwitch || this.status.state === 'connected') return;
      try {
        await this.changing;
        if (this.status.state === 'connected' || this.peer) return;
        await this._down();
        this._set({ state: 'waiting', via: null, since: null, error: null });
      } catch (e) {
        this._set({ state: 'error', via: null, since: null, error: e.message });
      }
    }, this.holdMs);
    this.holding.unref?.();
  }
  _release() {
    clearTimeout(this.holding);
    this.holding = null;
  }

  /**
   * A change did not go through. The interface stays as it is (blocked rather than open) and the
   * next tunnel sets it right: with the kill switch however long that takes, without it for as
   * long as between any two tunnels. A first tunnel that never came up without the kill switch
   * is cleared away at once, and traffic flows as it did before the VPN.
   */
  async _failed(e) {
    if (!this.killSwitch && this.routing && this.stood) this._hold();
    else if (!this.killSwitch && this.routing)
      try {
        await this._down();
      } catch (_) {
        /* still up: inside() keeps answering from what is certain */
      }
    this._set({ state: 'error', via: null, since: null, error: e.message });
  }

  /** No tunnel can open right now, and why (said once per reason, while none is up). */
  waitingFor(why) {
    if (!this.enabled || this.why === why) return;
    this.why = why;
    if (this.status.state === 'waiting' || this.status.state === 'blocked' || this.status.state === 'switching')
      this._set(this.status);
  }

  _set(s) {
    this.status = s;
    this.emit('status', this.info());
  }
  info() {
    return {
      enabled: this.enabled,
      killSwitch: this.killSwitch,
      twoHop: this.twoHop,
      threeHop: this.threeHop,
      pad: this.pad,
      why: this.why,
      helperVersion: this.helperVersion,
      ownDns: this.ownDns,
      dnsWhy: this.dnsWhy,
      names: this.names ? this.names.info() : null,
      supported: this.platformSupported(),
      platform: process.platform, // (for what the app says about installing the helper)
      publicKey: this.keys.publicKey,
      // the firewall next to the tunnel: on (it decides what may leave), or why there is none
      firewall: { available: this.fw.available, on: this.fw.on, reason: this.fw.reason, armed: this.armed },
      dnsBy: this.fw.dnsBy,
      ...this.status,
      circuits: this.circuits,
      circuitsWanted: this.wantCircuits,
      circuitList: this._circuitList(),
      circuitsWhy: this._circuitsWhy(),
    };
  }
}

/** The countries of a tunnel's webhosts in order (entry, middle, exit), as each states it ('' where none). */
function pathOf(about = {}) {
  const cc = (c) => (typeof c === 'string' && /^[A-Z]{2}$/.test(c) ? c : '');
  const out = [];
  if (about.entry) out.push(cc(about.entry.country));
  if (about.middle) out.push(cc(about.middle.country));
  out.push(cc(about.country));
  return out;
}

module.exports = { VpnController, SocketHelper, DEFAULT_SOCK, ownerOf };
