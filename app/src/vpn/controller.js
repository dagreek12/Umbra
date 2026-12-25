'use strict';
/**
 * Client side of the system-wide VPN. Talks to the privileged helper over its local
 * socket (or directly to an in-process helper in tests / when already root).
 *
 *  enable(): turn the system VPN mode on; tunnels from now on carry all traffic
 *  onTunnel(): a chance tunnel opened - route traffic through that webhost
 *  onTunnelClosed(): with the kill switch, block traffic until the next tunnel;
 *                    without it, take the interface down so traffic goes direct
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
 * The firewall (Linux: nftables; macOS from helper version 4: pf). Routes decide where a packet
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

const DEFAULT_SOCK =
  process.env.UMBRA_VPN_SOCK || (process.platform === 'darwin' ? '/var/run/umbra-vpn.sock' : '/run/umbra-vpn.sock');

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
  } = {}) {
    super();
    this.helper = helper;
    this.dnsServer = dnsServer;
    this.local = local;
    // a name for this app's data folder (hex): the helper keeps it with what this app turns
    // on, so that the next run can tell its own leftovers from another Umbra app's tunnel
    this.owner = owner;
    this.firewall = firewall !== false; // false: never ask the helper for its firewall
    // the helper's firewall as the helper last described it
    this.fw = { available: false, on: false, reason: null, dnsBy: null };
    this.armed = false; // the firewall was asked to stay without a tunnel (kill switch)
    /** @type {() => {nodes: string[], inbound: string[]}} */
    this.permits = () => ({ nodes: [], inbound: [] });
    this.permitted = null; // the lists the helper has, as text
    /** @type {Promise<boolean>|null} */
    this.tidying = null; // tidy() under way
    this.enabled = false;
    this.killSwitch = false;
    this.keys = wg.genKeypair(); // the tunnel's WireGuard key: a new one for each tunnel (onTunnel)
    this.helperVersion = null; // what the helper said it is
    // two webhosts to a tunnel (network/net-mesh.js, "Two hops"): the entry sees this computer,
    // the exit sees the traffic
    this.twoHop = false;
    this.why = null; // why no tunnel can open right now, where that is known
    this.status = { state: 'off', via: null, since: null, error: null };
    this.routing = false; // the tunnel interface is up, or may be: its routes decide what goes where
    this.excluded = []; // IPv4 addresses that are certainly routed around the tunnel while it is
    this.peer = null; // the tunnel's WireGuard peer as last given to the helper
    this.changing = Promise.resolve(); // changes of routes, one after another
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
    return process.platform === 'linux' || process.platform === 'darwin';
  }

  async probe() {
    if (!this.platformSupported()) return { helper: false, reason: 'unsupported-os' };
    try {
      const st = await this.helper.handle({ op: 'status' });
      this.helperVersion = st.version || 1;
      if (st.guard) this._note(st);
      // (a helper from before the firewall: it works as it always did, and can be installed again for the rest)
      else this.fw = { available: false, on: false, reason: 'old-helper', dnsBy: null };
      return { helper: true, version: st.version || 1 };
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
  async enable({ killSwitch = false, twoHop = false, hosts = [] } = {}) {
    if (!this.platformSupported()) throw new Error('The system-wide VPN works on Linux and macOS in this version');
    if (this.tidying) await this.tidying.catch(() => {});
    const p = await this.probe();
    if (!p.helper) throw new Error('helper-missing');
    this.enabled = true;
    this.killSwitch = !!killSwitch;
    this.twoHop = !!twoHop;
    this.why = null;
    if (this.killSwitch && this.firewall && this.fw.available) {
      const names = [...new Set(hosts)].filter(Boolean).slice(0, 64);
      let timer;
      await Promise.race([
        Promise.allSettled(names.map((h) => resolve4(h))),
        new Promise((r) => {
          timer = setTimeout(r, 4000);
        }),
      ]);
      clearTimeout(timer);
      try {
        await this._send({ op: 'guard', on: true, ...(this.owner ? { owner: this.owner } : {}) });
        this.armed = this.fw.on;
      } catch (e) {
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

  async disable() {
    this.enabled = false;
    await this.changing;
    try {
      await this._down();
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
  async onTunnel({ label, host, wgInfo, psk, relayEndpoint, keep = [], about = {}, keys = null }) {
    if (!this.enabled) return;
    try {
      // Only a tunnel that rides inside the link to the webhost: its routes can leave Umbra's
      // own links outside, and to the internet provider it is the same HTTPS as before. (A
      // tunnel straight to the webhost's WireGuard port would take every link with it, and
      // show as WireGuard.)
      if (!relayEndpoint) throw new Error('that webhost does not carry the VPN inside its link');
      const ip = await resolve4(host);
      // keep = other Umbra nodes (seeds, peers): their links stay outside the tunnel, also so
      // that the wallet can always reach the next webhost, even with the kill switch on
      const all = [ip];
      for (const h of keep) {
        try {
          const x = await resolve4(h);
          if (!all.includes(x)) all.push(x);
        } catch (_) {
          /* skip */
        }
      }
      await this.changing; // (a change of routes still running belongs to the tunnel before this one)
      if (!this.enabled) return;
      // (addresses this computer is attached to directly are outside as they are, and take no room)
      const exclude = all.filter((x) => !this.local(x)).slice(0, wg.MAX_EXCLUDED);
      const peer = { publicKey: wgInfo.pub, psk, endpoint: relayEndpoint, allowed: wg.allowedExcludingAll(exclude) };
      // From here until the helper has answered, only what is outside both before and after
      // counts as outside. Links to anything else are closed first ('routes' listeners).
      const before = this.routing ? this.excluded : null;
      this.emit('routes', exclude);
      this.excluded = before ? exclude.filter((x) => before.includes(x)) : exclude;
      this.routing = true;
      this.peer = null;
      const st = await this.helper.handle({ op: 'status' });
      // (with the firewall: the links that are left, by address and port, in the same step)
      const pair = keys || this.keys;
      const address = wgInfo.ip;
      const dns = wgInfo.dns || this.dnsServer;
      if (st.up && st.address && (st.version || 1) < 4 && (st.address !== address || pair !== this.keys)) {
        // A helper that cannot give the interface the new webhost's address: nothing would come
        // back. Where its firewall holds, the interface is made anew; without one that would
        // open a gap the kill switch promises not to have.
        if (!this.guarded)
          throw new Error(
            'the VPN helper on this computer is too old to change webhosts with the kill switch on: update it',
          );
        await this._send({
          op: 'up',
          privateKey: pair.privateKey,
          address,
          dns,
          peer,
          killSwitch: this.killSwitch,
          ...(this.owner ? { owner: this.owner } : {}),
        });
      } else if (st.up) await this._send({ op: 'set-peer', peer, privateKey: pair.privateKey, address, dns });
      else
        await this._send({
          op: 'up',
          privateKey: pair.privateKey,
          address,
          dns,
          peer,
          killSwitch: this.killSwitch,
          ...(this.owner ? { owner: this.owner } : {}),
          ...(this.firewall ? {} : { guard: false }),
        });
      this.excluded = exclude;
      this.peer = peer;
      this.keys = pair;
      this.why = null;
      this._set({
        state: 'connected',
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
      });
    } catch (e) {
      await this._failed(e);
    }
  }

  async onTunnelClosed() {
    if (!this.enabled) return;
    try {
      await this.changing;
      this.peer = null;
      // (with the kill switch the interface and its routes stay: what was outside still is)
      if (this.killSwitch) this._note(await this.helper.handle({ op: 'clear-peer' }));
      else await this._down();
      this._set({ state: this.killSwitch ? 'blocked' : 'waiting', via: null, since: null, error: null });
    } catch (e) {
      await this._failed(e);
    }
  }

  /**
   * A change did not go through. Without the kill switch the interface is taken down, so
   * that traffic flows as it did before the VPN; with it the interface stays as it is
   * (blocked rather than open), and the next tunnel sets it right.
   */
  async _failed(e) {
    if (!this.killSwitch && this.routing)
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
    if (this.status.state === 'waiting' || this.status.state === 'blocked') this._set(this.status);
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
      why: this.why,
      helperVersion: this.helperVersion,
      supported: this.platformSupported(),
      publicKey: this.keys.publicKey,
      // the firewall next to the tunnel: on (it decides what may leave), or why there is none
      firewall: { available: this.fw.available, on: this.fw.on, reason: this.fw.reason, armed: this.armed },
      dnsBy: this.fw.dnsBy,
      ...this.status,
    };
  }
}

module.exports = { VpnController, SocketHelper, DEFAULT_SOCK, ownerOf };
