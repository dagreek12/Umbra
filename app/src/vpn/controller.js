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
 */
const net = require('net');
const os = require('os');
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

class VpnController extends EventEmitter {
  /**
   * @param {{helper?: any, dnsServer?: string, local?: (ip: string) => boolean}} [o]
   *   local: which addresses never enter a tunnel (tests replace it)
   */
  constructor({ helper = new SocketHelper(), dnsServer = '1.1.1.1', local = attached } = {}) {
    super();
    this.helper = helper;
    this.dnsServer = dnsServer;
    this.local = local;
    this.enabled = false;
    this.killSwitch = false;
    this.keys = wg.genKeypair(); // fresh WireGuard key each app run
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
      await this.helper.handle({ op: 'set-peer', peer: { ...this.peer, allowed: wg.allowedExcludingAll(excluded) } });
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
      await this.helper.handle({ op: 'status' });
      return { helper: true };
    } catch (e) {
      return { helper: false, reason: e.message };
    }
  }

  async enable({ killSwitch = false } = {}) {
    if (!this.platformSupported()) throw new Error('The system-wide VPN works on Linux and macOS in this version');
    const p = await this.probe();
    if (!p.helper) throw new Error('helper-missing');
    this.enabled = true;
    this.killSwitch = !!killSwitch;
    this._set({ state: 'waiting', via: null, since: null, error: null });
    return this.info();
  }

  /** Take the tunnel interface down. Whether it is down afterwards is what the helper says, not what was hoped. */
  async _down() {
    try {
      await this.helper.handle({ op: 'down' });
      this.routing = false;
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
   */
  async onTunnel({ label, host, wgInfo, psk, relayEndpoint, keep = [] }) {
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
      if (st.up) await this.helper.handle({ op: 'set-peer', peer });
      else
        await this.helper.handle({
          op: 'up',
          privateKey: this.keys.privateKey,
          address: wgInfo.ip,
          dns: wgInfo.dns || this.dnsServer,
          peer,
          killSwitch: this.killSwitch,
        });
      this.excluded = exclude;
      this.peer = peer;
      this._set({
        state: 'connected',
        via: label,
        since: Date.now(),
        error: null,
        disguised: true,
        webhostIp: ip,
        outside: this.excluded.length,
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
      if (this.killSwitch) await this.helper.handle({ op: 'clear-peer' });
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

  _set(s) {
    this.status = s;
    this.emit('status', this.info());
  }
  info() {
    return {
      enabled: this.enabled,
      killSwitch: this.killSwitch,
      supported: this.platformSupported(),
      publicKey: this.keys.publicKey,
      ...this.status,
    };
  }
}

module.exports = { VpnController, SocketHelper, DEFAULT_SOCK };
