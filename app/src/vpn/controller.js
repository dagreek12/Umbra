'use strict';
/**
 * Client side of the system-wide VPN. Talks to the privileged helper over its local
 * socket (or directly to an in-process helper in tests / when already root).
 *
 *  enable(): turn the system VPN mode on; tunnels from now on carry all traffic
 *  onTunnel(): a chance tunnel opened - route traffic through that webhost
 *  onTunnelClosed(): with the kill switch, block traffic until the next tunnel;
 *                    without it, take the interface down so traffic goes direct
 */
const net = require('net');
const { EventEmitter } = require('events');
const wg = require('./wireguard');
const { resolve4 } = require('../p2p/dns-cache');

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

class VpnController extends EventEmitter {
  constructor({ helper = new SocketHelper(), dnsServer = '1.1.1.1' } = {}) {
    super();
    this.helper = helper;
    this.dnsServer = dnsServer;
    this.enabled = false;
    this.killSwitch = false;
    this.keys = wg.genKeypair(); // fresh WireGuard key each app run
    this.status = { state: 'off', via: null, since: null, error: null };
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

  async disable() {
    this.enabled = false;
    try {
      await this.helper.handle({ op: 'down' });
    } catch (_) {
      /* already down */
    }
    this._set({ state: 'off', via: null, since: null, error: null });
    return this.info();
  }

  /**
   * wgInfo from the webhost: {pub, port, ip, dns, relay}; psk derived locally from the ML-KEM secret.
   * relayEndpoint: "127.0.0.1:<port>" when WireGuard rides inside the disguised link; then
   * every route except the webhost's own address goes into the tunnel.
   */
  async onTunnel({ label, host, wgInfo, psk, relayEndpoint, keep = [] }) {
    if (!this.enabled) return;
    try {
      const ip = await resolve4(host);
      // keep = other Umbra nodes (seeds, peers): their links stay outside the tunnel so
      // the wallet can always reach the next webhost, even with the kill switch on
      const others = [];
      for (const h of keep) {
        try {
          const x = await resolve4(h);
          if (x !== ip && !others.includes(x)) others.push(x);
        } catch (_) {
          /* skip */
        }
      }
      const exclude = [ip, ...others].slice(0, wg.MAX_EXCLUDED);
      const peer = relayEndpoint
        ? { publicKey: wgInfo.pub, psk, endpoint: relayEndpoint, allowed: wg.allowedExcludingAll(exclude) }
        : { publicKey: wgInfo.pub, psk, endpoint: `${ip}:${wgInfo.port}` };
      this.excluded = relayEndpoint ? exclude : [ip];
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
      this._set({
        state: 'connected',
        via: label,
        since: Date.now(),
        error: null,
        disguised: !!relayEndpoint,
        webhostIp: ip,
        outside: this.excluded.length,
      });
    } catch (e) {
      this._set({ state: 'error', via: null, since: null, error: e.message });
    }
  }

  async onTunnelClosed() {
    if (!this.enabled) return;
    try {
      if (this.killSwitch) await this.helper.handle({ op: 'clear-peer' });
      else await this.helper.handle({ op: 'down' });
      this._set({ state: this.killSwitch ? 'blocked' : 'waiting', via: null, since: null, error: null });
    } catch (e) {
      this._set({ state: 'error', via: null, since: null, error: e.message });
    }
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
