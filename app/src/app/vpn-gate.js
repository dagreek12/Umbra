'use strict';
/**
 * The way out for a Firefox profile that may only use the VPN (src/app/firefox.js): a SOCKS5
 * proxy on this computer, one for each open profile, that passes a connection on only while the
 * VPN is connected and only to an address that lies inside the tunnel. The profile knows no
 * other way out, so with the VPN off, or with Umbra closed, its pages do not load. That holds
 * without the helper's firewall too.
 *
 * With `route` it is the way into a route of its own instead (src/app/own-route.js): connections go
 * through two webhosts, with the VPN on or off, and names are looked up at the second one.
 *
 * It listens on 127.0.0.1 and takes connections, nothing else (no UDP, no listening for others).
 * Names are looked up here, by the system, which while the VPN is on means this app's own DNS
 * (vpn/own-dns.js) with its ad block. Addresses of this computer and its network are refused.
 */
const net = require('net');
const dns = require('dns');

const MAX = 1024; // connections of one profile at a time
const HELLO_MS = 15_000;
const WAIT_MS = 15_000; // while the VPN changes from one webhost to the next
const DIAL_MS = 30_000;
const NO = { general: 1, notAllowed: 2, unreachable: 4, refused: 5, command: 7, address: 8 };
const reply = (code) => Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);

const lookup4 = (name) =>
  new Promise((resolve, reject) => {
    dns.lookup(name, { family: 4 }, (e, ip) => (e ? reject(e) : resolve(ip)));
  });

class VpnGate {
  /**
   * inside(ip): whether that address is reached through the tunnel now; state(): the VPN's
   * { enabled, state }.
   * @param {{ inside: (ip: string) => boolean, state: () => { enabled: boolean, state: string },
   *   lookup?: (name: string) => Promise<string>, waitMs?: number,
   *   route?: { connect: (host: string, port: number) => Promise<any>, close: () => void } | null }} o
   */
  constructor({ inside, state, lookup = lookup4, waitMs = WAIT_MS, route = null }) {
    this.route = route;
    this.inside = inside;
    this.state = state;
    this.lookup = lookup;
    this.waitMs = waitMs;
    this.socks = new Set();
    this.stats = { passed: 0, refused: 0 };
    this.server = net.createServer((s) => this._client(s));
    this.server.maxConnections = MAX;
    this.port = 0;
  }
  /** On a socket file instead of a port: for a profile in a sandbox that has no network. */
  async startAt(file) {
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(file, () => {
        this.server.removeListener('error', reject);
        resolve(undefined);
      });
    });
    this.server.on('error', () => {});
  }
  /** port: the one this profile had before, if it is still free (its open pages then go on). */
  async start(port = 0) {
    const listen = (p) =>
      new Promise((resolve, reject) => {
        const no = (e) => reject(e);
        this.server.once('error', no);
        this.server.listen({ port: p, host: '127.0.0.1', exclusive: true }, () => {
          this.server.removeListener('error', no);
          resolve(undefined);
        });
      });
    await listen(port).catch((e) => {
      if (!port) throw e;
      return listen(0);
    });
    this.server.on('error', () => {});
    const at = this.server.address();
    this.port = at && typeof at === 'object' ? at.port : 0;
    return this.port;
  }
  stop() {
    this.server.close(() => {});
    this.cut();
    if (this.route) this.route.close();
  }
  /** End every connection: the VPN is off. */
  cut() {
    for (const s of this.socks) s.destroy();
    this.socks.clear();
  }
  /** The VPN's state changed. Between two tunnels connections are kept: nothing leaves around it then. */
  changed() {
    if (this.route) return;
    const { enabled, state } = this.state();
    if (!enabled || state === 'off' || state === 'error') this.cut();
  }
  async _open() {
    for (const end = Date.now() + this.waitMs; ; ) {
      const { enabled, state } = this.state();
      if (!enabled) return false;
      if (state === 'connected') return true;
      if (state === 'error' || Date.now() >= end) return false;
      await new Promise((r) => {
        setTimeout(r, 200);
      });
    }
  }
  _keep(s) {
    this.socks.add(s);
    s.on('error', () => {});
    s.once('close', () => this.socks.delete(s));
  }
  _client(s) {
    this._keep(s);
    s.setNoDelay(true);
    let buf = Buffer.alloc(0);
    let step = 0;
    const late = setTimeout(() => s.destroy(), HELLO_MS);
    s.once('close', () => clearTimeout(late));
    const no = (code) => {
      this.stats.refused++;
      s.end(reply(code));
    };
    const read = (d) => {
      buf = Buffer.concat([buf, d]);
      if (step === 0) {
        if (buf.length < 2 || buf.length < 2 + buf[1]) return;
        if (buf[0] !== 5 || !buf.subarray(2, 2 + buf[1]).includes(0)) return void s.end(Buffer.from([5, 0xff]));
        buf = buf.subarray(2 + buf[1]);
        step = 1;
        s.write(Buffer.from([5, 0]));
      }
      if (buf.length < 5) return;
      const size = buf[3] === 1 ? 10 : buf[3] === 3 ? 7 + buf[4] : buf[3] === 4 ? 22 : 0;
      if (buf[0] !== 5 || !size) return void no(NO.address);
      if (buf.length < size) return;
      if (buf[1] !== 1) return void no(NO.command);
      if (buf[3] === 4) return void no(NO.address); // (the tunnel is IPv4 only)
      const host = buf[3] === 1 ? [...buf.subarray(4, 8)].join('.') : buf.toString('latin1', 5, 5 + buf[4]);
      const port = buf.readUInt16BE(size - 2);
      const rest = buf.subarray(size);
      s.removeListener('data', read);
      s.pause();
      clearTimeout(late);
      this._dial(s, host, port, rest, no).catch(() => no(NO.general));
    };
    s.on('data', read);
  }
  async _dial(s, host, port, rest, no) {
    if (!port || !/^[A-Za-z0-9._-]{1,253}$/.test(host)) return void no(NO.address);
    if (this.route) {
      let out;
      try {
        out = await this.route.connect(host, port);
      } catch (e) {
        return void no(/** @type {any} */ (e).reply || NO.general);
      }
      if (s.destroyed) return void out.destroy();
      this.stats.passed++;
      this._keep(out);
      s.write(reply(0));
      if (rest.length) out.write(rest);
      s.pipe(out);
      out.pipe(s);
      s.resume();
      // (an end is passed on by the pipes, after all that came before it; a break at once)
      out.once('close', () => (out.readableEnded ? s.end() : s.destroy()));
      s.once('close', (broke) => (broke || !out.writableEnded) && out.destroy());
      return;
    }
    if (!(await this._open())) return void no(NO.notAllowed);
    let ip = host;
    if (!net.isIPv4(host))
      try {
        ip = await this.lookup(host);
      } catch (_) {
        return void no(NO.unreachable);
      }
    // (asked at the last moment: the look-up may have taken a while)
    if (s.destroyed) return;
    if (!net.isIPv4(ip) || !this.state().enabled || this.state().state !== 'connected' || !this.inside(ip))
      return void no(NO.notAllowed);
    const out = net.connect({ host: ip, port, family: 4 });
    this._keep(out);
    out.setNoDelay(true);
    const t = setTimeout(() => out.destroy(new Error('no answer')), DIAL_MS);
    let open = false;
    out.once('connect', () => {
      open = true;
      clearTimeout(t);
      this.stats.passed++;
      s.write(reply(0));
      if (rest.length) out.write(rest);
      s.pipe(out);
      out.pipe(s);
      s.resume();
    });
    out.once('error', (e) => {
      if (!open) no(/ECONNREFUSED/.test(String(/** @type {any} */ (e).code)) ? NO.refused : NO.unreachable);
    });
    out.once('close', () => {
      clearTimeout(t);
      if (open) s.destroy();
    });
    s.once('close', () => out.destroy());
  }
}

module.exports = { VpnGate };
