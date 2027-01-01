'use strict';
/**
 * A route of its own for one browser profile, or for the programs that use Umbra's proxy
 * (network/streams.js): connect(host, port) gives a connection through two webhosts. The tunnel
 * behind it is opened with the first connection, and changed for another one every ten minutes
 * or so for new connections; those that are open stay where they are.
 */
const IDLE_MS = 4 * 60_000; // with no connection in it a tunnel is given back (the webhost would, a little later)

class OwnRoute {
  /**
   * mesh(): the wallet's (network/net-mesh.js); used: the ends of the other routes, shared;
   * stay: the end to keep, so that websites see the same address from one tunnel, and one day, to the next.
   * @param {{ mesh: () => any, used?: Set<string>, blocked?: (name: string) => boolean,
   *   stay?: { get: () => string | null, set: (address: string) => void } | null }} o
   */
  constructor({ mesh, used = new Set(), blocked = () => false, stay = null }) {
    Object.assign(this, { mesh, used, blocked, stay });
    this.now = null; // the tunnel for new connections
    this.old = new Set(); // earlier ones that still have some
    this.opening = null;
    this.closed = false;
    this.end = null; // the webhost that websites see
    this.region = null;
  }
  async _tunnel() {
    if (this.closed) throw new Error('closed');
    const t = this.now;
    if (t && Date.now() < t.renew) return t;
    if (!this.opening) this.opening = this._open().finally(() => (this.opening = null));
    // (the one there is does while the next is opened)
    if (t && Date.now() < t.ends - 60_000) {
      this.opening.catch(() => {});
      return t;
    }
    return this.opening;
  }
  async _open() {
    const mesh = this.mesh();
    if (!mesh) throw new Error('the wallet is locked');
    let last;
    for (let k = 0; k < 3; k++)
      try {
        const t = await mesh.openRoute({ not: this.used, stay: this.stay ? this.stay.get() : null });
        if (this.closed) {
          mesh.closeRoute(t);
          throw new Error('closed');
        }
        const was = this.now;
        t.onOver = () => {
          this.old.delete(t);
          if (this.now === t) this._ends(null);
        };
        if (was) this._leave(was, mesh);
        this._rest(t, mesh);
        this.now = t;
        this._ends(t);
        if (this.stay) this.stay.set(t.exit.address);
        return t;
      } catch (e) {
        last = e;
        if (this.closed || /needs two webhosts/.test(e.message)) break;
      }
    throw last;
  }
  /** Give the tunnel back when nothing uses it. The next connection opens another. */
  _rest(t, mesh) {
    t.used = Date.now();
    const look = () => {
      if (this.now !== t || this.closed) return;
      if (t.mux.conns.size) t.used = Date.now();
      else if (Date.now() - t.used > IDLE_MS) return void mesh.closeRoute(t);
      setTimeout(look, 30_000).unref?.();
    };
    setTimeout(look, 30_000).unref?.();
  }
  _ends(t) {
    if (this.end) this.used.delete(this.end);
    if (!t) this.now = null;
    this.end = t ? t.exit.address : null;
    this.region = t ? t.region : null;
    if (this.end) this.used.add(this.end);
  }
  _leave(t, mesh) {
    this.old.add(t);
    const look = () => {
      if (!this.old.has(t)) return;
      if (!t.mux.conns.size) {
        this.old.delete(t);
        return void mesh.closeRoute(t);
      }
      setTimeout(look, 5000).unref?.();
    };
    look();
  }
  /** A connection, as a stream. Fails with { reply: SOCKS5's number for why }. */
  async connect(host, port) {
    if (this.blocked(host)) throw Object.assign(new Error('blocked'), { reply: 4 });
    const t = await this._tunnel();
    t.used = Date.now();
    try {
      return await t.mux.connect(host, port);
    } catch (e) {
      // (the tunnel ended just then: once more, through another one)
      if (e.reply || this.closed || t.mux.dead !== true) throw e;
      if (this.now === t) this._ends(null);
      return (await this._tunnel()).mux.connect(host, port);
    }
  }
  close() {
    this.closed = true;
    const mesh = this.mesh();
    for (const t of [this.now, ...this.old]) if (t && mesh) mesh.closeRoute(t);
    this._ends(null);
    this.old.clear();
  }
}

/*
 * A different exit for each website (1.16.0, a profile's own route without "stay"). The sites a
 * profile opens are spread over up to SPREAD routes, each ending at another webhost: a site always
 * goes through the same one for as long as the profile is open (so it is not signed out), and no
 * exit sees more than its share of them. Which site goes where is drawn anew each time the profile
 * opens, with a key that is never written down. (The site is what the request is for: an embedded
 * tracker goes its own way, not the page's.)
 */
const nodeCrypto = require('crypto');
const SPREAD = 6;
// (names under which anyone may have a name of their own: the site is one label more)
const SHARED = new Set(
  'co.uk org.uk ac.uk gov.uk com.au net.au org.au co.jp ne.jp or.jp co.nz com.br com.cn com.mx co.in co.kr co.za com.tr com.tw com.hk com.sg github.io pages.dev vercel.app netlify.app herokuapp.com blogspot.com'.split(' '),
);
/** The site a name belongs to: example.com for www.example.com; an address is itself. */
function siteOf(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (/^[\d.]+$/.test(h) || h.includes(':')) return h;
  const l = h.split('.');
  if (l.length <= 2) return h;
  return SHARED.has(l.slice(-2).join('.')) ? l.slice(-3).join('.') : l.slice(-2).join('.');
}
class SpreadRoute {
  /** make(used): an OwnRoute that ends at none of `used` (the ends of this profile's other routes). */
  constructor({ make, spread = SPREAD }) {
    this.make = make;
    this.spread = spread;
    this.key = nodeCrypto.randomBytes(32);
    this.used = new Set();
    this.routes = new Array(spread).fill(null);
    this.closed = false;
  }
  _slot(host) {
    const h = nodeCrypto.createHmac('sha256', this.key).update(siteOf(host)).digest();
    return h.readUInt32BE(0) % this.spread;
  }
  async connect(host, port) {
    if (this.closed) throw new Error('closed');
    const i = this._slot(host);
    if (!this.routes[i]) this.routes[i] = this.make(this.used);
    try {
      return await this.routes[i].connect(host, port);
    } catch (e) {
      // (too few webhosts for a route of its own: through one of the others that is open)
      if (e.reply || this.closed) throw e;
      const other = this.routes.find((r, k) => r && k !== i && r.now);
      if (!other) throw e;
      this.routes[i].close();
      this.routes[i] = null;
      return other.connect(host, port);
    }
  }
  close() {
    this.closed = true;
    for (const r of this.routes) if (r) r.close();
    this.routes.fill(null);
  }
}

module.exports = { OwnRoute, SpreadRoute, siteOf, SPREAD };
