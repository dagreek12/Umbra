'use strict';
/**
 * Which webhost this wallet's tunnels begin at, where they go through two (1.15.0).
 *
 * The first webhost sees this computer, the second what it opens. Somebody who runs both can put
 * the two together by time and size. With a new first webhost every few minutes, a wallet would
 * sooner or later begin at one of his and end at another: with 2 of 20 webhosts his, within hours.
 * So it begins at the same few for weeks: either none of them is his and he never sees it begin,
 * or one is, and that is as bad as it was before. (Tor's entry guards; Overlier and Syverson, 2006,
 * Elahi et al., "Changing of the Guards", 2012.) The second webhost goes on changing with every tunnel.
 *
 * Two are used, turn about, as the decoy beside the VPN needs one that the VPN does not use at that
 * moment. Everything that has two webhosts or looks like it begins at them: the VPN, its decoy, the
 * sessions that stand in for it and browser profiles' own routes. One that the VPN alone used would
 * show on the line when the VPN is on.
 *
 * The list is kept in order. One that is away is waited for a moment and then a further one is put
 * behind it, and it is the first again when it is back: whoever keeps others from being reached does
 * not become the first one for good. At most LIST_MAX are ever tried in a period.
 *
 * With one hop none of this is used: the only webhost sees both ends, and the same one for weeks
 * would see everything.
 */
const { random } = require('../core/rand');
const { RATES } = require('./steady');

const USE = 2;
const LIST_MAX = 6;
const DAY = 24 * 3600_000;
const KEEP_MS = [30 * DAY, 60 * DAY]; // drawn for each, so that nobody can tell when it changes
const WAIT_NONE_MS = 20_000; // none of them is there: how long before a further one is taken
const WAIT_ONE_MS = 180_000; // one is there, the other not

class Entries {
  /** load(): the list as it was saved, or nothing; save(list) */
  constructor({ load = () => null, save = () => {}, now = Date.now } = {}) {
    Object.assign(this, { save, now });
    const old = load();
    this.list = (Array.isArray(old) ? old : [])
      .filter((x) => x && typeof x.a === 'string' && Number.isFinite(x.until) && x.until - now() <= KEEP_MS[1])
      .slice(0, LIST_MAX)
      .map(({ a, until }) => ({ a, until }));
    this.short = 0; // since when fewer than USE of them are there
    this.count = 0;
  }
  has(address) {
    return this.list.some((x) => x.a === address);
  }
  /** Those to be linked to, first the first. */
  wanted() {
    return this.list.map((x) => x.a);
  }
  /**
   * The ones to begin at now. able: addresses that can be begun at this moment; registered(address):
   * whether it is a webhost still. An empty answer: wait. null: none of the list can be had and it is
   * full, so any will do.
   */
  pick(able, registered = () => true) {
    const now = this.now();
    const before = this.list.length;
    this.list = this.list.filter((x) => x.until > now && registered(x.a));
    let changed = this.list.length !== before;
    const here = () => this.list.filter((x) => able.includes(x.a)).slice(0, USE);
    let got = here();
    const more = able.filter((a) => !this.has(a));
    if (got.length >= USE) this.short = 0;
    else {
      if (!this.short || got.length !== this.count) this.short = now;
      const waited = now - this.short;
      const take = () => {
        const [a] = more.splice(Math.floor(random() * more.length), 1);
        if (!a) return;
        this.list.push({ a, until: now + KEEP_MS[0] + random() * (KEEP_MS[1] - KEEP_MS[0]) });
        changed = true;
      };
      if (this.list.length < USE) for (let k = USE - this.list.length; k > 0; k--) take();
      else if (waited >= (got.length ? WAIT_ONE_MS : WAIT_NONE_MS) && this.list.length < LIST_MAX) take();
      got = here();
      if (!got.length && this.list.length >= LIST_MAX && waited >= WAIT_NONE_MS) {
        if (changed) this.save(this.list);
        return null;
      }
    }
    this.count = got.length;
    if (changed) this.save(this.list);
    return got.map((x) => x.a);
  }
  /** Begin anew: other ones from now on. */
  forget() {
    this.list = [];
    this.short = 0;
    this.save(this.list);
  }
}

/* ---------- in a wallet (light/engine.js, and core/engine.js in the app) ---------- */

const methods = {
  /** A steady line for the VPN (network/steady.js): Mbit/s each way, or 0. From the next tunnel on. */
  setVpnSteady({ mbit } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (mbit !== 0 && !RATES.includes(mbit))
      throw new Error(`a steady line has ${RATES.join(', ')} Mbit/s, or 0 for none`);
    this.meta.vpnSteady = mbit;
    this._wtSaveMeta();
    if (this.vpn.enabled) this.mesh.leave();
    return { mbit };
  },
  _steady() {
    const m = this.meta && this.meta.vpnSteady;
    return RATES.includes(m) ? m : 0;
  },
  _entriesStart() {
    this.mesh.steady = () => this._steady();
    this.mesh.oneHop = () => this._oneHop();
    this.mesh.entries = new Entries({
      load: () => this.meta && this.meta.vpnEntries,
      save: (list) => {
        this.meta.vpnEntries = list;
        this._wtSaveMeta();
      },
    });
    clearInterval(this._entriesTimer);
    this._entriesTimer = setInterval(() => this._dialEntries(), 10_000);
    this._entriesTimer.unref?.();
  },
  /** Whether the user chose one hop for the VPN (two unless he does, since 1.15.0). */
  _oneHop() {
    return !!(this.meta && this.meta.vpnOneHop);
  },
  _hopsChosen(twoHop) {
    if (typeof twoHop !== 'boolean' || !this.meta || !!this.meta.vpnOneHop === !twoHop) return;
    this.meta.vpnOneHop = !twoHop;
    this._wtSaveMeta();
  },
  /** Links to the webhosts that tunnels begin at, also with the VPN off: what stands in for it begins there. */
  _dialEntries() {
    const e = this.mesh && this.mesh.entries;
    if (!e || !this.p2p || this._oneHop()) return;
    const peers = [...this.p2p.peers.values()];
    const hosts = this.mesh.getWebhosts();
    const linked = new Set(peers.map((p) => p.wallet));
    const mine = e.wanted().slice(0, USE);
    const away = mine.filter((a) => !linked.has(a) && hosts.get(a) && hosts.get(a).endpoint);
    if (!away.length) return;
    // (every link taken: one that carries nothing and is no webhost of the list makes room)
    if (peers.length >= this.p2p.maxPeers) {
      const spare = peers.filter((p) => !e.has(p.wallet) && !p.following && !this.mesh.using(p.id));
      if (!spare.length) return;
      spare[Math.floor(random() * spare.length)].close('making room for a webhost');
    }
    for (const a of away) {
      this.p2p.book.add(hosts.get(a).endpoint);
      this.p2p.dial(hosts.get(a).endpoint);
    }
  },
};
const addEntries = (Cls) => Object.assign(Cls.prototype, methods);

/* ---------- are two webhosts one owner's? ---------- */

const IP4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/;
/** The part of an address that one owner's servers often share: a /16, or an IPv6 /32. */
function netOf(host) {
  const h = String(host || '')
    .replace(/^\[|\]$/g, '')
    .replace(/^::ffff:/i, '');
  const m = IP4.exec(h);
  if (m) return `4:${m[1]}.${m[2]}`;
  if (!h.includes(':')) return null;
  const [a, b] = h.toLowerCase().split(':');
  return a ? `6:${parseInt(a, 16).toString(16)}:${(parseInt(b, 16) || 0).toString(16)}` : null;
}
/** The end of a name: node1.example.org and node2.example.org have the same. */
function nameOf(host) {
  const h = String(host || '')
    .toLowerCase()
    .replace(/\.$/, '');
  if (IP4.test(h) || h.includes(':') || !h.includes('.')) return null;
  return h.split('.').slice(-2).join('.');
}
/** a, b: { hosts: [names and addresses it is known by], owner: what its operator says, or null } */
function related(a, b) {
  if (a.owner && a.owner === b.owner) return 'owner';
  for (const x of a.hosts)
    for (const y of b.hosts) {
      if (!x || !y) continue;
      if (nameOf(x) && nameOf(x) === nameOf(y)) return 'name';
      if (netOf(x) && netOf(x) === netOf(y)) return 'network';
    }
  return null;
}

module.exports = { Entries, addEntries, related, netOf, nameOf, USE, LIST_MAX, KEEP_MS, WAIT_NONE_MS, WAIT_ONE_MS };
