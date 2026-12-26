'use strict';
/**
 * The country that websites see (VPN page, "Country"). Light wallet only.
 *
 * Which country a webhost is in is its own word: it says so to its peers, and they pass it on
 * (network/route.js, "relays"). So once a tunnel through one is up, the wallet asks from inside
 * it which country it seems to come from (Cloudflare's trace page, which says it to anyone, the
 * same page the leak check reads). A webhost that is somewhere else is left again and not used
 * for this for a day.
 *
 * With a country chosen no tunnel is opened through another one: with none to be had there the
 * VPN waits and says so, and the kill switch, if on, holds everything meanwhile.
 *
 *   <wallet's records>  vpnCountry: "DE"
 */
const https = require('https');

const CC = /^[A-Z]{2}$/;
const WRONG_MS = 24 * 3600_000;
const CHECK_MS = 2000; // after the tunnel is up
const TRIES = 3;

/** The country a request from here seems to come from, or null. */
const lookFrom = () =>
  new Promise((resolve) => {
    const req = https.get(
      'https://1.1.1.1/cdn-cgi/trace',
      { agent: false, timeout: 8000, headers: { 'user-agent': 'Mozilla/5.0' } },
      (res) => {
        let t = '';
        res.on('data', (d) => {
          if (t.length < 4096) t += d;
        });
        res.on('end', () => {
          const m = /^loc=([A-Z]{2})$/m.exec(t);
          resolve(m ? m[1] : null);
        });
        res.on('error', () => resolve(null));
      },
    );
    req.on('timeout', () => req.destroy());
    req.on('error', () => resolve(null));
  });

const methods = {
  _ccStart() {
    this._cc = { seen: null, of: null, wrong: new Map(), timer: null };
    // (the VPN says that it is connected a moment before the tunnel counts as the one in use)
    this.vpn.on('status', () => setTimeout(() => this.running && this._ccWatch(), 50).unref?.());
    this._ccApply();
  },
  _ccStop() {
    if (this._cc) clearTimeout(this._cc.timer);
  },
  vpnCountry() {
    const cc = this.meta && this.meta.vpnCountry;
    return typeof cc === 'string' && CC.test(cc) ? cc : null;
  },
  /** Where a webhost says it is: to this wallet, or to a peer that passed it on. */
  _ccOf(address) {
    for (const p of this.p2p.peers.values()) if (p.wallet === address && p.region) return p.region;
    return this.route.placeOf(address);
  },
  _ccFits(address) {
    const want = this.vpnCountry();
    if (!want) return true;
    if (Date.now() - (this._cc.wrong.get(address) || -Infinity) < WRONG_MS) return false;
    return this._ccOf(address) === want;
  },
  _ccApply() {
    this.mesh.wants = this.vpnCountry() ? (a) => this._ccFits(a) : null;
  },
  setVpnCountry({ cc } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (cc && !(typeof cc === 'string' && CC.test(cc))) throw new Error('a country is two capital letters, like DE');
    this.meta.vpnCountry = cc || null;
    this._wtSaveMeta();
    this._ccApply();
    this._cc.of = null;
    this.mesh.dropUnwanted();
    const out = this._ccExit();
    if (out && !this._ccFits(out)) this.mesh.leave();
    this._dialWebhosts();
    this._ccWatch();
    return this.countryView();
  },
  /** The webhost that websites see now. */
  _ccExit() {
    const t = this.mesh && this.mesh.tunnel;
    return t && t.ok && t.vpn ? (t.exit ? t.exit.address : t.hostAddr) : null;
  },
  _ccWatch() {
    const c = this._cc;
    const out = this._ccExit();
    if (!this.vpn.enabled || this.vpn.status.state !== 'connected' || !out) {
      c.of = c.seen = null;
      return;
    }
    if (!this.vpnCountry() || c.of === out) return;
    c.of = out;
    c.seen = null;
    clearTimeout(c.timer);
    const ask = async (left) => {
      if (this._ccExit() !== out || !this.running) return;
      // (never around the tunnel: that would show this computer's own country)
      const seen = this.vpn.inside('1.1.1.1') ? await (this.opts.lookFrom || lookFrom)() : null;
      if (this._ccExit() !== out || !this.running) return;
      if (!seen) {
        if (left > 1) c.timer = setTimeout(() => ask(left - 1), 5000);
        return;
      }
      c.seen = seen;
      const want = this.vpnCountry();
      if (want && seen !== want) {
        if (c.wrong.size > 500) c.wrong.clear();
        c.wrong.set(out, Date.now());
        this._log(
          'net',
          `Webhost ${out.slice(0, 12)}… says it is in ${want}, and websites see ${seen}: using another one`,
        );
        this.mesh.leave();
      }
      this.emit('vpn', this.vpn.info());
    };
    c.timer = setTimeout(() => ask(TRIES), this.opts.lookFrom ? 20 : CHECK_MS);
  },
  /** For the VPN page: the choice, where websites see this computer now, and what there is to choose from. */
  countryView() {
    const count = new Map();
    for (const [a, w] of this.webhosts) {
      const cc = w && w.wg && this._ccOf(a);
      if (cc) count.set(cc, (count.get(cc) || 0) + 1);
    }
    return {
      want: this.vpnCountry(),
      seen: this._cc ? this._cc.seen : null,
      list: [...count].map(([cc, n]) => ({ cc, n })).sort((x, y) => y.n - x.n || (x.cc < y.cc ? -1 : 1)),
    };
  },
};

const addExitCountry = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addExitCountry, lookFrom };
