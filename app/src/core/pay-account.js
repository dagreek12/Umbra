'use strict';
/**
 * Who pays the webhosts: the account that signs the receipts for this wallet's tunnels.
 *
 * A webhost is paid for each customer it had in an hour, and shows the chain the receipts its
 * customers signed. A receipt names the account that signed it. Signed by the wallet itself,
 * as until 1.13.0, it tells everyone, for good, which webhosts that wallet used and when.
 *
 *   "main"      as before: the wallet signs
 *   "separate"  an account of its own signs. It gets 100 UMB, the least a customer must hold,
 *               out of private notes, so nothing on the chain leads from the wallet to it. The
 *               coins stay this wallet's. After 5 to 8 days (30 to 40 until 1.16.0) another one takes its place, and
 *               the coins of the old one go back into private notes some hours or days later.
 *   "none"      nothing is signed: the webhost carries this wallet's tunnels and is not paid
 *               for them
 *
 * "separate" needs private payments, so it does nothing before the network has voted them in;
 * until its account is there, nothing is signed (never the wallet instead).
 *
 * What it does not hide: that some account used these webhosts in these hours, and that the
 * hours belong together for as long as it is the same account. A zero-knowledge receipt would
 * hide that too, but takes about 100 KB of block for every customer, webhost and hour (the
 * proof that a note is one of 16,384 alone is 98 KB), which is more than all other traffic of
 * the chain. The amount says that an account is one of these; it does not say whose.
 *
 * The account is one of the wallet's receive addresses, so the 24 words bring it back.
 */
const nodeCrypto = require('crypto');
const SH = require('./shielded');
const { DECIMALS } = require('./params');

const MODES = Object.freeze(['main', 'separate', 'none']);
const LABEL = 'VPN pay account';
const DAY = 24 * 3600_000;
const RENEW_DAYS = [5, 8]; // a new account after this many days, drawn for each
const TICK_MS = 60_000;
const RETRY_MS = 30 * 60_000;
const between = (a, b) => a + nodeCrypto.randomInt(Math.max(1, Math.floor(b - a)));

const methods = {
  _payMode() {
    const m = this.meta && this.meta.vpnPay && this.meta.vpnPay.mode;
    return MODES.includes(m) ? m : MODES.includes(this._payDefault) ? this._payDefault : 'main';
  },
  /** For the mesh: { signer, counts } of the account that signs now; counts false: no receipt. */
  _paySigner(mainCounts) {
    const mode = this._payMode();
    if (mode === 'main') return { signer: this.wallet, counts: mainCounts };
    if (mode === 'none') return { signer: null, counts: false };
    const k = this._payReady();
    return { signer: k, counts: !!k };
  },
  _payLeast() {
    return Math.round((this.params || this.chain.params).receiptMinBalanceUmb * DECIMALS);
  },
  /** The key of the separate account if it holds enough, else null. */
  _payReady() {
    const a = this.meta && this.meta.vpnPay && this.meta.vpnPay.acct;
    if (!a) return null;
    const k = this._wtKey(a.i);
    const acct = this._wtAccount(k.address);
    return acct && acct.b + acct.s >= this._payLeast() ? k : null;
  },

  setVpnPay({ mode } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (!MODES.includes(mode)) throw new Error('webhosts are paid by "main", "separate" or "none"');
    if (mode === 'separate') {
      this._wtNeedHd();
      this._shNeed(); // (says why, where the network has no private payments yet)
    }
    const p = (this.meta.vpnPay = this.meta.vpnPay || { old: [] });
    if (mode !== 'separate' && p.acct) this._payRetire(p);
    p.mode = mode;
    this._wtSaveMeta();
    this._payTick();
    return this.vpnPayView();
  },
  vpnPayView() {
    const mode = this._payMode();
    const p = (this.meta && this.meta.vpnPay) || {};
    const ready = mode === 'separate' && !!this._payReady();
    return {
      mode,
      possible: !!this.running && !!this._sh && this._shxOn(),
      ready,
      address: mode === 'separate' && p.acct ? this._wtKey(p.acct.i).address : null,
      renews: mode === 'separate' && p.acct ? p.acct.renewAt : null,
      why: mode === 'separate' && !ready ? p.why || 'its account is being set up' : null,
      amount: this._payLeast() / DECIMALS,
    };
  },

  _payStart(mode) {
    this._payDefault = mode;
    clearInterval(this.payTimer);
    this.payTimer = setInterval(() => this._payTick(), TICK_MS);
    this.payTimer.unref?.();
  },
  _payStop() {
    clearInterval(this.payTimer);
  },
  /** This account signs no more; its coins go back into private notes at a time of their own. */
  _payRetire(p) {
    (p.old = p.old || []).push({ i: p.acct.i, at: Date.now() + between(2 * 3600_000, 3 * DAY) });
    delete p.acct;
  },

  /** One step at a time: an account, its coins, a new one when it is old, the old one's coins back. */
  _payTick() {
    if (this._payBusy || !this.running || !this.meta) return;
    if (!this.meta.vpnPay && this._payDefault === 'separate' && this.hd)
      this.meta.vpnPay = { mode: 'separate', old: [] };
    if (!this.meta.vpnPay) return;
    const p = this.meta.vpnPay;
    const now = Date.now();
    const say = (why) => {
      if (p.why === why) return;
      if (why) p.why = why;
      else delete p.why;
      this._wtSaveMeta();
    };
    if (!this._sh || !this._shxOn()) return void (p.mode === 'separate' && say('private payments are not on yet'));
    let job = null;
    if (p.mode === 'separate') {
      const a = p.acct;
      if (a && a.renewAt < now && this._payReady() && !(this.mesh && this.mesh.tunnel && this.mesh.tunnel.vpn)) this._payRetire(p);
      if (!p.acct) {
        const r = this.newReceiveAddress({ label: LABEL });
        // (the fewer days an account covers, the fewer hours the chain can tie together: 1.16.0)
        p.acct = { i: r.index, renewAt: now + between(RENEW_DAYS[0] * DAY, RENEW_DAYS[1] * DAY) };
        this._wtSaveMeta();
      }
      const acct = this._wtAccount(this._wtKey(p.acct.i).address);
      if (this._payReady()) say(null);
      else if (acct && !this._payOnItsWay(p.acct.tx) && (p.acct.next || 0) <= now) job = () => this._payFund(p, say);
    }
    const old = !job && (p.old || []).find((o) => o.at <= now);
    if (old) job = () => this._payEmpty(p, old);
    if (!job) return;
    this._payBusy = true;
    Promise.resolve()
      .then(job)
      .catch(() => {})
      .finally(() => {
        this._payBusy = false;
        if (this.running) this._wtSaveMeta();
      });
  },
  _payOnItsWay(id) {
    const l = id && this._shMeta().log.find((x) => x.tx === id);
    return !!l && l.h === undefined && !l.lost;
  },
  async _payFund(p, say) {
    const a = p.acct;
    a.next = Date.now() + RETRY_MS;
    try {
      const amount = this._payLeast() / DECIMALS;
      const r = await this.unshield({ amount: String(amount), to: this._wtKey(a.i).address });
      a.tx = r.id;
      say('its coins are on their way');
      this._log('tx', `The account that pays webhosts for this wallet gets ${amount} UMB from your private notes`);
    } catch (e) {
      say(e.message);
    }
  },
  async _payEmpty(p, old) {
    const k = this._wtKey(old.i);
    const acct = this._wtAccount(k.address);
    const fee = SH.minFee(0);
    if (!acct || this._payOnItsWay(old.tx)) return void (old.at = Date.now() + RETRY_MS);
    if (acct.b <= fee) {
      p.old = p.old.filter((o) => o !== old); // (nothing left on it)
      return;
    }
    old.at = Date.now() + RETRY_MS;
    old.tx = (await this._shieldFrom(old.i, acct.b)).id;
  },
};

const addPayAccount = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addPayAccount, MODES, LABEL };
