'use strict';
/**
 * Moving coins in and out of private notes in standard amounts, spread over time.
 *
 * What happens between private notes is hidden, but coins going in and coming out are not:
 * the ledger shows the address, the amount and the moment. Someone who puts in 1,234.5 UMB
 * and takes 1,234.5 out the next day has told everyone that the two belong together,
 * whatever the proofs hide. So a wallet can cut an amount into parts of 10, 100, 1,000,
 * 10,000 and 100,000 UMB, the same few sizes as everyone else who does this, and move each
 * part at a random moment within the hours its owner chose, in a random order. What is
 * left (under 10 UMB) stays where it is. A part going out can go to a receive address made
 * for it alone, so that the parts do not add up again on one address.
 *
 * It hides a wallet among others who use the same sizes at about the same time, and no
 * better than that: on a quiet network a payment of any size stands out.
 *
 * This changes no rule. It is a list kept with the wallet's own sealed records, and each part
 * is an ordinary shield or unshield (core/shielded-wallet.js). Nothing moves while the wallet
 * is closed; parts whose time went by meanwhile get new random times, so that opening the
 * wallet is not followed by a burst that says who opened it.
 */
const nodeCrypto = require('crypto');
const SH = require('./shielded');
const { ADDR_RE, DECIMALS } = require('./chain');
const { toMicro, fmt } = require('./amount');

const SIZES = Object.freeze([100_000, 10_000, 1000, 100, 10].map((x) => x * DECIMALS));
const LEAST = SIZES[SIZES.length - 1];
const MAX_PARTS = 40;
const HOUR = 3_600_000;
const MAX_HOURS = 24 * 30;
const TICK_MS = 5000;
const LATE_MS = 120_000; // a part this late was missed (the wallet was closed): it gets a new time
const KIND = { in: 'made private', out: 'made public' };

/** An amount in the standard sizes: { parts: [micro-UMB, largest first], rest }. */
function partsOf(value) {
  const parts = [];
  let left = value;
  for (const s of SIZES) {
    const k = Math.floor(left / s);
    if (parts.length + k > MAX_PARTS) return { parts: null, rest: value };
    for (let i = 0; i < k; i++) parts.push(s);
    left -= k * s;
  }
  return { parts, rest: left };
}
/** A random whole number from lo up to hi - 1 (lo when there is no room), from the system's random source. */
const between = (lo, hi) => (hi - lo < 2 ? lo : lo + nodeCrypto.randomInt(Math.min(hi - lo, 2 ** 47)));
function shuffled(list) {
  const a = list.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = nodeCrypto.randomInt(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

const methods = {
  /** What moving `amount` in standard parts would come to, before anything is started. */
  partsPlan({ dir, amount } = {}) {
    if (dir !== 'in' && dir !== 'out') throw new Error('say whether coins go in or out');
    const value = toMicro(amount);
    if (value < LEAST)
      throw new Error(`the smallest standard amount is ${fmt(LEAST)} UMB: move this in one go, or move more`);
    const { parts, rest } = partsOf(value);
    if (!parts)
      throw new Error(
        `that would take more than ${MAX_PARTS} parts: choose an amount with smaller digits, or move it in two turns`,
      );
    // (going out, a part spends one note as a rule, and more when the wallet's notes are small)
    const fee = SH.minFee(dir === 'in' ? 0 : 1) * parts.length;
    return { parts: parts.map((x) => x / DECIMALS), rest: rest / DECIMALS, fee: fee / DECIMALS };
  },

  /**
   * Start moving coins in standard parts: dir "in" (public to private) or "out"; hours: the
   * time to spread them over; to: the public address parts going out are for (this wallet's
   * own when left out); fresh: a new receive address of this wallet for each part instead.
   */
  startParts({ dir, amount, hours = 24, to, fresh = false } = {}) {
    this._shNeed();
    const m = this._shMeta();
    if (m.plan)
      throw new Error('this wallet is still moving an earlier amount in parts: wait for it, or stop it first');
    const plan = this.partsPlan({ dir, amount });
    const h = +hours;
    if (!(h > 0 && h <= MAX_HOURS)) throw new Error(`choose a time of up to ${MAX_HOURS / 24} days`);
    const dest = String(to || '').trim();
    if (dest && dir === 'in') throw new Error('coins moved in parts go into this wallet');
    if (dest && !ADDR_RE.test(dest)) throw new Error('that is not a public Umbra address (umb1...)');
    if (dest && fresh) throw new Error('choose one address, or a fresh one for each part, not both');
    const total = toMicro(plan.parts.reduce((a, x) => a + x, 0)) + toMicro(plan.fee);
    const has = dir === 'in' ? this._shxPublicFree() : this._shFree().reduce((a, x) => a + x.v, 0);
    if (has < total)
      throw new Error(
        `not enough ${dir === 'in' ? 'public' : 'private'} balance: the parts and their fees come to ${fmt(total)} UMB, and ${fmt(Math.max(0, has))} UMB is free`,
      );
    const view = this._shxView();
    if (dir === 'in' && view.limited && view.pool !== null && view.pool + total > SH.POOL_LIMIT)
      throw new Error(SH.overLimit(view.pool));
    const now = Date.now();
    const span = Math.round(h * HOUR);
    const times = plan.parts.map(() => now + between(0, span)).sort((a, b) => a - b);
    m.plan = {
      dir,
      span,
      started: now,
      ...(dest ? { to: dest } : {}),
      ...(fresh && dir === 'out' ? { fresh: true } : {}),
      steps: shuffled(plan.parts).map((x, i) => ({ v: toMicro(x), at: times[i] })),
    };
    this._shSave();
    this._log(
      'tx',
      `${plan.parts.length} parts of standard size will move ${dir === 'in' ? 'into' : 'out of'} private notes at random times`,
    );
    this._partsWatch();
    return { ...plan, plan: this.partsView() };
  },

  /** Stop: the parts that have not left stay where they are. */
  stopParts() {
    this._shNeed();
    const m = this._shMeta();
    if (!m.plan) throw new Error('nothing is being moved in parts');
    const left = m.plan.steps.filter((s) => !s.tx && !s.going).length;
    delete m.plan;
    this._shSave();
    this._log('tx', `Moving coins in parts was stopped; ${left} parts stay where they are`);
    return { stopped: true, left };
  },

  /** How far it is, for the overview; null when nothing is being moved in parts. */
  partsView() {
    const p = this.meta && this.meta.shielded && this.meta.shielded.plan;
    if (!p) return null;
    const open = p.steps.filter((s) => !s.done);
    return {
      dir: p.dir,
      to: p.to || null,
      fresh: !!p.fresh,
      parts: p.steps.length,
      done: p.steps.length - open.length,
      amount: p.steps.reduce((a, s) => a + s.v, 0) / DECIMALS,
      moved: p.steps.filter((s) => s.done).reduce((a, s) => a + s.v, 0) / DECIMALS,
      last: Math.max(0, ...open.map((s) => s.at)),
      why: p.why || '',
    };
  },

  /** Look after the list while the wallet is open. Only a wallet that stays open does (opts.parts). */
  _partsWatch() {
    if (this._partsTimer || !this.opts || !this.opts.parts) return;
    this._partsTimer = setInterval(() => {
      if (!this.running) {
        clearInterval(this._partsTimer);
        this._partsTimer = null;
        return;
      }
      this._partsTick().catch((e) => this._log('error', `Moving coins in parts: ${e.message}`));
    }, this.opts.partsTickMs || TICK_MS);
    if (this._partsTimer.unref) this._partsTimer.unref();
  },

  async _partsTick(now = Date.now()) {
    if (this._partsBusy || !this.meta || !this._sh || !this._shxOn()) return;
    const m = this.meta.shielded;
    const p = m && m.chain === this._shxChainKey() && m.plan;
    if (!p) return;
    this._partsBusy = true;
    try {
      const again = (s) => {
        delete s.tx;
        delete s.going;
        // somewhere in the time that one part has on average, and not at once
        s.at = now + between(Math.min(60_000, p.span / p.steps.length), Math.max(LATE_MS, p.span / p.steps.length));
      };
      let changed = false;
      for (const s of p.steps) {
        if (s.done) continue;
        // the wallet was closed between handing a payment over and noting so: its own list of
        // payments says whether it left
        if (s.going && !s.tx) {
          const l = m.log.find(
            (x) =>
              x.t >= s.going &&
              x.kind === KIND[p.dir] &&
              Math.abs(x.amount * DECIMALS - s.v) < 1 &&
              !p.steps.some((o) => o.tx === x.tx),
          );
          if (l) s.tx = l.tx;
          else again(s);
          changed = true;
        }
        if (s.tx) {
          const l = m.log.find((x) => x.tx === s.tx);
          if (!l || l.h !== undefined) {
            s.done = true;
            changed = true;
          } else if (l.lost) {
            again(s); // never in a block, and nothing was spent
            changed = true;
          }
        } else if (s.at < now - LATE_MS) {
          again(s);
          changed = true;
        }
      }
      if (p.steps.every((s) => s.done)) {
        const parts = p.steps.length;
        delete m.plan;
        m.lastPlan = { dir: p.dir, amount: p.steps.reduce((a, s) => a + s.v, 0) / DECIMALS, parts, t: now };
        this._shSave();
        this._log('tx', `All ${parts} parts have moved ${p.dir === 'in' ? 'into' : 'out of'} private notes`);
        return;
      }
      if (changed) this._shSave();
      if (p.steps.some((s) => s.tx && !s.done)) return; // one at a time
      const s = p.steps.filter((x) => !x.done && x.at <= now).sort((a, b) => a.at - b.at)[0];
      if (!s || this._shRunning || this._shBusy) return;
      s.going = now;
      this._shSave();
      try {
        const amount = s.v / DECIMALS;
        if (p.fresh && !s.to) {
          const { address } = this.newReceiveAddress({ label: 'private coins made public' });
          s.to = address;
          this._shSave();
        }
        const r = p.dir === 'in' ? await this.shield({ amount }) : await this.unshield({ amount, to: s.to || p.to });
        s.tx = r.id;
        delete s.going;
        delete p.why;
      } catch (e) {
        delete s.going;
        // no route, a full pool, not caught up yet: another random moment, not the next second
        s.at = now + between(60_000, Math.max(LATE_MS, p.span / p.steps.length));
        p.why = e.message;
      }
      if (this.running) this._shSave();
    } finally {
      this._partsBusy = false;
    }
  },
};

const addShieldedParts = (Cls) => Object.assign(Cls.prototype, methods); // (core/shielded-wallet.js does this for every wallet)

module.exports = { addShieldedParts, partsOf, SIZES, MAX_PARTS, LATE_MS };
