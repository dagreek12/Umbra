'use strict';
/**
 * View keys: let someone see a wallet's private payments without being able to spend.
 *
 * A private address has two secrets (core/hd.js): one that spends its notes and one that opens
 * the notes sent to it. A view key holds the second, never the first. With it another wallet
 * can read what arrived.
 *
 * What was spent cannot be read that way: a spend shows on the chain as a number that only the
 * spending secret can work out. So a wallet writes itself a line about each payment it makes,
 * in the note that brings its change back (every payment makes two notes, and one of them is
 * always the wallet's own): which of its notes went in, and where the coins went. The line
 * travels inside the encrypted note like a message, 117 characters long at most, with a check
 * value made from the viewing secret, so that nobody else can write one into a note they send.
 *
 *   line   "~v" + base64url( kind | k | k x 5-byte note numbers | 32 bytes: to | 12-byte check )
 *   check  HMAC-SHA256(HKDF(viewing seed, "umbra/zk1/view"), note commitment | the rest)
 *   key    "uv1" + base64url( 1 | all | count | count x (owner tag, 64-byte viewing seed) | 4 bytes check )
 *
 * What the reader has to take on trust: the line is the wallet's own word. Coming in is proved
 * by the chain; that a payment out was written down is not. A wallet that was changed to leave
 * lines out shows more than it holds. And a view key cannot be taken back: whoever has it sees
 * what comes later too, for as long as those addresses are used.
 */
const nodeCrypto = require('crypto');
const C = require('./crypto');
const SH = require('./shielded');
const { DECIMALS } = require('./params');

const PREFIX = 'uv1';
const MARK = '~v';
const SALT = C.utf8('umbra/zk1/view');
const KINDS = ['', 'sent privately', 'made public', 'combined notes', 'made private', 'paid from public'];
const MAX_ADDRS = 51;
const MAX_WATCHED = 20;
const KEEP = 5000; // entries kept of each wallet looked at

const sum = (b) => Buffer.from(C.hash(Buffer.concat([Buffer.from('umbra-view-key'), b]))).subarray(0, 4);
const macKey = (seed) => Buffer.from(C.provider().hkdf(seed, SALT, 'line', 32));
const macOf = (key, cm, body) => nodeCrypto.createHmac('sha256', key).update(cm).update(body).digest().subarray(0, 12);

/** The line for a payment: kind by name, the numbers of the notes it spends, and where it goes (up to 32 bytes). */
function makeLine(seed, cm, { kind, spends = [], to = null }) {
  const k = KINDS.indexOf(kind);
  if (k < 1 || spends.length > 8) throw new Error('internal: not a payment a line can be made for');
  const body = Buffer.alloc(2 + 5 * spends.length + 32);
  body[0] = k;
  body[1] = spends.length;
  spends.forEach((x, i) => body.writeUIntBE(x, 2 + 5 * i, 5));
  if (to) Buffer.from(to).copy(body, 2 + 5 * spends.length, 0, 32);
  return MARK + Buffer.concat([body, macOf(macKey(seed), cm, body)]).toString('base64url');
}
/** What a line says, or null when it is not one this key's owner wrote for this note. */
function readLine(seed, cm, memo) {
  if (typeof memo !== 'string' || !memo.startsWith(MARK)) return null;
  const b = Buffer.from(memo.slice(MARK.length), 'base64url');
  if (b.length < 46 || b[1] > 8 || b.length !== 46 + 5 * b[1] || !KINDS[b[0]]) return null;
  const body = b.subarray(0, b.length - 12);
  if (!nodeCrypto.timingSafeEqual(macOf(macKey(seed), cm, body), b.subarray(b.length - 12))) return null;
  return {
    kind: KINDS[b[0]],
    spends: Array.from({ length: b[1] }, (_, i) => body.readUIntBE(2 + 5 * i, 5)),
    to: Buffer.from(body.subarray(2 + 5 * b[1])),
  };
}

function encodeViewKey({ all, list }) {
  const b = Buffer.concat([
    Buffer.from([1, all ? 1 : 0, list.length]),
    ...list.map((x) => Buffer.concat([x.owner, Buffer.from(x.seed)])),
  ]);
  return PREFIX + Buffer.concat([b, sum(b)]).toString('base64url');
}
function decodeViewKey(s) {
  const text = String(s || '').replace(/\s+/g, '');
  if (!text.startsWith(PREFIX)) throw new Error('that is not a view key (view keys start with uv1)');
  const b = Buffer.from(text.slice(PREFIX.length), 'base64url');
  const n = b.length > 3 ? b[2] : 0;
  if (b.toString('base64url') !== text.slice(PREFIX.length) || b.length !== 3 + 96 * n + 4 || n < 1 || n > MAX_ADDRS)
    throw new Error('that view key is incomplete');
  const body = b.subarray(0, b.length - 4);
  if (!sum(body).equals(b.subarray(b.length - 4)))
    throw new Error('that view key has a mistake in it (its check digits do not match)');
  if (body[0] !== 1 || body[1] > 1) throw new Error('that view key is from a newer version of Umbra');
  const list = Array.from({ length: n }, (_, i) => ({
    owner: Buffer.from(body.subarray(3 + 96 * i, 35 + 96 * i)),
    seed: Buffer.from(body.subarray(35 + 96 * i, 99 + 96 * i)),
  }));
  return { all: body[1] === 1, list };
}

const methods = {
  /**
   * A view key of this wallet, after the passphrase is typed again. address: the number of one
   * private address (what came in on it, no more); left out: the whole wallet as it is now.
   */
  viewKey({ password, address } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (!this._sh) this._wtNeedHd();
    this.keystore.unlock(password); // (throws "wrong passphrase")
    const all = address === undefined || address === null || address === '';
    const known = [0, ...this.meta.privateAddrs.map((x) => x.i)];
    if (!all && !known.includes(+address)) throw new Error('no private address with that number');
    const list = (all ? known : [+address]).map((i) => this._shKeyOf(i));
    return { key: encodeViewKey({ all, list }), all, addresses: list.length };
  },

  /** Look at someone's private payments with the view key they gave out. */
  watchWallet({ key, label } = {}) {
    this._shNeed();
    const v = decodeViewKey(key);
    if (v.list.some((x) => this._shKeys().some((k) => k.owner.equals(x.owner))))
      throw new Error("that is this wallet's own view key");
    if (!Array.isArray(this.meta.watch)) this.meta.watch = [];
    const id = v.list[0].owner.toString('hex').slice(0, 16) + (v.all ? 'a' : '1');
    if (this.meta.watch.some((w) => w.id === id)) throw new Error('you are looking at that wallet already');
    if (this.meta.watch.length >= MAX_WATCHED) throw new Error(`at most ${MAX_WATCHED} wallets at a time`);
    const name = String(label ?? '')
      .replace(/[\u0000-\u001f\u007f]/g, ' ')
      .trim()
      .slice(0, 60);
    this.meta.watch.push({ id, label: name || 'a wallet', key: encodeViewKey(v), added: Date.now() });
    this._watchKeys = null;
    this.rescanShielded({ look: false }); // (from the first payment on: this wallet began later)
    return { id, all: v.all };
  },
  unwatchWallet({ id } = {}) {
    if (!this.running) throw new Error('wallet locked');
    const list = this.meta.watch || [];
    if (!list.some((w) => w.id === id)) throw new Error('you are not looking at that wallet');
    this.meta.watch = list.filter((w) => w.id !== id);
    if (this._shMeta().watch) delete this._shMeta().watch[id];
    this._watchKeys = null;
    this._wtSaveMeta();
    return { removed: true };
  },

  _watched() {
    if (!this._watchKeys)
      this._watchKeys = (this.meta.watch || []).map((w) => {
        const v = decodeViewKey(w.key);
        return {
          id: w.id,
          all: v.all,
          keys: v.list.map((x) => ({
            owner: x.owner,
            seed: x.seed,
            kem: C.provider().kem.fromSeed(new Uint8Array(x.seed)),
          })),
        };
      });
    return this._watchKeys;
  },

  /**
   * One payment of the pool, for the wallets looked at. open(keys, j) opens the payment's note j:
   * { value, memo, a: which key } or null.
   */
  _watchTake(rec, open) {
    const seen = this._watched();
    if (!seen.length) return;
    const m = this._shMeta();
    if (!m.watch) m.watch = {};
    for (const w of seen) {
      const s = m.watch[w.id] || (m.watch[w.id] = { notes: {}, log: [], from: rec.t });
      let line = null;
      const mine = [];
      for (let j = 0; j < 2; j++) {
        const o = open(w.keys, j);
        if (!o) continue;
        const l = readLine(w.keys[o.a].seed, Buffer.from(rec.cm[j], 'hex'), o.memo);
        if (l) line = l;
        mine.push({ i: rec.t * 2 + j, v: o.value, memo: l ? '' : o.memo, a: o.a });
      }
      if (!mine.length) continue;
      const got = mine.reduce((a, x) => a + x.v, 0);
      const e = { h: rec.h, tx: rec.id };
      if (line) {
        // a payment of the wallet's own: what went in, less what came back and the fee
        let spent = 0;
        for (const i of line.spends) {
          if (s.notes[i] === undefined) spent = null;
          else {
            if (spent !== null) spent += s.notes[i];
            delete s.notes[i];
          }
        }
        const fee = SH.minFee(rec.nf.length);
        const moved = line.kind === 'made private' ? got : spent === null ? null : spent - got - fee;
        const to =
          line.kind === 'made public'
            ? 'umb1' + line.to.subarray(0, 20).toString('hex')
            : line.kind === 'sent privately' || line.kind === 'paid from public'
              ? line.to.toString('hex').slice(0, 16)
              : undefined;
        Object.assign(e, { kind: line.kind, amount: line.kind === 'combined notes' ? got : moved, to });
        // (from the public balance: nothing of what is seen here says how much)
        if (line.kind === 'paid from public') e.amount = null;
      } else
        Object.assign(e, {
          kind: 'received',
          amount: got,
          memo:
            mine
              .map((x) => x.memo)
              .filter(Boolean)
              .join(' ') || undefined,
          address: mine[0].a || undefined,
        });
      for (const x of mine) if (x.v > 0) s.notes[x.i] = x.v;
      s.log.push(e);
      if (s.log.length > KEEP) s.log.splice(0, s.log.length - KEEP);
      this._shDirty = true;
    }
  },

  /** The wallets looked at, for the overview. */
  _watchView() {
    if (!this.meta || !Array.isArray(this.meta.watch) || !this.meta.watch.length) return [];
    const m = this._shMeta();
    const keys = this._watched();
    return this.meta.watch.map((w) => {
      const s = (m.watch && m.watch[w.id]) || { notes: {}, log: [] };
      const all = keys.find((x) => x.id === w.id).all;
      const received = s.log.filter((e) => e.kind === 'received').reduce((a, e) => a + e.amount, 0) / DECIMALS;
      return {
        id: w.id,
        label: w.label,
        all, // the whole wallet, or one address (then: what came in, and nothing of what was spent)
        balance: all ? Object.values(s.notes).reduce((a, x) => a + x, 0) / DECIMALS : null,
        received,
        payments: s.log
          .slice(-200)
          .reverse()
          .map((e) => ({ ...e, amount: e.amount === null ? null : e.amount / DECIMALS })),
      };
    });
  },
};

const addShieldedView = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addShieldedView, encodeViewKey, decodeViewKey, makeLine, readLine, MARK, KINDS };
