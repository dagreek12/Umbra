'use strict';
/**
 * The wallet side of private payments (core/shielded.js has the chain's rules, src/zk the
 * proofs; PRIVACY-DESIGN.md explains the whole design). The same code runs in the full
 * node's wallet (core/engine.js) and in the light wallet (light/engine.js, which the
 * command-line wallet uses): each supplies the few things that differ, listed below.
 *
 * Keys come from the wallet's seed (core/hd.js), so the 24 words restore them:
 *   spending key   32 secret bytes; its hash is the "owner tag" inside every note sent here
 *   note key       ML-KEM-768; notes sent here are encrypted to it
 * A private address ("uz1...") is the owner tag and the note key's public half.
 *
 * Each new note travels in its transaction encrypted to its recipient:
 *   ML-KEM-768 encapsulation to the recipient's note key -> shared secret
 *   key = HKDF-SHA256(shared secret, "umbra/zk1/note", commitment)
 *   AES-256-GCM over value (8 bytes), blinding (32) and a short message, bound to the
 *   commitment and to the key-exchange bytes
 * Every encrypted note has the same size. The wallet tries to open each one it sees; one
 * that opens and matches its commitment is money received.
 *
 * The wallet follows the pool through its records, one per private payment, in order (the
 * nullifiers it published, the commitments it made, its two encrypted notes). A full node
 * reads them from its own store (storage/notelog.js); a light wallet is sent them and
 * checks them against the state tree (light/shielded.js). What the wallet learns is kept
 * in wallet-meta.json (encrypted, see core/wallet-tools.js).
 *
 * A payment spends up to 8 notes in one transaction (1, 2, 4 or 8 places: a larger shape is a
 * longer proof and a higher fee; coins that only come in from the public balance spend none,
 * in a shape with no place at all). One that needs more first combines notes, eight at a
 * time, a block apart, and then pays.
 *
 * What an engine supplies:
 *   _shxOn()              private payments are active on this network
 *   _shxForm()            the form of proof the network takes now (1 or 2, zk/proof.js)
 *   _shxChainKey()        the genesis hash (records are kept per chain)
 *   _shxView()            { notes: notes that can be spent now, pool: micro-UMB in the pool or null,
 *                           height, perBlock }
 *   _shxReady()           throws while the wallet hasn't caught up with the chain
 *   _shxRing(k, n)        -> ring k with its first n notes (a promise of RING * 32 bytes)
 *   _shxWalletSender()    -> { signer, nonce, withPubKey } for a payment the wallet's own account signs
 *   _shxPublicFree()      micro-UMB the wallet can move in from its public balance
 *   _shxSubmit(tx)        hand a finished payment to the network (a promise; it may give
 *                         { via: 'route', hops } when webhosts pass it on, network/route.js)
 *   _shxPending(id)       true/false if the engine knows whether a payment still waits, else null
 *   _shxSpent(nullifier)  true/false if the engine can see whether a note was spent, else null
 * and, if it has them:
 *   _shxSettle()          wait until the wallet has caught up, before a payment (a promise)
 *   _shxStatus()          more fields for the overview
 */
const nodeCrypto = require('crypto');
const C = require('./crypto');
const HD = require('./hd');
const SH = require('./shielded');
const Z = require('../zk/transfer');
const { signTx, ADDR_RE, DECIMALS } = require('./chain');
const { newKeypair } = require('./wallet');
const { addShieldedParts } = require('./shielded-parts');
const { addShieldedView, makeLine, readLine } = require('./shielded-view');
const { toMicro, fmt } = require('./amount');

const PREFIX = 'uz1';
/*
 * A payment between notes says on which day it was made, and no more. The time is part of
 * every transaction and stays on the chain; to the millisecond it would tell whoever
 * passed the payment on how long it had been on its way (seconds as a rule, an hour when
 * it waited for a cover cell: network/route.js), and with that help tie it to the wallet
 * that handed something over at just that moment.
 */
const STAMP_STEP = 24 * 3600_000;
const SLACK = 15; // blocks past a payment's last one before it counts as lost (a light wallet reads payments a little behind the tip)
const SALT = C.utf8('umbra/zk1/note');
const MEMO_MAX = SH.NOTE_BODY - 41; // after the value (8), the blinding (32) and a length byte
const LOG_MAX = 500;
const KEEP_SPENT = 1000; // spent notes the wallet remembers (the oldest go first)
const MAX_ADDRS = 50; // private addresses besides the main one: each is tried on every payment there is
const LOOK_AHEAD = 5; // after a restore: how many addresses past the last known one are tried as well
const MAX_IN = SH.SHAPES[SH.SHAPES.length - 1]; // notes one transaction can spend
// how payments between notes leave a wallet (network/route.js), and what the log says of each
const ROUTE_MODES = {
  prefer: 'by the private route when there is one, and the usual way when there is none',
  require: 'by the private route only',
  quiet:
    "only in the place of this wallet's cover cells, so that its first webhost sees the same whether it pays or not",
  off: 'the usual way: the nodes this wallet is linked to see it hand them over',
};

/* ---------- addresses ---------- */
const checksum = (owner, kemPub) =>
  Buffer.from(C.hash(Buffer.concat([Buffer.from('umbra-shielded-address'), owner, Buffer.from(kemPub)]))).subarray(
    0,
    4,
  );
function encodeAddress(owner, kemPub) {
  return PREFIX + Buffer.concat([owner, Buffer.from(kemPub), checksum(owner, kemPub)]).toString('base64url');
}
/** { owner, kemPub } of a private address; throws with a reason a person can act on. */
function decodeAddress(s) {
  const str = String(s || '').trim();
  if (!str.startsWith(PREFIX)) throw new Error('that is not a private address (private addresses start with uz1)');
  const b = Buffer.from(str.slice(PREFIX.length), 'base64url');
  if (b.length < 32 + 32 + 4 || b.toString('base64url') !== str.slice(PREFIX.length))
    throw new Error('that private address is incomplete or has characters that do not belong');
  const owner = Buffer.from(b.subarray(0, 32));
  const kemPub = new Uint8Array(b.subarray(32, b.length - 4));
  if (!checksum(owner, kemPub).equals(b.subarray(b.length - 4)))
    throw new Error('that private address has a mistake in it (its check digits do not match)');
  return { owner, kemPub };
}

/* ---------- encrypted notes ---------- */
// what the encryption is bound to: the note's commitment and the key-exchange part of the message
const aadOf = (cm, head) => Buffer.concat([Buffer.from('umbra-zk1-note'), cm, head]);
function sealNote(kemPub, cm, { value, r, memo = '' }) {
  const text = Buffer.from(String(memo), 'utf8');
  if (text.length > MEMO_MAX) throw new Error(`a message on a private payment holds at most ${MEMO_MAX} bytes`);
  const P = C.provider();
  const e = P.kem.encapsulate(kemPub);
  const ct = Buffer.from(e.cipherText);
  if (ct.length > SH.KEM_ROOM) throw new Error('unexpected key-exchange size');
  const key = Buffer.from(P.hkdf(e.sharedSecret, SALT, cm.toString('hex'), 32));
  const body = Buffer.alloc(SH.NOTE_BODY);
  body.writeBigUInt64LE(BigInt(value), 0);
  r.copy(body, 8);
  body[40] = text.length;
  text.copy(body, 41);
  const out = Buffer.alloc(SH.ENC_BYTES);
  out.writeUInt16BE(ct.length, 0);
  ct.copy(out, 2);
  const iv = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(aadOf(cm, out.subarray(0, 2 + SH.KEM_ROOM)));
  const sealed = Buffer.concat([c.update(body), c.final()]);
  iv.copy(out, 2 + SH.KEM_ROOM);
  c.getAuthTag().copy(out, 2 + SH.KEM_ROOM + 12);
  sealed.copy(out, 2 + SH.KEM_ROOM + 28);
  return out;
}
/** { value, r, memo } if this encrypted note is for the key, else null. */
function openNote(kemSecret, cm, enc) {
  try {
    if (!Buffer.isBuffer(enc) || enc.length !== SH.ENC_BYTES) return null;
    const n = enc.readUInt16BE(0);
    if (n < 1 || n > SH.KEM_ROOM) return null;
    for (let i = 2 + n; i < 2 + SH.KEM_ROOM; i++) if (enc[i] !== 0) return null; // one way to write each note
    const P = C.provider();
    const ss = P.kem.decapsulate(new Uint8Array(enc.subarray(2, 2 + n)), kemSecret);
    const key = Buffer.from(P.hkdf(ss, SALT, cm.toString('hex'), 32));
    const o = 2 + SH.KEM_ROOM;
    const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, enc.subarray(o, o + 12), { authTagLength: 16 });
    d.setAAD(aadOf(cm, enc.subarray(0, o)));
    d.setAuthTag(enc.subarray(o + 12, o + 28));
    const body = Buffer.concat([d.update(enc.subarray(o + 28)), d.final()]);
    const value = body.readBigUInt64LE(0);
    if (value >= BigInt(SH.MAX_VALUE) || body[40] > MEMO_MAX) return null;
    return {
      value: Number(value),
      r: Buffer.from(body.subarray(8, 40)),
      memo: body.subarray(41, 41 + body[40]).toString('utf8'),
    };
  } catch (_) {
    return null; // not for this key
  }
}

const hex = (b) => b.toString('hex');
const unhex = (s) => Buffer.from(s, 'hex');
const clean = (s, max) =>
  String(s ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, max);
const sumOf = (a, f) => a.reduce((t, x) => t + f(x), 0);
const sleep = (ms) =>
  new Promise((res) => {
    const t = setTimeout(res, ms);
    if (t.unref) t.unref();
  });

const methods = {
  /* ---------- keys and records ---------- */
  /** After the wallet is unlocked: derive the keys. Does nothing for a wallet without a seed. */
  _shInit() {
    this._sh = null;
    if (!this.hd) return;
    this._sh = this._shKey(0);
    this._shKeyMap = new Map([[0, this._sh]]);
    if (!Array.isArray(this.meta.privateAddrs)) this.meta.privateAddrs = []; // [{ i, label, created }], i >= 1
    if (this._fromPhrase) this.meta.privateLook = true; // (the words don't say how many addresses there were)
    this._shKeyList = null;
    this._shKept = new Map(); // payments no block has yet, to send again: id -> { tx, at } (see _shAgain; in memory only)
    this._partsWatch(); // coins still being moved in parts (core/shielded-parts.js)
  },
  /** The keys of private address i. */
  _shKey(i) {
    const k = HD.shieldedKeys(this.hd, i);
    const sk = Buffer.from(k.spend);
    const owner = Z.ownerOf(sk);
    return { i, sk, owner, seed: k.view, kem: k.kem, address: encodeAddress(owner, k.kem.publicKey) };
  },
  _shKeyOf(i) {
    let k = this._shKeyMap.get(i);
    if (!k) this._shKeyMap.set(i, (k = this._shKey(i)));
    return k;
  },
  /**
   * The addresses each payment is tried on: the main one, those the wallet has given out, and
   * in a wallet made from its 24 words the next few after them.
   */
  _shKeys() {
    if (!this._shKeyList) {
      const known = this.meta.privateAddrs.map((x) => x.i);
      const hi = Math.max(0, ...known);
      // (looking: every number up to there, also the ones nothing has arrived on yet)
      const tried = this.meta.privateLook ? Array.from({ length: hi + LOOK_AHEAD }, (_, j) => j + 1) : known;
      this._shKeyList = [0, ...tried].map((i) => this._shKeyOf(i));
    }
    return this._shKeyList;
  },
  /**
   * Another private address of this wallet, for one person or purpose. Two people who each
   * have one cannot tell from them that they pay the same wallet; what arrives on any of them
   * is one balance here, and spending it says nothing of where it came in.
   */
  newPrivateAddress({ label } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (!this._sh) this._wtNeedHd();
    const list = this.meta.privateAddrs;
    if (list.length >= MAX_ADDRS)
      throw new Error(
        `a wallet has at most ${MAX_ADDRS} extra private addresses: each one makes reading payments slower`,
      );
    const i = Math.max(0, ...list.map((x) => x.i)) + 1;
    list.push({ i, label: clean(label, 60), created: Date.now() });
    this._shKeyList = null;
    this._wtSaveMeta();
    return { index: i, label: clean(label, 60), address: this._shKeyOf(i).address };
  },
  /** The wallet's private addresses, for the overview: the main one first. */
  _shAddrs() {
    const got = new Map();
    for (const x of this._shMeta().notes) if (!x.own) got.set(x.a || 0, (got.get(x.a || 0) || 0) + 1);
    return [{ i: 0, label: '' }, ...this.meta.privateAddrs].map((x) => ({
      index: x.i,
      label: x.label,
      address: this._shKeyOf(x.i).address,
      notes: got.get(x.i) || 0,
    }));
  },
  /**
   * The wallet's records of its notes, for the chain it is on now.
   *   count   notes looked at so far (two per private payment, in order)
   *   notes   the wallet's own: { i: position, v: value, rho, r, cm, nf, h, tx, memo, spent, pend, pendAt, pendUntil }
   *   log     payments this wallet made (only it knows what they were): { t, tx, kind, amount, fee,
   *           to, memo, at: the block height when it was sent, h: the block it is in, lost: never included }
   */
  _shMeta() {
    let m = this.meta.shielded;
    if (!m || m.chain !== this._shxChainKey() || !Array.isArray(m.notes))
      m = this.meta.shielded = { chain: this._shxChainKey(), count: 0, notes: [], log: [] };
    return m;
  },
  /** Forget what was read from the chain (the chain was replaced, or the records don't fit it). */
  _shReset() {
    const m = this._shMeta();
    m.count = 0;
    m.notes = [];
    delete m.gap;
    delete m.light;
    delete m.watch;
    this._shOpen = null;
    this._shNf = null;
    this._shDirty = true;
  },
  /** The wallet's unspent notes by nullifier (a wallet with many notes reads a long history quickly). */
  _shUnspent() {
    if (!this._shNf || this._shNfOf !== this.meta.shielded) {
      this._shNfOf = this.meta.shielded;
      this._shNf = new Map(
        this._shMeta()
          .notes.filter((x) => !x.spent)
          .map((x) => [x.nf, x]),
      );
    }
    return this._shNf;
  },
  /** Payments of ours not yet seen in a block: transaction ID -> log entry. */
  _shWaiting() {
    if (!this._shOpen || this._shOpenOf !== this.meta.shielded) {
      this._shOpenOf = this.meta.shielded;
      this._shOpen = new Map(
        this._shMeta()
          .log.filter((l) => l.at !== undefined && l.h === undefined)
          .map((l) => [l.tx, l]),
      );
    }
    return this._shOpen;
  },
  /** Is this payment of ours in a block (as far as the wallet has read)? */
  _shLanded(id) {
    if (!this.meta || !this.meta.shielded) return false;
    const log = this._shMeta().log;
    for (let i = log.length - 1; i >= 0; i--) if (log[i].tx === id) return log[i].h !== undefined;
    return false;
  },
  _shSave() {
    this._shDirty = false;
    // spent notes are kept for a while and then dropped: the records would otherwise only grow
    const m = this.meta.shielded;
    if (m && Array.isArray(m.notes) && m.notes.length > 2 * KEEP_SPENT) {
      let extra = m.notes.filter((x) => x.spent).length - KEEP_SPENT;
      if (extra > 0) m.notes = m.notes.filter((x) => !x.spent || extra-- <= 0);
    }
    try {
      this._wtSaveMeta();
    } catch (e) {
      this._log('error', `Could not save the wallet's private notes: ${e.message}`);
    }
  },
  _shNeed() {
    if (!this.running) throw new Error('wallet locked');
    if (!this._sh) this._wtNeedHd();
    if (!this._shxOn()) throw new Error('private payments are not switched on for this network yet');
    return this._sh;
  },
  _shFree() {
    return this._shMeta()
      .notes.filter((x) => !x.spent && !x.pend)
      .sort((a, b) => b.v - a.v);
  },

  /* ---------- finding the wallet's notes ---------- */
  /**
   * The next record of the pool, in order: { t: its number, h, id, nf: [hex], cm: [hex, hex],
   * enc: [Buffer, Buffer] or null, anchor: hex (only for a payment that spent no note) }.
   * Marks notes of ours that it spent and keeps new notes that open with our key. A record
   * without its encrypted notes (null: this node never had them) only moves the count on.
   */
  _shTake(rec) {
    const m = this._shMeta();
    if (rec.t * 2 !== m.count) throw new Error('private-payment records out of order');
    const ours = this._shWaiting().get(rec.id);
    if (ours) {
      ours.h = rec.h; // a payment this wallet made is in a block
      delete ours.lost;
      this._shKept.delete(rec.id);
      this._shOpen.delete(rec.id);
      this._shDirty = true;
    }
    const unspent = this._shUnspent();
    for (const nf of rec.nf) {
      const mine = unspent.get(nf);
      if (!mine) continue;
      unspent.delete(nf);
      mine.spent = rec.h;
      delete mine.pend;
      delete mine.pendAt;
      delete mine.pendUntil;
      this._shDirty = true;
    }
    if (rec.enc)
      this._watchTake(rec, (keys, j) => {
        const cm = unhex(rec.cm[j]);
        for (const [a, k] of keys.entries()) {
          const o = openNote(k.kem.secretKey, cm, rec.enc[j]);
          if (!o) continue;
          if (rec.nf.length || /^[0-9a-f]{64}$/.test(rec.anchor || '')) {
            const rho = rec.nf.length ? Z.rhoOf(rec.nf.map(unhex), j) : Z.rho0Of(unhex(rec.anchor), j);
            // (only what is really in the note counts, whatever its sender wrote beside it)
            if (Z.commitmentOf(o.value, k.owner, rho, o.r).equals(cm)) return { ...o, a };
          }
          return null;
        }
        return null;
      });
    if (rec.enc) {
      const nfs = rec.nf.map(unhex);
      for (let j = 0; j < 2; j++) {
        const cm = unhex(rec.cm[j]);
        let sh = null;
        let o = null;
        for (const k of this._shKeys()) {
          o = openNote(k.kem.secretKey, cm, rec.enc[j]);
          if (o) {
            sh = k;
            break;
          }
        }
        if (!sh || !o || o.value <= 0) continue;
        // the note's number: from the payment's nullifiers, or from its anchor when it has none
        if (!nfs.length && !/^[0-9a-f]{64}$/.test(rec.anchor || '')) continue;
        const rho = nfs.length ? Z.rhoOf(nfs, j) : Z.rho0Of(unhex(rec.anchor), j);
        // the sender chose what is inside: only a note that matches its commitment can be spent
        if (!Z.commitmentOf(o.value, sh.owner, rho, o.r).equals(cm)) continue;
        const note = {
          i: m.count + j,
          v: o.value,
          rho: hex(rho),
          r: hex(o.r),
          cm: rec.cm[j],
          nf: hex(Z.nullifierOf(sh.sk, rho)),
          h: rec.h,
          tx: rec.id,
          // (the wallet's own line about a payment it made is for whoever has its view key)
          memo: (readLine(sh.seed, cm, o.memo) ? '' : clean(o.memo, MEMO_MAX)) || undefined,
          ...(sh.i ? { a: sh.i } : {}), // the private address it came in on (none: the main one)
          ...(ours ? { own: true } : {}), // from a payment of this wallet's own: change, or coins moved in
        };
        if (sh.i && !this.meta.privateAddrs.some((x) => x.i === sh.i)) {
          // (after a restore: this address had been given out)
          this.meta.privateAddrs.push({ i: sh.i, label: 'found after restore', created: Date.now() });
          this.meta.privateAddrs.sort((x, y) => x.i - y.i);
          this._shKeyList = null;
        }
        m.notes.push(note);
        unspent.set(note.nf, note);
        this._shDirty = true;
        if (!this._shQuiet && !m.log.some((l) => l.tx === rec.id))
          this._log('tx', `Private payment received: ${fmt(o.value)} UMB${o.memo ? ` ("${clean(o.memo, 60)}")` : ''}`);
      }
    } else if (!m.gap) m.gap = rec.t + 1; // payments from here on (numbered from 1) could not be read
    m.count += 2;
  },
  /**
   * After the wallet has caught up: a payment of ours that never made it into a block frees
   * its notes again, and a note spent where the wallet couldn't see it (by another copy of
   * this wallet, in records this node never had) is marked spent.
   */
  _shExpire() {
    const m = this._shMeta();
    const height = this._shxView().height;
    for (const x of m.notes) {
      if (x.spent) continue;
      if (this._shxSpent(x.nf) === true) {
        x.spent = height;
        this._shUnspent().delete(x.nf);
        delete x.pend;
        delete x.pendAt;
        delete x.pendUntil;
        this._shDirty = true;
        continue;
      }
      if (!x.pend) continue;
      // (a payment that names its last block: its notes are held until that has passed, and no longer)
      if (x.pendUntil !== undefined) {
        if (height > x.pendUntil + SLACK) {
          delete x.pend;
          delete x.pendAt;
          delete x.pendUntil;
          this._shDirty = true;
        }
        continue;
      }
      const waiting = this._shxPending(x.pend);
      if (waiting === true) continue;
      if (height > x.pendAt + (waiting === false ? 3 : 15)) {
        delete x.pend;
        delete x.pendAt;
        this._shDirty = true;
      }
    }
    // and the payment itself is marked as not included, so it isn't shown as on its way for ever
    for (const [id, l] of this._shWaiting()) {
      if (l.lost) continue; // (kept in the list: should it turn up in a block after all, it is put right)
      const waiting = this._shxPending(id);
      if (l.until !== undefined) {
        if (height > l.until + SLACK) {
          l.lost = true;
          this._shDirty = true;
          this._shKept.delete(id);
          this._log(
            'error',
            `Private payment ${id.slice(0, 10)}... was in no block up to ${l.until.toLocaleString('en-US')}, the last one it could be in; nothing was spent, and it can't arrive any more`,
          );
        } else if (waiting !== true) this._shAgain(id, height, waiting === false ? 3 : 15);
        continue;
      }
      if (waiting === true || height <= l.at + (waiting === false ? 3 : 15)) continue;
      l.lost = true;
      this._shDirty = true;
      this._log('error', `Private payment ${id.slice(0, 10)}... was not included in a block; nothing was spent`);
    }
  },

  /**
   * The very same payment once more, to the nodes, when no block has it after a while: it
   * can be in one block only, so sending it again cannot pay twice. Not for one that went
   * by the private route: that one is never handed over in the open (network/route.js).
   */
  _shAgain(id, height, after) {
    const k = this._shKept.get(id);
    if (!k || height <= k.at + after) return;
    k.at = height;
    Promise.resolve()
      .then(() => this._shDirect(k.tx))
      .catch(() => {}); // (no node to send it to, or not valid just now: tried again later)
  },

  /* ---------- what the app shows ---------- */
  shieldedOverview() {
    const on = !!this.running && this._shxOn();
    const view = on ? this._shxView() : { notes: 0, pool: null, height: 0, perBlock: 0 };
    const form = on && this._shxForm ? this._shxForm() : 1;
    const base = {
      on,
      experimental: true,
      available: !!this._sh,
      fee: SH.MIN_FEE / DECIMALS,
      fees: SH.SHAPES.map((n) => ({ notes: n, fee: SH.minFee(n) / DECIMALS, proofBytes: SH.PROOF_BYTES(n, form) })),
      maxNotes: MAX_IN,
      ringSize: SH.RING,
      proofBytes: SH.PROOF_BYTES(2, form),
      proofForm: form,
      // two-note payments a block holds, in the form wallets make now
      perBlock: Math.floor((view.perBlock * SH.UNIT) / SH.unitsOf(2, form)),
      pool: {
        notes: view.notes,
        coins: view.pool === null ? null : view.pool / DECIMALS,
        limit: view.limited ? SH.POOL_LIMIT / DECIMALS : null, // the most it may hold (core/shielded.js)
      },
      messageMax: MEMO_MAX,
      plan: this.partsView(), // coins being moved in standard parts (core/shielded-parts.js)
      light: !!this.light,
    };
    if (!this._sh)
      return { ...base, why: 'this wallet was made before keys were stored as seeds, so it has no private address' };
    if (!this.running) return { ...base, address: this._sh.address };
    const extra = this._shxStatus ? this._shxStatus() : {};
    // a light wallet gives out its address once it knows where it begins looking for notes
    if (extra.starting) return { ...base, ...extra, balance: 0, pending: 0, notes: [], history: [] };
    const m = this._shMeta();
    const open = m.notes.filter((x) => !x.spent);
    const free = open.filter((x) => !x.pend);
    return {
      ...base,
      ...extra,
      address: this._sh.address,
      addresses: this._shAddrs(),
      watched: this._watchView(), // other wallets, by the view keys they gave (core/shielded-view.js)
      balance: sumOf(free, (x) => x.v) / DECIMALS,
      pending:
        sumOf(
          open.filter((x) => x.pend),
          (x) => x.v,
        ) / DECIMALS,
      notes: open
        .slice()
        .sort((a, b) => b.i - a.i)
        .map((x) => ({
          value: x.v / DECIMALS,
          height: x.h,
          tx: x.tx,
          memo: x.memo || '',
          address: x.a || 0, // which of the wallet's private addresses it came in on
          pending: !!x.pend,
          hiddenAmong: (SH.ringsFor(x.i, view.notes)[0] || [0, 0])[1], // notes in its fullest ring right now
        })),
      // each with where it stands: in a block (height), still waiting, or never included (lost)
      history: m.log
        .slice(-100)
        .reverse()
        .map(({ at, h, ...l }) => {
          const view = { ...l, height: h, waiting: at !== undefined && h === undefined && !l.lost };
          if (view.waiting && this.route) {
            const st = this.route.stateOf(l.tx);
            // went into the private route and has not arrived: not sent another way, its notes held
            // until its last cell has expired (network/route.js)
            if (st === 'lost') view.stuck = true;
            // quiet sending: it has not left (or goes again) and waits for a cover cell to take the
            // place of; one that has never left can still be taken back
            else if (st === 'waiting' && l.quiet) {
              view.queued = true;
              view.takeable = this.route.takeable(l.tx);
            }
          }
          return view;
        }),
      scanned: m.count,
      height: view.height,
      catchingUp: on && m.count < view.notes,
      busy: this._shStep || null,
      gap: m.gap || null,
      // how payments between notes leave this wallet: passed on by webhosts, or the usual way (network/route.js)
      route: this.route ? this.route.status() : null,
    };
  },

  /* ---------- paying ---------- */
  /**
   * The notes for a payment of `value`: { notes, nIn, fee }, in the smallest shape whose
   * places can hold enough: one note when one covers it (the smallest that does), which
   * makes the shortest proof and the lowest fee. Within a larger shape it takes the smallest
   * notes that still cover the amount, so small notes get used up along the way. null when
   * even the eight largest are not enough (the notes must be combined first); throws when
   * the wallet doesn't hold it.
   */
  _shPick(value) {
    const asc = this._shFree().reverse();
    const total = sumOf(asc, (x) => x.v);
    for (const nIn of SH.SPEND_SHAPES) {
      const fee = SH.minFee(nIn);
      const need = value + fee;
      if (nIn === 1) {
        const one = asc.find((x) => x.v >= need);
        if (one) return { notes: [one], nIn, fee };
        continue;
      }
      const k = Math.min(nIn, asc.length);
      // j of the smallest and k - j of the largest: the most small ones that still reach the amount
      for (let j = k; j >= 0; j--) {
        const notes = [...asc.slice(0, j), ...asc.slice(asc.length - (k - j))];
        if (sumOf(notes, (x) => x.v) >= need) return { notes, nIn, fee };
      }
    }
    const least = value + SH.minFee(SH.SPEND_SHAPES[0]);
    if (total < least) {
      const onItsWay = sumOf(
        this._shMeta().notes.filter((x) => !x.spent && x.pend),
        (x) => x.v,
      );
      throw new Error(
        `not enough private balance: this needs ${fmt(least)} UMB including the fee, and ${fmt(total)} UMB is free` +
          (onItsWay
            ? ` (${fmt(onItsWay)} UMB more is in a payment that isn't in a block yet; try again after the next block)`
            : ''),
      );
    }
    return null;
  },
  /**
   * For a payment the eight largest notes can't cover: how many times eight notes would have
   * to be combined into one before it can be made, and the most that could be sent once
   * everything is combined. { steps: null } when no amount of combining is enough.
   */
  _shPlan(value) {
    const feeAll = SH.minFee(MAX_IN);
    // the most a payment can send from these notes: the best of each shape's largest notes, less its fee
    const most = (vals) => Math.max(0, ...SH.SPEND_SHAPES.map((n) => sumOf(vals.slice(0, n), (x) => x) - SH.minFee(n)));
    let vals = this._shFree().map((x) => x.v); // largest first
    let steps = 0;
    let found = null;
    for (;;) {
      if (found === null && most(vals) >= value) found = steps;
      if (vals.length <= MAX_IN) break;
      // the eight largest become one; the next seven largest then fit beside it
      const merged = sumOf(vals.slice(0, MAX_IN), (x) => x) - feeAll;
      if (merged <= 0) break;
      vals = [merged, ...vals.slice(MAX_IN)].sort((a, b) => b - a);
      steps++;
    }
    return { steps: found, most: most(vals) };
  },
  /**
   * As _shPick, and when the payment needs more than eight notes: combine the eight largest
   * into one (a transaction of its own, with its own fee), wait for it to be in a block,
   * and look again, until eight are enough.
   */
  async _shGather(value) {
    let plan = null;
    for (let round = 1; round <= 64; round++) {
      const pick = this._shPick(value);
      if (pick) return pick;
      const free = this._shFree();
      const fee = SH.minFee(MAX_IN);
      if (!plan) {
        plan = this._shPlan(value);
        if (plan.steps === null)
          throw new Error(
            `not enough private balance: your ${free.length} notes hold ${fmt(sumOf(free, (x) => x.v))} UMB, a payment spends ${MAX_IN} at a time, and combining them first costs ${fmt(fee)} UMB a time. The most you could send is ${fmt(plan.most)} UMB`,
          );
      }
      const notes = free.slice(0, MAX_IN);
      this._shStep = `combining ${notes.length} of your ${free.length} notes first (step ${round} of ${Math.max(round, plan.steps)})`;
      this._log('tx', `This private payment needs more than ${MAX_IN} notes: ${this._shStep}`);
      const step = await this._shPay({
        notes,
        nIn: MAX_IN,
        fee,
        outputs: [this._shChange(notes, fee)],
        entry: { kind: 'combined notes', amount: (sumOf(notes, (x) => x.v) - fee) / DECIMALS },
      });
      if (step.quiet)
        throw new Error(
          `this payment needs more than ${MAX_IN} notes, so ${notes.length} of them are being combined first, in a payment of its own. With quiet sending that one leaves at one of this wallet's cover times: send this payment again once it is in a block`,
        );
      const done = () => {
        if (!notes.every((x) => x.spent)) return false;
        try {
          this._shxReady(); // and the wallet has read everything up to that block
          return true;
        } catch (_) {
          return false;
        }
      };
      for (let waited = 0; !done(); waited += 250) {
        if (!this.running) throw new Error('wallet locked');
        if (notes.some((x) => !x.spent && !x.pend))
          throw new Error(
            'the network did not include the payment that combines your notes; nothing was spent. Try again',
          );
        if (waited > 180_000)
          throw new Error(
            'your notes are being combined, which is taking longer than expected. Send again once it is in a block',
          );
        await sleep(250);
      }
    }
    throw new Error('this payment needs too many notes to combine in one go; combine notes first');
  },

  /**
   * Build, prove and send one private payment.
   *   notes      the wallet's notes to spend (at most nIn)
   *   nIn        places for notes in this payment: 1, 2, 4 or 8 (unused ones are filled with
   *              notes nobody owns, so every payment of a shape looks the same), or 0 for
   *              coins that only come in from the public balance
   *   outputs    new notes: [{ owner, kemPub, value, memo }] (0-2); unused places become
   *              zero-value notes to this wallet
   *   publicIn   coins moved in from the wallet's public balance
   *   from       which of the wallet's receive addresses they come from (0: its own)
   *   publicOut  coins moved out to the public address `to`
   */
  async _shPay({
    notes = [],
    nIn = 2,
    outputs = [],
    publicIn = 0,
    publicOut = 0,
    to,
    fee = SH.minFee(nIn),
    from = 0,
    entry,
  }) {
    const sh = this._shNeed();
    if (this._shBusy) throw new Error('another private payment is still being prepared, try again in a moment');
    this._shxReady();
    if (sumOf(notes, (x) => x.v) + publicIn !== sumOf(outputs, (o) => o.value) + publicOut + fee)
      throw new Error('internal: the payment does not balance');
    if (notes.length > nIn || (nIn === 0 && !(publicIn > 0)))
      throw new Error('internal: the payment does not fit its shape');
    this._shBusy = true;
    try {
      const m = this._shMeta();
      const view = this._shxView();
      // The notes take places in a random order among the unused ones, so a place says nothing.
      const slots = [...notes, ...new Array(nIn - notes.length).fill(null)];
      for (let i = slots.length - 1; i > 0; i--) {
        const j = nodeCrypto.randomInt(i + 1);
        [slots[i], slots[j]] = [slots[j], slots[i]];
      }
      // each note's ring: the fuller of the two it is in (either, when they are equally full)
      const used = slots.map((x) => {
        if (!x) return null;
        const c = SH.ringsFor(x.i, view.notes);
        if (!c.length) throw new Error('a note in this payment is too new to spend, wait for the next block');
        const best = c.filter((r) => r[1] === c[0][1]);
        return best[nodeCrypto.randomInt(best.length)];
      });
      // an unused place points at the ring of one of the used ones, or at the newest ring
      const real = used.filter(Boolean);
      const newest = SH.ringsFor(Math.max(0, view.notes - 1), view.notes)[0] || [0, 0];
      const ringRefs = used.map((r) => r || (real.length ? real[nodeCrypto.randomInt(real.length)] : newest));
      const fetched = new Map();
      const rings = [];
      for (const [k, n] of ringRefs) {
        const key = k + ':' + n;
        if (!fetched.has(key)) fetched.set(key, await this._shxRing(k, n));
        rings.push(fetched.get(key));
      }
      const self = { owner: sh.owner, kemPub: sh.kem.publicKey };
      const outs = [0, 1].map((j) => outputs[j] || { ...self, value: 0 });
      // coins from the public balance are signed for by the wallet; a payment between notes
      // by a key made for this one transaction, which links it to nothing
      const sender =
        publicIn > 0
          ? this._shSenderOf(from)
          : { signer: newKeypair({ sig: 'ml-dsa-44' }), nonce: 1, withPubKey: true };
      // (no note spent: the new notes are numbered from the sender and transaction number)
      const anchor = nIn === 0 ? SH.anchorOf(this.chainId, sender.signer.address, sender.nonce) : undefined;
      const plan = Z.planTransfer({
        nIn,
        anchor,
        inputs: slots.map((x, i) => {
          if (!x) return undefined;
          const index = x.i - ringRefs[i][0] * SH.STEP;
          // the wallet's own check, before it spends a second on a proof: the note is where it should be
          if (rings[i].subarray(32 * index, 32 * index + 32).toString('hex') !== x.cm)
            throw new Error("the wallet's record of a note doesn't match the chain. Nothing was sent");
          return { sk: this._shKeyOf(x.a || 0).sk, value: x.v, rho: unhex(x.rho), r: unhex(x.r), index };
        }),
        outputs: outs.map((o) => ({ value: o.value, owner: o.owner })),
      });
      // the wallet's own line about this payment, in a note of its own (core/shielded-view.js)
      const own = outs.findLastIndex((o) => o.owner.equals(sh.owner) && !o.memo);
      const line = {
        kind: entry.kind,
        // (in no order that says which place each took)
        spends: notes.map((x) => x.i).sort((a, b) => a - b),
        to: publicOut ? unhex(to.slice(4)) : outputs[0] && !outputs[0].owner.equals(sh.owner) ? outputs[0].owner : null,
      };
      const data = {
        nf: plan.nf.map(hex),
        cm: plan.cm.map(hex),
        rings: ringRefs,
        enc: plan.notes.map((n, j) =>
          sealNote(outs[j].kemPub, n.cm, {
            value: n.value,
            r: n.r,
            memo: j === own ? makeLine(sh.seed, n.cm, line) : outs[j].memo,
          }).toString('base64'),
        ),
      };
      if (publicOut) data.out = publicOut;
      if (view.expires) data.exp = SH.expiryFor(view.height);
      const now = Date.now();
      // (coins moved in show the wallet's address anyway: those keep the exact time, like every public payment)
      const timestamp = publicIn > 0 ? now : now - (now % STAMP_STEP);
      const fields = { type: 'shielded', fee, nonce: sender.nonce, timestamp, data };
      if (publicIn) fields.amount = publicIn;
      if (publicOut) fields.to = to;
      const message = SH.bindingOf({ ...fields, from: sender.signer.address }, this.chainId);
      const form = this._shxForm ? this._shxForm() : 1;
      const args = { inputs: plan.ins, outputs: plan.outs, rings, pin: publicIn, pout: publicOut + fee, message, form };
      if (anchor) args.anchor = anchor;
      const t0 = Date.now();
      let proof = this.zkPool ? await this.zkPool.prove(args) : null;
      if (!this.running) throw new Error('wallet locked');
      if (!proof) proof = Z.proveTransfer(SH.stmt(nIn, form), args).proof; // no worker threads: prove here
      const proveMs = Date.now() - t0;
      data.proof = proof.toString('base64');
      const tx = signTx(fields, sender.signer, this.chainId, { withPubKey: sender.withPubKey });
      const how = (await this._shxSubmit(tx)) || {};
      const routed = how.via === 'route';
      const height = this._shxView().height;
      for (const x of notes) {
        x.pend = tx.id;
        x.pendAt = height;
        if (data.exp) x.pendUntil = data.exp;
      }
      const logged = { t: Date.now(), tx: tx.id, fee: fee / DECIMALS, at: height, ...entry };
      // (coins moved in take one of the wallet's transaction numbers: its next transaction
      // takes the same one if this never arrives, so only one of the two ever counts)
      if (data.exp && !publicIn) {
        logged.until = data.exp;
        if (!routed) {
          this._shKept.set(tx.id, { tx, at: height });
          if (this._shKept.size > 8) this._shKept.delete(this._shKept.keys().next().value);
        }
      }
      if (routed) logged.hops = how.hops; // (passed on by this many webhosts: none saw both this wallet and the payment)
      if (how.quiet) logged.quiet = true; // (it leaves in the place of one of this wallet's cover cells)
      m.log.push(logged);
      if (m.log.length > LOG_MAX) m.log.splice(0, m.log.length - LOG_MAX);
      this._shWaiting().set(tx.id, logged);
      this._shSave();
      this._log(
        'tx',
        `Private payment ${tx.id.slice(0, 10)}... sent (${entry.kind}): proof of ${proof.length.toLocaleString('en-US')} bytes made in ${(proveMs / 1000).toFixed(1)} s${ringRefs.length ? `, each note hidden among ${ringRefs[0][1].toLocaleString('en-US')} others` : ''}`,
      );
      return {
        id: tx.id,
        fee: fee / DECIMALS,
        notes: notes.length,
        places: nIn,
        proveMs,
        via: routed ? 'route' : 'direct',
        hops: routed ? how.hops : 0,
        // quiet sending: it has not left yet; it does in about this many minutes on average
        quiet: !!how.quiet,
        coverMinutes: how.quiet ? how.coverMs / 60_000 : 0,
        hiddenAmong: real.length ? real.map((r) => r[1]) : ringRefs.slice(0, 1).map((r) => r[1]),
      };
    } finally {
      this._shBusy = false;
    }
  },
  /** Who signs for coins moved in: the wallet, or one of its receive addresses. */
  _shSenderOf(i) {
    if (!i) return this._shxWalletSender();
    const signer = this._wtKey(i);
    const a = this._wtAccount(signer.address);
    if (!a) throw new Error('still checking the balance of that address, try again in a moment');
    return { signer, nonce: a.n + 1, withPubKey: !a.k };
  },
  /** Everything on one of the wallet's receive addresses into a private note (core/pay-account.js). */
  _shieldFrom(i, all) {
    const sh = this._shNeed();
    const fee = SH.minFee(0);
    const value = all - fee;
    return this._shRun(() =>
      this._shPay({
        nIn: 0,
        outputs: [{ owner: sh.owner, kemPub: sh.kem.publicKey, value }],
        publicIn: all,
        fee,
        from: i,
        entry: { kind: 'made private', amount: value / DECIMALS },
      }),
    );
  },
  _shChange(notes, spend) {
    const sh = this._sh;
    return { owner: sh.owner, kemPub: sh.kem.publicKey, value: sumOf(notes, (x) => x.v) - spend };
  },
  /** One payment at a time, with the steps before it (combining notes) shown as "busy". */
  async _shRun(fn) {
    if (this._shRunning) throw new Error('another private payment is still being prepared, try again in a moment');
    this._shRunning = true;
    try {
      if (this._shxSettle) await this._shxSettle(); // a light wallet first reads what it hasn't seen
      return await fn();
    } finally {
      this._shRunning = false;
      this._shStep = null;
    }
  },

  /** Move coins from the public balance into a private note (this wallet's, or another private address). */
  shield({ amount, to, memo } = {}) {
    const sh = this._shNeed();
    const value = toMicro(amount);
    const dest = to ? decodeAddress(to) : { owner: sh.owner, kemPub: sh.kem.publicKey };
    const fee = SH.minFee(0); // (no note is spent: the shortest proof, a quarter of a payment's fee)
    const total = value + fee;
    const free = this._shxPublicFree();
    if (free < total)
      throw new Error(
        `not enough public balance: ${fmt(value)} UMB plus the ${fmt(fee)} UMB fee is needed, ${fmt(Math.max(0, free))} UMB is free`,
      );
    const pool = this._shxView();
    if (pool.limited && pool.pool !== null && pool.pool + value > SH.POOL_LIMIT)
      throw new Error(SH.overLimit(pool.pool));
    const pay = () =>
      this._shPay({
        nIn: 0,
        outputs: [{ ...dest, value, memo: clean(memo, 200) }],
        publicIn: total,
        fee,
        entry: {
          kind: to ? 'paid from public' : 'made private',
          amount: value / DECIMALS,
          to: to ? String(to).trim() : undefined,
          memo: clean(memo, 200) || undefined,
        },
      });
    return this._shRun(async () => {
      // The proof binds this wallet's transaction number, and making it takes a moment. A
      // transaction the wallet sends meanwhile takes that number (a webhost's node claims its
      // receipts by itself, whenever a block says so), and the node then refuses this one
      // before anything of it has gone out. It is made again, with the next number.
      for (let attempt = 1; ; attempt++) {
        try {
          return await pay();
        } catch (e) {
          if (attempt >= 4 || !/^bad nonce/.test(e.message)) throw e;
        }
      }
    });
  },

  /** Pay a private address from the private balance. */
  sendShielded({ to, amount, memo } = {}) {
    this._shNeed();
    const dest = decodeAddress(to);
    const value = toMicro(amount);
    return this._shRun(async () => {
      const { notes, nIn, fee } = await this._shGather(value);
      return this._shPay({
        notes,
        nIn,
        fee,
        outputs: [{ ...dest, value, memo: clean(memo, 200) }, this._shChange(notes, value + fee)],
        entry: {
          kind: 'sent privately',
          amount: value / DECIMALS,
          to: String(to).trim(),
          memo: clean(memo, 200) || undefined,
        },
      });
    });
  },

  /** Move coins from the private balance to a public address (this wallet's main address by default). */
  unshield({ amount, to } = {}) {
    this._shNeed();
    const dest = String(to || this.wallet.address).trim();
    if (!ADDR_RE.test(dest)) throw new Error('that is not a public Umbra address (umb1...)');
    const value = toMicro(amount);
    return this._shRun(async () => {
      const { notes, nIn, fee } = await this._shGather(value);
      return this._shPay({
        notes,
        nIn,
        fee,
        outputs: [this._shChange(notes, value + fee)],
        publicOut: value,
        to: dest,
        entry: { kind: 'made public', amount: value / DECIMALS, to: dest },
      });
    });
  },

  /**
   * The route's settings for this run, as network/route.js reads them: the command line's
   * --route (opts.privateRoute), else what was chosen in the app (kept with the wallet's
   * records), else network.json.
   */
  _routeNet(net = {}) {
    const saved = this.meta && Object.hasOwn(ROUTE_MODES, this.meta.privateRoute) ? this.meta.privateRoute : undefined;
    let mode = this.opts.privateRoute || saved || net.privateRoute;
    if (mode === 'quiet' && !this.opts.privateRoute && saved && net.routeCover === false) {
      // (chosen in the app; network.json has since switched cover cells off)
      this._log(
        'error',
        'Quiet sending was chosen for private payments, but network.json switches cover cells off ("routeCover": false): payments are sent by the private route only until that is changed',
      );
      mode = 'require';
    }
    // a command that pays and ends cannot wait for a cover cell: by the route at once, never the usual way
    if (mode === 'quiet' && this.opts.routeOneShot) mode = 'require';
    return mode === undefined ? net : { ...net, privateRoute: mode };
  },

  /**
   * How payments between notes leave this wallet from now on: "prefer", "require", "quiet" or
   * "off" (network/route.js). Kept with the wallet's records, so it holds after a restart.
   */
  setPrivateRoute({ mode } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (!this.route) throw new Error('this wallet is not on a network: there is no private route to set');
    if (this.plain) throw new Error('this node runs with --plain: it opens no tunnels, so it has no private route');
    if (!Object.hasOwn(ROUTE_MODES, mode)) throw new Error('choose one of: prefer, require, quiet, off');
    const was = this.route.mode;
    this.route.setMode(mode); // (refused while a payment is still with the route)
    this.meta.privateRoute = mode;
    let kept = true;
    try {
      this._wtSaveMeta();
    } catch (e) {
      kept = false;
      this._log(
        'error',
        `Could not save how private payments leave (${e.message}): it holds until the wallet is closed`,
      );
    }
    if (was !== mode) this._log('tx', `Payments between private notes now leave ${ROUTE_MODES[mode]}`);
    return { mode: this.route.mode, kept };
  },

  /**
   * Take back a payment that waits to leave in the place of a cover cell (quiet sending) and
   * has not left this wallet: nothing of it can arrive, and its notes are free again at once.
   */
  cancelShielded({ id } = {}) {
    this._shNeed();
    if (!this.route || !this.route.cancel(String(id)))
      throw new Error('this payment cannot be taken back: it has left this wallet, or it was not waiting to');
    const m = this._shMeta();
    for (const x of m.notes) {
      if (x.pend !== id) continue;
      delete x.pend;
      delete x.pendAt;
      delete x.pendUntil;
    }
    const l = this._shWaiting().get(id);
    if (l) {
      l.lost = true; // (not included, and it never will be: nothing of it left)
      l.back = true;
    }
    this._shSave();
    return { ok: true, id };
  },

  /**
   * Combine up to eight of the wallet's smallest notes into one. A payment already takes
   * small notes along when it has room, so this is housekeeping, not something a payment needs.
   */
  combineShielded() {
    this._shNeed();
    const free = this._shFree();
    if (free.length < 2)
      throw new Error('there is nothing to combine: this wallet has fewer than two free private notes');
    const notes = free.reverse().slice(0, MAX_IN);
    const nIn = SH.SHAPES.find((n) => n >= notes.length);
    const fee = SH.minFee(nIn);
    if (sumOf(notes, (x) => x.v) <= fee) throw new Error('these notes hold less than the fee for combining them');
    return this._shRun(() =>
      this._shPay({
        notes,
        nIn,
        fee,
        outputs: [this._shChange(notes, fee)],
        entry: { kind: 'combined notes', amount: (sumOf(notes, (x) => x.v) - fee) / DECIMALS },
      }),
    );
  },
};

const addShieldedWallet = (Cls) =>
  addShieldedParts(Cls) && addShieldedView(Cls) && Object.assign(Cls.prototype, methods);

module.exports = { addShieldedWallet, encodeAddress, decodeAddress, sealNote, openNote, MEMO_MAX };
