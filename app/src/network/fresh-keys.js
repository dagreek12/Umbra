'use strict';
/**
 * Short-lived keys for what webhosts open for others.
 *
 * A cell of the private route, a sealed question and the request for a two-hop tunnel are all
 * made for a webhost's ML-KEM key. Until 1.13.0 that was the key the webhost registered on the
 * chain, which it keeps for good: someone who passed such a message on, kept a copy, and got
 * hold of the webhost's key a year later could open it then.
 *
 * Now every webhost makes a new key for each period of twelve hours, signs it with the key its
 * address comes from, and erases it 75 minutes after its period has ended (the longest a cell
 * can be on its way is 68 minutes). After that nobody can open what was made for it, the
 * webhost included. Other nodes keep the signed keys and pass them on.
 *
 *   key of period p:  { a: address, e: p, k: ML-KEM-768 public key, p: ML-DSA public key, s: signature }
 *
 * The keys must be the same for everyone. A webhost that gave each asker another key could
 * tell by the key which of them a message comes from. So a period has one key: two with good
 * signatures for the same period prove that the webhost did just that. They are both passed
 * on, and whoever has seen both goes back to the key on the chain, which everyone sees alike.
 *
 * Nothing breaks where this is missing: for a webhost whose fresh key a wallet has not heard
 * of (an older release, or a node that keeps it back), the key on the chain is used as before.
 *
 * What it does not do: the current key lies in a file on the webhost's disk (a new one after
 * a restart would look like two keys for one period). It is overwritten and deleted when its
 * time is up, but a disk may keep old blocks, and a copy of the disk made during a period holds
 * that period's key.
 */
const fs = require('fs');
const path = require('path');
const C = require('../core/crypto');
const { canonical } = require('../core/canonical');
const { sample } = require('../core/sample');

const CAP = 'fresh1';
const PERIOD_MS = 12 * 3600_000;
const GRACE_MS = 75 * 60_000; // how long a key opens messages after its period (route.js MAX_AHEAD: 1,024 blocks)
const EARLY_MS = 2 * 3600_000; // how long before its period a key is given out
const ASK_MS = 60_000;
const PER_ANSWER = 48; // signed keys in one answer (about 9 KB each)
const MAX_HOSTS = 5000;
const FILE = 'fresh-keys.json';
const KEM_PUB = 1184; // bytes of an ML-KEM-768 public key
const ADDR_RE = /^umb1[0-9a-f]{40}$/;

const periodOf = (now) => Math.floor(now / PERIOD_MS);
const signed = (chainId, x) => C.hash(canonical({ fresh: 'umbra-fresh-key-v1', chainId, a: x.a, e: x.e, k: x.k }));

/** Make the signed key of one period: { ann, secret }. */
function announce(wallet, chainId, e) {
  const kp = C.provider().kem.keygen();
  const ann = {
    a: wallet.address,
    e,
    k: Buffer.from(kp.publicKey).toString('base64'),
    p: Buffer.from(wallet.publicKey).toString('base64'),
  };
  ann.s = Buffer.from(C.provider().dsa.sign(wallet.secretKey, signed(chainId, ann))).toString('base64');
  return { ann, secret: Buffer.from(kp.secretKey) };
}

/** Whether this is a key its webhost signed: the address must be that of the signing key. */
function good(ann, chainId) {
  try {
    if (!ann || !ADDR_RE.test(ann.a) || !Number.isSafeInteger(ann.e)) return false;
    for (const f of ['k', 'p', 's']) if (typeof ann[f] !== 'string' || ann[f].length > 8000) return false;
    const k = Buffer.from(ann.k, 'base64');
    const p = Buffer.from(ann.p, 'base64');
    if (!k.length || k.length > KEM_PUB || k.toString('base64') !== ann.k || C.addressFromPub(p) !== ann.a)
      return false;
    return C.provider().dsa.verify(p, signed(chainId, ann), Buffer.from(ann.s, 'base64')) === true;
  } catch (_) {
    return false;
  }
}

class FreshKeys {
  /**
   * getWebhosts(): verified webhosts; serving(): whether this node is a webhost that opens
   * messages now; dir: where its own keys are kept; now(): the clock (tests)
   */
  constructor({
    p2p,
    wallet,
    chainId,
    getWebhosts,
    serving = () => false,
    dir = null,
    now = Date.now,
    log = () => {},
  }) {
    Object.assign(this, { p2p, wallet, chainId, getWebhosts, serving, now, log });
    this.file = dir ? path.join(dir, FILE) : null;
    this.mine = new Map(); // period -> { ann, secret }
    this.known = new Map(); // webhost -> Map(period -> [signed key], or two of them)
    this.asked = new WeakMap(); // peer -> when it was last asked
    this.told = new WeakMap(); // peer -> when it was last answered
    this.open = new WeakSet(); // peers that were asked and have not answered yet
    this._onDirect = (t, d, peer) => this._direct(t, d, peer);
    this._onPeer = (p) => this._ask(p);
    p2p.on('direct', this._onDirect);
    p2p.on('peer', this._onPeer);
    this._load();
  }
  start(tickMs = 20_000) {
    this.tick();
    this.timer = setInterval(() => this.tick(), tickMs);
    this.timer.unref?.();
  }
  stop() {
    clearInterval(this.timer);
    this.p2p.off('direct', this._onDirect);
    this.p2p.off('peer', this._onPeer);
    for (const m of this.mine.values()) m.secret.fill(0);
    this.mine.clear();
  }

  /* ------------------------------------------------------------ a webhost's own */

  _load() {
    if (!this.file) return;
    try {
      const f = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (f.address !== this.wallet.address || f.chainId !== this.chainId) return;
      for (const x of f.keys)
        if (good(x.ann, this.chainId) && x.ann.a === this.wallet.address)
          this.mine.set(x.ann.e, { ann: x.ann, secret: Buffer.from(x.secret, 'base64') });
    } catch (_) {
      /* none yet, or unreadable: new ones are made */
    }
  }
  _save() {
    if (!this.file) return;
    const text = JSON.stringify({
      address: this.wallet.address,
      chainId: this.chainId,
      keys: [...this.mine.values()].map((x) => ({ ann: x.ann, secret: x.secret.toString('base64') })),
    });
    // (the file with the old keys is written over before it is replaced: see the top for what that is worth)
    try {
      const size = fs.statSync(this.file).size;
      const fd = fs.openSync(this.file, 'r+');
      try {
        fs.writeSync(fd, Buffer.alloc(size));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    } catch (_) {
      /* no file yet */
    }
    fs.writeFileSync(this.file + '.tmp', text, { mode: 0o600 });
    fs.renameSync(this.file + '.tmp', this.file);
  }

  tick() {
    const now = this.now();
    const e = periodOf(now);
    let changed = false;
    for (const [k, x] of this.mine)
      if ((k + 1) * PERIOD_MS + GRACE_MS <= now) {
        x.secret.fill(0);
        this.mine.delete(k);
        changed = true;
      }
    if (this.wallet && this.wallet.secretKey && this.serving())
      for (const k of (e + 1) * PERIOD_MS - now <= EARLY_MS ? [e, e + 1] : [e])
        if (!this.mine.has(k)) {
          this.mine.set(k, announce(this.wallet, this.chainId, k));
          changed = true;
        }
    if (changed)
      try {
        this._save();
      } catch (err) {
        this.log('error', `Could not keep this webhost's short-lived keys: ${err.message}`);
      }
    for (const [a, m] of this.known) {
      for (const k of m.keys()) if (k < e) m.delete(k);
      if (!m.size) this.known.delete(a);
    }
    if (this._lacks(e)) for (const p of this.p2p.peers.values()) this._ask(p);
  }

  /** The keys that open what was made for this node, the likeliest first: [{ kemSecret, kemPub }]. */
  openers() {
    const now = this.now();
    const e = periodOf(now);
    const out = [];
    for (const k of [e, e - 1, e + 1]) {
      const x = this.mine.get(k);
      if (x && (k + 1) * PERIOD_MS + GRACE_MS > now)
        out.push({ kemSecret: new Uint8Array(x.secret), kemPub: new Uint8Array(Buffer.from(x.ann.k, 'base64')) });
    }
    if (this.wallet && this.wallet.kemSecretKey)
      out.push({ kemSecret: this.wallet.kemSecretKey, kemPub: this.wallet.kemPublicKey });
    return out;
  }
  /** Try fn with each of them; what the first that does not throw returned. */
  openWith(fn) {
    let err = null;
    for (const k of this.openers())
      try {
        return fn(k);
      } catch (e) {
        err = e;
      }
    throw err || new Error('no key');
  }

  /* ---------------------------------------------------------------- the others' */

  /** The key to use for a webhost now: this period's if it is known and the only one, else the one on the chain. */
  pubFor(address, onChain) {
    const m = this.known.get(address);
    const l = m && m.get(periodOf(this.now()));
    return l && l.length === 1 ? new Uint8Array(Buffer.from(l[0].k, 'base64')) : C.fromHex(onChain);
  }
  /** Take a signed key. True if it is new. */
  take(ann) {
    const e = periodOf(this.now());
    if (!ann || (ann.e !== e && ann.e !== e + 1) || !this.getWebhosts().has(ann.a)) return false;
    let m = this.known.get(ann.a);
    const have = (m && m.get(ann.e)) || [];
    if (have.length > 1 || have.some((x) => x.k === ann.k)) return false; // (before any signature is checked)
    const x = { a: ann.a, e: ann.e, k: ann.k, p: ann.p, s: ann.s };
    // (a key of the kind it registered)
    const size = String(this.getWebhosts().get(ann.a).kemPub).length / 2;
    if (typeof ann.k !== 'string' || Buffer.from(ann.k, 'base64').length !== size) return false;
    if (!good(x, this.chainId)) return false;
    if (!m) {
      if (this.known.size >= MAX_HOSTS) return false;
      this.known.set(ann.a, (m = new Map()));
    }
    m.set(ann.e, [...have, x]);
    if (have.length)
      this.log(
        'error',
        `Webhost ${ann.a.slice(0, 14)}... gives out more than one short-lived key at a time: its registered key is used instead`,
      );
    return true;
  }
  _lacks(e) {
    for (const a of this.getWebhosts().keys()) {
      const m = this.known.get(a);
      if (a !== this.wallet.address && !(m && m.has(e))) return true;
    }
    return false;
  }
  _ask(p) {
    if (!p || !p.ready || !p.caps || !p.caps.has(CAP) || !this._lacks(periodOf(this.now()))) return;
    const now = Date.now();
    if (now - (this.asked.get(p) || 0) < ASK_MS) return;
    this.asked.set(p, now);
    this.open.add(p);
    p.send('getfresh', {});
  }
  _direct(t, d, peer) {
    if (t === 'getfresh') {
      const now = Date.now();
      // (only full nodes answer: which keys a wallet holds would say something about it)
      if (!this.p2p.caps.includes(CAP) || now - (this.told.get(peer) || 0) < ASK_MS / 2) return;
      this.told.set(peer, now);
      const e = periodOf(this.now());
      const own = [...this.mine.values()].map((x) => x.ann).filter((x) => x.e >= e);
      const all = [...this.known.values()].flatMap((m) => [...m.values()].flat());
      // (those of webhosts linked to this node are not marked in any way: a random pick of all)
      peer.send('fresh', { list: [...own, ...sample(all, PER_ANSWER)].slice(0, PER_ANSWER) });
    } else if (t === 'fresh') {
      if (!this.open.has(peer) || !d || !Array.isArray(d.list)) return;
      this.open.delete(peer);
      for (const x of d.list.slice(0, PER_ANSWER)) this.take(x);
    }
  }
  status() {
    const e = periodOf(this.now());
    let known = 0;
    for (const m of this.known.values()) if ((m.get(e) || []).length === 1) known++;
    return { known, own: this.mine.has(e) };
  }
}

module.exports = { FreshKeys, announce, good, periodOf, CAP, PERIOD_MS, GRACE_MS, EARLY_MS, FILE };
