'use strict';
/**
 * What a light wallet's questions tell the nodes it asks.
 *
 * A light wallet keeps no state: it asks nodes for its balance, with proof. Until 1.10.0 it
 * put all of its addresses in one question and sent that to one node after another, so every
 * node it met learned them all, and that they belong together. Now
 *
 *   - each address is asked about at one node, the same one for as long as that node is
 *     there (nodeFor), so a node sees a part of a wallet's addresses and not the whole;
 *   - with each address go a few that are not the wallet's (decoysFor), in the same form and
 *     in no order. For one in use they are accounts from recent blocks; for one that has never
 *     been used they are made up, as most of those are not on the chain. An address keeps its
 *     decoys: with new ones every time, the one that is always there would be the wallet's.
 *
 * From 1.12.0 these questions go through one webhost to another where there are such webhosts
 * (network/ask.js): whoever answers then does not see where they come from. The rest of this
 * holds for them as well, with a webhost in the place of the node.
 *
 * What this does not hide where a node is asked straight: it still sees the wallet's internet address, and one
 * address in a few is the right one. Nodes run by one person can put their parts together. A
 * payment shows its sender. A made-up address that is paid later shows that it was the real one.
 * Shared accounts go without decoys (no one else's is known), at a node of their own choosing.
 */
const fs = require('fs');
const nodeCrypto = require('crypto');
const C = require('../core/crypto');
const { sample } = require('../core/sample');

const DECOYS = 3; // with each address
const DECOYS_MAX = 6; // when real accounts replace what was at hand at first, the first ones stay
const POOL_MAX = 512; // accounts from blocks, to choose decoys from
const POOL_ENOUGH = 64;
const KEEP = 4096; // addresses with decoys on disk
const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const madeUp = () => 'umb1' + nodeCrypto.randomBytes(20).toString('hex');

class Lookups {
  /** secret: bytes only this wallet has. The file names its addresses by a keyed hash, not as they are. */
  constructor({ file = null, secret }) {
    this.file = file;
    this.key = Buffer.from(C.hash(Buffer.concat([Buffer.from('umbra-lookups:'), Buffer.from(secret)])));
    this.session = nodeCrypto.randomBytes(32); // which node gets which address: drawn anew each time the wallet opens
    this.at = new Map(); // address -> the ID of the node it is asked about at
    this.pool = new Set();
    this.sets = new Map(); // hash of an address -> { real: [...], filler: [...] }
    try {
      for (const [k, v] of JSON.parse(fs.readFileSync(file, 'utf8')).sets) {
        const list = (l) => (Array.isArray(l) ? l.filter((a) => ADDR_RE.test(a)).slice(0, DECOYS_MAX) : []);
        if (typeof k === 'string' && v) this.sets.set(k, { real: list(v.real), filler: list(v.filler) });
      }
    } catch (_) {
      /* first run */
    }
  }

  _name(address) {
    return nodeCrypto.createHmac('sha256', this.key).update(address).digest('hex').slice(0, 32);
  }

  /** Accounts seen in a block whose contents were checked. */
  learn(addresses) {
    for (const a of addresses) {
      if (!ADDR_RE.test(a) || this.pool.has(a)) continue;
      if (this.pool.size >= POOL_MAX) this.pool.delete(this.pool.values().next().value);
      this.pool.add(a);
    }
  }
  get wants() {
    return this.pool.size < POOL_ENOUGH;
  }

  /**
   * The decoys of one of the wallet's addresses.
   * used: it is on the chain, as far as the wallet knows. own: addresses never to take.
   * spare: accounts to make do with until enough have been seen in blocks (the validators).
   */
  decoysFor(address, { used, own, spare = [] }) {
    const name = this._name(address);
    let s = this.sets.get(name);
    const before = s ? s.real.length + s.filler.length : 0;
    if (!s) s = { real: [], filler: [] };
    const free = (list) => [...list].filter((a) => !own.has(a) && !s.real.includes(a) && !s.filler.includes(a));
    if (used && s.real.length < DECOYS) s.real.push(...sample(free(this.pool), DECOYS - s.real.length));
    const short = DECOYS - s.real.length - s.filler.length;
    if (short > 0) s.filler.push(...(used ? sample(free(spare), short) : Array.from({ length: short }, madeUp)));
    s.filler.length = Math.min(s.filler.length, DECOYS_MAX - s.real.length);
    if (s.real.length + s.filler.length !== before) {
      if (this.sets.size >= KEEP) this.sets.delete(this.sets.keys().next().value);
      this.sets.set(name, s);
      this._save();
    }
    return [...s.real, ...s.filler].filter((a) => !own.has(a));
  }

  /** The webhost a question for webhost `to` goes through: of those here, the same one until it goes. */
  entryFor(to, peers) {
    const one = this.nodeFor(
      'via:' + to,
      peers.map((p) => ({ id: p.wallet })),
    );
    return one && peers.find((p) => p.wallet === one.id);
  }

  /** The node an address is asked about at: of those here, the same one until it goes. */
  nodeFor(address, peers) {
    // (one that has it keeps it: a node that connects later gets none of what another was asked)
    const had = peers.find((p) => p.id === this.at.get(address));
    if (had) return had;
    let best = null;
    let top = null;
    for (const p of peers) {
      const h = nodeCrypto.createHmac('sha256', this.session).update(`${address}|${p.id}`).digest();
      if (!top || h.compare(top) > 0) {
        top = h;
        best = p;
      }
    }
    if (best) this.at.set(address, best.id);
    return best;
  }

  _save() {
    if (!this.file) return;
    try {
      const tmp = this.file + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify({ sets: [...this.sets] }), { mode: 0o600 });
      fs.renameSync(tmp, this.file);
    } catch (_) {
      /* best effort: new ones are drawn the next time */
    }
  }
}

module.exports = { Lookups, DECOYS, DECOYS_MAX };
