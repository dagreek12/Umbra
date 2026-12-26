// @ts-check
'use strict';
/**
 * Private payments in a light wallet (the app in light mode, and the command-line wallet).
 * Mixed into light/engine.js beside the wallet code it shares with full nodes
 * (core/shielded-wallet.js); this file is what stands in for holding the chain.
 *
 * A light wallet has no blocks, so a node sends it the records of private payments.
 * Nothing it is sent is trusted:
 *
 *   - The state tree, whose root every verified header carries, holds the pool's size
 *     (leaf "x:shielded") and, for every 4,096 payments, a running hash over their
 *     records (leaf "r:<chunk>", see core/shielded.js). The wallet is sent both leaves
 *     with their proofs, hashes the records it is sent on top of the hash it last
 *     verified, and accepts them only if the result is the leaf. A node can't leave out,
 *     add, reorder or change a payment.
 *   - The encrypted notes come separately and are checked against the hashes in the
 *     verified records.
 *   - Rings are built from commitments verified this way. They are kept in a cache on
 *     disk, and re-checked on every use against a hash kept in the wallet's encrypted
 *     records. A wallet that built a ring from data it hadn't verified could be handed a
 *     ring that works for only some of its notes, and would then give itself away by
 *     whether its payment went through.
 *
 * What the node learns: that this wallet follows private payments. Not which are its own:
 * the wallet asks for every record in order, never for particular notes, and it keeps the
 * commitments of every chunk its rings can reach, so paying needs no question of its own.
 *
 * Cost: 424 bytes per private payment for the chunks the wallet reads, and 2,556 more (the
 * two encrypted notes) for every payment made since the wallet began looking. A wallet
 * whose keys are new begins at the pool as it is when it first connects, because nothing
 * older can be for it; one restored from its 24 words looks through everything.
 */
const { random } = require('../core/rand');
const fs = require('fs');
const path = require('path');
const C = require('../core/crypto');
const SH = require('../core/shielded');
const { showsSender } = require('../vpn/outside');
const { IDX, ENC, ENC_ONE, unpackIdx } = require('../storage/notelog');

const REQ_TIMEOUT = 12_000; // ask again (another node, if there is one) after this long without an answer
const PEER_REST = 30_000; // leave a node that couldn't serve alone for this long
const BUSY_REST = 3_000; // and one that asked for a pause, this long
const GAP_REST = 600_000; // don't ask a node again for a chunk it said it doesn't have, for this long
const IDLE_MS = 8_000;
const FRESH_MS = 2 * 3600_000; // keys this new, never restored, can't have been paid yet
const CM2 = 64; // the two commitments of one payment

const hex = (b) => b.toString('hex');
const sha3 = (b) => Buffer.from(C.hash(b));
/** The hash over the commitments cached for chunk c: before the first, and after one more payment. */
const cmStart = (c) => sha3(Buffer.from(`umbra-light-commitments/${c}`));
const cmNext = (acc, cms) => sha3(Buffer.concat([acc, cms]));
const sleep = (ms) =>
  new Promise((res) => {
    const t = setTimeout(res, ms);
    if (t.unref) t.unref();
  });

const methods = {
  /* ---------- state ---------- */
  /** At unlock. */
  _lsInit() {
    this._ls = {
      view: null, // the pool as of the newest verified proof: { height, total: payments, pool }
      req: null, // the one question waiting for an answer
      held: null, // an answer about a block whose header this wallet is still verifying
      suspect: null, // a node whose records didn't fit what this wallet had: settled when the chunk is read again
      seq: 0,
      queue: [], // verified records not looked at yet, in order
      want: new Map(), // chunk -> records needed of it, for a ring
      why: '',
      idleMs: IDLE_MS, // how long a payment waits for the wallet to catch up while nothing moves
      dir: path.join(this.dir, 'light-notes', this.genesis.hash.slice(0, 16)),
    };
  },
  /**
   * What the wallet keeps about the records it has verified (in its encrypted records):
   *   since    the payment number it began looking at
   *   first    the first chunk it keeps commitments of: the one before the chunk it began in
   *   chunks   chunk -> { n: records verified, acc: the running hash after them,
   *                       cma: the hash over their commitments in the cache }
   */
  _lsMeta() {
    return this._shMeta().light || null;
  },
  _lsChunk(c) {
    const lt = this._lsMeta();
    if (!lt.chunks[c]) lt.chunks[c] = { n: 0, acc: hex(SH.chunkStart(c)), cma: hex(cmStart(c)) };
    return lt.chunks[c];
  },
  _lsFile(c) {
    return path.join(this._ls.dir, `commitments-${c}.bin`);
  },
  /** The first time this wallet sees the pool: decide where it begins looking. */
  _lsStart(view) {
    const m = this._shMeta();
    const info = this.keystore.publicInfo() || {};
    const made = Date.parse(info.created || '');
    const tip = this.lc.headers[this.lc.headers.length - 1];
    const untouched = m.count === 0 && !m.notes.length && !m.log.length;
    // Keys made within two hours of the chain's clock and never restored: nothing in the
    // pool can be for them, and nobody has been given the address (it is shown only from
    // here on). Anything else looks through the whole pool, and so does a wallet whose own
    // clock disagrees with the chain's by more than that.
    const fresh =
      untouched && !info.restored && Number.isFinite(made) && !!tip && Math.abs(tip.timestamp - made) < FRESH_MS;
    if (fresh) m.count = view.total * 2;
    const since = m.count / 2;
    // A note's fuller ring can reach one chunk back. So the wallet also keeps the commitments
    // of the chunk before the one it begins in: it then has every ring it will need, and
    // never has to ask a node for one particular chunk at the moment it pays.
    m.light = { since, first: Math.max(0, Math.floor(since / SH.CHUNK) - 1), chunks: {} };
    this._shDirty = true;
    if (view.total && !fresh)
      this._log(
        'chain',
        `Looking through ${(view.total - m.count / 2).toLocaleString('en-US')} private payments for notes of this wallet (about ${Math.max(1, Math.round(((view.total - m.count / 2) * (IDX + ENC)) / 1e6))} MB to download)`,
      );
  },

  /* ---------- the cache of verified commitments ---------- */
  /** Write the commitments of chunk c's records from number `from` on (what is after them is dropped). */
  _lsStore(c, from, cms) {
    fs.mkdirSync(this._ls.dir, { recursive: true });
    const fd = fs.openSync(this._lsFile(c), fs.constants.O_RDWR | fs.constants.O_CREAT, 0o600);
    try {
      fs.ftruncateSync(fd, from * CM2);
      fs.writeSync(fd, cms, 0, cms.length, from * CM2);
    } finally {
      fs.closeSync(fd);
    }
  },
  /**
   * The verified commitments of chunk c (64 bytes a payment), or null when the cache
   * doesn't hold exactly what was verified; the chunk is then read from the network again.
   */
  _lsLoad(c) {
    const lt = this._lsMeta();
    const cs = lt && lt.chunks[c];
    if (!cs || !cs.n) return null;
    let buf = null;
    try {
      buf = fs.readFileSync(this._lsFile(c));
    } catch (_) {
      /* never written, or gone */
    }
    if (buf && buf.length >= cs.n * CM2) {
      buf = buf.subarray(0, cs.n * CM2);
      let acc = cmStart(c);
      for (let i = 0; i < cs.n; i++) acc = cmNext(acc, buf.subarray(i * CM2, (i + 1) * CM2));
      if (hex(acc) === cs.cma) return buf;
    }
    delete lt.chunks[c];
    this._shDirty = true;
    return null;
  },

  /* ---------- talking to nodes ---------- */
  /** Nodes to ask now; for a chunk's records, without those that said they don't have that chunk. */
  _lsPeers(chunk) {
    const now = Date.now();
    return [...this.p2p.peers.values()].filter(
      (p) =>
        p.ready &&
        p.caps &&
        p.caps.has('notes1') &&
        !(p._noNotes && now - p._noNotes < PEER_REST) &&
        !(chunk !== undefined && p._noChunk && now - (p._noChunk.get(chunk) || 0) < GAP_REST),
    );
  },
  /**
   * Ask one node. `reading`: the wallet can't go on without the answer (the next records it
   * hasn't looked at), as opposed to an older chunk kept for rings; only then is a failure
   * something to tell the user about.
   */
  _lsAsk(type, body, reading = true) {
    const ls = this._ls;
    const peers = this._lsPeers(type === 'getnotes' ? body.chunk : undefined);
    if (!peers.length) {
      if (reading)
        ls.why = this.p2p.peers.size
          ? 'none of the connected nodes can send the records of private payments right now'
          : 'not connected to the network yet';
      return;
    }
    // one that is up to date, when there is one
    const top = Math.max(...peers.map((p) => p.height || 0));
    const best = peers.filter((p) => (p.height || 0) >= top);
    const p = best[Math.floor(random() * best.length)];
    ls.req = { type, id: ++ls.seq, peer: p.id, at: Date.now(), reading, ...body };
    p.send(type, { id: ls.req.id, ...body });
  },
  /** A node sent something that can't be true of this chain. */
  _lsBad(p, why) {
    this._log(
      'error',
      `Node ${p.id.slice(0, 12)} sent private-payment records that don't match the chain (${why}); dropped it`,
    );
    p._noNotes = Date.now();
    p.close('sent invalid private-payment records');
  },
  /** A verified "x:shielded" leaf came in with the wallet's regular proofs (null: no private payments yet). */
  _lsSeen(height, leaf) {
    const ls = this._ls;
    if (!ls || !this._sh) return;
    const count = leaf ? leaf.count : 0;
    const pool = leaf ? leaf.pool : 0;
    if (!Number.isSafeInteger(count) || count < 0 || count % 2 || !Number.isSafeInteger(pool) || pool < 0) return;
    if (!ls.view || height >= ls.view.height) ls.view = { height, total: count / 2, pool };
    this._lsTick();
  },
  /** Ask for fresh proofs soon (after a payment, or while something is waiting). */
  _lsKick() {
    this._needProofs = true;
    this._lsTick();
  },

  /** Decide what to ask for next. Called on every poll and after every answer. */
  _lsTick() {
    const ls = this._ls;
    if (!this.running || !ls || !this._sh || !ls.view || !this._shxOn()) return;
    const m = this._shMeta();
    if (!m.light) this._lsStart(ls.view);
    if (ls.held && this.lc.rootAt(ls.held.d.height)) {
      const { d, p } = ls.held; // its header has arrived
      ls.held = null;
      return this._lsOnNotes(d, p);
    }
    if (ls.req) {
      if (Date.now() - ls.req.at < REQ_TIMEOUT) return;
      const slow = this.p2p.peers.get(ls.req.peer);
      if (slow && !ls.held) slow._noNotes = Date.now();
      ls.req = null;
      ls.held = null;
    }
    if (ls.queue.length) return this._lsDrain();
    const at = m.count / 2; // the next payment to look at
    let chunk = null;
    const reading = at < ls.view.total;
    if (reading) {
      chunk = Math.floor(at / SH.CHUNK);
      // a chunk can't have been verified further than the wallet has looked: start it over
      const cs = m.light.chunks[chunk];
      if (cs && chunk * SH.CHUNK + cs.n > at) delete m.light.chunks[chunk];
    } else {
      // everything is read: make sure the earlier chunks this wallet keeps are complete...
      const reading = Math.floor(at / SH.CHUNK);
      for (let c = m.light.first ?? reading; c < reading && chunk === null; c++) {
        const cs = m.light.chunks[c];
        if (!cs || cs.n < SH.CHUNK) chunk = c;
      }
      // ...and fetch any other chunk a ring turned out to need (its cache was damaged, or
      // the wallet holds notes from before it was a light wallet)
      if (chunk === null)
        for (const [c, n] of ls.want) {
          const cs = m.light.chunks[c];
          if (cs && cs.n >= n && this._lsLoad(c)) ls.want.delete(c);
          else {
            chunk = c;
            break;
          }
        }
    }
    if (chunk === null) {
      ls.why = '';
      this._shExpire();
      if (this._shDirty) this._shSave();
      return;
    }
    this._lsAsk('getnotes', { chunk, from: this._lsChunk(chunk).n }, reading);
  },

  /** "notes": records of one chunk with the proofs to check them against. */
  _lsOnNotes(d, p) {
    const ls = this._ls;
    const r = ls && ls.req;
    if (!d || typeof d !== 'object' || !r || r.type !== 'getnotes' || d.id !== r.id || p.id !== r.peer) return;
    if (!d.off && !d.gap && Number.isSafeInteger(d.height) && !this.lc.rootAt(d.height)) {
      // The node is a block ahead of the headers this wallet has verified: keep the answer
      // until that header is in (a moment). One from a block this wallet no longer keeps is dropped.
      if (d.height > this.lc.height && d.height <= this.lc.height + 50) ls.held = { d, p };
      else ls.req = null;
      return;
    }
    ls.req = null;
    const rest = (why) => {
      p._noNotes = Date.now();
      if (r.reading) ls.why = why;
      this._lsTick();
    };
    if (d.busy) {
      p._noNotes = Date.now() - PEER_REST + BUSY_REST; // it has sent this wallet a lot: back to it in a few seconds
      return this._lsTick();
    }
    if (d.off) return rest('that node has private payments switched off');
    if (d.gap) {
      // it may still have other chunks: only this one is not asked of it again for a while
      (p._noChunk = p._noChunk || new Map()).set(r.chunk, Date.now());
      if (r.reading) ls.why = 'the connected nodes no longer have these records (they keep only recent blocks)';
      return this._lsTick();
    }
    if (d.chunk !== r.chunk || d.from !== r.from) return this._lsBad(p, 'an answer to another question');
    let proofs;
    try {
      // a node that can prove absence must: then none can deny that a payment exists
      const strict = !!(p.caps && p.caps.has('absent1')) && this._treeV2;
      proofs = this.lc.verifyProofs({ height: d.height, items: d.items }, { strict });
    } catch (e) {
      return this._lsBad(p, e.message);
    }
    if (!proofs.has('x:shielded') || !proofs.has('r:' + r.chunk)) return rest('that node did not prove its answer');
    const leaf = proofs.get('x:shielded');
    const count = leaf ? leaf.count : 0;
    if (!Number.isSafeInteger(count) || count < 0 || count % 2) return this._lsBad(p, 'an impossible pool size');
    const total = count / 2;
    const size = Math.max(0, Math.min(SH.CHUNK, total - r.chunk * SH.CHUNK));
    const m = this._shMeta();
    const cs = this._lsChunk(r.chunk);
    if (cs.n !== r.from) return this._lsTick(); // the wallet moved on meanwhile
    const raw = typeof d.recs === 'string' ? Buffer.from(d.recs, 'base64') : Buffer.alloc(0);
    const older = !!ls.view && d.height < ls.view.height; // an answer from before what this wallet has already seen
    if (size < r.from) {
      if (older) return rest('that node is behind the network');
      // the chain has fewer payments than this wallet verified: its records are of another chain
      delete m.light.chunks[r.chunk];
      this._shDirty = true;
      return this._lsTick();
    }
    if (raw.length !== (size - r.from) * IDX)
      return this._lsBad(p, `${raw.length / IDX} records where the chain has ${size - r.from}`);
    let acc = Buffer.from(cs.acc, 'hex');
    const items = [];
    for (let i = 0; i < size - r.from; i++) {
      const rec = unpackIdx(raw, i * IDX);
      if (!rec) return this._lsBad(p, 'an unreadable record');
      acc = SH.chunkNext(acc, rec);
      items.push({ c: r.chunk, k: r.from + i, t: r.chunk * SH.CHUNK + r.from + i, rec, acc: hex(acc) });
    }
    const want = proofs.get('r:' + r.chunk); // null: the chain has no record in this chunk
    if (size === 0 ? want !== null : hex(acc) !== want) {
      if (r.from > 0) {
        // Either the node sent false records, or what this wallet had verified so far was
        // damaged. Read the chunk again from its start (from any node): if what the wallet had
        // turns out to be right, it was the node, and it is dropped then.
        ls.suspect = { p, chunk: r.chunk, n: r.from, acc: cs.acc };
        delete m.light.chunks[r.chunk];
        this._shDirty = true;
        return this._lsTick();
      }
      return this._lsBad(p, 'the records do not hash to what the chain holds');
    }
    if (ls.suspect && ls.suspect.chunk === r.chunk && r.from === 0 && items.length >= ls.suspect.n) {
      const s = ls.suspect;
      ls.suspect = null;
      if (items[s.n - 1].acc === s.acc && this.p2p.peers.get(s.p.id) === s.p)
        this._lsBad(s.p, 'the records do not hash to what the chain holds');
    }
    // one that brings nothing where the network has more: ask another node
    if (!items.length && older && r.chunk * SH.CHUNK + r.from < ls.view.total)
      return rest('that node is behind the network');
    if (!older) ls.view = { height: d.height, total, pool: leaf ? leaf.pool : 0 };
    if (items.length) ls.why = '';
    ls.queue.push(...items);
    this._lsDrain();
  },

  /** Take a verified record into the chunk's state; its commitments go to `cms` for the cache. */
  _lsKeep(item, cms) {
    const cs = this._lsChunk(item.c);
    cs.n = item.k + 1;
    cs.acc = item.acc;
    const two = Buffer.concat(item.rec.cm);
    cs.cma = hex(cmNext(Buffer.from(cs.cma, 'hex'), two));
    cms.push(two);
    this._shDirty = true;
  },
  /** Work through the verified records: those already looked at pass straight on, the rest need their encrypted notes. */
  _lsDrain() {
    const ls = this._ls;
    const m = this._shMeta();
    if (!ls.queue.length) return this._lsTick();
    const c = ls.queue[0].c;
    const from = ls.queue[0].k;
    const cms = [];
    while (ls.queue.length && ls.queue[0].t * 2 < m.count) this._lsKeep(ls.queue.shift(), cms);
    if (cms.length) this._lsStore(c, from, Buffer.concat(cms));
    if (!ls.queue.length) {
      this._shSave();
      return this._lsTick();
    }
    this._lsAsk('getnoteenc', { from: ls.queue[0].t, n: Math.min(SH.NOTE_PAGE, ls.queue.length) });
  },

  /** "noteenc": the encrypted notes of the next records in the queue. */
  _lsOnEnc(d, p) {
    const ls = this._ls;
    const r = ls && ls.req;
    if (!d || typeof d !== 'object' || !r || r.type !== 'getnoteenc' || d.id !== r.id || p.id !== r.peer) return;
    ls.req = null;
    if (d.busy) {
      p._noNotes = Date.now() - PEER_REST + BUSY_REST;
      return this._lsTick();
    }
    const raw = typeof d.enc === 'string' ? Buffer.from(d.enc, 'base64') : Buffer.alloc(0);
    const k = raw.length / ENC;
    if (
      d.off ||
      d.from !== r.from ||
      !Number.isInteger(k) ||
      k < 1 ||
      k > r.n ||
      k > ls.queue.length ||
      ls.queue[0].t !== r.from
    ) {
      p._noNotes = Date.now(); // it has nothing for us now
      return this._lsTick();
    }
    const encs = [];
    for (let i = 0; i < k; i++) {
      const pair = [raw.subarray(i * ENC, i * ENC + ENC_ONE), raw.subarray(i * ENC + ENC_ONE, (i + 1) * ENC)];
      const eh = ls.queue[i].rec.eh;
      if (!sha3(pair[0]).equals(eh[0]) || !sha3(pair[1]).equals(eh[1])) {
        this._lsBad(p, 'an encrypted note that is not the one in the block');
        return this._lsTick();
      }
      encs.push(pair);
    }
    const c = ls.queue[0].c;
    const from = ls.queue[0].k;
    const cms = [];
    const m = this._shMeta();
    this._shQuiet = ls.view.total - m.count / 2 > 40; // no "received" lines for old history
    try {
      for (let i = 0; i < k; i++) {
        const item = ls.queue[0];
        const { rec } = item;
        this._shTake({
          t: item.t,
          h: rec.h,
          id: hex(rec.id),
          nf: rec.nf.map(hex),
          cm: rec.cm.map(hex),
          enc: encs[i],
          anchor: rec.anchor ? hex(rec.anchor) : undefined, // (a payment that spent no note)
        });
        this._lsKeep(ls.queue.shift(), cms);
      }
    } catch (e) {
      this._log('error', `Reading private payments stopped: ${e.message}`);
      ls.queue = [];
    } finally {
      this._shQuiet = false;
      if (cms.length) this._lsStore(c, from, Buffer.concat(cms));
      this._shSave();
    }
    this._lsDrain();
  },

  /** Up to date: everything the newest verified header covers has been looked at. */
  _lsSynced() {
    const ls = this._ls;
    if (!ls || !ls.view || !this.lc) return false;
    const m = this._shMeta();
    // (a view a few blocks old is as good: rings stay valid, and a new block is asked about at once)
    return !!m.light && !ls.queue.length && m.count === ls.view.total * 2 && ls.view.height >= this.lc.height - 3;
  },
  /**
   * Wait until the wallet is up to date (for the command line, and before a payment): at
   * most timeoutMs, and no longer than idleMs while nothing moves.
   */
  async shieldedSync({ timeoutMs = 60_000, idleMs = timeoutMs } = {}) {
    // What counts as moving: records being read; and, once none are outstanding, newer proofs
    // of the pool's size arriving (new blocks alone are not progress).
    const mark = () => {
      const ls = this._ls;
      const count = this.meta.shielded ? this.meta.shielded.count : 0;
      const readAll = !!ls.view && count === ls.view.total * 2;
      return `${count}/${ls.queue.length}/${readAll ? ls.view.height : '-'}`;
    };
    let last = mark();
    let moved = Date.now();
    const begun = moved;
    for (;;) {
      if (!this.running) throw new Error('wallet locked');
      if (this._lsSynced()) return this.shieldedOverview();
      if (this.upgradesLeaf !== undefined && !this._shxOn())
        throw new Error('private payments are not switched on for this network yet');
      const now = Date.now();
      const at = mark();
      if (at !== last) {
        last = at;
        moved = now;
      }
      if (now - begun >= timeoutMs || now - moved >= idleMs)
        throw new Error(
          this._ls.why ||
            (this.upgradesLeaf === undefined
              ? 'still checking which features this network has switched on, try again in a moment'
              : 'still reading private payments from the network, try again in a moment'),
        );
      this._lsKick();
      await sleep(200);
    }
  },
  /** Look through the whole pool again (if a note should be there and isn't). */
  rescanShielded({ look = true } = {}) {
    this._shNeed();
    if (look) this.meta.privateLook = true; // and for private addresses this copy of the wallet doesn't know of
    this._shKeyList = null;
    const m = this._shMeta();
    this._shReset();
    m.light = { since: 0, first: 0, chunks: {} };
    this._ls.queue = [];
    this._ls.req = null;
    this._ls.held = null;
    this._shSave();
    this._lsKick();
    return { ok: true };
  },

  /* ---------- what the shared wallet code asks of an engine ---------- */
  _shxOn() {
    return !!(this.upgradesLeaf && this.upgradesLeaf.shielded !== undefined);
  },
  /** The form of proof to make: the second once the network has shown, by proof, that "faster-proofs" is on. */
  _shxForm() {
    return this.upgradesLeaf && this.upgradesLeaf[SH.FAST] !== undefined ? 2 : 1;
  },
  _shxChainKey() {
    return this.genesis.hash;
  },
  _shxView() {
    const v = this._ls && this._ls.view;
    return {
      notes: v ? v.total * 2 : 0,
      pool: v ? v.pool : null,
      height: this.lc ? this.lc.height : 0,
      perBlock: (this.genesis.params || {}).maxShieldedPerBlock ?? SH.PER_BLOCK,
      limited: !!(this.upgradesLeaf && this.upgradesLeaf[SH.LIMIT] !== undefined),
      expires: !!(this.upgradesLeaf && this.upgradesLeaf[SH.EXPIRY] !== undefined),
    };
  },
  /** More for the overview: where the wallet is with the network. */
  _shxStatus() {
    const ls = this._ls;
    const lt = this.running && this.meta && this._shxOn() ? this._lsMeta() : null;
    return {
      starting: !lt, // no address is shown until the wallet knows where it begins looking
      checking: this.upgradesLeaf === undefined, // not known yet whether the network has private payments on
      synced: this._lsSynced(),
      waitingFor: (ls && ls.why) || '',
      since: lt ? lt.since : null,
    };
  },
  _shxReady() {
    if (!this.p2p.peers.size) throw new Error('not connected to the network yet');
    if (this._lsSynced()) return;
    this._lsKick();
    throw new Error(this._ls.why || 'still reading private payments from the network, try again in a moment');
  },
  async _shxSettle() {
    // a wallet with a lot to read keeps going for as long as it moves
    await this.shieldedSync({ timeoutMs: 600_000, idleMs: this._ls.idleMs });
  },
  /** Ring k with its first n notes, from verified commitments (read from the network first if need be). */
  async _shxRing(k, n) {
    const ls = this._ls;
    const parts = [
      [k, Math.min(n, SH.STEP) / 2],
      [k + 1, Math.max(0, n - SH.STEP) / 2],
    ].filter(([, records]) => records > 0);
    const ring = Buffer.alloc(SH.RING * 32);
    for (const [i, [c, records]] of parts.entries()) {
      let cms = null;
      for (let waited = 0; ; waited += 200) {
        const cs = (this._lsMeta() || { chunks: {} }).chunks[c];
        cms = cs && cs.n >= records ? this._lsLoad(c) : null;
        if (cms) break;
        if (!this.running) throw new Error('wallet locked');
        if (waited >= 60_000)
          throw new Error(ls.why || 'could not get the notes for this payment from the network, try again in a moment');
        ls.want.set(c, records);
        this._lsTick();
        await sleep(200);
      }
      cms.copy(ring, i * SH.STEP * 32, 0, records * CM2);
    }
    return ring;
  },
  _shxWalletSender() {
    if (this.accountHeight < 0) throw new Error('still checking your balance with the network, try again in a moment');
    const mine = [...this.pendingTx.values()].filter((x) => (x.from || this.wallet.address) === this.wallet.address);
    return {
      signer: this.wallet,
      nonce: Math.max(this.account.n, ...mine.map((x) => x.nonce)) + 1,
      withPubKey: !this.account.k,
    };
  },
  _shxPublicFree() {
    return this.accountHeight < 0 ? 0 : this.account.b;
  },
  async _shxSubmit(tx) {
    if (!this.p2p.peers.size) throw new Error('not connected to the network yet');
    // A payment that shows no address leaves through a chance tunnel and is passed on by
    // webhosts (network/route.js): the nodes this wallet is linked to then never see this
    // wallet hand over a private payment.
    if (this.route && !showsSender(tx)) {
      const r = await this.route.send(tx); // (this can take a while: it waits for a chance tunnel)
      if (!this.running) throw new Error('wallet locked');
      // (nothing is asked of any node on account of it: the wallet reads its payment's block
      // when it reads everyone's, so that a node cannot tell a payment from a cover cell by
      // what the wallet asks next)
      if (r.via === 'route') return r;
      if (this.route.mode !== 'off')
        this._log('tx', `Private payment ${tx.id.slice(0, 10)}... is sent the usual way: ${r.why}`);
    }
    // (coins moved in show this wallet's address: by the route where its owner chose that)
    if (showsSender(tx) && this._prSend(tx, () => this._shDirect(tx))) {
      this.pendingTx.set(tx.id, { nonce: tx.nonce, t: Date.now(), from: tx.from });
      return this.leftBy(tx.id);
    }
    this._shDirect(tx);
    return { via: 'direct' };
  },
  /** Hand a payment to the nodes this wallet is linked to. */
  _shDirect(tx) {
    this._sendTx(tx); // (coins moved in show the wallet's address: those stay off links inside the VPN)
    if (tx.from === this.wallet.address) this.pendingTx.set(tx.id, { nonce: tx.nonce, t: Date.now(), from: tx.from });
    this._lsKick();
  },
  _shxPending(id) {
    // (one that webhosts are passing on counts as waiting until it has arrived or been given up)
    if (this.route && this.route.tracking(id)) return true;
    return this.pendingTx.has(id) ? true : null; // a light wallet can't see what nodes hold
  },
  _shxSpent() {
    return null; // asking a node about one nullifier would tell it which note is ours
  },
};

const addLightShielded = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addLightShielded };
