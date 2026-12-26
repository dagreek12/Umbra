// @ts-check
'use strict';
/**
 * What a full node does for private payments beyond checking them (core/shielded.js does
 * that). Mixed into the engine (core/engine.js).
 *
 *   - It keeps the record of every private payment in a side store (storage/notelog.js),
 *     written as blocks are finalized and filled in from old blocks when it is behind.
 *   - It sends those records to wallets that don't hold the chain, with proof from the
 *     state tree ("getnotes"), and the encrypted notes that go with them ("getnoteenc").
 *     Such a wallet checks all of it (light/shielded.js), so a node can leave a wallet
 *     waiting but can't mislead it.
 *   - It feeds its own wallet from the same store and gives it what else it needs from the
 *     chain (the hooks named _shx..., listed in core/shielded-wallet.js).
 */
const { NoteLog, IDX, unpackIdx } = require('../storage/notelog');
const C = require('./crypto');
const SH = require('./shielded');
const { showsSender } = require('../vpn/outside');

const FILL_TURN = 2000; // blocks looked at per turn while filling in old records
const SCAN_TURN = 512; // records the wallet reads per turn while catching up
const BUDGET = 32 << 20; // bytes of records one peer is sent per 10 seconds

const isShielded = (tx) => !!tx && tx.type === 'shielded' && !!tx.data;
/** The stored encrypted notes are the ones the record's hashes are of. */
const encFits = (r) => r.enc.every((x, j) => Buffer.from(C.hash(x)).equals(r.eh[j]));
/** A stored record in the form the wallet takes (hex strings; see _shTake). */
const forWallet = (r, t) =>
  r
    ? {
        t,
        h: r.h,
        id: r.id.toString('hex'),
        nf: r.nf.map((x) => x.toString('hex')),
        cm: r.cm.map((x) => x.toString('hex')),
        enc: r.enc,
        anchor: r.anchor ? r.anchor.toString('hex') : undefined, // (a payment that spent no note)
      }
    : { t, h: 0, id: '', nf: [], cm: [], enc: null }; // this node never had it

const methods = {
  /* ---------- the store ---------- */
  /** After the chain is open: open the store and bring it in line with the chain. */
  _shLogOpen() {
    const log = (this.noteLog = new NoteLog(this.dbDir, this.chain.genesis.hash));
    const st = this.chain.state;
    const want = st.zk.count / 2;
    if (log.count > want) log.setCount(want); // the chain restarted further back than the store
    // stopped while filling in old records: start that again
    if (log.filling !== null) return this._shLogFill(Math.min(log.filling, log.count));
    // The newest chunk of records must give the running hash the chain holds for it;
    // otherwise the end of the store isn't this chain's (a torn write), and it is read again.
    if (log.count) {
      const c = Math.floor((log.count - 1) / SH.CHUNK);
      const have = log.read(c * SH.CHUNK, log.count - c * SH.CHUNK);
      let acc = SH.chunkStart(c);
      let whole = true;
      let notesOk = true;
      for (const r of have) {
        if (!r) whole = false;
        else {
          acc = SH.chunkNext(acc, r);
          if (!encFits(r)) notesOk = false;
        }
      }
      const upTo = (c + 1) * SH.CHUNK <= want ? SH.CHUNK : want - c * SH.CHUNK;
      // comparable only when the store has the chunk as far as the chain does, with no empty slots
      if (!notesOk || (whole && have.length === upTo && acc.toString('hex') !== st.chunks.get(String(c)))) {
        this._log(
          'chain',
          `The store of private-payment records didn't match the chain from payment ${c * SH.CHUNK + 1} on; reading those again from blocks`,
        );
        log.setCount(c * SH.CHUNK);
      }
    }
    if (log.count < want) this._shLogFill(log.count);
  },

  /**
   * The store lacks the payments from number `from` up to the chain's newest: find them in
   * this node's blocks, newest first, a few thousand blocks per turn. Those in blocks this
   * node no longer has (it prunes them, or started from a checkpoint) stay empty.
   */
  _shLogFill(from) {
    const log = this.noteLog;
    const to = this.chain.state.zk.count / 2;
    if (from >= to) {
      log.filling = null;
      return;
    }
    log.filling = from; // remembered on disk until done
    log.setCount(Math.max(to, log.count)); // empty slots for now; new blocks append after them
    let h = this.chain.height; // the block payment number to - 1 is in, or a later one
    let next = to - 1; // the number of the newest payment not found yet
    let failed = false;
    this._shFill = { from, to };
    const turn = () => {
      if (this.noteLog !== log) return; // stopped
      try {
        const stop = Math.max(0, h - FILL_TURN);
        for (; h > stop && next >= from; h--) {
          const head = this.chain.getHeader(h);
          if (head && !head.txCount) continue;
          const b = head ? this.chain.getBlock(h) : null;
          if (!b || !Array.isArray(b.txs) || b.txs.length !== head.txCount) {
            h = 0; // no older blocks here
            break;
          }
          let recs = b.txs.filter(isShielded).map((tx) => SH.noteRecord(tx, h, this.chainId));
          if (!recs.length) continue;
          if (recs.length > next - from + 1) recs = recs.slice(recs.length - (next - from + 1));
          next -= recs.length;
          log.write(next + 1, recs);
        }
      } catch (e) {
        this._log('error', `Reading old blocks for private-payment records stopped: ${e.message}`);
        failed = true; // tried again when the node next starts
      }
      if (!failed && h > 0 && next >= from) return void setImmediate(turn);
      this._shFill = null;
      if (!failed) log.filling = null;
      if (!failed && next >= from)
        this._log(
          'chain',
          `Private payments ${from + 1} to ${next + 1} are in blocks this node no longer has, so it can't show them to wallets (a node that keeps every block can)`,
        );
      this._shSync();
    };
    turn();
  },

  /** A block was finalized: its private payments go into the store, then to this wallet. */
  _shOnBlock(block) {
    const log = this.noteLog;
    if (!log) return;
    try {
      const recs = block.txs.filter(isShielded).map((tx) => SH.noteRecord(tx, block.height, this.chainId));
      if (recs.length) log.append(recs);
      const want = this.chain.state.zk.count / 2;
      if (log.count !== want) {
        // can't happen while every block passes through here; if it does, read the blocks again
        if (log.count > want) log.setCount(want);
        else if (!this._shFill) this._shLogFill(log.count);
      }
    } catch (e) {
      this._log('error', `Could not store the records of private payments: ${e.message}`);
    }
    this._shSync();
  },

  /* ---------- this node's own wallet ---------- */
  /** Give the wallet the records it hasn't read yet, a few hundred per turn. */
  _shSync() {
    const log = this.noteLog;
    if (!this._sh || !this.meta || !log || this._shSyncing || this._shFill) return;
    const m = this._shMeta();
    if (m.count > log.count * 2) this._shReset(); // not the chain these notes were read from
    const tidy = () => {
      this._shExpire();
      if (this._shDirty) this._shSave();
    };
    if (m.count === log.count * 2) return tidy();
    this._shSyncing = true;
    const turn = () => {
      if (this.noteLog !== log) return void (this._shSyncing = false);
      try {
        this._shQuiet = log.count - m.count / 2 > 40; // no "received" lines for old history
        const from = m.count / 2;
        const recs = log.read(from, SCAN_TURN);
        const bad = recs.findIndex((r) => r && !encFits(r));
        (bad < 0 ? recs : recs.slice(0, bad)).forEach((r, i) => this._shTake(forWallet(r, from + i)));
        if (bad >= 0) {
          // the store is damaged here: read it again from the blocks, then carry on
          this._log(
            'error',
            `The stored record of private payment ${from + bad + 1} is damaged; reading it again from blocks`,
          );
          this._shQuiet = false;
          this._shSyncing = false;
          return this._shLogFill(from + bad);
        }
      } catch (e) {
        this._log('error', `Reading private payments for this wallet stopped: ${e.message}`);
        this._shQuiet = false;
        this._shSyncing = false;
        return;
      }
      this._shQuiet = false;
      if (m.count < log.count * 2 && this.running !== false) return void setImmediate(turn);
      this._shSyncing = false;
      tidy();
    };
    turn();
  },

  _shxOn() {
    return !!this.chain && this.chain.featureOn('shielded');
  },
  /** The form of proof to make: what the next block takes. */
  _shxForm() {
    return this.chain ? SH.formAt(this.chain.state.upgrades, this.chain.height + 1) : 1;
  },
  _shxChainKey() {
    return this.chain.genesis.hash;
  },
  _shxView() {
    const ch = this.chain;
    const z = ch.state.zk;
    return {
      notes: z.sealed,
      pool: z.pool,
      height: ch.height,
      perBlock: ch.maxShieldedPerBlock,
      limited: ch.featureOn(SH.LIMIT),
      expires: ch.featureOn(SH.EXPIRY),
    };
  },
  _shxReady() {
    if (this._shFill || this._shSyncing || this._shMeta().count < this.chain.state.zk.count)
      throw new Error('the wallet is still reading the chain for your private notes, try again in a moment');
  },
  _shxRing(k, n) {
    return Promise.resolve(SH.ringOf(this.chain.state, k, n));
  },
  _shxWalletSender() {
    const a = this.wallet.address;
    return { signer: this.wallet, nonce: this._nextNonce(a), withPubKey: !this.chain.knowsKey(a) };
  },
  _shxPublicFree() {
    const s = this.chain.state;
    return s.bal(this.wallet.address) - s.locked(this.wallet.address, this.chain.height + 1);
  },
  async _shxSubmit(tx) {
    // A payment that shows no address leaves through a chance tunnel and is passed on by
    // webhosts (network/route.js). Until it comes back from the network this node does
    // nothing with it that a node which never saw it would not do: it is not put in this
    // node's own mempool, not announced, and its proof is not noted as checked.
    if (this.route && this.mode === 'network' && !showsSender(tx)) {
      const r = await this.route.send(tx); // (this can take a while: it waits for a chance tunnel)
      if (!this.running) throw new Error('wallet locked');
      if (r.via === 'route') return r;
      if (this.route.mode !== 'off')
        this._log('tx', `Private payment ${tx.id.slice(0, 10)}... is sent the usual way: ${r.why}`);
    }
    // (coins moved in show this wallet's address: by the route where its owner chose that)
    const usual = () => this._shDirect(tx).catch((e) => this._log('error', `Payment not sent: ${e.message}`));
    if (this.mode === 'network' && showsSender(tx) && this._prSend(tx, usual)) return this.leftBy(tx.id);
    await this._shDirect(tx);
    return { via: 'direct' };
  },
  /** Hand a payment this wallet made to this node's mempool and to its peers. */
  async _shDirect(tx) {
    // the proof was made here a moment ago; having a worker check it now spares the chain
    // (and the block being built) the 0.08 s or more
    const check = this._proofCheck(tx, true); // (records the answer with the chain)
    if (check) await check;
    if (!this.running) throw new Error('wallet locked');
    // (coins moved in from the public balance show this wallet's address: like every public
    // payment, that one stays off links that run through the VPN; see vpn/outside.js)
    this._ownTx(tx);
    this.chain.submitTx(tx);
    if (this.mode === 'network')
      this.p2p.gossip('tx', tx, showsSender(tx) ? (p) => !this.outsideVpn.viaVpn(p) : undefined);
  },
  _shxPending(id) {
    // (one that webhosts are passing on counts as waiting until it has arrived or been given up)
    return (!!this.route && this.route.tracking(id)) || this.chain.mempool.has(id);
  },
  _shxSpent(nf) {
    return this.chain.state.nullifiers.has(nf);
  },
  /** Look through every private payment again (if a note should be there and isn't). */
  rescanShielded({ look = true } = {}) {
    this._shNeed();
    if (look) this.meta.privateLook = true; // and for private addresses this copy of the wallet doesn't know of
    this._shKeyList = null;
    this._shReset();
    this._shSave();
    this._shSync();
    return { ok: true };
  },

  /* ---------- wallets that don't hold the chain ---------- */
  /** State proofs for these keys at the tip; a key with no leaf comes with proof of that. */
  _proofItems(keys, budget = 4 << 20) {
    const st = this.chain.state;
    return st.proofs(keys).map((x, i) => {
      if (x) return x;
      const a = budget > 0 ? st.absenceProof(keys[i], Math.min(budget, 1 << 20)) : null;
      if (a) budget -= JSON.stringify(a.bucket).length;
      return a || { key: keys[i], absent: true };
    });
  },

  /**
   * "getnotes" { chunk, from }: the records of chunk `chunk` from its record `from` to its
   * end as of this node's tip, with proof of the pool's size and of the chunk's running
   * hash at that block. "getnoteenc" { from, n }: the encrypted notes of payments from
   * number `from` (a wallet checks them against the hashes in the records it holds).
   * Returns true when the message was one of these.
   */
  _shServe(t, d, p) {
    if (t !== 'getnotes' && t !== 'getnoteenc') return false;
    const reply = t === 'getnotes' ? 'notes' : 'noteenc';
    const log = this.noteLog;
    const st = this.chain.state;
    if (!log || !this.chain.featureOn('shielded')) return (p.send(reply, { id: d.id, off: true }), true);
    const now = Date.now();
    if (!p._noteSent || now - p._noteSent.t > 10_000) p._noteSent = { t: now, n: 0 };
    // one that has been sent a lot already is told to come back (it asks another node, or waits)
    if (p._noteSent.n > BUDGET) return (p.send(reply, { id: d.id, busy: true }), true);
    const total = st.zk.count / 2;
    if (t === 'getnotes') {
      const { chunk, from } = d;
      if (!Number.isInteger(chunk) || chunk < 0 || chunk > 0xffffffff) return true;
      if (!Number.isInteger(from) || from < 0 || from > SH.CHUNK) return true;
      const size = Math.max(0, Math.min(SH.CHUNK, total - chunk * SH.CHUNK));
      const n = Math.max(0, size - from);
      const raw = this._shFill ? null : log.rawIdx(chunk * SH.CHUNK + from, n);
      let whole = !!raw && raw.length === n * IDX;
      for (let i = 0; whole && i < n; i++) if (!unpackIdx(raw, i * IDX)) whole = false;
      p._noteSent.n += 4096 + (whole ? raw.length : 0);
      p.send(reply, {
        id: d.id,
        chunk,
        from,
        height: st.height,
        absentProofs: !!st.treeV2,
        items: this._proofItems(['x:shielded', 'r:' + chunk]),
        // gap: this node doesn't have (all of) these records; another node may
        ...(whole ? { recs: raw.toString('base64') } : { gap: true }),
      });
    } else {
      const from = d.from;
      if (!Number.isSafeInteger(from) || from < 0 || !Number.isInteger(d.n) || d.n < 1) return true;
      const raw = this._shFill
        ? Buffer.alloc(0)
        : log.rawEnc(from, Math.min(SH.NOTE_PAGE, d.n, Math.max(0, total - from)));
      p._noteSent.n += 4096 + raw.length;
      p.send(reply, { id: d.id, from, enc: raw.toString('base64') });
    }
    return true;
  },
};

const addShieldedNode = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addShieldedNode };
