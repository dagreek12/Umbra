'use strict';
/**
 * What a full node shows the outside world: the read-only views behind the public API
 * (api/server.js) and the explorer index (recent transactions by ID and by address).
 * Methods of UmbraEngine (core/engine.js), kept here so that file stays about running a node.
 */
const C = require('./crypto');
const { PARAMS, ADDR_RE, RESERVE_ADDRESS } = require('./chain');
const { fmt } = require('./amount');

const EXPLORER_SCAN_BLOCKS = 100_000; // how far back the explorer indexes on start-up
const EXPLORER_PER_ADDRESS = 200;
const EXPLORER_MAX_TX = 500_000;
const EXPLORER_MAX_BLOCKS = 200_000; // block hashes kept for search
const TXPOS = 1 << 20; // index entries pack (height, position) as height * TXPOS + position
const BLOCK_TX_VIEW = 1000; // transactions shown per block page
/** Signature size in bytes, whichever encoding the tx uses. */
const sigBytes = (t) =>
  !t || typeof t.sig !== 'string' ? 0 : t.v === 2 ? Buffer.byteLength(t.sig, 'base64') : t.sig.length / 2;
/** The signature parameter set, from a signature's length ('ML-DSA-65', 'ML-DSA-44'), or null. */
const sigAlgOf = (n) =>
  n === C.DSA_SIG['ml-dsa-65'] ? 'ML-DSA-65' : n === C.DSA_SIG['ml-dsa-44'] ? 'ML-DSA-44' : null;

class Views {
  /* ---------- public API (website explorer) ---------- */
  publicStatus() {
    const s = this.chain.state;
    const recent = this.chain.recentHeaders(51);
    const span =
      recent.length > 1 ? (recent[0].timestamp - recent[recent.length - 1].timestamp) / (recent.length - 1) : null;
    const vals = s.validators();
    return {
      chainId: this.chainId,
      genesisHash: this.chain.genesis.hash,
      height: this.chain.height,
      tipTime: this.chain.tip.timestamp,
      avgBlockMs: span && Math.round(span),
      validators: vals.length,
      jailed: s.jailed.size,
      totalStaked: fmt(vals.reduce((t, [, v]) => t + v, 0)),
      reserve: fmt(s.bal(RESERVE_ADDRESS)),
      supply: fmt(s.totalSupply()),
      privatePool: fmt(s.zk.pool), // coins held in private notes (core/shielded.js)
      privateNotes: s.zk.count,
      webhosts: s.webhosts.size,
      vpnWebhosts: [...s.webhosts.values()].filter((w) => w.wg).length,
      sites: s.sites.size,
      peers: this.p2p ? this.p2p.peers.size : 0,
      node: this.p2p ? { ...this.p2p.byteTotals(), mempool: this.chain.mempool.size } : null,
      service: (() => {
        const v = this._serviceView();
        return {
          stakingPercent: v.stakingPercent,
          webhostPercent: v.webhostPercent,
          epoch: v.epoch,
          epochBlocks: v.epochBlocks,
          blocksLeft: v.blocksLeft,
          pool: v.pool,
          customers: v.customers,
        };
      })(),
      params: {
        blockReward: fmt(PARAMS.BLOCK_REWARD),
        minStake: fmt(this.chain.minValidatorStake),
        maxValidators: this.chain.maxValidators || null,
        unbondingBlocks: this.chain.unstakeWait(),
        minFee: fmt(PARAMS.MIN_FEE),
        ...this.chain.params,
      },
    };
  }
  publicBlocks(limit, before) {
    const top = before === null || before === undefined ? this.chain.height : Math.min(this.chain.height, before - 1);
    const out = [];
    for (let h = top; h >= 0 && out.length < limit; h--) out.push(this.blockSummary(this.chain.getHeader(h)));
    return out;
  }
  publicBlock(h) {
    const b = this.chain.getBlock(h);
    if (!b) return null;
    return {
      ...this.blockSummary(b),
      txRoot: b.txRoot,
      valHash: b.valHash,
      commitRound: b.commit ? b.commit.round : null,
      signers: b.commit ? b.commit.sigs.map((x) => x.v) : [],
      txs: b.txs.slice(0, BLOCK_TX_VIEW).map((t) => this._txView(t)),
      txsShown: Math.min(BLOCK_TX_VIEW, b.txs.length),
    };
  }
  /* ---------- explorer index ----------
   * Recent transactions by id and by address, for the public API. Built newest-first in
   * the background, a few milliseconds at a time (the API answers from what is indexed so
   * far), then kept up to date as blocks commit. Bounded: at most EXPLORER_MAX_TX
   * transactions. Entries point at (block, position) and a transaction is read on its own
   * when asked for, so no lookup reads whole blocks.
   */
  _explorer() {
    if (!this._ex) {
      this._ex = {
        tx: new Map(),
        hash: new Map(),
        addr: new Map(),
        counts: new Map(),
        low: this.chain.height + 1,
        building: true,
      };
      this._exScan();
    }
    return this._ex;
  }
  _exScan() {
    const ex = this._ex;
    if (!ex || !ex.building || !this.running) return;
    const t0 = Date.now();
    while (Date.now() - t0 < 15) {
      const h = ex.low - 1;
      if (h < 0 || this.chain.height - h >= EXPLORER_SCAN_BLOCKS || ex.tx.size >= EXPLORER_MAX_TX) {
        ex.building = false;
        return;
      }
      const hd = this.chain.getHeader(h);
      const full = hd && this.blockSummary(hd).txCount ? this.chain.getBlock(h) : null;
      if (full) this._indexBlock(full, true);
      else if (hd) ex.hash.set(hd.hash, h);
      ex.low = h;
    }
    this._exTimer = setTimeout(() => this._exScan(), 1);
  }
  _indexBlock(b, older = false) {
    const ex = this._ex;
    ex.hash.set(b.hash, b.height);
    const touch = (a, ref) => {
      if (!a || !ADDR_RE.test(a)) return;
      let l = ex.addr.get(a);
      if (!l) {
        l = [];
        ex.addr.set(a, l);
      }
      // each list stays in block order: newer blocks are added at the end, older ones (the
      // background scan) at the front
      if (older) {
        if (l.length < EXPLORER_PER_ADDRESS) l.unshift(ref);
      } else {
        l.push(ref);
        if (l.length > EXPLORER_PER_ADDRESS) l.shift();
      }
    };
    const txs = b.txs || [];
    for (let k = 0; k < txs.length; k++) {
      const i = older ? txs.length - 1 - k : k; // the scan walks backwards
      const t = txs[i];
      ex.tx.set(t.id, b.height * TXPOS + i);
      const ref = b.height * TXPOS + i; // packed like ex.tx: no object per entry
      touch(t.from, ref);
      if (t.to !== t.from) touch(t.to, ref);
      if (t.type === 'evidence' && t.data && t.data.a) touch(t.data.a.validator, ref);
      if (t.type.startsWith('shared_') && t.data && typeof t.data === 'object') {
        if (t.data.account !== t.from) touch(t.data.account, ref);
        if (t.data.to !== t.from && t.data.to !== t.data.account) touch(t.data.to, ref);
      }
      if (t.type === 'multi_transfer' && t.data && Array.isArray(t.data.outputs))
        for (const o of t.data.outputs.slice(0, PARAMS.MAX_BATCH_OUTPUTS))
          if (Array.isArray(o) && o[0] !== t.from) touch(o[0], ref);
    }
    if (txs.length) ex.counts.set(b.height, txs.length);
    if (!older && (ex.tx.size > EXPLORER_MAX_TX * 1.1 || ex.hash.size > EXPLORER_MAX_BLOCKS * 1.1)) this._exTrim();
  }
  /** Drop the oldest blocks' entries (runs once per 10% of growth, so its cost is spread out). */
  _exTrim() {
    const ex = this._ex;
    let cutoff = Math.max(0, this.chain.height - EXPLORER_MAX_BLOCKS);
    let excess = ex.tx.size - EXPLORER_MAX_TX;
    for (const h of [...ex.counts.keys()].sort((a, b) => a - b)) {
      if (excess <= 0 && h >= cutoff) break;
      excess -= ex.counts.get(h);
      ex.counts.delete(h);
      cutoff = Math.max(cutoff, h + 1);
    }
    for (const [id, at] of ex.tx) if (Math.floor(at / TXPOS) < cutoff) ex.tx.delete(id);
    for (const [hash, h] of ex.hash) if (h < cutoff) ex.hash.delete(hash);
    for (const [a, l] of ex.addr) {
      const k = l.findIndex((r) => r >= cutoff * TXPOS);
      if (k < 0) ex.addr.delete(a);
      else if (k > 0) l.splice(0, k);
    }
    ex.low = Math.max(ex.low, cutoff);
    if (ex.building && ex.low >= cutoff) ex.building = false;
  }
  publicAddress(a) {
    if (!ADDR_RE.test(a)) return null;
    const s = this.chain.state;
    const h = this.chain.height;
    const bal = s.bal(a);
    const locked = s.locked(a, h);
    // (both kinds: unstaked before the "unstake-wait" rule, and with it)
    const unbonding = [
      ...s.unbonding.filter((u) => u.address === a).map((u) => ({ amount: fmt(u.amount), release: u.release })),
      ...s.unbondsOf(a).map(([amount, release]) => ({ amount: fmt(amount), release })),
    ];
    const wh = s.webhosts.get(a);
    const ex = this._explorer();
    const refs = (ex.addr.get(a) || []).slice(-50).reverse();
    const txs = [];
    for (const r of refs) {
      const rh = Math.floor(r / TXPOS);
      const t = this.chain.getTx(rh, r % TXPOS); // one transaction, not its whole block
      const hd = t && this.chain.getHeader(rh);
      if (t && hd)
        txs.push({
          ...this._txView(t, a),
          height: rh,
          time: hd.timestamp,
          direction: t.from === a ? (t.to === a ? 'self' : 'out') : 'in',
        });
    }
    const vals = s.validators();
    const total = vals.reduce((t, [, v]) => t + v, 0);
    const mine = vals.find(([x]) => x === a);
    return {
      address: a,
      height: h,
      balance: fmt(bal),
      spendable: fmt(Math.max(0, bal - locked)),
      locked: fmt(locked),
      staked: fmt(s.stake(a)),
      unbonding,
      nonce: s.nonce(a),
      known: bal > 0 || s.stake(a) > 0 || s.nonce(a) > 0 || unbonding.length > 0,
      validator: mine
        ? { share: mine[1] / total, proposed: s.proposed.get(a) || 0, missedThisWindow: s.missed.get(a) || 0 }
        : null,
      jailedUntil: s.jailed.has(a) ? s.jailed.get(a) : null,
      webhost: wh ? { endpoint: wh.endpoint || null, vpn: !!wh.wg } : null,
      reserve: a === RESERVE_ADDRESS,
      txs,
      txsNote: `Recent activity this node has indexed, from block #${ex.low.toLocaleString('en-US')} on (newest first, up to 50)${ex.building ? '; still indexing older blocks' : ''}.`,
    };
  }
  publicTx(id) {
    if (!/^[0-9a-f]{64}$/.test(id)) return null;
    const at = this._explorer().tx.get(id);
    if (at === undefined) return null;
    const h = Math.floor(at / TXPOS);
    const t = this.chain.getTx(h, at % TXPOS);
    const hd = this.chain.getHeader(h);
    if (!t || t.id !== id || !hd) return null;
    return {
      ...this._txView(t),
      height: h,
      blockHash: hd.hash,
      time: hd.timestamp,
      confirmations: this.chain.height - h + 1,
      sigBytes: sigBytes(t),
      sigAlg: sigAlgOf(sigBytes(t)),
      bytes: JSON.stringify(t).length,
    };
  }
  /** One box for everything: a height, a block hash, a tx id or an address. */
  publicSearch(q) {
    q = String(q || '')
      .trim()
      .toLowerCase();
    if (/^\d{1,12}$/.test(q)) return +q <= this.chain.height ? { kind: 'block', height: +q } : { kind: 'none' };
    if (ADDR_RE.test(q)) return { kind: 'address', address: q };
    if (/^[0-9a-f]{64}$/.test(q)) {
      const ex = this._explorer();
      if (ex.hash.has(q)) return { kind: 'block', height: ex.hash.get(q) };
      if (ex.tx.has(q)) return { kind: 'tx', id: q };
    }
    return { kind: 'none' };
  }

  publicValidators() {
    const s = this.chain.state;
    const vals = s.validators();
    const total = vals.reduce((t, [, v]) => t + v, 0);
    return {
      validators: vals.map(([a, v]) => ({
        address: a,
        stake: fmt(v),
        share: v / total,
        proposed: s.proposed.get(a) || 0,
        missedThisWindow: s.missed.get(a) || 0,
        webhost: s.webhosts.has(a),
      })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, stake: fmt(s.stake(a)), until })),
    };
  }
}

const addExplorer = (Cls) => {
  for (const k of Object.getOwnPropertyNames(Views.prototype))
    if (k !== 'constructor')
      Object.defineProperty(Cls.prototype, k, Object.getOwnPropertyDescriptor(Views.prototype, k));
};

module.exports = { addExplorer, TXPOS, BLOCK_TX_VIEW, sigBytes, sigAlgOf };
