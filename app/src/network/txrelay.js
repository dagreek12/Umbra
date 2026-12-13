'use strict';
/**
 * Announce-then-fetch transaction relay.
 *
 * Flooding sent every transaction to every peer, so each node received each one from
 * nearly all of its peers and threw the copies away. Instead:
 *   1. a node that accepts a new transaction announces its ID to peers ('inv', batched);
 *   2. a peer that doesn't have it asks the first announcer for it ('getdata');
 *   3. the transactions come back in one binary batch (txcodec, ~30% smaller than JSON).
 * So each node downloads each transaction about once, plus 64 bytes of ID per peer.
 * If an announcer doesn't deliver within 2 s, the next one is asked.
 *
 * Only peers that announced the 'txrelay2' ability take part; older peers keep getting
 * floods (see p2p/node.js), so old and new nodes still work together.
 */
const { encodeTx, decodeTx, encodeBatch, decodeBatch } = require('../core/txcodec');

const ID_RE = /^[0-9a-f]{64}$/;
const FLUSH_MS = 40; // batch announcements and requests
const RETRY_MS = 2000; // ask the next announcer after this
const MAX_IDS = 10_000; // per message
const MAX_BATCH_BYTES = 6 * 1024 * 1024; // per binary frame (frames are capped at 16 MB)
const KNOWN_PER_PEER = 60_000;

class Known {
  // bounded set
  constructor(max) {
    this.max = max;
    this.s = new Set();
  }
  has(x) {
    return this.s.has(x);
  }
  add(x) {
    if (this.s.has(x)) return;
    this.s.add(x);
    if (this.s.size > this.max) this.s.delete(this.s.values().next().value);
  }
}

class TxRelay {
  /**
   * p2p: P2PNode; chainId; txId(tx) -> id
   * find(id) -> tx or null: any transaction this node can serve
   * have(id) -> bool: already have it (or are checking it)
   * receive(tx, peer): a transaction arrived (admit it, fill compact blocks...)
   */
  constructor({ p2p, chainId, txId, find, have, receive, batchDone = () => {} }) {
    Object.assign(this, { p2p, chainId, txId, find, have, receive, batchDone });
    this.peerState = new WeakMap();
    this.requested = new Map(); // id -> { peer, at, alt: [peers] }
    this.timer = null;
    this.stats = { announced: 0, requested: 0, served: 0, received: 0, retried: 0 };
    p2p.on('peer', () => (this._pl = null));
    p2p.on('peer-gone', () => (this._pl = null));
    this.sweep = setInterval(() => this._retry(), 500);
    this.sweep.unref?.();
  }

  stop() {
    clearInterval(this.sweep);
    clearTimeout(this.timer);
  }

  _st(p) {
    let st = this.peerState.get(p);
    if (!st) {
      st = { known: new Known(KNOWN_PER_PEER), inv: [], want: [] };
      this.peerState.set(p, st);
    }
    return st;
  }
  /** Peers that take part in the relay (cached; rebuilt when a peer connects or leaves). */
  _peers() {
    if (!this._pl || this._plSize !== this.p2p.peers.size) {
      this._pl = [...this.p2p.peers.values()].filter((p) => p.caps && p.caps.has('txrelay2'));
      this._plSize = this.p2p.peers.size;
    }
    return this._pl;
  }
  _schedule() {
    if (!this.timer)
      this.timer = setTimeout(() => {
        this.timer = null;
        this._flush();
      }, FLUSH_MS);
  }

  /** A transaction this node now holds: tell peers who might not have it. */
  announce(id, from = null) {
    if (from) this._st(from).known.add(id);
    for (const p of this._peers()) {
      const st = this._st(p);
      if (!st.known.has(id)) {
        st.known.add(id);
        st.inv.push(id);
      }
    }
    this.stats.announced++;
    this._schedule();
  }

  /** Ask for specific transactions (e.g. ones a compact block names that we lack). */
  request(ids, peer) {
    if (!peer || !peer.caps || !peer.caps.has('txrelay2')) return false;
    const st = this._st(peer);
    for (const id of ids)
      if (!this.requested.has(id) && !this.have(id)) {
        this.requested.set(id, { peer, at: Date.now(), alt: [] });
        st.want.push(id);
      }
    this._schedule();
    return true;
  }

  _flush() {
    for (const p of this._peers()) {
      const st = this._st(p);
      while (st.inv.length) p.send('inv', st.inv.splice(0, MAX_IDS));
      while (st.want.length) {
        const ids = st.want.splice(0, MAX_IDS);
        this.stats.requested += ids.length;
        p.send('getdata', ids);
      }
    }
  }

  _retry() {
    const now = Date.now();
    for (const [id, r] of this.requested) {
      if (now - r.at < RETRY_MS) continue;
      if (this.have(id)) {
        this.requested.delete(id);
        continue;
      }
      const next = r.alt.find((p) => this.p2p.peers.get(p.id) === p);
      if (!next) {
        this.requested.delete(id);
        continue;
      } // a later announcement can start again
      r.alt = r.alt.filter((p) => p !== next);
      r.peer = next;
      r.at = now;
      this._st(next).want.push(id);
      this.stats.retried++;
    }
    this._schedule();
  }

  /** Messages from peers. Returns true when handled. */
  onDirect(t, d, peer) {
    if (t === 'inv') {
      if (!Array.isArray(d) || d.length > MAX_IDS) return true;
      const st = this._st(peer);
      for (const id of d) {
        if (typeof id !== 'string' || !ID_RE.test(id)) continue;
        st.known.add(id);
        if (this.have(id)) continue;
        const r = this.requested.get(id);
        if (r) {
          if (r.peer !== peer && !r.alt.includes(peer)) r.alt.push(peer);
          continue;
        }
        this.requested.set(id, { peer, at: Date.now(), alt: [] });
        st.want.push(id);
      }
      this._schedule();
      return true;
    }
    if (t === 'getdata') {
      if (!Array.isArray(d) || d.length > MAX_IDS) return true;
      const st = this._st(peer);
      let bufs = [];
      let size = 0;
      const legacy = [];
      const send = () => {
        if (bufs.length) {
          peer.sendTxBatch(encodeBatch(bufs));
          bufs = [];
          size = 0;
        }
      };
      for (const id of d) {
        if (typeof id !== 'string' || !ID_RE.test(id)) continue;
        const tx = this.find(id);
        if (!tx) continue;
        st.known.add(id);
        const b = encodeTx(tx);
        if (!b) {
          legacy.push(tx);
          continue;
        } // older formats go as JSON
        if (size + b.length > MAX_BATCH_BYTES) send();
        bufs.push(b);
        size += b.length + 4;
        this.stats.served++;
      }
      send();
      if (legacy.length) peer.send('txs', legacy);
      return true;
    }
    return false;
  }

  /** A binary batch arrived. */
  onBatch(peer, buf) {
    let parts;
    try {
      parts = decodeBatch(buf);
    } catch (_) {
      return;
    }
    const st = this._st(peer);
    for (const b of parts) {
      let tx;
      try {
        tx = decodeTx(b, this.chainId);
        tx.id = this.txId(tx);
      } catch (_) {
        continue;
      }
      st.known.add(tx.id);
      this.requested.delete(tx.id);
      this.stats.received++;
      this.receive(tx, peer);
    }
    this.batchDone();
  }
}

module.exports = { TxRelay };
