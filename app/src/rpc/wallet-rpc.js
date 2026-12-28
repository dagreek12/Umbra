'use strict';
/**
 * Wallet RPC for exchanges and payment services (node.js --wallet-rpc <port>).
 *
 * Runs inside a full node: every block this node has checked is read for payments to and
 * from the wallet's addresses, so each deposit has its transaction ID, block and
 * confirmations. Bitcoin-style JSON-RPC over HTTP with Basic auth, on 127.0.0.1 unless told
 * otherwise. The methods and their answers are in WALLET-RPC.md.
 *
 * Umbra keeps accounts, not coins: a deposit lands on its own receive address (one per
 * customer, from the wallet's recovery phrase), and withdrawals are paid from the main
 * account. So each deposit is moved ("swept") to the main account once it is in a block,
 * at the cost of one fee. A sweep is "internal": it never shows as a deposit.
 *
 * Every transaction this service sends is signed, then written to disk, then sent. After a
 * crash or a retried request (request_id) the same signed transaction goes out again, never
 * a second one. One that can no longer be included (its nonce was used) is marked failed.
 *
 * Files in <data>/walletd/ (owner-only): state.json (scan height, unsent and failed
 * transactions), ledger.jsonl (one line per payment in a block), addresses.jsonl (receive
 * address cache) and requests.jsonl (request_id -> txid). They link the wallet's addresses
 * to each other; keep the folder private. The keys stay in the encrypted keystore.
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const nodeCrypto = require('crypto');
const { ADDR_RE, PARAMS } = require('../core/chain');
const { toMicro, fmt, batchPayment } = require('../core/amount');
const HL = require('../core/htlc');

const CODE = {
  PARSE: -32700,
  INVALID_REQUEST: -32600,
  NO_METHOD: -32601,
  BAD_PARAMS: -32602,
  INTERNAL: -32603,
  WALLET: -4,
  BAD_ADDRESS: -5,
  NO_TX: -5,
  FUNDS: -6,
  BAD_AMOUNT: -3,
  WATCH_ONLY: -13,
  SYNCING: -28,
  REFUSED: -26,
};
class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const MAX_BODY = 1024 * 1024;
const MAX_BATCH = 100;
const TRANSIENT = /mempool full|too many|try again|busy/i;
const STALE_BLOCKS = 3; // a node more than this many blocks behind its best peer is catching up

const sec = (ms) => Math.floor(ms / 1000);
const isLoopback = (h) => h === '127.0.0.1' || h === '::1' || h === 'localhost';

/** Write a file in full or not at all (temp file, fsync, rename), owner-only. */
function writeAtomic(file, text) {
  const tmp = file + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}
function appendLines(file, lines) {
  if (!lines.length) return;
  const fd = fs.openSync(file, 'a', 0o600);
  try {
    fs.writeSync(fd, lines.map((l) => JSON.stringify(l) + '\n').join(''));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
/** Lines of a JSON-lines file; a last line cut short by a crash is skipped. */
function readLines(file) {
  if (!fs.existsSync(file)) return [];
  const out = [];
  for (const l of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!l.trim()) continue;
    try {
      out.push(JSON.parse(l));
    } catch (_) {
      /* a line cut short */
    }
  }
  return out;
}

/**
 * The payments a transaction makes to public addresses: [[to, micro], ...] (transfers, batch
 * payments, and from 1.15.2 private payments that pay coins out of the private pool: their
 * recipient and amount are public, core/shielded.js).
 */
function outputsOf(tx) {
  if (tx.type === 'transfer' && typeof tx.to === 'string') return [[tx.to, tx.amount]];
  if (tx.type === 'multi_transfer' && tx.data && Array.isArray(tx.data.outputs)) return tx.data.outputs;
  if (
    tx.type === 'shielded' &&
    tx.data &&
    Number.isSafeInteger(tx.data.out) &&
    tx.data.out > 0 &&
    typeof tx.to === 'string'
  )
    return [[tx.to, tx.data.out]];
  return [];
}

class WalletRpc {
  /**
   * engine     : a started UmbraEngine (core/engine.js), unlocked
   * opts.dir   : folder for the service's files
   * opts.port, opts.host ('127.0.0.1'), opts.user ('umbra'), opts.password (16+ characters)
   * opts.watch : null, or addresses to follow without keys (no sending, no new addresses)
   * opts.sweep : false to leave deposits on their addresses; opts.sweepMin (UMB, default 0.01)
   * opts.backupDir : folder "backupwallet" writes into (default <data>/backups)
   * opts.log   : (text) => void
   */
  constructor(engine, opts) {
    if (!opts.password || String(opts.password).length < 16)
      throw new Error('the wallet RPC needs a password of 16 or more characters');
    this.engine = engine;
    this.chain = engine.chain;
    this.dir = opts.dir;
    this.port = opts.port;
    this.host = opts.host || '127.0.0.1';
    this.user = opts.user || 'umbra';
    this.authHash = nodeCrypto.createHash('sha256').update(`${this.user}:${opts.password}`).digest();
    this.watchOnly = Array.isArray(opts.watch);
    this.watchList = this.watchOnly ? opts.watch : [];
    this.sweepOn = !this.watchOnly && opts.sweep !== false;
    this.sweepMin = toMicro(opts.sweepMin ?? '0.01');
    this.log = opts.log || (() => {});
    // where "backupwallet" writes (owner-only): next to the wallet's folder unless told otherwise
    this.backupDir = opts.backupDir || path.join(engine.dir || path.dirname(opts.dir), 'backups');
    this.files = {
      state: path.join(this.dir, 'state.json'),
      ledger: path.join(this.dir, 'ledger.jsonl'),
      addresses: path.join(this.dir, 'addresses.jsonl'),
      requests: path.join(this.dir, 'requests.jsonl'),
      htlc: path.join(this.dir, 'htlc.jsonl'),
    };
    this.htlcs = new Map(); // lock id -> every hash lock in the blocks read, open or closed
    this.htlcByTx = new Map(); // the transaction that made a lock, or closed it -> its id
    this.htlcByHash = new Map(); // a secret's hash -> ids of the locks under it
    this.htlcLines = []; // what the blocks being read add to htlc.jsonl
    this.addrs = new Map(); // address -> { index, label }
    this.records = []; // ledger entries, in chain order
    this.recordKeys = new Set();
    this.byTx = new Map(); // txid -> [record]
    this.pending = new Map(); // txid -> { tx, kind, requestId, comment, at, index }
    this.failed = new Map(); // txid -> { ...pending entry, reason, height }
    this.requests = new Map(); // request_id -> txid
    this.sweeping = new Set(); // receive indexes with a sweep on its way
    this.scanned = -1;
    this.dirty = new Set(); // receive addresses that were paid and have not been looked at for a sweep since
    // the first sweep after a start looks at every deposit address: which ones were waiting
    // is not kept on disk, and nothing may stay behind because the node was stopped
    this.sweepAll = true;
    this.authFails = new Map(); // ip -> { n, until }
  }

  /* ---------- start and stop ---------- */
  async start() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    this._load();
    await this._scan(); // (then sends again what was signed but maybe not sent before the last stop)
    this._onBlock = () => this._kick();
    this.engine.on('block', this._onBlock);
    this.server = http.createServer((req, res) => this._http(req, res));
    this.server.headersTimeout = 10_000;
    this.server.requestTimeout = 30_000;
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
    this.port = this.server.address().port;
    return { port: this.port, host: this.host };
  }
  stop() {
    if (this._onBlock) this.engine.off('block', this._onBlock);
    if (this.server) this.server.close();
    this._saveState();
  }

  _load() {
    const st = fs.existsSync(this.files.state) ? JSON.parse(fs.readFileSync(this.files.state, 'utf8')) : null;
    if (st && st.genesis !== this.engine.genesis.hash)
      throw new Error(`${this.dir} belongs to another chain (genesis ${String(st.genesis).slice(0, 16)}…)`);
    if (st && !!st.watchOnly !== this.watchOnly)
      throw new Error(
        `${this.dir} was made ${st.watchOnly ? 'watch-only' : 'with keys'}: use another --data folder to switch`,
      );
    this.scanned = st ? st.scanned : -1;
    for (const p of (st && st.pending) || []) this.pending.set(p.tx.id, p);
    for (const f of (st && st.failed) || []) this.failed.set(f.tx.id, f);
    for (const p of this.pending.values()) if (p.kind === 'sweep') this.sweeping.add(p.index);
    for (const r of readLines(this.files.requests)) if (r.id && r.txid) this.requests.set(r.id, r.txid);

    if (this.watchOnly) {
      for (const a of this.watchList) this.addrs.set(a, { index: null, label: '' });
    } else {
      this.addrs.set(this.engine.wallet.address, { index: 0, label: '' });
      const cached = new Map(readLines(this.files.addresses).map((x) => [x.i, x]));
      const add = [];
      for (const r of this.engine.meta.receive) {
        let c = cached.get(r.i);
        if (!c) {
          c = { i: r.i, a: this.engine._wtKey(r.i).address };
          add.push(c);
        }
        this.addrs.set(c.a, { index: r.i, label: r.label || '' });
      }
      appendLines(this.files.addresses, add);
    }
    for (const rec of readLines(this.files.ledger)) this._remember(rec);
    for (const e of readLines(this.files.htlc)) this._htlcEvent(e);
    this._saveState();
  }
  _saveState() {
    writeAtomic(
      this.files.state,
      JSON.stringify({
        v: 1,
        chainId: this.engine.chainId,
        genesis: this.engine.genesis.hash,
        watchOnly: this.watchOnly,
        scanned: this.scanned,
        pending: [...this.pending.values()],
        // (failed ones stay listed; the newest 1,000 are kept here)
        failed: [...this.failed.values()].slice(-1000),
      }),
    );
  }
  _remember(rec) {
    const k = `${rec.txid}:${rec.vout}:${rec.category}:${rec.address}`;
    if (this.recordKeys.has(k)) return false;
    this.recordKeys.add(k);
    this.records.push(rec);
    let l = this.byTx.get(rec.txid);
    if (!l) this.byTx.set(rec.txid, (l = []));
    l.push(rec);
    return true;
  }

  /* ---------- reading blocks ---------- */
  _kick() {
    if (this.scanning) {
      this.again = true;
      return;
    }
    this._scan().catch((e) => this.log(`wallet RPC: reading blocks failed: ${e.message}`));
  }
  async _scan() {
    this.scanning = true;
    try {
      do {
        this.again = false;
        while (this.scanned < this.chain.height) {
          const to = Math.min(this.chain.height, this.scanned + 200);
          const lines = [];
          for (let h = this.scanned + 1; h <= to; h++) {
            const b = this.chain.getBlock(h);
            if (!b || !Array.isArray(b.txs)) {
              if (!this.warnedPruned) {
                this.warnedPruned = true;
                this.log(
                  `wallet RPC: block ${h} has no transactions on this node (pruned); payments in such blocks aren't listed. Run the wallet RPC on a node without --prune-bodies`,
                );
              }
              continue;
            }
            this._readBlock(b, lines);
          }
          appendLines(this.files.ledger, lines);
          appendLines(this.files.htlc, this.htlcLines);
          this.htlcLines = [];
          this.scanned = to;
          this._afterBlocks();
          this._saveState();
          // let the node go on with its own work between batches
          await new Promise((r) => {
            setImmediate(r);
          });
        }
      } while (this.again);
    } finally {
      this.scanning = false;
    }
  }
  _readBlock(b, lines) {
    const time = b.timestamp;
    b.txs.forEach((tx, pos) => {
      // a hash lock pays its own address; a claim or refund pays out of it (core/htlc.js)
      const hl = HL.HTLC_TYPES.has(tx.type) ? this._readHtlc(tx, b) : null;
      // (a private payment's payer is not public: what it signs with says nothing about who paid)
      const from = hl ? hl.from : tx.type === 'shielded' ? null : tx.from;
      const ours = this.addrs.has(from);
      const mine = this.pending.get(tx.id);
      if (mine) {
        this.pending.delete(tx.id);
        if (mine.kind === 'sweep') this.sweeping.delete(mine.index);
      }
      let first = true;
      (hl ? hl.outs : outputsOf(tx)).forEach(([to, amount], vout) => {
        const toOurs = this.addrs.has(to);
        if (!ours && !toOurs) return;
        const category = ours && toOurs ? 'internal' : ours ? 'send' : 'receive';
        const rec = {
          txid: tx.id,
          vout,
          category,
          address: category === 'send' ? from : to,
          other: category === 'receive' ? from : category === 'send' ? to : from,
          amount,
          fee: ours && first ? tx.fee : 0,
          height: b.height,
          pos,
          blockhash: b.hash,
          time,
          type: tx.type,
        };
        if (mine && mine.comment) rec.comment = mine.comment;
        if (mine && mine.requestId) rec.requestId = mine.requestId;
        first = false;
        if (this._remember(rec)) lines.push(rec);
        if (category === 'receive' && this.addrs.get(to).index > 0) this.dirty.add(to);
      });
    });
  }
  /** One line of htlc.jsonl into the index (twice does no harm: a crash can repeat lines). */
  _htlcEvent(e) {
    if (e.e === 'lock') {
      if (this.htlcs.has(e.id)) return;
      this.htlcs.set(e.id, {
        id: e.id,
        txid: e.txid,
        from: e.from,
        to: e.to,
        amount: e.amount,
        hash: e.hash,
        until: e.until,
        height: e.height,
        blockhash: e.blockhash,
        time: e.time,
        spend: null,
      });
      this.htlcByTx.set(e.txid, e.id);
      const same = this.htlcByHash.get(e.hash);
      if (same) same.push(e.id);
      else this.htlcByHash.set(e.hash, [e.id]);
    } else if (e.e === 'close') {
      const r = this.htlcs.get(e.id);
      if (r && !r.spend) {
        r.spend = {
          how: e.how,
          txid: e.txid,
          secret: e.secret,
          height: e.height,
          blockhash: e.blockhash,
          time: e.time,
        };
        this.htlcByTx.set(e.txid, e.id);
      }
    }
  }
  /**
   * A hash-lock transaction in a block (so it was accepted): keeps the index of locks and
   * says which address paid which, as _readBlock needs it. Every lock on the chain is
   * indexed, not only this wallet's: `gethtlc` is how someone else checks a lock or a claim.
   */
  _readHtlc(tx, b) {
    const d = tx.data || {};
    const at = { height: b.height, blockhash: b.hash, time: b.timestamp };
    let e;
    if (tx.type === 'htlc_lock') {
      const id = HL.lockId(tx.from, tx.nonce);
      e = {
        e: 'lock',
        id,
        txid: tx.id,
        from: tx.from,
        to: tx.to,
        amount: tx.amount,
        hash: d.hash,
        until: d.until,
        ...at,
      };
      if (!this.htlcs.has(id)) this.htlcLines.push(e);
      this._htlcEvent(e);
      return { from: tx.from, outs: [[id, tx.amount]] };
    }
    const r = this.htlcs.get(d.id);
    if (!r) return { from: d.id, outs: [] }; // made in a block this node no longer has
    const how = tx.type === 'htlc_claim' ? 'claim' : 'refund';
    e = { e: 'close', id: r.id, how, txid: tx.id, secret: how === 'claim' ? d.secret : undefined, ...at };
    if (!r.spend) this.htlcLines.push(e);
    this._htlcEvent(e);
    return { from: r.id, outs: [[how === 'claim' ? r.to : r.from, r.amount]] };
  }
  _htlcView(r) {
    const open = !r.spend;
    const v = {
      id: r.id,
      txid: r.txid,
      state: open ? 'open' : r.spend.how === 'claim' ? 'claimed' : 'refunded',
      from: r.from,
      to: r.to,
      amount: fmt(r.amount),
      hash: r.hash,
      until: r.until,
      blocks_left: open ? Math.max(0, r.until - 1 - this.chain.height) : 0, // blocks a claim can still go into
      height: r.height,
      blockhash: r.blockhash,
      time: sec(r.time),
      confirmations: this._conf(r.height),
      mine: this.addrs.has(r.from) || this.addrs.has(r.to),
    };
    if (r.spend)
      v.spend = {
        txid: r.spend.txid,
        height: r.spend.height,
        blockhash: r.spend.blockhash,
        time: sec(r.spend.time),
        confirmations: this._conf(r.spend.height),
        secret: r.spend.secret,
      };
    return v;
  }
  /** The lock an id or the id of its transaction names (the index, then the chain's open locks). */
  _htlcFind(v) {
    const k = String(v ?? '')
      .trim()
      .toLowerCase();
    const r = this.htlcs.get(this.htlcByTx.get(k) || k);
    if (r) return r;
    throw new RpcError(
      CODE.NO_TX,
      ADDR_RE.test(k) && this.chain.state.htlcs.get(k)
        ? 'that lock is open, but this node has not read the block it was made in (rescanblockchain, on a node that keeps every block)'
        : 'no hash lock with that id or transaction id in the blocks this node has read',
    );
  }
  _htlcOn() {
    if (!this.chain.featureOn('hash-locks'))
      throw new RpcError(CODE.REFUSED, 'hash locks are not switched on for this network yet');
  }
  /** Sign with `signer` and send; `need` is what its account must be able to spend first. */
  _htlcSend(signer, fields, need, rid) {
    const ps = this.chain._pending().state;
    const can = ps.bal(signer.address) - ps.locked(signer.address, this.chain.height + 1);
    if (need > can) throw new RpcError(CODE.FUNDS, `insufficient funds: ${fmt(Math.max(0, can))} UMB spendable now`);
    let tx;
    try {
      tx = this.engine.signAs(signer, fields);
    } catch (e) {
      throw new RpcError(CODE.WALLET, e.message);
    }
    return { tx, txid: this._keepAndSend({ tx, kind: 'htlc', requestId: rid }) };
  }

  /** After reading blocks: resend or give up on what is still unsent, then sweep new deposits. */
  _afterBlocks() {
    this._resend();
    if (this.sweepOn && !this._catchingUp()) {
      this._sweep(this.sweepAll);
      this.sweepAll = false;
    }
  }
  _resend() {
    if (!this.pending.size) return;
    // judge only with every block read: one in a block not read yet would look lost
    const caughtUp = this.scanned >= this.chain.height;
    const s = this.chain.state;
    for (const [id, p] of this.pending) {
      if (this.chain.mempool.has(id)) continue;
      if (s.nonce(p.tx.from) >= p.tx.nonce) {
        if (!caughtUp) continue;
        // its nonce is used by another transaction now, and this one isn't in a block: it never will be
        this._fail(p, 'its nonce was used by another transaction');
        continue;
      }
      try {
        this.engine.sendSigned(p.tx);
      } catch (e) {
        if (!TRANSIENT.test(e.message)) this._fail(p, e.message);
      }
    }
  }
  _fail(p, reason) {
    this.pending.delete(p.tx.id);
    if (p.kind === 'sweep') {
      // (what it was to move is still on its address: looked at again after the next block)
      this.sweeping.delete(p.index);
      if (p.tx.from) this.dirty.add(p.tx.from);
    }
    this.failed.set(p.tx.id, { ...p, reason, height: this.chain.height });
    this.log(`wallet RPC: ${p.kind} ${p.tx.id.slice(0, 16)}… failed: ${reason}`);
  }

  /* ---------- sweeping deposits to the main account ---------- */
  _sweep(all = false) {
    if (!this.engine.hd) return [];
    const list = all ? [...this.addrs.keys()] : [...this.dirty];
    this.dirty.clear();
    const s = this.chain.state;
    const main = this.engine.wallet.address;
    const out = [];
    for (const a of list) {
      const info = this.addrs.get(a);
      if (!info || !info.index) continue;
      if (this.sweeping.has(info.index)) {
        // A sweep of this address is still on its way, signed for what the address held
        // then. A deposit that came in since is not in it: the address stays marked, and is
        // looked at again once that sweep is in a block. (Before 1.9.0 it was forgotten here,
        // and the later deposit stayed on its address until the next one arrived there.)
        this.dirty.add(a);
        continue;
      }
      const b = s.bal(a);
      if (b < this.sweepMin || b <= PARAMS.MIN_FEE) continue;
      try {
        const key = this.engine._wtKey(info.index);
        // the fee depends on the transaction's size (its first one carries its public key): sign,
        // read the fee it needs, and sign again for the rest of the balance
        let tx = this.engine.signAs(key, { type: 'transfer', to: main, amount: b - PARAMS.MIN_FEE });
        if (tx.fee !== PARAMS.MIN_FEE) {
          if (b - tx.fee <= 0) continue;
          tx = this.engine.signAs(key, { type: 'transfer', to: main, amount: b - tx.fee, fee: tx.fee });
        }
        if (tx.amount + tx.fee > b) continue;
        this._keepAndSend({ tx, kind: 'sweep', index: info.index });
        this.sweeping.add(info.index);
        out.push(tx.id);
      } catch (e) {
        this.log(`wallet RPC: sweeping ${a.slice(0, 14)}… failed: ${e.message}`);
      }
    }
    return out;
  }

  /* ---------- sending ---------- */
  /** Keep a signed transaction on disk, then send it; undo the record if it is refused at once. */
  _keepAndSend(entry) {
    const p = { ...entry, at: this.chain.height, created: Date.now() };
    this.pending.set(p.tx.id, p);
    if (p.requestId) {
      this.requests.set(p.requestId, p.tx.id);
      appendLines(this.files.requests, [{ id: p.requestId, txid: p.tx.id }]);
    }
    this._saveState();
    try {
      this.engine.sendSigned(p.tx);
    } catch (e) {
      if (TRANSIENT.test(e.message)) return p.tx.id; // stays on disk; goes out after the next block
      this.pending.delete(p.tx.id);
      if (p.requestId) {
        this.requests.delete(p.requestId);
        appendLines(this.files.requests, [{ id: p.requestId, txid: null }]);
      }
      this._saveState();
      throw new RpcError(/insufficient|exceeds|balance/i.test(e.message) ? CODE.FUNDS : CODE.REFUSED, e.message);
    }
    return p.tx.id;
  }
  _canSend() {
    if (this.watchOnly)
      throw new RpcError(CODE.WATCH_ONLY, 'this wallet RPC is watch-only: it has no keys to send with');
    if (!this.engine.running) throw new RpcError(CODE.WALLET, 'wallet locked');
    if (this._catchingUp())
      throw new RpcError(
        CODE.SYNCING,
        `the node is catching up (block ${this.chain.height} of ${this._best()}); sending waits until it has`,
      );
  }
  /** The time between blocks this node runs with (what a count of blocks is worth in time). */
  _blockMs() {
    const o = this.engine.opts || {};
    return (this.engine.mode === 'network' ? (o.network || {}).blockMs : undefined) ?? o.blockMs ?? 4000;
  }
  _best() {
    let best = this.chain.height;
    for (const p of this.engine.p2p ? this.engine.p2p.peers.values() : []) if (p.height > best) best = p.height;
    return best;
  }
  _catchingUp() {
    return this._best() > this.chain.height + STALE_BLOCKS || this.scanned < this.chain.height - STALE_BLOCKS;
  }
  _requestId(v) {
    if (v === undefined || v === null || v === '') return null;
    const id = String(v);
    if (id.length > 128 || /[\u0000-\u001f]/.test(id))
      throw new RpcError(CODE.BAD_PARAMS, 'request_id: up to 128 characters');
    return id;
  }
  _comment(v) {
    if (v === undefined || v === null) return undefined;
    return (
      String(v)
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .slice(0, 200) || undefined
    );
  }
  _amount(v, what = 'amount') {
    try {
      return toMicro(typeof v === 'number' ? v : String(v));
    } catch (e) {
      throw new RpcError(CODE.BAD_AMOUNT, `${what}: ${e.message}`);
    }
  }
  _address(v) {
    const a = String(v ?? '').trim();
    if (!ADDR_RE.test(a)) throw new RpcError(CODE.BAD_ADDRESS, `not an Umbra address: ${a.slice(0, 60)}`);
    return a;
  }
  /** What the main account can spend now, counting what is waiting to go out. */
  _spendable() {
    const a = this.engine.wallet.address;
    const ps = this.chain._pending().state;
    return ps.bal(a) - ps.locked(a, this.chain.height + 1);
  }

  /* ---------- views ---------- */
  _conf(h) {
    return h === undefined || h === null ? 0 : this.chain.height - h + 1;
  }
  _label(a) {
    const x = this.addrs.get(a);
    return (x && x.label) || '';
  }
  _view(r) {
    const sign = r.category === 'send' ? -1 : 1;
    const v = {
      address: r.address,
      category: r.category,
      amount: fmt(r.amount) * sign,
      label: this._label(r.address),
      vout: r.vout,
      confirmations: this._conf(r.height),
      blockhash: r.blockhash,
      blockheight: r.height,
      blockindex: r.pos,
      blocktime: sec(r.time),
      txid: r.txid,
      time: sec(r.time),
      timereceived: sec(r.time),
      status: 'confirmed',
    };
    if (r.category === 'receive') v.from = r.other;
    else v.to = r.other;
    if (r.fee) v.fee = -fmt(r.fee);
    if (r.comment) v.comment = r.comment;
    if (r.requestId) v.request_id = r.requestId;
    return v;
  }
  /** Entries for a transaction this wallet sent that is not in a block (pending or failed). */
  _unsentViews(p, status) {
    const outs = outputsOf(p.tx);
    return outs.map(([to, amount], vout) => {
      const internal = this.addrs.has(to);
      const v = {
        address: internal ? to : p.tx.from,
        category: internal ? 'internal' : 'send',
        amount: internal ? fmt(amount) : -fmt(amount),
        label: this._label(internal ? to : p.tx.from),
        vout,
        confirmations: 0,
        txid: p.tx.id,
        time: sec(p.created || p.tx.timestamp),
        timereceived: sec(p.created || p.tx.timestamp),
        status,
        to: internal ? undefined : to,
      };
      if (vout === 0) v.fee = -fmt(p.tx.fee);
      if (p.comment) v.comment = p.comment;
      if (p.requestId) v.request_id = p.requestId;
      if (status === 'failed') v.reason = p.reason;
      if (v.to === undefined) delete v.to;
      return v;
    });
  }
  _filter(includeInternal) {
    return (r) => includeInternal || r.category !== 'internal';
  }

  /* ---------- methods ---------- */
  methods() {
    const M = {
      help: () => Object.keys(M).sort(),
      getblockcount: () => this.chain.height,
      getbestblockhash: () => this.chain.tip.hash,
      getblockhash: (height) => {
        const h = Number(height);
        if (!Number.isInteger(h) || h < 0 || h > this.chain.height)
          throw new RpcError(CODE.BAD_PARAMS, 'no block at that height');
        return this.chain.getHeader(h).hash;
      },
      getblockchaininfo: () => ({
        chain: this.engine.chainId,
        genesis: this.engine.genesis.hash,
        blocks: this.chain.height,
        headers: this._best(),
        bestblockhash: this.chain.tip.hash,
        mediantime: sec(this.chain.tip.timestamp),
        initialblockdownload: this._catchingUp(),
        peers: this.engine.p2p ? this.engine.p2p.peers.size : 0,
        finality: 'a block is final once it appears (BFT): it is never replaced',
        block_seconds: this._blockMs() / 1000,
        hash_locks: this.chain.featureOn('hash-locks'),
      }),
      getwalletinfo: () => ({
        walletname: this.watchOnly ? 'watch-only' : this.engine.wallet.address,
        main_address: this.watchOnly ? null : this.engine.wallet.address,
        watch_only: this.watchOnly,
        balance: M.getbalance(),
        addresses: this.addrs.size,
        txcount: this.records.length,
        unsent: this.pending.size,
        scanned_to: this.scanned,
        sweep: this.sweepOn ? { min: fmt(this.sweepMin) } : false,
        private_keys_enabled: !this.watchOnly,
      }),
      getinfo: () => ({ ...M.getblockchaininfo(), ...M.getwalletinfo() }),
      getnetworkinfo: () => ({
        connections: this.engine.p2p ? this.engine.p2p.peers.size : 0,
        plain: !!this.engine.plain,
        version: require('../../package.json').version,
      }),

      getnewaddress: (label) => {
        if (this.watchOnly) throw new RpcError(CODE.WATCH_ONLY, 'watch-only: make addresses on the wallet with keys');
        let r;
        try {
          r = this.engine.newReceiveAddress({ label: label === undefined || label === null ? '' : String(label) });
        } catch (e) {
          throw new RpcError(CODE.WALLET, e.message);
        }
        const clean = this.engine.meta.receive.find((x) => x.i === r.index);
        this.addrs.set(r.address, { index: r.index, label: (clean && clean.label) || '' });
        appendLines(this.files.addresses, [{ i: r.index, a: r.address }]);
        return r.address;
      },
      validateaddress: (address) => {
        const a = String(address ?? '').trim();
        const ok = ADDR_RE.test(a);
        const x = ok ? this.addrs.get(a) : null;
        return {
          isvalid: ok,
          address: ok ? a : undefined,
          ismine: !!x && !this.watchOnly,
          iswatchonly: !!x && this.watchOnly,
          index: x && x.index !== null ? x.index : undefined,
          label: x ? x.label : undefined,
        };
      },
      getaddressinfo: (address) => M.validateaddress(address),
      listaddresses: () =>
        [...this.addrs].map(([a, x]) => ({
          address: a,
          index: x.index,
          label: x.label,
          balance: fmt(this.chain.state.bal(a)),
        })),

      getbalance: () => {
        const s = this.chain.state;
        let t = 0;
        for (const a of this.addrs.keys()) t += s.bal(a) - s.locked(a, this.chain.height + 1);
        return fmt(t);
      },
      getbalances: () => {
        const s = this.chain.state;
        const h = this.chain.height + 1;
        let deposits = 0;
        let main = 0;
        for (const [a, x] of this.addrs) {
          if (x.index === 0) main = s.bal(a) - s.locked(a, h);
          else deposits += s.bal(a);
        }
        let out = 0;
        for (const p of this.pending.values())
          if (p.kind !== 'sweep') out += outputsOf(p.tx).reduce((t, [, m]) => t + m, 0) + p.tx.fee;
        return {
          total: fmt(main + deposits),
          main: fmt(main),
          spendable: this.watchOnly ? 0 : fmt(Math.max(0, this._spendable())),
          on_deposit_addresses: fmt(deposits),
          sending: fmt(out),
          locked: this.watchOnly ? 0 : fmt(s.locked(this.engine.wallet.address, h)),
          staked: this.watchOnly ? 0 : fmt(s.stake(this.engine.wallet.address)),
          height: this.chain.height,
        };
      },
      getreceivedbyaddress: (address, minconf = 1) => {
        const a = this._address(address);
        if (!this.addrs.has(a)) throw new RpcError(CODE.BAD_ADDRESS, 'not an address of this wallet');
        let t = 0;
        for (const r of this.records)
          if (r.address === a && r.category === 'receive' && this._conf(r.height) >= Number(minconf)) t += r.amount;
        return fmt(t);
      },
      listreceivedbyaddress: (minconf = 1, includeEmpty = false) => {
        const by = new Map();
        for (const r of this.records)
          if (r.category === 'receive' && this._conf(r.height) >= Number(minconf)) {
            let e = by.get(r.address);
            if (!e) by.set(r.address, (e = { amount: 0, txids: [], last: 0 }));
            e.amount += r.amount;
            e.txids.push(r.txid);
            e.last = r.height;
          }
        const out = [];
        for (const [a, x] of this.addrs) {
          const e = by.get(a);
          if (!e && !includeEmpty) continue;
          out.push({
            address: a,
            label: x.label,
            amount: fmt(e ? e.amount : 0),
            confirmations: e ? this._conf(e.last) : 0,
            txids: e ? e.txids : [],
          });
        }
        return out;
      },
      listtransactions: (label = '*', count = 10, skip = 0, includeInternal = false) => {
        count = Math.max(0, Math.min(10_000, Number(count) | 0));
        skip = Math.max(0, Number(skip) | 0);
        const want = label === '*' || label === undefined || label === null ? null : String(label);
        const keep = (v) => (want === null || v.label === want) && (includeInternal || v.category !== 'internal');
        // (filter the records first and format only the page asked for: a ledger can be long)
        const recs = this.records.filter(
          (r) => (includeInternal || r.category !== 'internal') && (want === null || this._label(r.address) === want),
        );
        const unsent = [];
        for (const p of this.pending.values()) unsent.push(...this._unsentViews(p, 'pending').filter(keep));
        const total = recs.length + unsent.length;
        const end = Math.max(0, total - skip);
        const begin = Math.max(0, end - count);
        const out = [];
        for (let i = begin; i < end; i++) out.push(i < recs.length ? this._view(recs[i]) : unsent[i - recs.length]);
        return out;
      },
      listsinceblock: (since, targetConfirmations = 1, includeInternal = false) => {
        let from = -1;
        if (since !== undefined && since !== null && since !== '') {
          if (/^\d+$/.test(String(since))) from = Number(since);
          else {
            from = this._heightOf(String(since));
            if (from < 0) throw new RpcError(CODE.NO_TX, 'block not found');
          }
        }
        const tc = Math.max(1, Number(targetConfirmations) | 0);
        const txs = this.records
          .filter((r) => r.height > from && this._filter(includeInternal)(r))
          .map((r) => this._view(r));
        for (const p of this.pending.values())
          txs.push(...this._unsentViews(p, 'pending').filter((v) => includeInternal || v.category !== 'internal'));
        const lastH = Math.max(0, this.chain.height - tc + 1);
        return { transactions: txs, lastblock: this.chain.getHeader(lastH).hash, lastheight: lastH };
      },
      gettransaction: (txid) => {
        const id = String(txid ?? '').toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(id)) throw new RpcError(CODE.BAD_PARAMS, 'a transaction ID is 64 hex characters');
        const recs = this.byTx.get(id);
        const p = this.pending.get(id) || this.failed.get(id);
        if (!recs && !p) throw new RpcError(CODE.NO_TX, 'not a transaction of this wallet');
        const details = recs
          ? recs.map((r) => this._view(r))
          : this._unsentViews(p, this.pending.has(id) ? 'pending' : 'failed');
        const r0 = recs && recs[0];
        let net = 0;
        let fee = 0;
        for (const d of details) {
          if (d.category !== 'internal') net += d.amount;
          if (d.fee) fee += d.fee;
        }
        return {
          txid: id,
          amount: Math.round(net * 1e6) / 1e6,
          fee: fee || undefined,
          confirmations: r0 ? this._conf(r0.height) : 0,
          status: r0 ? 'confirmed' : this.pending.has(id) ? 'pending' : 'failed',
          blockhash: r0 && r0.blockhash,
          blockheight: r0 && r0.height,
          blockindex: r0 && r0.pos,
          blocktime: r0 && sec(r0.time),
          time: r0 ? sec(r0.time) : sec((p && p.created) || 0),
          reason: !r0 && this.failed.has(id) ? this.failed.get(id).reason : undefined,
          details,
        };
      },

      sendtoaddress: (address, amount, comment, commentTo, subtractFee, requestId) => {
        // (positions as in Bitcoin Core; request_id is Umbra's own, last)
        const rid = this._requestId(requestId);
        if (rid && this.requests.has(rid)) return this.requests.get(rid);
        this._canSend();
        const to = this._address(address);
        const m = this._amount(amount);
        if (subtractFee)
          throw new RpcError(CODE.BAD_PARAMS, 'subtractfeefromamount is not supported: the fee is 0.001 UMB');
        if (m + PARAMS.MIN_FEE > this._spendable())
          throw new RpcError(
            CODE.FUNDS,
            `insufficient funds: ${fmt(Math.max(0, this._spendable()))} UMB spendable now`,
          );
        let tx;
        try {
          tx = this.engine.signAs(this.engine.wallet, { type: 'transfer', to, amount: m });
        } catch (e) {
          throw new RpcError(CODE.WALLET, e.message);
        }
        return this._keepAndSend({ tx, kind: 'send', requestId: rid, comment: this._comment(comment) });
      },
      sendmany: (dummy, amounts, minconf, comment, subtractFeeFrom, requestId) => {
        const rid = this._requestId(requestId);
        if (rid && this.requests.has(rid)) return this.requests.get(rid);
        this._canSend();
        if (!amounts || typeof amounts !== 'object' || Array.isArray(amounts))
          throw new RpcError(CODE.BAD_PARAMS, 'amounts: an object of { "address": amount, ... }');
        if (subtractFeeFrom && subtractFeeFrom.length)
          throw new RpcError(CODE.BAD_PARAMS, 'subtractfeefrom is not supported');
        const outs = Object.entries(amounts).map(([a, v]) => [this._address(a), this._amount(v, a)]);
        if (!outs.length) throw new RpcError(CODE.BAD_PARAMS, 'no recipients');
        let fields;
        let total;
        if (outs.length === 1) {
          fields = { type: 'transfer', to: outs[0][0], amount: outs[0][1] };
          total = outs[0][1] + PARAMS.MIN_FEE;
        } else {
          let b;
          try {
            // (batchPayment takes amounts in UMB, as people write them: outs holds micro-UMB)
            b = batchPayment(outs.map(([to, m]) => ({ to, amount: fmt(m) })));
          } catch (e) {
            throw new RpcError(CODE.BAD_PARAMS, e.message);
          }
          fields = { type: 'multi_transfer', data: b.data, fee: b.fee };
          total = b.total + b.fee;
        }
        if (total > this._spendable())
          throw new RpcError(
            CODE.FUNDS,
            `insufficient funds: ${fmt(Math.max(0, this._spendable()))} UMB spendable now`,
          );
        let tx;
        try {
          tx = this.engine.signAs(this.engine.wallet, fields);
        } catch (e) {
          throw new RpcError(CODE.WALLET, e.message);
        }
        return this._keepAndSend({ tx, kind: 'send', requestId: rid, comment: this._comment(comment) });
      },
      estimatefee: () => ({
        transfer: fmt(PARAMS.MIN_FEE),
        sendmany_per_4_recipients: fmt(PARAMS.MIN_FEE),
        per_bytes: PARAMS.FEE_BYTES,
        note: 'every started 8 KB of a transaction costs 0.001 UMB; a payment is about 5 KB',
      }),
      sweepdeposits: () => {
        this._canSend();
        return this._sweep(true);
      },
      /* hash locks (core/htlc.js): payments that wait for a secret */
      htlclock: (address, amount, hash, until, requestId) => {
        const rid = this._requestId(requestId);
        if (rid && this.requests.has(rid)) {
          const txid = this.requests.get(rid);
          const p = this.pending.get(txid);
          const known = this.htlcByTx.get(txid);
          // (once the lock is in a block it is no longer waiting here: the lock itself says until when)
          const made = known ? this.htlcs.get(known) : null;
          return {
            txid,
            id: known || (p ? HL.lockId(p.tx.from, p.tx.nonce) : null),
            until: p ? p.tx.data.until : made ? made.until : null,
          };
        }
        this._canSend();
        this._htlcOn();
        const to = this._address(address);
        const m = this._amount(amount);
        const h = String(hash ?? '').toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(h))
          throw new RpcError(CODE.BAD_PARAMS, 'hash: the SHA-256 of the 32-byte secret, 64 hex characters');
        const u = Number(until);
        const next = this.chain.height + 1;
        if (!Number.isSafeInteger(u) || u < next + HL.LIMITS.MIN_BLOCKS || u > next + HL.LIMITS.MAX_BLOCKS)
          throw new RpcError(
            CODE.BAD_PARAMS,
            `until: the block height the lock ends at, from ${next + HL.LIMITS.MIN_BLOCKS} to ${next + HL.LIMITS.MAX_BLOCKS}`,
          );
        const fields = { type: 'htlc_lock', to, amount: m, data: { hash: h, until: u } };
        const { tx, txid } = this._htlcSend(this.engine.wallet, fields, m + PARAMS.MIN_FEE, rid);
        return { txid, id: HL.lockId(tx.from, tx.nonce), until: u };
      },
      htlcclaim: (id, secret, requestId) => {
        const rid = this._requestId(requestId);
        if (rid && this.requests.has(rid)) return this.requests.get(rid);
        this._canSend();
        this._htlcOn();
        const r = this._htlcFind(id);
        const sx = String(secret ?? '').toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(sx)) throw new RpcError(CODE.BAD_PARAMS, 'secret: 32 bytes as 64 hex characters');
        if (r.spend)
          throw new RpcError(CODE.REFUSED, `that lock is closed (${r.spend.how === 'claim' ? 'claimed' : 'refunded'})`);
        if (HL.hashOf(sx) !== r.hash) throw new RpcError(CODE.REFUSED, 'that is not the secret of this lock');
        if (this.chain.height + 1 >= r.until)
          throw new RpcError(CODE.REFUSED, `too late to claim: the lock ended at block ${r.until}`);
        // signed by the recipient's own key when this wallet has it: the fee then comes out
        // of what the claim pays, so a wallet with nothing in it can claim
        const own = this.addrs.get(r.to);
        const signer = own && own.index > 0 ? this.engine._wtKey(own.index) : this.engine.wallet;
        const need = signer.address === r.to ? 0 : PARAMS.MIN_FEE;
        return this._htlcSend(signer, { type: 'htlc_claim', data: { id: r.id, secret: sx } }, need, rid).txid;
      },
      htlcrefund: (id, requestId) => {
        const rid = this._requestId(requestId);
        if (rid && this.requests.has(rid)) return this.requests.get(rid);
        this._canSend();
        this._htlcOn();
        const r = this._htlcFind(id);
        if (r.spend)
          throw new RpcError(CODE.REFUSED, `that lock is closed (${r.spend.how === 'claim' ? 'claimed' : 'refunded'})`);
        if (this.chain.height + 1 < r.until)
          throw new RpcError(
            CODE.REFUSED,
            `too early to refund: the lock ends at block ${r.until} (now ${this.chain.height})`,
          );
        return this._htlcSend(this.engine.wallet, { type: 'htlc_refund', data: { id: r.id } }, PARAMS.MIN_FEE, rid)
          .txid;
      },
      gethtlc: (id) => this._htlcView(this._htlcFind(id)),
      findhtlcs: (hash) => {
        const h = String(hash ?? '').toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(h)) throw new RpcError(CODE.BAD_PARAMS, 'hash: 64 hex characters');
        return (this.htlcByHash.get(h) || []).map((id) => this._htlcView(this.htlcs.get(id)));
      },
      listhtlcs: (openOnly = false) =>
        [...this.htlcs.values()]
          .filter((r) => (this.addrs.has(r.from) || this.addrs.has(r.to)) && !(openOnly && r.spend))
          .map((r) => this._htlcView(r)),
      rescanblockchain: async (startHeight = 0) => {
        const h = Math.max(0, Number(startHeight) | 0);
        if (h > this.chain.height) throw new RpcError(CODE.BAD_PARAMS, 'start_height is past the newest block');
        while (this.scanning)
          await new Promise((r) => {
            setTimeout(r, 50);
          });
        const before = this.records.length;
        this.scanned = Math.min(this.scanned, h - 1);
        await this._scan();
        return { start_height: h, stop_height: this.chain.height, found: this.records.length - before };
      },
      // A backup of the wallet as one file (core/backup.js): the sealed keys, the receive
      // addresses handed out, and the list of requests already paid. Always into the
      // service's own backup folder under a name it makes itself, and never over a file that
      // is there: a caller chooses a label, not a path.
      backupwallet: (label) => {
        if (this.watchOnly) throw new RpcError(CODE.WATCH_ONLY, 'a watch-only wallet holds no keys to back up');
        if (
          label !== undefined &&
          label !== null &&
          (typeof label !== 'string' || !/^[A-Za-z0-9._-]{1,40}$/.test(label))
        )
          throw new RpcError(CODE.BAD_PARAMS, 'label: up to 40 letters, digits, ".", "_" or "-"');
        const backup = require('../core/backup');
        fs.mkdirSync(this.backupDir, { recursive: true, mode: 0o700 });
        const now = new Date();
        let r = null;
        // (two in the same second get a number each)
        for (let i = 1; i <= 20 && !r; i++) {
          const tag = [label || '', i > 1 ? String(i) : ''].filter(Boolean).join('-');
          const file = path.join(this.backupDir, backup.backupName(this.engine.wallet.address, now, tag));
          if (fs.existsSync(file)) continue;
          try {
            r = backup.writeBackup(this.engine.dir, file, {
              chainId: this.engine.chainId,
              app: require('../../package.json').version,
            });
          } catch (e) {
            if (/exists already/.test(e.message)) continue;
            throw new RpcError(CODE.WALLET, `backup failed: ${e.message}`);
          }
        }
        if (!r) throw new RpcError(CODE.WALLET, 'backup failed: too many backups in the same second');
        this.log(`wallet RPC: backup saved as ${r.file}`);
        return {
          file: r.file,
          address: r.address,
          created: r.created,
          bytes: r.bytes,
          sha256: r.sha256,
          files: r.files.map((f) => f.name),
          skipped: r.skipped.map((f) => f.name),
          verified: true,
        };
      },
    };
    return M;
  }
  _heightOf(hash) {
    const h = hash.toLowerCase();
    for (const r of this.records) if (r.blockhash === h) return r.height;
    // not one of this wallet's blocks: look back through recent headers
    for (let x = this.chain.height; x >= Math.max(0, this.chain.height - 100_000); x--) {
      const hd = this.chain.getHeader(x);
      if (hd && hd.hash === h) return x;
    }
    return -1;
  }

  /* ---------- HTTP ---------- */
  _authOk(req) {
    const m = /^Basic\s+([A-Za-z0-9+/=]+)$/.exec(req.headers.authorization || '');
    if (!m) return false;
    const given = nodeCrypto.createHash('sha256').update(Buffer.from(m[1], 'base64').toString('utf8')).digest();
    return nodeCrypto.timingSafeEqual(given, this.authHash);
  }
  _http(req, res) {
    const ip = req.socket.remoteAddress || '';
    const send = (status, body, extra = {}) => {
      const text = typeof body === 'string' ? body : JSON.stringify(body);
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...extra });
      res.end(text);
    };
    const now = Date.now();
    const f = this.authFails.get(ip);
    if (f && f.until > now) return send(429, { error: 'too many wrong passwords; wait a minute' });
    if (!this._authOk(req)) {
      // five wrong passwords within a minute: this address waits a minute
      const e = f && now - f.first < 60_000 ? f : { n: 0, first: now, until: 0 };
      e.n++;
      if (e.n >= 5) e.until = now + 60_000;
      this.authFails.delete(ip);
      this.authFails.set(ip, e);
      if (this.authFails.size > 10_000) this.authFails.delete(this.authFails.keys().next().value);
      // (a short wait on each wrong password slows guessing further)
      setTimeout(() => send(401, { error: 'unauthorized' }, { 'www-authenticate': 'Basic realm="umbra-wallet"' }), 250);
      return;
    }
    this.authFails.delete(ip);
    if (req.method !== 'POST') return send(405, { error: 'use POST with a JSON-RPC body' });
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        send(413, { error: 'request too large' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', async () => {
      if (size > MAX_BODY) return;
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch (_) {
        return send(200, {
          jsonrpc: '2.0',
          id: null,
          result: null,
          error: { code: CODE.PARSE, message: 'parse error' },
        });
      }
      if (Array.isArray(body)) {
        if (!body.length || body.length > MAX_BATCH)
          return send(200, {
            id: null,
            result: null,
            error: { code: CODE.INVALID_REQUEST, message: `1 to ${MAX_BATCH} calls in a batch` },
          });
        const out = [];
        for (const c of body) out.push(await this.call(c));
        return send(200, out);
      }
      send(200, await this.call(body));
    });
  }
  /** One JSON-RPC call ({method, params, id}): its answer, in the call's own version. */
  async call(c) {
    const v2 = c && c.jsonrpc === '2.0';
    const id = c && c.id !== undefined ? c.id : null;
    const reply = (result, error) =>
      v2
        ? error
          ? { jsonrpc: '2.0', id, error }
          : { jsonrpc: '2.0', id, result }
        : { result: error ? null : result, error: error || null, id };
    if (!c || typeof c !== 'object' || typeof c.method !== 'string')
      return reply(null, { code: CODE.INVALID_REQUEST, message: 'invalid request' });
    const M = this.methods();
    const fn = Object.prototype.hasOwnProperty.call(M, c.method) ? M[c.method] : null;
    if (!fn) return reply(null, { code: CODE.NO_METHOD, message: `method not found: ${c.method}` });
    try {
      let args = [];
      if (Array.isArray(c.params)) args = c.params;
      else if (c.params && typeof c.params === 'object') args = namedArgs(c.method, c.params);
      else if (c.params !== undefined && c.params !== null)
        throw new RpcError(CODE.BAD_PARAMS, 'params: a list or an object');
      return reply(await fn(...args), null);
    } catch (e) {
      if (e instanceof RpcError) return reply(null, { code: e.code, message: e.message });
      this.log(`wallet RPC: ${c.method} failed: ${e.stack || e.message}`);
      return reply(null, { code: CODE.INTERNAL, message: e.message });
    }
  }
}

/** Parameter names, for calls that pass params as an object. */
const PARAM_NAMES = {
  getblockhash: ['height'],
  getnewaddress: ['label'],
  validateaddress: ['address'],
  getaddressinfo: ['address'],
  getreceivedbyaddress: ['address', 'minconf'],
  listreceivedbyaddress: ['minconf', 'include_empty'],
  listtransactions: ['label', 'count', 'skip', 'include_internal'],
  listsinceblock: ['blockhash', 'target_confirmations', 'include_internal'],
  gettransaction: ['txid'],
  sendtoaddress: ['address', 'amount', 'comment', 'comment_to', 'subtractfeefromamount', 'request_id'],
  sendmany: ['dummy', 'amounts', 'minconf', 'comment', 'subtractfeefrom', 'request_id'],
  rescanblockchain: ['start_height'],
  htlclock: ['address', 'amount', 'hash', 'until', 'request_id'],
  htlcclaim: ['id', 'secret', 'request_id'],
  htlcrefund: ['id', 'request_id'],
  gethtlc: ['id'],
  findhtlcs: ['hash'],
  listhtlcs: ['open_only'],
};
function namedArgs(method, obj) {
  const names = PARAM_NAMES[method] || [];
  const extra = Object.keys(obj).filter((k) => !names.includes(k));
  if (extra.length) throw new RpcError(CODE.BAD_PARAMS, `unknown parameter: ${extra[0]}`);
  return names.map((n) => obj[n]);
}

module.exports = { WalletRpc, RpcError, CODE, outputsOf, isLoopback };
