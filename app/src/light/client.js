'use strict';
/**
 * Light client: follows the chain by headers only.
 *
 * For each new header it checks
 *   - it links to the last trusted header (prevHash) and hashes correctly
 *   - the proposer's ML-DSA signature
 *   - the commit: precommits from validators holding > 2/3 of the stake of the
 *     validator set it already trusts
 *   - the next validator set: header.valHash must equal the hash of the set it
 *     will trust for the following header (sent by the full node only when it changes)
 * Balances, stakes and webhosts are then read through Merkle proofs against the
 * header's stateRoot. A dishonest full node can't fake any of it without
 * > 2/3 of the stake signing a forged block, which is the same trust a full node has.
 *
 * A wallet that was away doesn't have to read every header since (each carries two
 * commits, about 13 KB per validator: 1.4 GB a day with four). skipTo() takes it to a
 * later header in one step when validators it already trusts, holding more than 2/3 of the
 * stake it trusts them with, signed that header's commit. See there for why that is enough.
 *
 * How long trust lasts. All of the above rests on validators whose stake can still be taken
 * if they sign a second chain. Coins taken out of a stake wait unbondingBlocks (21 days by
 * default) and are then out of reach: a wallet that comes back later than that could be
 * shown a second chain, signed with the keys of validators who have left with their coins,
 * and nothing would punish them (a "long-range" attack). So a trusted header is good for
 * two thirds of that wait (trustWindowMs), counted on this computer's clock from the
 * header's own time; every header accepted starts the count again. Once it has run out,
 * apply() and skipTo() refuse (code 'EXPIRED'), and the wallet needs a checkpoint, the
 * height and hash of a recent block from a source its user trusts (useCheckpoint): a
 * friend's node, the project's website, a release of the app. A new wallet on a network
 * older than the window needs one too: the validators of block 0 may be long gone.
 */
const C = require('../core/crypto');
const Rec = require('../core/recovery'); // network recovery points
const {
  Chain,
  DEFAULT_PARAMS,
  blockHash,
  checkCommit,
  valHashOf,
  valSetFromList,
  verifyStateProof,
  verifyAbsence,
} = require('../core/chain');

const KEEP = 600;
const DAY = 86_400_000;

/**
 * How long a trusted header stays good (see the top of this file): two thirds of the time
 * unstaked coins wait on this network, from its genesis (at blockMs a block: blocks come no
 * faster than that, so the real wait is never shorter).
 */
function trustWindowMs(genesis, blockMs = 4000) {
  const p = genesis.params || {};
  const blocks = Number.isSafeInteger(p.unbondingBlocks) ? p.unbondingBlocks : DEFAULT_PARAMS.unbondingBlocks;
  return Math.floor((blocks * blockMs * 2) / 3);
}

/** A length of time in words: "3 days", "48 hours", "7 seconds". */
function span(ms) {
  const n = (x, unit) => `${x} ${unit}${x === 1 ? '' : 's'}`;
  if (ms >= 2 * DAY) return n(Math.round(ms / DAY), 'day');
  if (ms >= 2 * 3_600_000) return n(Math.round(ms / 3_600_000), 'hour');
  if (ms >= 2 * 60_000) return n(Math.round(ms / 60_000), 'minute');
  return n(Math.round(ms / 1000), 'second');
}

/** A checkpoint as people pass it on: "height:hash" (as nodes print it). Throws if it is not one. */
function parseCheckpoint(text) {
  const m = /^\s*(\d{1,12}):([0-9a-f]{64})\s*$/i.exec(String(text || ''));
  if (!m) throw new Error('a checkpoint is a block height and its hash: 12345:<64 hex characters>');
  return { height: +m[1], hash: m[2].toLowerCase() };
}
/** A validator list as headers carry it: [[address, stake, public key hex], ...], at most 1,000. */
const validList = (l) =>
  Array.isArray(l) &&
  l.length > 0 &&
  l.length <= 1000 &&
  l.every(
    (e) =>
      Array.isArray(e) &&
      e.length === 3 &&
      typeof e[0] === 'string' &&
      Number.isSafeInteger(e[1]) &&
      e[1] > 0 &&
      typeof e[2] === 'string',
  );

class LightClient {
  /**
   * opts.blockMs: the network's block time (for the trust window). For tests only, never
   * from a settings file: opts.now, a clock; opts.windowMs, a window of their own (a test
   * network whose coins wait ten seconds would otherwise trust a header for seven).
   */
  constructor(genesis, saved = null, opts = {}) {
    this.genesis = genesis;
    this.chainId = genesis.chainId;
    this.window = opts.windowMs || trustWindowMs(genesis, opts.blockMs || 4000);
    this.now = opts.now || Date.now;
    // how many buckets the network's state tree has: from the genesis, never from a proof
    const bits = (genesis.params || {}).stateTreeBits;
    this.treeBits = bits === undefined ? 16 : bits;
    if (saved && saved.genesisHash === genesis.hash) {
      this.trusted = saved.trusted;
      this.headers = saved.headers || [];
    } else {
      const g = new Chain(genesis);
      const vals = g.state.validators().map(([a, s]) => [a, s, g.state.pubkeys.get(a)]);
      this.trusted = {
        height: 0,
        hash: genesis.hash,
        stateRoot: g.state.root(),
        valList: vals,
        timestamp: genesis.timestamp,
      };
      this.headers = [
        {
          height: 0,
          hash: genesis.hash,
          timestamp: genesis.timestamp,
          proposer: 'genesis',
          txCount: 0,
          stateRoot: this.trusted.stateRoot,
          round: 0,
          commitSigs: 0,
        },
      ];
    }
  }

  get height() {
    return this.trusted.height;
  }

  /** Until when the trusted header is good (ms since 1970), and whether that has passed. */
  trust() {
    const until = this.trusted.timestamp + this.window;
    return { height: this.trusted.height, until, expired: this.now() > until, windowMs: this.window };
  }
  _fresh() {
    if (this.now() > this.trusted.timestamp + this.window)
      throw Object.assign(
        new Error(
          `this wallet last checked the chain at block ${this.trusted.height}, more than ${span(this.window)} ago (longer than validators can be held to what they sign): it needs a checkpoint from a source you trust`,
        ),
        { code: 'EXPIRED' },
      );
  }
  /**
   * A header's time must lie after the trusted one's (as the chain's rules have it) and not
   * far ahead of this clock: ten minutes, as a wallet's clock can be off by that much.
   */
  _timeOk(h) {
    if (!Number.isSafeInteger(h.timestamp) || h.timestamp <= this.trusted.timestamp)
      throw new Error('header is not later than the one it follows');
    if (h.timestamp > this.now() + 10 * 60_000) {
      this.futureAt = this.now(); // (this clock may be behind: src/app/doctor.js)
      throw new Error('header is from the future');
    }
  }

  /**
   * Trust the block a checkpoint names: cp {height, hash} from a source the user trusts
   * (parseCheckpoint), item {header, hash, vals} from any node: the header must hash to
   * cp.hash, vals (the validators after it) to header.valHash, and the block must be within
   * the trust window of this clock. Nothing else about it needs checking: the hash says
   * which block it is. Headers kept before are let go (they were on whatever chain this
   * wallet followed until now).
   */
  useCheckpoint(cp, item) {
    const h = item && item.header;
    if (!h || typeof h !== 'object' || !cp || !Number.isSafeInteger(cp.height))
      throw new Error('incomplete checkpoint');
    if (h.chainId !== this.chainId || h.height !== cp.height) throw new Error('that block is not the checkpoint');
    const hash = blockHash({ ...h, txs: [] });
    if (hash !== cp.hash || item.hash !== hash)
      throw Object.assign(new Error("that block does not have the checkpoint's hash"), { code: 'OTHER_BLOCK' });
    if (!validList(item.vals) || valHashOf(item.vals) !== h.valHash)
      throw new Error('validator set does not match the checkpoint');
    if (!Number.isSafeInteger(h.timestamp) || h.timestamp > this.now() + 30_000)
      throw new Error('checkpoint is from the future');
    if (this.now() > h.timestamp + this.window)
      throw Object.assign(
        new Error(
          `that checkpoint is from ${new Date(h.timestamp).toISOString().slice(0, 16).replace('T', ' ')}, too old to start from (at most ${span(this.window)}): ask for a newer one`,
        ),
        { code: 'OLD' },
      );
    this.headers = [];
    this._trust(h, hash, item.vals, { sigs: [] });
  }

  /**
   * The trusted validators as a set, and the hash of their list: worked out once per list.
   * (They change when the validators do; they used to be built again for every header, and
   * the hash runs over every validator's 4 KB key.)
   */
  _known() {
    const list = this.trusted.valList;
    if (!this._kv || this._kv.list !== list) this._kv = { list, set: valSetFromList(list), hash: null };
    return this._kv;
  }
  _knownHash() {
    const k = this._known();
    return k.hash ?? (k.hash = valHashOf(k.list));
  }

  /** item = {header, sig, commit, vals?} - header is the block without txs. Throws if invalid. */
  apply(item) {
    const t = this.trusted;
    const h = item && item.header;
    if (!h || h.height !== t.height + 1) throw new Error('header out of order');
    this._fresh();
    if (h.chainId !== this.chainId || h.prevHash !== t.hash) throw new Error('header does not link to trusted chain');
    this._timeOk(h);
    const hash = blockHash({ ...h, txs: [] });
    if (hash !== item.hash) throw new Error('header hash mismatch');
    const pub = C.fromHex(h.proposerPub);
    if (C.addressFromPub(pub) !== h.proposer || !C.provider().dsa.verify(pub, C.fromHex(hash), C.fromHex(item.sig)))
      throw new Error('bad proposer signature');
    const vs = Rec.pointAt(this.chainId, t.height, t.hash) ? this._recoverySet(h, item) : this._known().set;
    if (!vs.stakes.has(h.proposer)) throw new Error('proposer is not a validator');
    checkCommit(vs, this.chainId, h.height, hash, item.commit);
    let next = t.valList;
    if (item.vals) {
      if (valHashOf(item.vals) !== h.valHash) throw new Error('validator set does not match header');
      next = item.vals;
    } else if (this._knownHash() !== h.valHash) throw new Error('validator set changed but was not provided');
    this._trust(h, hash, next, item.commit);
  }

  /**
   * The block after a recovery point (core/recovery.js) is signed by validators this
   * wallet's trusted set may not have (the ones whose jail it ends). It is checked against
   * the set it declares (item.vals, bound by its valHash), but a signature counts only from
   * a key this wallet already knew for that address: from its trusted set, or the network's
   * genesis validators. More than 2/3 of the declared stake must sign that way, so a made-up
   * set of new keys gets nowhere.
   */
  _recoverySet(h, item) {
    if (!validList(item.vals) || valHashOf(item.vals) !== h.valHash)
      throw new Error('the recovery block must come with its validator set');
    const known = new Map();
    for (const b of this.genesis.bootstrap || []) if (b && b.address && b.pubKey) known.set(b.address, b.pubKey);
    for (const [a, , pub] of this.trusted.valList) known.set(a, pub);
    const set = valSetFromList(item.vals);
    for (const [a, pub] of [...set.pubkeys]) if (known.get(a) !== pub) set.pubkeys.delete(a);
    return set;
  }

  /** Make a checked header the trusted one. */
  _trust(h, hash, valList, commit) {
    this.trusted = { height: h.height, hash, stateRoot: h.stateRoot, valList, timestamp: h.timestamp };
    this.headers.push({
      height: h.height,
      hash,
      prevHash: h.prevHash,
      timestamp: h.timestamp,
      proposer: h.proposer,
      txCount: h.txCount,
      stateRoot: h.stateRoot,
      round: h.round,
      commitSigs: commit && Array.isArray(commit.sigs) ? commit.sigs.length : 0,
      txRoot: h.txRoot,
    });
    if (this.headers.length > KEEP) this.headers.splice(0, this.headers.length - KEEP);
  }

  /**
   * Trust a header that isn't the next one, without the headers in between.
   *
   * item = { header, hash, sig, commit, prev, signers, vals? }: the header as for apply();
   * prev, the header before it (no commit needed); signers, the validator list that header
   * prev names (the validators whose turn it was to sign `header`); vals, the list after
   * `header`, when it differs from signers.
   *
   * What is checked, and why it is enough:
   *   1. prev hashes to header.prevHash, and signers hashes to prev.valHash. So if `header`
   *      is a block of the real chain, signers is the real validator set for it.
   *   2. More than 2/3 of signers' stake signed header's commit. So if signers is the real
   *      set, the block is final.
   *   3. Validators this wallet already trusts, holding more than 2/3 of the stake it trusts
   *      them with, signed that same commit, checked with the keys it trusts them by (never
   *      with keys the item supplies). More than 1/3 of that stake is honest, as for every
   *      header this wallet ever accepted, and an honest validator signs a block only after
   *      checking it against the real chain up to the block before: so `header` is a block
   *      of the real chain, which closes 1 and 2.
   * Step 3 fails when the validator set has changed too much since the wallet last looked
   * (the error then has code 'OVERLAP'): the wallet reads the headers one by one instead,
   * as before. Nothing is weaker than reading them all: a forger would need the keys of 2/3
   * of the trusted stake either way.
   */
  skipTo(item) {
    const t = this.trusted;
    const h = item && item.header;
    const p = item && item.prev;
    if (!h || !p || typeof h !== 'object' || typeof p !== 'object') throw new Error('incomplete header');
    if (typeof h.proposerPub !== 'string' || typeof h.proposer !== 'string' || typeof item.sig !== 'string')
      throw new Error('incomplete header');
    if (!Number.isInteger(h.height) || h.height < t.height + 2) throw new Error('nothing to skip');
    this._fresh();
    if (h.chainId !== this.chainId || p.chainId !== this.chainId || p.height !== h.height - 1)
      throw new Error('headers do not belong together');
    this._timeOk(h);
    const hash = blockHash({ ...h, txs: [] });
    if (hash !== item.hash) throw new Error('header hash mismatch');
    if (blockHash({ ...p, txs: [] }) !== h.prevHash) throw new Error('the header before is not its parent');
    if (!validList(item.signers) || valHashOf(item.signers) !== p.valHash)
      throw new Error('validator set does not match the header before');
    const signers = valSetFromList(item.signers);
    if (!signers.stakes.has(h.proposer)) throw new Error('proposer is not a validator');
    // Step 3 first: it costs at most one signature check per trusted validator, and a
    // made-up block fails here before its sender's own (possibly long) list is worked through.
    try {
      checkCommit(this._known().set, this.chainId, h.height, hash, item.commit);
    } catch (_) {
      throw Object.assign(new Error('too few of the validators this wallet trusts signed that block'), {
        code: 'OVERLAP',
      });
    }
    const pub = C.fromHex(h.proposerPub);
    if (C.addressFromPub(pub) !== h.proposer || !C.provider().dsa.verify(pub, C.fromHex(hash), C.fromHex(item.sig)))
      throw new Error('bad proposer signature');
    checkCommit(signers, this.chainId, h.height, hash, item.commit);
    let next = item.signers;
    if (item.vals) {
      if (!validList(item.vals) || valHashOf(item.vals) !== h.valHash)
        throw new Error('validator set does not match header');
      next = item.vals;
    } else if (p.valHash !== h.valHash) throw new Error('validator set changed but was not provided');
    this._trust(h, hash, next, item.commit);
  }

  rootAt(height) {
    const x = this.headers.find((hh) => hh.height === height);
    return x ? x.stateRoot : null;
  }

  /**
   * Verify a proof bundle {height, items:[{key, value, proof} | {key, absent, bucket?, path?}]}.
   * Returns Map key -> value, with null for a key proven absent. strict (a peer that can prove
   * absence, on the incremental state tree): an absence without proof is left out of the
   * map (unknown), so a node can't hide an account by saying it doesn't exist. Without
   * strict (older peers, legacy tree), an unproven absence counts as absent, as before.
   */
  verifyProofs(bundle, { strict = false } = {}) {
    const root = this.rootAt(bundle.height);
    if (!root) throw new Error('no trusted header at that height');
    const out = new Map();
    for (const it of bundle.items || []) {
      if (it && it.absent) {
        if (it.bucket !== undefined || it.path !== undefined) {
          if (!verifyAbsence(root, it, this.treeBits)) throw new Error(`absence proof for ${it.key} is invalid`);
          out.set(it.key, null);
        } else if (!strict) out.set(it.key, null);
        continue;
      }
      if (!verifyStateProof(root, it)) throw new Error(`proof for ${it.key} is invalid`);
      out.set(it.key, it.value);
    }
    return out;
  }

  save() {
    return { genesisHash: this.genesis.hash, trusted: this.trusted, headers: this.headers.slice(-KEEP) };
  }
}

module.exports = { LightClient, trustWindowMs, parseCheckpoint, span };
