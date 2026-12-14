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
 */
const C = require('../core/crypto');
const {
  Chain,
  blockHash,
  checkCommit,
  valHashOf,
  valSetFromList,
  verifyStateProof,
  verifyAbsence,
} = require('../core/chain');

const KEEP = 600;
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
  constructor(genesis, saved = null) {
    this.genesis = genesis;
    this.chainId = genesis.chainId;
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

  /** item = {header, sig, commit, vals?} - header is the block without txs. Throws if invalid. */
  apply(item) {
    const t = this.trusted;
    const h = item && item.header;
    if (!h || h.height !== t.height + 1) throw new Error('header out of order');
    if (h.chainId !== this.chainId || h.prevHash !== t.hash) throw new Error('header does not link to trusted chain');
    const hash = blockHash({ ...h, txs: [] });
    if (hash !== item.hash) throw new Error('header hash mismatch');
    const pub = C.fromHex(h.proposerPub);
    if (C.addressFromPub(pub) !== h.proposer || !C.provider().dsa.verify(pub, C.fromHex(hash), C.fromHex(item.sig)))
      throw new Error('bad proposer signature');
    const vs = valSetFromList(t.valList);
    if (!vs.stakes.has(h.proposer)) throw new Error('proposer is not a validator');
    checkCommit(vs, this.chainId, h.height, hash, item.commit);
    let next = t.valList;
    if (item.vals) {
      if (valHashOf(item.vals) !== h.valHash) throw new Error('validator set does not match header');
      next = item.vals;
    } else if (valHashOf(t.valList) !== h.valHash) throw new Error('validator set changed but was not provided');
    this._trust(h, hash, next, item.commit);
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
      commitSigs: commit.sigs.length,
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
    if (h.chainId !== this.chainId || p.chainId !== this.chainId || p.height !== h.height - 1)
      throw new Error('headers do not belong together');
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
      checkCommit(valSetFromList(t.valList), this.chainId, h.height, hash, item.commit);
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
          if (!verifyAbsence(root, it)) throw new Error(`absence proof for ${it.key} is invalid`);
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

module.exports = { LightClient };
