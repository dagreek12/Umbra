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
    this.trusted = { height: h.height, hash, stateRoot: h.stateRoot, valList: next, timestamp: h.timestamp };
    this.headers.push({
      height: h.height,
      hash,
      prevHash: h.prevHash,
      timestamp: h.timestamp,
      proposer: h.proposer,
      txCount: h.txCount,
      stateRoot: h.stateRoot,
      round: h.round,
      commitSigs: item.commit.sigs.length,
      txRoot: h.txRoot,
    });
    if (this.headers.length > KEEP) this.headers.splice(0, this.headers.length - KEEP);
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
