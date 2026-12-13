// @ts-check
'use strict';
/**
 * State sync: start a new node from a recent checkpoint instead of replaying every block
 * since genesis.
 *
 * The operator supplies a checkpoint, "<height>:<block hash>", from a source they trust
 * (their own node's /api/checkpoint, or the network's published one). Peers send the
 * state snapshot saved at that height, the block at that height and the header before it.
 * Nothing from a peer is trusted. Before anything is written, the node checks:
 *
 *   - the block hashes to the trusted hash, and its transactions match its tx root;
 *   - the snapshot's state Merkle root and validator-set hash equal the block's;
 *   - the total supply is exactly 1,000,000,000 UMB;
 *   - the header before it is the block's parent, and its validator-set hash matches the
 *     snapshot's previous validator set;
 *   - that set signed the block's commit with more than 2/3 of stake.
 *
 * The node then stores the block as its first, keeps the snapshot, and catches up from the
 * next block as usual, checking everything from there. What a checkpoint can't prove is
 * which upgrade is locked in but not yet active (that sits outside the state root until it
 * activates). A peer lying about it would make this node stop at the activation height
 * with a state-root mismatch, not follow the wrong rules.
 */
const path = require('path');
const C = require('../../src/core/crypto');
const { State, blockHash, txRootOf, valHashOf, valSetFromList, checkCommit, PARAMS } = require('../../src/core/chain');
const { BlockStore } = require('../../src/storage/blockstore');
const { P2PNode } = require('../../src/p2p/node');
const { newKeypair } = require('../../src/core/wallet');

function parseCheckpoint(s) {
  const m = /^(\d+):([0-9a-f]{64})$/.exec(String(s || '').trim());
  if (!m) throw new Error('a checkpoint is "<height>:<64-character block hash>"');
  return { height: +m[1], hash: m[2] };
}

/** Throws unless everything a peer sent fits the trusted checkpoint; returns the snapshot. */
function verifySnapshot(genesis, cp, block, prev, text) {
  if (!block || block.height !== cp.height || block.chainId !== genesis.chainId) throw new Error('wrong block');
  if (blockHash(block) !== cp.hash || block.hash !== cp.hash)
    throw new Error('the block does not match the checkpoint hash');
  if (!Array.isArray(block.txs) || txRootOf(block.txs) !== block.txRoot)
    throw new Error("the block's transactions don't match it");
  if (!prev || prev.height !== cp.height - 1 || blockHash(prev) !== block.prevHash)
    throw new Error('the header before the block is not its parent');
  const snap = JSON.parse(text);
  if (!snap || snap.height !== cp.height || !snap.state || !Array.isArray(snap.prevVals))
    throw new Error('not a snapshot for this height');
  if (!snap.state.upgrades) throw new Error('the peer runs a release older than 0.6.0');
  const state = State.fromJSON(snap.state, (genesis.params || {}).stateTree === 2);
  if (state.height !== cp.height || state.lastHash !== cp.hash) throw new Error('snapshot is for another block');
  if (state.root() !== block.stateRoot) throw new Error("the snapshot's state root doesn't match the block");
  if (state.valHash() !== block.valHash) throw new Error("the snapshot's validators don't match the block");
  if (state.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('the snapshot breaks the supply rule');
  if (valHashOf(snap.prevVals) !== prev.valHash)
    throw new Error("the snapshot's previous validators don't match the parent header");
  checkCommit(valSetFromList(snap.prevVals), genesis.chainId, cp.height, cp.hash, block.commit); // throws without 2/3
  return snap;
}

/**
 * Fetch, check and store. dataDir is the node's data folder (its database is dataDir/db).
 * Returns the checkpoint height, or throws with the reason.
 * @param {{dataDir: string, genesis: any, seeds: string[], checkpoint: string,
 *   log?: (text: string) => void, timeoutMs?: number, segmentSize?: number}} o
 */
async function stateSync({
  dataDir,
  genesis,
  seeds,
  checkpoint,
  log = () => {},
  timeoutMs = 10 * 60_000,
  segmentSize,
}) {
  await C.init();
  const cp = parseCheckpoint(checkpoint);
  const store = new BlockStore(path.join(dataDir, 'db'), segmentSize ? { segmentSize } : {}); // segmentSize: tests only
  if (store.count() > 0) {
    store.close();
    throw new Error('this node already has blocks; state sync is only for an empty data folder');
  }
  const p2p = new P2PNode({
    chainId: genesis.chainId,
    genesisHash: genesis.hash,
    identity: newKeypair(),
    listen: false,
    seeds,
    maxPeers: 8,
    caps: ['light'],
  });
  const tried = new Set();
  /** @type {any} */
  let got = null; // { peer, parts: [], block, prev }
  /** @type {{snap: any, block: any} | null} */
  let result = null;
  let lastError = 'no peer had that snapshot';
  p2p.on('direct', (t, d, p) => {
    if (t !== 'snapshot' || !got || got.peer !== p || !d || d.height !== cp.height) return;
    if (d.missing) {
      lastError = `a peer doesn't keep a snapshot at #${cp.height} (it has: ${(d.have || []).join(', ') || 'none'})`;
      got = null;
      return;
    }
    if (
      !Number.isInteger(d.part) ||
      !Number.isInteger(d.parts) ||
      d.parts < 1 ||
      d.parts > 4096 ||
      typeof d.data !== 'string'
    )
      return;
    if (d.part === 0) Object.assign(got, { block: d.block, prev: d.prev, parts: new Array(d.parts) });
    if (!got.parts || d.part >= got.parts.length) return;
    got.parts[d.part] = d.data;
    if (got.parts.every((x) => typeof x === 'string')) {
      try {
        const snap = verifySnapshot(genesis, cp, got.block, got.prev, got.parts.join(''));
        result = { snap, block: got.block };
      } catch (e) {
        lastError = `${p.id.slice(0, 12)}: ${e.message}`;
        log(`snapshot from ${p.id.slice(0, 12)} refused: ${e.message}`);
        p.close('sent a bad snapshot');
      }
      got = null;
    }
  });
  await p2p.start();
  const end = Date.now() + timeoutMs;
  try {
    while (!result && Date.now() < end) {
      if (!got) {
        const next = [...p2p.peers.values()].find((x) => x.ready && !tried.has(x.id));
        if (next) {
          tried.add(next.id);
          got = { peer: next, at: Date.now() };
          log(`asking ${next.id.slice(0, 12)} for the state at #${cp.height}`);
          next.send('getsnapshot', { height: cp.height, id: 'sync' });
        } else if (tried.size && [...p2p.peers.values()].every((x) => tried.has(x.id))) tried.clear();
      } else if (Date.now() - got.at > 120_000) got = null; // too slow: next peer
      await new Promise((r) => setTimeout(r, 200));
    }
    if (!result) throw new Error(lastError);
    store.initBase(genesis, result.block);
    store.saveSnapshot(result.snap, 2, { sync: true });
    log(`state at #${cp.height} checked against the checkpoint and stored; catching up from #${cp.height + 1}`);
    return cp.height;
  } finally {
    p2p.stop();
    store.close();
  }
}

module.exports = { stateSync, verifySnapshot, parseCheckpoint };
