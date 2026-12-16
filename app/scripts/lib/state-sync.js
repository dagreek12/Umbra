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
const fs = require('fs');
const path = require('path');
const C = require('../../src/core/crypto');
const { readSnapshotLines, readKeyPlaces } = require('../../src/storage/snapfile');
const { State, blockHash, txRootOf, valHashOf, valSetFromList, checkCommit, PARAMS } = require('../../src/core/chain');
const { BlockStore, KeyLogHandle } = require('../../src/storage/blockstore');
const { P2PNode } = require('../../src/p2p/node');
const { newKeypair } = require('../../src/core/wallet');

function parseCheckpoint(s) {
  const m = /^(\d+):([0-9a-f]{64})$/.exec(String(s || '').trim());
  if (!m) throw new Error('a checkpoint is "<height>:<64-character block hash>"');
  return { height: +m[1], hash: m[2] };
}

/**
 * The part that needs no snapshot: the block is the one the operator trusts, with its
 * transactions, and the header before it is its parent. (Checked before anything is
 * fetched: a peer on another chain, or a mistyped hash, costs one message.)
 */
function verifyCheckpointBlock(genesis, cp, block, prev) {
  if (!block || block.height !== cp.height || block.chainId !== genesis.chainId) throw new Error('wrong block');
  if (blockHash(block) !== cp.hash || block.hash !== cp.hash)
    throw new Error('the block does not match the checkpoint hash');
  if (!Array.isArray(block.txs) || txRootOf(block.txs) !== block.txRoot)
    throw new Error("the block's transactions don't match it");
  if (!prev || prev.height !== cp.height - 1 || blockHash(prev) !== block.prevHash)
    throw new Error('the header before the block is not its parent');
}

/**
 * Throws unless everything a peer sent fits the trusted checkpoint; returns the snapshot.
 * snapshot: {height, state, prevVals}, or the text of one (as releases before 1.0.0 sent it).
 * keyLog: where the keys lie, when state.pubkeys says where in it (core/state.js, fromJSON).
 */
function verifySnapshot(genesis, cp, block, prev, snapshot, keyLog = null) {
  verifyCheckpointBlock(genesis, cp, block, prev);
  const snap = typeof snapshot === 'string' ? JSON.parse(snapshot) : snapshot;
  if (!snap || snap.height !== cp.height || !snap.state || !Array.isArray(snap.prevVals))
    throw new Error('not a snapshot for this height');
  if (!snap.state.upgrades) throw new Error('the peer runs a release older than 0.6.0');
  const gp = genesis.params || {};
  const state = State.fromJSON(
    snap.state,
    gp.stateTree === 2,
    gp.stateTreeBits === undefined ? 16 : gp.stateTreeBits,
    keyLog,
  );
  state.setValidatorRules(gp.minValidatorStake ?? PARAMS.MIN_VALIDATOR_STAKE, gp.maxValidators ?? 0); // (who the validators are follows from them)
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
 * maxBytes: the largest snapshot (both files together) this node fetches; 64 GB if not given.
 * @param {{dataDir: string, genesis: any, seeds: string[], checkpoint: string,
 *   log?: (text: string) => void, timeoutMs?: number, segmentSize?: number, maxBytes?: number}} o
 */
async function stateSync({
  dataDir,
  genesis,
  seeds,
  checkpoint,
  log = () => {},
  timeoutMs = 10 * 60_000,
  segmentSize,
  maxBytes = 64 * 1024 * 1024 * 1024,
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
  // What the peer being asked has sent so far. The snapshot's two files (the state in
  // lines, and the public keys: storage/snapfile.js) are fetched a part at a time into
  // files next to the database, so a state of any size passes through a few megabytes of
  // memory; they are read back and checked once both are complete.
  const tmp = {
    lines: path.join(dataDir, 'db', 'snapshots', 'sync-lines.tmp'),
    keys: path.join(dataDir, 'db', 'snapshots', 'sync-keys.tmp'),
  };
  // the two files once they are checked: kept as the node's snapshot, as they are
  const checked = {
    lines: path.join(dataDir, 'db', 'snapshots', 'sync-lines.checked'),
    keys: path.join(dataDir, 'db', 'snapshots', 'sync-keys.checked'),
  };
  /** @type {any} */
  let got = null; // { peer, at, meta, file, offset, fd } or, from an older peer, { peer, at, parts, block, prev }
  /** @type {{snap?: any, files?: {lines: string, keys: string}, block: any} | null} */
  let result = null;
  let lastError = 'no peer had that snapshot';
  let end = Infinity; // give up when nothing has arrived for timeoutMs
  const drop = () => {
    if (got && got.fd !== undefined && got.fd !== null) {
      try {
        fs.closeSync(got.fd);
      } catch (_) {
        /* closed */
      }
    }
    got = null;
    for (const f of Object.values(tmp)) fs.rmSync(f, { force: true });
  };
  let refused = false;
  const refuse = (p, e) => {
    refused = true;
    lastError = `${p.id.slice(0, 12)}: ${e.message}`;
    log(`snapshot from ${p.id.slice(0, 12)} refused: ${e.message}`);
    p.close('sent a bad snapshot');
    drop();
  };
  // (a peer hands out at most 8 parts a second: asking no faster than that loses none)
  const ask = () => {
    const g = got;
    const send = () => {
      if (got !== g) return; // given up on this peer meanwhile
      g.asked = Date.now();
      g.peer.send('getsnapshot', { height: cp.height, id: 'sync', file: g.file, offset: g.offset });
    };
    const wait = (g.asked || 0) + 150 - Date.now();
    if (wait > 0) setTimeout(send, wait);
    else send();
  };
  /** The file being fetched is complete: the next one, or read both back and check them. */
  const fileDone = (p) => {
    fs.closeSync(got.fd);
    got.fd = null;
    if (got.file === 'keys' && got.meta.lines > 0) {
      Object.assign(got, { file: 'lines', offset: 0, fd: fs.openSync(tmp.lines, 'w') });
      return ask();
    }
    try {
      const s = readSnapshotLines(tmp.lines);
      if (s.height !== cp.height || s.keys.bytes !== got.meta.keys)
        throw new Error('not the snapshot it was said to be');
      // the keys are checked where they lie (only where each starts is read into memory)
      const kfd = fs.openSync(tmp.keys, 'r');
      try {
        const places = readKeyPlaces(kfd, s.keys.count, s.keys.bytes);
        const last = places.length ? places[places.length - 1][0] : null;
        s.state.pubkeys = { logged: { count: s.keys.count, bytes: s.keys.bytes }, places, last };
        verifySnapshot(
          genesis,
          cp,
          got.meta.block,
          got.meta.prev,
          { height: s.height, state: s.state, prevVals: s.prevVals },
          KeyLogHandle.readOnly(kfd, s.keys),
        );
      } finally {
        fs.closeSync(kfd);
      }
      fs.renameSync(tmp.keys, checked.keys);
      fs.renameSync(tmp.lines, checked.lines);
      result = { files: checked, block: got.meta.block };
      drop();
    } catch (e) {
      refuse(p, e);
    }
  };
  p2p.on('direct', (t, d, p) => {
    if (t !== 'snapshot' || !got || got.peer !== p || !d || d.height !== cp.height) return;
    got.at = Date.now();
    if (d.missing) {
      // (what a peer sent and was refused for says more than that another has nothing to send)
      if (!refused)
        lastError = `a peer doesn't keep a snapshot at #${cp.height} (it has: ${(d.have || []).join(', ') || 'none'})`;
      return drop();
    }
    if (d.v === 2 && d.file === undefined) {
      // how large the two files are, with the block and the header before it
      if (got.meta || got.parts) return;
      const ok = (n) => Number.isSafeInteger(n) && n >= 0;
      if (!ok(d.lines) || !ok(d.keys) || d.lines < 1 || d.lines + d.keys > maxBytes)
        return refuse(
          p,
          new Error(
            `a snapshot of ${d.lines} + ${d.keys} bytes (the most this node takes is ${maxBytes}: see maxBytes)`,
          ),
        );
      try {
        verifyCheckpointBlock(genesis, cp, d.block, d.prev);
      } catch (e) {
        return refuse(p, e);
      }
      fs.mkdirSync(path.dirname(tmp.lines), { recursive: true });
      got.meta = { lines: d.lines, keys: d.keys, block: d.block, prev: d.prev };
      const file = d.keys > 0 ? 'keys' : 'lines';
      if (!d.keys) fs.writeFileSync(tmp.keys, '');
      Object.assign(got, { file, offset: 0, fd: fs.openSync(tmp[file], 'w') });
      log(`${p.id.slice(0, 12)} has it: ${((d.lines + d.keys) / 1048576).toFixed(1)} MB to fetch`);
      return ask();
    }
    if (d.file !== undefined) {
      // a part of one of the files: the one that was asked for, and no more than is left of it
      if (!got.meta || d.file !== got.file || d.offset !== got.offset || typeof d.data !== 'string') return;
      const data = Buffer.from(d.data, 'base64');
      const left = got.meta[got.file] - got.offset;
      if (!data.length || data.length > left) return refuse(p, new Error('a part that does not fit the file'));
      try {
        fs.writeSync(got.fd, data);
      } catch (e) {
        lastError = `could not write the snapshot: ${e.message}`;
        return drop();
      }
      got.offset += data.length;
      end = Date.now() + timeoutMs;
      if (got.offset === got.meta[got.file]) return fileDone(p);
      return ask();
    }
    // a peer running a release before 1.0.0: the whole snapshot as one text, in parts
    if (
      got.meta ||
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
        drop();
      } catch (e) {
        refuse(p, e);
      }
    }
  });
  await p2p.start();
  end = Date.now() + timeoutMs;
  try {
    // eslint-disable-next-line no-unmodified-loop-condition -- (set by the message handler above)
    while (!result && Date.now() < end) {
      if (!got) {
        const next = [...p2p.peers.values()].find((x) => x.ready && !tried.has(x.id));
        if (next) {
          tried.add(next.id);
          got = { peer: next, at: Date.now() };
          log(`asking ${next.id.slice(0, 12)} for the state at #${cp.height}`);
          next.send('getsnapshot', { height: cp.height, id: 'sync', v: 2 });
        } else if (tried.size && [...p2p.peers.values()].every((x) => tried.has(x.id))) tried.clear();
      } else if (Date.now() - got.at > 120_000) {
        drop(); // nothing for two minutes: the next peer
      } else if (got.meta && got.asked && Date.now() - got.asked > 5_000 && Date.now() - got.at > 5_000) {
        ask(); // (a peer hands out only so many parts a second: ask for this one again)
      }
      await new Promise((r) => {
        setTimeout(r, 200);
      });
    }
    if (!result) throw new Error(lastError);
    store.initBase(genesis, result.block);
    if (result.files) store.adoptSnapshotFiles(cp.height, result.files);
    else store.saveSnapshot(result.snap, 2, { sync: true });
    log(`state at #${cp.height} checked against the checkpoint and stored; catching up from #${cp.height + 1}`);
    return cp.height;
  } finally {
    drop();
    p2p.stop();
    store.close();
  }
}

module.exports = { stateSync, verifySnapshot, parseCheckpoint };
