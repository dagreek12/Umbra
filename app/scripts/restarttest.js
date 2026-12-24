'use strict';
/*
 * Validators that are stopped and started again in the middle of a block.
 *
 *   node scripts/restarttest.js [--old <app folder of an older release>]
 *   RESTART_SEEDS=1,2,3 RESTART_SECONDS=20 node scripts/restarttest.js --only random   (more of the random runs)
 *
 * Consensus instances in one process, joined by a network this test controls. It stops a
 * validator at an exact point (right after its proposal, its prevote or its precommit),
 * holds messages back, and starts validators again on the same chain and the same journal
 * folder, as a node that is restarted does (consensus/journal.js).
 *
 * Every proposal and vote that any validator signs, in any of its lives, passes through
 * this test, and two rules are checked over all of them:
 *   - no validator signed two different things for one height, round and step;
 *   - no validator signed for a step it had left (an earlier round, or an earlier step of
 *     the round of its last signature).
 * A node that never restarts listens as well, as the other nodes of a real network do: it
 * is the one that would report a validator for signing twice.
 *
 * With --old, validators of an older release take part, running that release's own code:
 * the case this release fixes is run with them first and must fail there (so that the test
 * is known to see the fault), and old and new validators are run together.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const chainMod = require('../src/core/chain');
const { Chain, PARAMS, signTx, canonical, txId } = chainMod;
const { newKeypair } = require('../src/core/wallet');
const { Tendermint } = require('../src/consensus/tendermint');
const { Journal, readValid, KEEP } = require('../src/consensus/journal');

const oldAt = process.argv.indexOf('--old');
const OLD_APP = oldAt > 0 ? path.resolve(process.argv[oldAt + 1]) : null;
// (--only files,half,all,steps,rounds,mute,first,owed,behind,nodes,random,mixed: some of the cases, while working on one)
const onlyAt = process.argv.indexOf('--only');
const ONLY = onlyAt > 0 ? process.argv[onlyAt + 1].split(',') : null;
const want = (name) => !ONLY || ONLY.includes(name);

// Times for a machine with fast (native) crypto; K stretches them where signing is slow
// (the JavaScript provider takes 14 ms for a signature, the native one 1): set in main.
let K = 1;
let T = { propose: 600, prevote: 300, precommit: 300, delta: 100 };
let BLOCK_MS = 120;
let RESEND_MS = 250;
const STEP = { proposal: 1, prevote: 2, precommit: 3 };
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const clone = (x) => JSON.parse(JSON.stringify(x));
const short = (x) => (x ? String(x).slice(0, 6) : 'nil');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-restart-'));
let n = 0;
const ok = (msg) => console.log(`  ✓ ${++n}. ${msg}`);

const NEW = { name: 'this release', Chain, MemoryStore: chainMod.MemoryStore, Tendermint, journal: true };
let OLD = null;

/** A network of validators (kinds: 'new' or 'old' for each) and one node that only listens. */
function makeWorld(kinds, label, { blockMs = BLOCK_MS } = {}) {
  const ks = kinds.map(() => newKeypair());
  const genesis = Chain.buildGenesis({
    chainId: `restart-${label}`,
    timestamp: Date.now() - 1000,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
    sites: [],
    params: {},
  });
  const w = {
    label,
    ks,
    genesis,
    nodes: [],
    hooks: [], // (node, msg): called for everything a node sends, before it is delivered
    rules: [], // (from, to, msg) => true to lose the message
    target: null, // the height a case works on
    evidence: [], // reports of a validator signing two different votes, by any node
    violations: [],
    slots: new Map(), // "signer|height|round|type" -> what was signed
    last: new Map(), // "signer|height" -> [round, step] of the furthest signature
    timers: new Set(),
    name: new Map(ks.map((k, i) => [k.address, 'v' + i])),
  };
  kinds.forEach((kind, i) => {
    const mod = kind === 'old' ? OLD : NEW;
    w.nodes.push({
      i,
      kind,
      mod,
      k: ks[i],
      chain: new mod.Chain(genesis, { store: new mod.MemoryStore() }),
      dir: path.join(root, label, 'v' + i),
      t: null,
      up: false,
      lives: 0,
      signedSince: 0, // new slots signed in its present life
    });
  });
  // a node of the network that is no validator and is never restarted
  w.listener = {
    i: -1,
    kind: 'new',
    mod: NEW,
    k: null,
    chain: new Chain(genesis, { store: new chainMod.MemoryStore() }),
    dir: null,
    t: null,
    up: false,
    lives: 0,
  };
  const everyone = () => [...w.nodes, w.listener];

  /** Every signature that passes: the two rules of the header. */
  const note = (msg) => {
    const vote = msg.kind === 'vote';
    const signer = vote ? msg.validator : msg.proposer;
    const type = vote ? msg.type : 'proposal';
    const what = vote ? msg.hash || 'nil' : `${msg.block.hash}|${msg.validRound}`;
    const key = `${signer}|${msg.height}|${msg.round}|${type}`;
    const had = w.slots.get(key);
    if (had !== undefined) {
      if (had !== what)
        w.violations.push(
          `${w.name.get(signer)} signed two ${type}s at #${msg.height} round ${msg.round}: ${short(had)} and ${short(what)}`,
        );
      return false;
    }
    w.slots.set(key, what);
    const hk = `${signer}|${msg.height}`;
    const far = w.last.get(hk);
    if (far && (msg.round < far[0] || (msg.round === far[0] && STEP[type] < far[1])))
      w.violations.push(
        `${w.name.get(signer)} signed a ${type} for #${msg.height} round ${msg.round} after it had signed for round ${far[0]}, step ${far[1]}`,
      );
    if (!far || msg.round > far[0] || (msg.round === far[0] && STEP[type] > far[1]))
      w.last.set(hk, [msg.round, STEP[type]]);
    return true;
  };

  w.sent = (node, msg) => {
    if (note(msg) && node.k && (msg.validator || msg.proposer) === node.k.address) node.signedSince++;
    let lost = false;
    for (const h of [...w.hooks]) if (h(node, msg) === 'lost') lost = true;
    if (lost) return; // (recorded and signed, and the node stopped before it was sent)
    for (const to of everyone()) {
      if (to === node || w.rules.some((r) => r(node, to, msg))) continue;
      const copy = clone(msg);
      const tm = setTimeout(() => {
        w.timers.delete(tm);
        if (to.up) to.t.handle(copy);
      }, w.delay());
      w.timers.add(tm);
    }
  };
  w.delay = () => 2;
  w.boot = (node) => {
    const opts = {
      chain: node.chain,
      signer: node.k,
      send: (m) => w.sent(node, m),
      timeouts: T,
      commitDelayMs: blockMs,
      resendMs: RESEND_MS,
    };
    if (node.mod.journal && node.dir) opts.journalDir = node.dir;
    opts.catchingUp = () => !!node.busy; // (as a node that is applying blocks it fetched: set by a case that wants it)
    node.t = new node.mod.Tendermint(opts);
    node.t.on('evidence', (ev) =>
      w.evidence.push(
        `${w.name.get(ev.a.validator)} signed two ${ev.a.type}s at #${ev.a.height} round ${ev.a.round}: ${short(ev.a.hash)} and ${short(ev.b.hash)}`,
      ),
    );
    node.t.on('behind', () => {});
    node.t.on('log', (t) => (node.log = (node.log || []).concat(t).slice(-8)));
    node.signedSince = 0;
    node.lives++;
    node.up = true;
    node.t.start();
  };
  w.halt = (node) => {
    if (!node.up) return;
    node.up = false;
    node.t.stop();
  };
  // Blocks a node lacks come from the node that has most, two at a time, as catching up
  // does on a network (and the node is told when there are more to come).
  w.syncer = setInterval(() => {
    const best = everyone().reduce((a, b) => (b.chain.height > a.chain.height ? b : a));
    for (const node of everyone()) {
      if (!node.up || node.chain.height >= best.chain.height) {
        node.lag = 0;
        continue;
      }
      node.lag = (node.lag || 0) + 1;
      if (node.lag < 5 * K) continue; // (not the block that is being decided right now)
      if (node.chain.height > 0 && node.chain.tip.hash !== best.chain.getBlock(node.chain.height).hash) {
        w.violations.push(`two different blocks at #${node.chain.height}`);
        continue;
      }
      try {
        for (let i = 0; i < 2 && node.chain.height < best.chain.height; i++)
          node.chain.addBlock(clone(best.chain.getBlock(node.chain.height + 1)));
      } catch (e) {
        w.violations.push(`${node.i < 0 ? 'the listener' : 'v' + node.i} refused a block of the others: ${e.message}`);
      }
      node.t.onExternalCommit(node.chain.height < best.chain.height);
    }
  }, 30);
  w.start = () => everyone().forEach((x) => w.boot(x));
  w.heights = () => w.nodes.map((x) => x.chain.height);
  w.dump = () =>
    w.nodes
      .map((x) => {
        const c = x.t;
        const votes = (r, type) => {
          const box = c.votes && c.votes.get(`${r}:${type}`);
          return box ? [...box.values()].map((v) => `${w.name.get(v.validator)}:${short(v.hash)}`).join(' ') : '-';
        };
        const r = Math.max(0, c.round);
        return (
          `    v${x.i} (${x.kind}, ${x.up ? 'up' : 'down'}, life ${x.lives}): chain #${x.chain.height}, at #${c.h} round ${c.round} ${c.step}, locked ${c.lockedRound}/${short(c.lockedValue && c.lockedValue.hash)}, valid ${c.validRound}\n` +
          `       round ${r}: proposal ${c.proposals && c.proposals.has(r) ? short(c.proposals.get(r).block.hash) + ' vr=' + c.proposals.get(r).validRound : '-'} | prevotes ${votes(r, 'prevote')} | precommits ${votes(r, 'precommit')}\n` +
          `       ${(x.log || []).slice(-3).join(' | ')}`
        );
      })
      .join('\n');
  w.until = async (fn, ms, what) => {
    const end = Date.now() + ms * K;
    while (Date.now() < end) {
      if (fn()) return;
      await sleep(20);
    }
    throw new Error(
      `timed out waiting for: ${what}\n${w.dump()}\n    evidence: ${w.evidence.join('; ') || 'none'}\n    violations: ${w.violations.join('; ') || 'none'}`,
    );
  };
  /** Work on the next block whose first proposer is validator `proposer` (any, if null). */
  w.arm = (proposer) => {
    w.target = null;
    const from = Math.max(...w.heights()) + 2;
    const hook = (node, msg) => {
      if (w.target || msg.kind !== 'proposal' || msg.resend || msg.round !== 0 || msg.height < from) return;
      if (proposer !== null && node.i !== proposer) return;
      w.target = msg.height;
      w.hooks.splice(w.hooks.indexOf(hook), 1);
    };
    w.hooks.push(hook);
  };
  /** A node's own message of this kind for the target block (not one it sends again, not another's that it passes on). */
  w.own = (node, msg, type, round = 0) =>
    !!w.target &&
    !msg.resend &&
    msg.height === w.target &&
    msg.round === round &&
    (type === 'proposal'
      ? msg.kind === 'proposal' && msg.proposer === node.k.address
      : msg.kind === 'vote' && msg.type === type && msg.validator === node.k.address);
  w.sameBlock = (h) => {
    const x = w.nodes[0].chain.getBlock(h).hash;
    assert.ok(
      everyone().every((e) => e.chain.height < h || e.chain.getBlock(h).hash === x),
      `two different blocks at #${h}`,
    );
    return x;
  };
  w.clean = (what) => {
    assert.deepEqual(w.violations, [], `${what}: ${w.violations.join('; ')}`);
    assert.deepEqual(w.evidence, [], `${what}: reported for signing twice: ${w.evidence.join('; ')}`);
  };
  w.end = () => {
    clearInterval(w.syncer);
    for (const x of everyone()) w.halt(x);
    for (const tm of w.timers) clearTimeout(tm);
    w.timers.clear();
  };
  return w;
}

/**
 * Two of four validators stop right after their prevote for a block; the other two see 2/3
 * of the stake prevote for it, lock on it and precommit it, and wait. The two come back.
 * Returns what happened; the caller says what was expected.
 */
async function halfComeBack(kinds, label, proposer, waitMs, stuck = false) {
  const w = makeWorld(kinds, label);
  try {
    w.start();
    await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
    w.arm(proposer);
    w.hooks.push((node, msg) => {
      if ((node.i === 2 || node.i === 3) && w.own(node, msg, 'prevote')) w.halt(node);
    });
    const [a, b, c, d] = w.nodes;
    await w.until(
      () => w.target && !c.up && !d.up && [a, b].every((x) => x.t.h === w.target && x.t.lockedRound === 0),
      30000,
      'two validators stopped after their prevote, the other two locked',
    );
    const H = w.target;
    const locked = a.t.lockedValue.hash;
    assert.equal(b.t.lockedValue.hash, locked);
    await sleep(2 * T.propose); // (longer than the wait for a proposal: a validator that has forgotten its vote would vote again)
    assert.ok(Math.max(...w.heights()) === H - 1, 'no block without 2/3 of the stake');
    w.hooks.length = 0;
    const t0 = Date.now();
    w.boot(c);
    w.boot(d);
    let went = true;
    try {
      await w.until(() => Math.min(...w.heights()) >= H + 2, waitMs, 'the chain to go on after the two came back');
    } catch (e) {
      went = false;
      if (!stuck) throw e;
    }
    const out = {
      H,
      went,
      ms: Date.now() - t0,
      locked,
      decided: went ? w.sameBlock(H) : null,
      round: went ? a.chain.getBlock(H).commit.round : null,
      evidence: [...w.evidence],
      violations: [...w.violations],
      heights: w.heights(),
    };
    if (went) w.sameBlock(H + 1);
    return out;
  } finally {
    w.end();
  }
}

/** Validators stopped and started at random, messages lost at random; then everyone is back and nothing is lost. */
async function atRandom(seed, count, ms) {
  let x = seed >>> 0;
  const rnd = () => {
    x = (x + 0x6d2b79f5) >>> 0;
    let t = Math.imul(x ^ (x >>> 15), 1 | x);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const w = makeWorld(Array(count).fill('new'), `random-${seed}`);
  const out = { stops: 0, unsent: 0, blocks: 0 };
  try {
    w.start();
    await w.until(() => Math.min(...w.heights()) >= 2, 30000, 'the first blocks');
    let wild = true;
    w.delay = () => (wild ? 1 + Math.floor(rnd() * 25) : 2);
    w.rules.push(() => wild && rnd() < 1 / 12);
    // a validator stops as it is about to send something it has just recorded and signed
    w.hooks.push((node, msg) => {
      if (!wild || !node.k || msg.resend || (msg.validator || msg.proposer) !== node.k.address || rnd() > 0.04) return;
      w.halt(node);
      out.stops++;
      if (rnd() < 0.5) {
        out.unsent++;
        return 'lost';
      }
    });
    const end = Date.now() + ms;
    while (Date.now() < end) {
      await sleep(40 + Math.floor(rnd() * 200));
      const up = w.nodes.filter((n) => n.up);
      const down = w.nodes.filter((n) => !n.up);
      const dice = rnd();
      if (dice < 0.2 && up.length) {
        w.halt(up[Math.floor(rnd() * up.length)]);
        out.stops++;
      } else if (dice < 0.75 && down.length) w.boot(down[Math.floor(rnd() * down.length)]);
    }
    wild = false;
    for (const node of w.nodes) if (!node.up) w.boot(node);
    const from = Math.max(...w.heights());
    await w.until(
      () => Math.min(...w.heights()) >= from + 3,
      90000,
      `the chain to go on after the stops (seed ${seed})`,
    );
    const hh = Math.min(...w.heights());
    for (let h = 1; h <= hh; h++) w.sameBlock(h);
    w.clean(`random stops, seed ${seed}`);
    out.blocks = hh;
    return out;
  } finally {
    w.end();
  }
}

(async () => {
  await C.init();
  {
    const k = newKeypair();
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < 4; i++)
      chainMod.verifyVote(C.toHex(k.publicKey), 'speed', chainMod.signVote(k, 'speed', 1, i, 'prevote', null));
    const ms = Number(process.hrtime.bigint() - t0) / 4e6;
    if (ms > 6) {
      K = 3;
      T = { propose: 600 * K, prevote: 300 * K, precommit: 300 * K, delta: 100 * K };
      BLOCK_MS = 120 * K;
      RESEND_MS = 250 * K;
    }
    console.log(
      `crypto provider: ${C.provider().name} (${ms.toFixed(1)} ms to sign and check a vote${K > 1 ? `: every time in this test is ${K} times as long` : ''})`,
    );
  }
  if (OLD_APP) {
    const req = (m) => require(path.join(OLD_APP, m));
    const oc = req('src/core/crypto');
    await oc.init();
    const om = req('src/core/chain');
    OLD = {
      name: `release ${req('package.json').version}`,
      Chain: om.Chain,
      MemoryStore: om.MemoryStore,
      Tendermint: req('src/consensus/tendermint').Tendermint,
      journal: false,
    };
    console.log(`older release: ${req('package.json').version} (${OLD_APP})`);
  }

  // ---- the journal's files -------------------------------------------------------------
  if (want('files')) {
    const dir = path.join(root, 'files');
    const k = newKeypair();
    const j = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.ok(j.isNew && !j.unsure && j.last(7) === null && j.highest() === -1);
    assert.ok(!path.basename(j.file).includes('/') && path.dirname(j.file) === dir);
    j.record(7, 0, 'proposal', 'aa', -1);
    j.record(7, 0, 'prevote', 'aa');
    j.record(7, 0, 'precommit', null);
    j.record(7, 2, 'prevote', null);
    j.record(8, 0, 'prevote', 'bb');
    assert.deepEqual(j.last(7), { round: 2, step: 2 });
    assert.deepEqual(j.last(8), { round: 0, step: 2 });
    j.close();
    assert.throws(() => j.record(8, 0, 'precommit', 'bb'), /not open/);
    // a line that was being written when the node stopped: it was never signed, and it must not join the next one
    fs.appendFileSync(j.file, '{"h":8,"r":0,"t":"precom');
    const j2 = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.ok(!j2.isNew && !j2.unsure);
    assert.deepEqual([...j2.at(7)], [...j.at(7)]);
    assert.deepEqual(j2.at(7).get('0:proposal'), { x: 'aa', vr: -1 });
    assert.equal(j2.at(8).has('0:precommit'), false);
    j2.record(8, 0, 'precommit', 'bb');
    j2.close();
    const j3 = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.deepEqual(j3.last(8), { round: 0, step: 3 });
    assert.equal(fs.readFileSync(j3.file, 'utf8').split('\n').filter(Boolean).length, 6);
    // another key, another chain: files of their own
    const other = new Journal(dir, 'umbra-x/1', newKeypair().address).open();
    assert.ok(other.isNew && other.last(7) === null);
    other.close();
    // old heights go, the file is written anew, the newest stay
    for (let h = 9; h < 9 + 3 * KEEP; h++) {
      j3.record(h, 0, 'prevote', 'cc');
      j3.record(h, 0, 'precommit', 'cc');
      j3.prune(h);
    }
    const top = 9 + 3 * KEEP - 1;
    const lines = fs.readFileSync(j3.file, 'utf8').split('\n').filter(Boolean).length;
    assert.ok(lines <= 2 * (KEEP + 1) + 2048 && lines >= 2 * KEEP, `lines kept: ${lines}`);
    j3.close();
    const j4 = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.ok(!j4.unsure && j4.last(7) === null && j4.last(top - KEEP) !== null && j4.highest() === top);
    assert.deepEqual(j4.last(top), { round: 0, step: 3 });
    j4.close();
    // a line in the middle that cannot be read: what was signed is not certain
    const text = fs.readFileSync(j4.file, 'utf8').split('\n');
    text[3] = text[3].slice(0, 9);
    fs.writeFileSync(j4.file, text.join('\n'));
    const j5 = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.ok(j5.unsure && j5.highest() === top);
    j5.close();
    // two different records for one slot can only be damage too
    fs.writeFileSync(j4.file, '{"h":1,"r":0,"t":"prevote","x":"aa"}\n{"h":1,"r":0,"t":"prevote","x":null}\n');
    const j6 = new Journal(dir, 'umbra-x/1', k.address).open();
    assert.ok(j6.unsure);
    j6.close();

    // the block kept with its proof: a block with transactions, back as it went in
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({
      chainId: 'restart-files',
      timestamp: Date.now() - 1000,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((x) => ({ address: x.address, pubKey: C.toHex(x.publicKey) })),
      sites: [],
      params: {},
    });
    const ch = new Chain(g, { store: new chainMod.MemoryStore() });
    for (let i = 1; i <= 5; i++)
      ch.submitTx(
        signTx(
          { type: 'transfer', to: ks[1].address, amount: 1000 + i, nonce: i, fee: PARAMS.MIN_FEE },
          ks[0],
          g.chainId,
        ),
      );
    const signer = ks.find((x) => x.address === ch.expectedProposer(0));
    const block = ch.buildProposal(signer, 0);
    assert.equal(block.txs.length, 5);
    const votes = ks.map((x) => chainMod.signVote(x, g.chainId, 1, 0, 'prevote', block.hash));
    const jv = new Journal(dir, g.chainId, signer.address).open();
    assert.equal(jv.valid(1, { txId }), null);
    const prop = { round: 0, validRound: -1, proposer: signer.address, sig: 'ab'.repeat(40), block };
    jv.putValid(1, prop, votes);
    const back = jv.valid(1, { txId });
    assert.equal(canonical(back.proposal.block), canonical(block));
    assert.deepEqual(
      { ...back.proposal, block: null },
      { kind: 'proposal', height: 1, round: 0, validRound: -1, proposer: signer.address, sig: prop.sig, block: null },
    );
    assert.deepEqual(back.prevotes, votes);
    assert.doesNotThrow(() => ch.validateProposal(back.proposal.block));
    assert.equal(jv.valid(2, { txId }), null); // kept for another height
    assert.equal(
      new Journal(dir, g.chainId, ks[0].address === signer.address ? ks[1].address : ks[0].address).valid(1, { txId }),
      null,
    );
    // anything that is not such a file, or was cut short, is no block at all (and never an error)
    const whole = fs.readFileSync(jv.validFile);
    let refused = 0;
    for (let cut = 0; cut < whole.length; cut += Math.max(1, Math.floor(whole.length / 400))) {
      fs.writeFileSync(jv.validFile, whole.subarray(0, cut));
      assert.equal(jv.valid(1, { txId }), null);
      refused++;
    }
    for (let i = 0; i < 300; i++) {
      const bad = Buffer.from(whole);
      bad[Math.floor(Math.random() * bad.length)] ^= 1 + Math.floor(Math.random() * 255);
      fs.writeFileSync(jv.validFile, bad);
      const r = jv.valid(1, { txId });
      // (a changed byte either makes it unreadable, or leaves a block and votes that consensus then checks as it checks any)
      if (r === null) refused++;
    }
    assert.throws(() =>
      readValid(Buffer.from('nothing'), { chainId: g.chainId, address: signer.address, height: 1, txId }),
    );
    // a large block is written a moment later: not at all if it is decided first, and on
    // the way out if the node is stopped
    fs.writeFileSync(jv.validFile, whole);
    fs.rmSync(jv.validFile);
    jv.putValidLater(1, prop, votes, 60);
    assert.equal(jv.valid(1, { txId }), null);
    jv.cancelValid();
    await sleep(120);
    assert.equal(jv.valid(1, { txId }), null);
    jv.putValidLater(1, prop, votes, 60);
    await sleep(140);
    assert.equal(canonical(jv.valid(1, { txId }).proposal.block), canonical(block));
    fs.rmSync(jv.validFile);
    jv.putValidLater(1, prop, votes, 60_000);
    jv.close();
    assert.equal(canonical(jv.valid(1, { txId }).proposal.block), canonical(block));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(j.file).mode & 0o077, 0);
      assert.equal(fs.statSync(jv.validFile).mode & 0o077, 0);
    }
    ok(
      `the journal's files: every signature is a line on disk before it is made, a line cut short by a stop is dropped, a damaged file is known as such, the last ${KEEP} blocks' lines are kept; a block with 5 payments and the prevotes for it come back as they went in, and ${refused} cut or changed copies were refused or left to consensus to check; a large block is written a moment later, not at all once it is decided, and on the way out when the node is stopped`,
    );
  }

  // ---- the fault: two of four come back while the others are locked --------------------
  if (OLD && want('half')) {
    // (The validator that proposed the block is one of the two: started again, the older
    // release proposes another block for the same round at once.)
    const r = await halfComeBack(['old', 'old', 'old', 'old'], 'control', 2, 6000, true);
    assert.equal(r.went, false, `the older release was expected to stay at #${r.H - 1}, and reached ${r.heights}`);
    assert.ok(
      r.evidence.length > 0 && r.violations.some((v) => /signed two/.test(v)),
      'the older release signed twice',
    );
    ok(
      `control, ${OLD.name}: two of four validators stopped after their prevote for #${r.H} and came back while the other two were locked on it: the chain stayed at #${r.H - 1} (${6 * K} s watched), and ${r.evidence.length} reports of a second, different vote were made (${r.evidence[0]})`,
    );
  }
  if (want('half')) {
    const lines = [];
    for (const proposer of [0, 2]) {
      const r = await halfComeBack(['new', 'new', 'new', 'new'], `half-${proposer}`, proposer, 40000);
      assert.equal(r.decided, r.locked, 'the block that was decided is the one two validators were locked on');
      assert.deepEqual(r.violations, []);
      assert.deepEqual(r.evidence, []);
      lines.push(
        `proposed by a validator that ${proposer === 0 ? 'stayed' : 'was stopped'}: block #${r.H} decided ${(r.ms / 1000).toFixed(1)} s after they came back, in round ${r.round}`,
      );
    }
    ok(
      `two of four validators stopped after their prevote and came back while the other two were locked: the chain went on with the locked block, nobody signed twice (${lines.join('; ')})`,
    );
  }

  // ---- all four stop in the middle of a block, two of them locked ----------------------
  for (const proposer of want('all') ? [1, 3] : []) {
    const w = makeWorld(['new', 'new', 'new', 'new'], `all-${proposer}`);
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      // a payment for every block, so that the block kept on disk is not an empty one
      let nonce = 0;
      const pump = setInterval(() => {
        if (w.nodes.some((x) => !x.up)) return clearInterval(pump);
        const tx = signTx(
          { type: 'transfer', to: w.ks[1].address, amount: 500 + nonce, nonce: ++nonce, fee: PARAMS.MIN_FEE },
          w.ks[0],
          w.genesis.chainId,
        );
        for (const x of w.nodes) x.chain.submitTx(clone(tx));
      }, 40);
      w.timers.add(pump);
      w.arm(proposer);
      w.hooks.push((node, msg) => {
        if (node.i < 2 ? w.own(node, msg, 'precommit') : w.own(node, msg, 'prevote')) w.halt(node);
      });
      await w.until(() => w.target && w.nodes.every((x) => !x.up), 30000, 'all four stopped');
      const H = w.target;
      assert.ok(Math.max(...w.heights()) === H - 1);
      const lockedOn = w.nodes.slice(0, 2).map((x) => x.t.lockedValue.hash);
      assert.ok(lockedOn[0] && lockedOn[0] === lockedOn[1]);
      // One of the two that precommitted, as if it had been stopped a moment earlier: after
      // the block was written with its proof, before the precommit was recorded.
      let cut = -1;
      if (proposer === 3) {
        const f = new Journal(w.nodes[0].dir, w.genesis.chainId, w.nodes[0].k.address).file;
        const lines = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean);
        const end = JSON.parse(lines[lines.length - 1]);
        assert.ok(end.h === H && end.t === 'precommit' && end.x === lockedOn[0]);
        fs.writeFileSync(f, lines.slice(0, -1).join('\n') + '\n');
        cut = 0;
      }
      // what is on disk: the two that precommitted have the block with its proof
      for (const x of w.nodes) {
        const j = new Journal(x.dir, w.genesis.chainId, x.k.address).open();
        const kept = j.valid(H, { txId });
        assert.deepEqual(j.last(H), { round: 0, step: x.i < 2 && x.i !== cut ? 3 : 2 });
        if (x.i < 2) {
          assert.ok(kept && kept.proposal.block.hash === lockedOn[0] && kept.prevotes.length >= 3);
          assert.ok(kept.proposal.block.txs.length >= 1, 'the block on disk has its payments');
        } else assert.equal(kept, null);
        j.close();
      }
      await sleep(T.propose + 200);
      w.hooks.length = 0;
      const t0 = Date.now();
      for (const x of w.nodes) w.boot(x);
      await w.until(() => Math.min(...w.heights()) >= H + 2, 40000, 'the chain to go on after all four came back');
      assert.equal(
        w.sameBlock(H),
        lockedOn[0],
        'the block that was decided is the one two validators had precommitted',
      );
      w.sameBlock(H + 1);
      w.clean('all four restarted');
      ok(
        `all four validators stopped in the middle of block #${H} (two had precommitted it, two had only prevoted; proposed by one that had ${proposer < 2 ? 'precommitted' : 'only prevoted'}${cut < 0 ? '' : '; one of the two as if stopped between writing the block and recording its precommit'}): started again, each went on from its own record, and the block the two were locked on was decided ${((Date.now() - t0) / 1000).toFixed(1)} s later (round ${w.nodes[0].chain.getBlock(H).commit.round}); nobody signed twice`,
      );
    } finally {
      w.end();
    }
  }

  // ---- one validator restarted at each step, while the chain runs -----------------------
  if (want('steps')) {
    const w = makeWorld(['new', 'new', 'new', 'new'], 'steps');
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      const v = w.nodes[2];
      const seen = [];
      for (const type of ['proposal', 'prevote', 'precommit']) {
        w.arm(type === 'proposal' ? 2 : null);
        const hook = (node, msg) => {
          if (node === v && w.own(node, msg, type)) w.halt(node);
        };
        w.hooks.push(hook);
        await w.until(() => w.target && !v.up, 30000, `the validator stopped after its ${type}`);
        w.hooks.length = 0;
        const H = w.target;
        // the other three (75% of the stake) decide the block without it
        await w.until(
          () => w.nodes.every((x) => x === v || x.chain.height >= H),
          20000,
          'the others to decide the block',
        );
        const j = new Journal(v.dir, w.genesis.chainId, v.k.address).open();
        assert.deepEqual(j.last(H), { round: 0, step: STEP[type] });
        j.close();
        w.boot(v);
        // it catches up and signs blocks again
        await w.until(
          () => {
            const b = w.nodes[0].chain.tip;
            return v.chain.height >= H + 2 && b.height > H + 2 && b.commit.sigs.some((s) => s.v === v.k.address);
          },
          30000,
          'the restarted validator to sign blocks again',
        );
        w.clean(`restart after a ${type}`);
        seen.push(`after its ${type} for #${H}`);
      }
      ok(
        `one validator stopped and started again while the other three went on (${seen.join(', ')}): it caught up and signed blocks again each time, and signed nothing a second time for the block it had left`,
      );
    } finally {
      w.end();
    }
  }

  // ---- a block that took several rounds: everyone goes on in the round they were in -----
  if (want('rounds')) {
    const w = makeWorld(['new', 'new', 'new', 'new'], 'rounds');
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      w.arm(null);
      // the proposals of rounds 0 and 1 reach nobody: those rounds end with votes for nil
      w.rules.push(
        (from, to, msg) => !!w.target && msg.kind === 'proposal' && msg.height === w.target && msg.round < 2,
      );
      w.hooks.push((node, msg) => {
        if (node.k && w.own(node, msg, 'prevote', 2)) w.halt(node);
      });
      await w.until(
        () => w.target && w.nodes.every((x) => !x.up),
        40000,
        'all four stopped after their prevote of round 2',
      );
      const H = w.target;
      w.hooks.length = 0;
      w.rules.length = 0;
      await sleep(T.propose);
      const before = new Set(w.slots.keys());
      for (const x of w.nodes) w.boot(x);
      await w.until(() => Math.min(...w.heights()) >= H + 2, 40000, 'the chain to go on');
      w.sameBlock(H);
      w.clean('restart in round 2');
      // nothing new was signed for the rounds they had been through
      const late = [...w.slots.keys()].filter(
        (key) => !before.has(key) && +key.split('|')[1] === H && +key.split('|')[2] < 2,
      );
      assert.deepEqual(late, []);
      ok(
        `a block that was in its third round when all four validators stopped (#${H}): each went on in that round, none signed for the rounds behind it, and the block was decided in round ${w.nodes[0].chain.getBlock(H).commit.round}`,
      );
    } finally {
      w.end();
    }
  }

  // ---- a validator whose journal cannot be used does not sign ---------------------------
  if (want('mute')) {
    const w = makeWorld(['new', 'new', 'new', 'new'], 'mute');
    try {
      const v = w.nodes[3];
      // (a file where the journal's folder should be)
      fs.mkdirSync(path.dirname(v.dir), { recursive: true });
      fs.writeFileSync(v.dir, 'not a folder');
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 4, 30000, 'blocks from the other three');
      assert.ok(v.t.mute && v.signedSince === 0, 'no signature without a journal');
      assert.ok(![...w.slots.keys()].some((key) => key.startsWith(v.k.address + '|')));
      // the folder is there again: after a restart it votes
      w.halt(v);
      fs.rmSync(v.dir);
      w.boot(v);
      await w.until(
        () => v.signedSince > 0 && w.nodes[0].chain.tip.commit.sigs.some((s) => s.v === v.k.address),
        30000,
        'its votes',
      );
      w.clean('journal that cannot be opened');

      // a damaged journal: nothing more is signed at the heights it covers
      const u = w.nodes[2];
      w.halt(u);
      const j = new Journal(u.dir, w.genesis.chainId, u.k.address);
      const text = fs.readFileSync(j.file, 'utf8').split('\n');
      const mid = Math.floor(text.length / 2);
      text[mid] = text[mid].slice(0, 5);
      fs.writeFileSync(j.file, text.join('\n'));
      await w.until(
        () => Math.min(...w.nodes.filter((x) => x !== u).map((x) => x.chain.height)) > u.chain.height + 2,
        30000,
        'the others to go on',
      );
      const stoppedAt = u.chain.height;
      w.boot(u);
      assert.ok(u.t.noSignUpTo >= stoppedAt + 1 && !u.t.mute);
      const bar = u.t.noSignUpTo;
      await w.until(() => u.signedSince > 0, 30000, 'its first vote after the damaged heights');
      const mine = [...w.slots.keys()]
        .filter((key) => key.startsWith(u.k.address + '|'))
        .map((key) => +key.split('|')[1]);
      assert.ok(Math.max(...mine) > bar);
      w.clean('damaged journal');
      ok(
        `a validator whose journal cannot be opened signs nothing (the other three, 75% of the stake, went on) and votes again once it can; one whose journal is damaged signed nothing more up to block #${bar}, the last it might have signed at, and voted again after it`,
      );
    } finally {
      w.end();
    }
  }

  // ---- the first start with no journal yet, on a chain that is under way ----------------
  if (want('first')) {
    const w = makeWorld(['new', 'new', 'new', 'new'], 'first');
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      const v = w.nodes[1];
      w.halt(v);
      fs.rmSync(v.dir, { recursive: true, force: true }); // as a node that ran an older release: no journal
      const t0 = Date.now();
      w.boot(v);
      const quiet = v.t.quietUntil - t0;
      assert.ok(quiet >= 2 * BLOCK_MS + T.propose - 50 && quiet <= 10_000, `quiet for ${quiet} ms`);
      await sleep(Math.max(0, quiet - 250));
      assert.equal(v.signedSince, 0, 'nothing signed in the first moments');
      await w.until(
        () => v.signedSince > 0 && w.nodes[0].chain.tip.commit.sigs.some((s) => s.v === v.k.address),
        30000,
        'its votes after that',
      );
      w.clean('first start');
      // All four at once, none with a record: each holds its votes back for the same
      // moment, takes no step meanwhile, and then they go on together. (Had each let its
      // turn to vote pass in silence, each would wait for the others' votes for good.)
      // (Stopped between two blocks, when none of them has signed anything for the next
      // one. A validator that loses its record in the middle of a block may vote there a
      // second time: that is the old risk, which stands for the one start without a record.)
      await w.until(
        () => {
          const H = w.nodes[0].chain.height;
          if (!w.nodes.every((x) => x.chain.height === H && x.t.round === -1)) return false;
          for (const x of w.nodes) w.halt(x);
          return true;
        },
        30000,
        'a moment between two blocks',
      );
      for (const x of w.nodes) fs.rmSync(x.dir, { recursive: true, force: true });
      const from = Math.max(...w.heights());
      const t1 = Date.now();
      for (const x of w.nodes) w.boot(x);
      assert.ok(w.nodes.every((x) => x.t.quietUntil > t1));
      await w.until(
        () => Math.min(...w.heights()) >= from + 3,
        30000,
        'the chain to go on after all four started without a record',
      );
      const together = Date.now() - t1;
      w.clean('first start of all four');
      // (a chain at its first block has no earlier signatures to be careful about)
      const fresh = makeWorld(['new', 'new', 'new', 'new'], 'genesis');
      try {
        fresh.start();
        assert.ok(fresh.nodes.every((x) => x.t.quietUntil === 0));
      } finally {
        fresh.end();
      }
      ok(
        `the first start with no journal yet (a node that ran an older release) on a chain that is under way: nothing signed for the first ${(quiet / 1000).toFixed(1)} s, by which time it had caught up, then it voted; all four started at once without a record: three more blocks ${(together / 1000).toFixed(1)} s later; on a new chain there is no such wait`,
      );
    } finally {
      w.end();
    }
  }

  // ---- a vote that could not be signed at its moment is made afterwards -----------------
  if (want('owed')) {
    // Three of four validators online: exactly the 2/3 a block needs, so every vote counts.
    // Each of them is, again and again, for a moment in the state of a node that is
    // applying fetched blocks, in which it signs nothing. A vote whose moment falls into
    // such a time must be made right after it, or the other two wait for it for good.
    const w = makeWorld(['new', 'new', 'new', 'new'], 'owed');
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      w.halt(w.nodes[3]);
      const three = w.nodes.slice(0, 3);
      let held = 0;
      let x = 7;
      const rnd = () => {
        x = (Math.imul(x, 1103515245) + 12345) >>> 0;
        return x / 4294967296;
      };
      const before = Math.max(...three.map((v) => v.chain.height));
      const owedSeen = new Set();
      const end = Date.now() + 9000 * K;
      while (Date.now() < end) {
        const v = three[Math.floor(rnd() * 3)];
        v.busy = true;
        held++;
        await sleep((60 + Math.floor(rnd() * 300)) * K);
        for (const u of three) if (u.t.owed && u.t.owed.size) owedSeen.add(u.i);
        v.busy = false;
        await sleep((20 + Math.floor(rnd() * 150)) * K);
      }
      for (const v of three) v.busy = false;
      const made = Math.min(...three.map((v) => v.chain.height)) - before;
      // The same with a disk that cannot be written for a moment: the vote is not signed
      // (its record comes first), and is made once the record can be written.
      const before2 = Math.max(...three.map((v) => v.chain.height));
      let failed = 0;
      const end2 = Date.now() + 6000 * K;
      while (Date.now() < end2) {
        const v = three[Math.floor(rnd() * 3)];
        const record = v.t.journal.record;
        v.t.journal.record = () => {
          failed++;
          throw new Error('no space left on device (test)');
        };
        await sleep((60 + Math.floor(rnd() * 300)) * K);
        delete v.t.journal.record;
        assert.equal(v.t.journal.record, record);
        await sleep((20 + Math.floor(rnd() * 150)) * K);
      }
      const made2 = Math.min(...three.map((v) => v.chain.height)) - before2;
      const at = Math.max(...three.map((v) => v.chain.height));
      await w.until(
        () => Math.min(...three.map((v) => v.chain.height)) >= at + 3,
        30000,
        'the chain to go on afterwards',
      );
      w.clean('votes held back for a moment');
      assert.ok(owedSeen.size > 0 && failed > 0, 'no vote fell into such a moment: the case tested nothing');
      // (How many blocks are decided while one of the three is unable to sign most of the
      // time depends on the machine; what is checked is that no vote stays owed: the chain
      // goes on as soon as the three can sign again, and it would not with one vote missing.)
      ok(
        `three of four validators online (every vote needed), each for a moment unable to sign, ${held} times in all, as a node is that applies fetched blocks: the votes that fell into those moments were made right after them, and ${made} blocks were decided meanwhile; the same with a record that could not be written for a moment (${failed} failed writes, ${made2} blocks)`,
      );
    } finally {
      w.end();
    }
  }

  // ---- far behind: nothing is signed on the way to the newest block ---------------------
  if (want('behind')) {
    // (Blocks every 400 ms here: after a batch of fetched blocks a validator signs nothing
    // for half a block's time, and that has to be long next to this test network's own
    // delays, which fetches two blocks every 30 ms.)
    const w = makeWorld(['new', 'new', 'new', 'new'], 'behind', { blockMs: 400 * K });
    try {
      w.start();
      await w.until(() => Math.min(...w.heights()) >= 3, 30000, 'the first blocks');
      const v = w.nodes[3];
      const others = w.nodes.slice(0, 3);
      const seen = [];
      for (const folder of ['kept', 'made anew']) {
        w.halt(v);
        const left = v.chain.height;
        await w.until(() => Math.min(...others.map((x) => x.chain.height)) >= left + 14, 60000, 'the others to go on');
        if (folder === 'made anew') fs.rmSync(v.dir, { recursive: true, force: true });
        const floor = Math.max(...w.heights()); // the newest block anyone has as it starts
        const before = new Set(w.slots.keys());
        w.boot(v);
        await w.until(
          () => v.chain.height > floor && w.nodes[0].chain.tip.commit.sigs.some((e) => e.v === v.k.address),
          30000,
          'the validator to catch up and sign again',
        );
        // (With its folder kept it may sign at the height it starts in, if it had not yet:
        // its journal knows everything this key signed there. With the folder made anew
        // nothing is known, and it signs nothing before it has caught up.)
        const mine = [...w.slots.keys()]
          .filter((key) => !before.has(key) && key.startsWith(v.k.address + '|'))
          .map((key) => +key.split('|')[1])
          .filter((h) => !(folder === 'kept' && h === left + 1));
        assert.ok(mine.length > 0 && Math.min(...mine) > floor, `signed at #${Math.min(...mine)}, behind #${floor}`);
        w.clean(`catching up, folder ${folder}`);
        seen.push(
          `${floor - left} blocks behind with its data folder ${folder}: first signature at #${Math.min(...mine)}, the newest block had been #${floor}`,
        );
      }
      ok(
        `a validator that is far behind signs nothing for the blocks it passes on its way (its key may have signed at them before, on another machine or before its data folder was made anew): ${seen.join('; ')}`,
      );
    } finally {
      w.end();
    }
  }

  // ---- whole nodes: the journal in its folder, a block with payments fetched again -------
  if (want('nodes')) {
    // Four validator nodes on real links (as scripts/nettest.js has them). A block with
    // payments in it is being decided when all four stop: two have precommitted it, two
    // have only prevoted. Started again, their mempools are empty, and a proposal travels
    // as a list of payment IDs: the block comes from the disk of a validator that was
    // locked on it, and the others fetch its payments from that node.
    const { UmbraEngine } = require('../src/core/engine');
    const { Keystore } = require('../src/core/wallet');
    const PASS = 'restart test passphrase';
    const BASE = 27600 + Math.floor(Math.random() * 300);
    const ops = [];
    for (let i = 0; i < 4; i++) {
      const dir = path.join(root, 'nodes', 'v' + i);
      const ks = new Keystore(dir);
      const kp = ks.create(PASS);
      ops.push({ dir, address: kp.address, pubKey: JSON.parse(fs.readFileSync(ks.file, 'utf8')).publicKey });
    }
    const genesis = Chain.buildGenesis({
      chainId: 'restart-nodes',
      timestamp: Date.now(),
      founder: ops[0].address,
      founderPubKey: ops[0].pubKey,
      bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })),
      sites: ['https://www.wikipedia.org'],
      params: { features: ['proposer-rotation', 'strict-blocks'], stateTreeBits: 20 },
    });
    const nodes = [];
    const reports = [];
    let target = 0;
    let lockedOn = null;
    let from = Infinity;
    let missed = false; // the block chosen cannot go as this step needs it any more
    const prevoted = new Map(); // node -> the height of its newest prevote in round 0
    const stopping = new Set();
    const stop = (i) => {
      if (!nodes[i].running) return;
      nodes[i].stop();
      nodes[i].running = false;
    };
    const startNode = async (i, watch) => {
      const e = new UmbraEngine(ops[i].dir, {
        mode: 'network',
        blockMs: 250,
        network: {
          genesis,
          port: BASE + i,
          host: '127.0.0.1',
          seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
          timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
          blockMs: 250,
        },
      });
      await e.init();
      e.unlock(PASS);
      nodes[i] = e;
      const c = e.consensus;
      c.on('evidence', (ev) =>
        reports.push(`v${ops.findIndex((o) => o.address === ev.a.validator)} at #${ev.a.height}`),
      );
      if (!watch) return e;
      const send = c.send;
      c.send = (msg) => {
        send(msg);
        if (msg.resend) return;
        if (msg.kind === 'vote' && msg.type === 'prevote' && msg.round === 0 && msg.validator === ops[i].address)
          prevoted.set(i, msg.height);
        // (the block to stop in: one with payments that nobody has voted in yet. On a slow
        // machine a proposal can go out after the others gave up waiting for it.)
        if (
          !target &&
          msg.kind === 'proposal' &&
          msg.round === 0 &&
          msg.height >= from &&
          msg.block.txs.length >= 2 &&
          ![0, 1, 2, 3].some((j) => prevoted.get(j) === msg.height)
        ) {
          target = msg.height;
          lockedOn = msg.block.hash;
        }
        const own =
          target && msg.kind === 'vote' && msg.height === target && msg.round === 0 && msg.validator === ops[i].address;
        if (!own || stopping.has(i)) return;
        if (i >= 2 && msg.type === 'prevote') {
          // (As a node that is killed right after its prevote: it takes nothing more in and
          // applies no further rule, not even on what it already holds - the prevotes of the
          // others may have reached it before the proposal did - and stops once the prevote
          // has left.)
          c.handle = () => {};
          c._rules = () => {};
          stopping.add(i);
          setTimeout(() => stop(i), 150);
        } else if (i < 2 && msg.type === 'precommit' && msg.hash) {
          stopping.add(i);
          setTimeout(() => stop(i), 150);
        } else if (i < 2 && msg.type === 'precommit') missed = true; // (for nil: it saw no 2/3 of prevotes for the block)
      };
      return e;
    };
    const waitFor = async (fn, ms, what) => {
      const end = Date.now() + ms;
      while (Date.now() < end) {
        if (fn()) return;
        await sleep(40);
      }
      throw new Error(
        `timed out waiting for: ${what} (heights ${nodes.map((e) => e.chain.height)}, target #${target}, at ${nodes.map((e) => `${e.consensus.h}/${e.consensus.round}/${e.consensus.step}/locked ${e.consensus.lockedRound}`)})`,
      );
    };
    try {
      for (let i = 0; i < 4; i++) await startNode(i, true);
      await waitFor(
        () => nodes.every((e) => e.p2p.peers.size >= 3 && e.chain.height >= 6),
        120000,
        'four nodes linked and making blocks',
      );
      // payments, so that the block is not an empty one
      let paid = 0;
      const pump = setInterval(() => {
        if (target || !nodes[0].running) return;
        try {
          nodes[0].send({ to: ops[1].address, amount: 1000 + paid++ });
        } catch (_) {
          // (too many waiting: the next block takes some)
        }
      }, 60);
      from = Math.max(...nodes.map((e) => e.chain.height)) + 3;
      const allStopped = () => target && nodes.every((e) => !e.running);
      // the block chosen went by (it was decided although some were to stop in it), or the
      // two that were to precommit it did not: this block is no use
      const noUse = () => target && (missed || nodes.some((e) => e.running && e.chain.height >= target));
      let tries = 0;
      for (;;) {
        await waitFor(() => allStopped() || noUse(), 120000, 'all four stopped in the middle of a block with payments');
        if (allStopped()) break;
        assert.ok(++tries <= 6, 'no block went as this step needs it, in six tries');
        // once more at a later block: the nodes that were stopped come back as restarted nodes do
        // (and no block is chosen before all four are linked and making blocks again)
        from = Infinity;
        await sleep(400);
        for (const i of [...stopping]) {
          stop(i);
          await startNode(i, true);
        }
        stopping.clear();
        target = 0;
        lockedOn = null;
        missed = false;
        await waitFor(() => nodes.every((e) => e.running && e.p2p.peers.size >= 3), 120000, 'four nodes linked again');
        const top = Math.max(...nodes.map((e) => e.chain.height));
        await waitFor(() => nodes.every((e) => e.chain.height >= top + 2), 120000, 'blocks again');
        from = Math.max(...nodes.map((e) => e.chain.height)) + 3;
      }
      clearInterval(pump);
      const H = target;
      assert.ok(Math.max(...nodes.map((e) => e.chain.height)) === H - 1, 'the block was not decided');
      for (let i = 0; i < 4; i++) {
        const j = new Journal(path.join(ops[i].dir, 'consensus'), genesis.chainId, ops[i].address).open();
        const kept = j.valid(H, { txId });
        assert.deepEqual(j.last(H), { round: 0, step: i < 2 ? 3 : 2 }, `the record of v${i}`);
        if (i < 2) {
          assert.ok(kept && kept.proposal.block.hash === lockedOn && kept.prevotes.length >= 3);
          assert.ok(kept.proposal.block.txs.length >= 2);
        }
        j.close();
      }
      await sleep(1500);
      const t0 = Date.now();
      for (let i = 0; i < 4; i++) await startNode(i, false);
      await waitFor(
        () => nodes.every((e) => e.chain.height >= H + 3),
        180000,
        'the chain to go on after all four nodes came back',
      );
      const took = Date.now() - t0;
      const b = nodes[0].chain.getBlock(H);
      assert.equal(b.hash, lockedOn, 'the block that was decided is the one two validators were locked on');
      assert.ok(b.txs.length >= 2);
      for (const e of nodes) {
        assert.equal(e.chain.getBlock(H).hash, lockedOn);
        assert.equal(e.chain.state.validators().length, 4, 'every validator is still one');
        assert.ok(![...e.chain.mempool.values()].some((t) => t.type === 'evidence'));
        for (let h = H; h <= H + 3; h++) assert.ok(!e.chain.getBlock(h).txs.some((t) => t.type === 'evidence'));
      }
      assert.deepEqual(reports, [], `reported for signing twice: ${reports.join(', ')}`);
      ok(
        `four validator nodes on real links, all stopped while block #${H} with ${b.txs.length} payments was being decided (two had precommitted it, two had only prevoted): started again with empty mempools, the block came from the disk of a validator that was locked on it, the others fetched its payments, and it was decided in round ${b.commit.round}, ${(took / 1000).toFixed(1)} s after the first node started; no report of a second vote, and all four are still validators${tries ? ` (${tries} earlier block${tries > 1 ? 's' : ''} did not go as this step needs and ${tries > 1 ? 'were' : 'was'} given up)` : ''}`,
      );
    } finally {
      for (let i = 0; i < nodes.length; i++) {
        try {
          stop(i);
        } catch (_) {
          // stopped already
        }
      }
      await sleep(300);
    }
  }

  // ---- at random: stops, starts and lost messages, then quiet ----------------------------
  if (want('random')) {
    const seeds = process.env.RESTART_SEEDS ? process.env.RESTART_SEEDS.split(',').map(Number) : [11, 12, 13];
    const secs = +(process.env.RESTART_SECONDS || 8);
    let stops = 0;
    let unsent = 0;
    let blocks = 0;
    for (const seed of seeds) {
      const r = await atRandom(seed, 7, secs * 1000);
      stops += r.stops;
      unsent += r.unsent;
      blocks += r.blocks;
    }
    ok(
      `seven validators, ${seeds.length} runs of ${secs} s in which validators are stopped at random moments (also between the record of a vote and its sending) and started again, with one message in twelve lost: ${stops} stops (${unsent} of them with a vote recorded and not sent), ${blocks} blocks; never two different blocks at one height, nobody signed twice or for a step it had left, and each time the chain went on once all were back`,
    );
  }

  // ---- older and newer validators together ----------------------------------------------
  if (OLD && want('mixed')) {
    const w = makeWorld(['new', 'old', 'new', 'old'], 'mixed-run');
    try {
      w.start();
      await w.until(
        () => Math.min(...w.heights()) >= 12,
        60000,
        'twelve blocks from two older and two newer validators',
      );
      const hh = Math.min(...w.heights());
      for (let h = 1; h <= hh; h++) w.sameBlock(h);
      const who = new Set();
      for (let h = 2; h <= hh; h++) for (const s of w.nodes[0].chain.getBlock(h).commit.sigs) who.add(s.v);
      assert.equal(who.size, 4);
      w.clean('older and newer validators together');
    } finally {
      w.end();
    }
    // the validators that stay are older ones (they send no proof), the two that come back are new
    const lines = [];
    for (const proposer of [0, 2]) {
      const r = await halfComeBack(['old', 'old', 'new', 'new'], `mixed-${proposer}`, proposer, 40000);
      assert.equal(r.decided, r.locked);
      assert.deepEqual(r.violations, []);
      assert.deepEqual(r.evidence, []);
      lines.push(`${(r.ms / 1000).toFixed(1)} s, round ${r.round}`);
    }
    ok(
      `${OLD.name} and this release as validators of one network: 12 blocks signed by all four, the same on every node; and when two validators of this release come back to two older ones that are locked, the chain goes on and nobody signs twice (${lines.join('; ')})`,
    );
  }

  console.log(`\nAll ${n} checks passed.`);
  fs.rmSync(root, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
