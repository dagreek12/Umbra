'use strict';
/*
 * A node's data folder as release 0.6.2 leaves it, taken over by this release.
 *
 * It needs the code of 0.6.2 next to this one, which the repository has in its history:
 *
 *   mkdir /tmp/umbra-062 && git archive eaf63f4 app | tar -x -C /tmp/umbra-062
 *   node tools/upgrade-from-062.js old    /tmp/umbra-062/app /tmp/upgrade   # 0.6.2 runs 51 blocks
 *   node tools/upgrade-from-062.js new    . /tmp/upgrade                    # this release opens the folder
 *   node tools/upgrade-from-062.js replay . /tmp/upgrade                    # and applies every block again
 *
 * And going back, on a second folder, while no new rule has switched on:
 *
 *   node tools/upgrade-from-062.js old   /tmp/umbra-062/app /tmp/back
 *   node tools/upgrade-from-062.js quiet . /tmp/back                        # this release, signalling for nothing
 *   node tools/blocks-to-format1.js /tmp/back/v0                           # blocks back in the older record format (1.4.6+)
 *   node tools/upgrade-from-062.js back  /tmp/umbra-062/app /tmp/back       # 0.6.2 opens the folder again
 *   node tools/upgrade-from-062.js forth . /tmp/back                        # and this release once more
 *
 * A node of 0.6.2 that starts from a checkpoint which this release serves (it asks for the
 * state as one text): on the second folder, where no new rule is in force, it gets the
 * state and follows; on the first, where they are, it is told there is none for it.
 *
 *   node tools/upgrade-from-062.js serve . /tmp/back /tmp/umbra-062/app
 *   node tools/upgrade-from-062.js serve . /tmp/upgrade /tmp/umbra-062/app
 *
 * And a network whose two validators run different releases, as every network has while
 * its operators update one after another: they make blocks together (each block needs
 * both), pass payments to each other, and the rules of 1.0.0 do not switch on while only
 * half the stake asks for them.
 *
 *   node tools/upgrade-from-062.js mixed . /tmp/mixed /tmp/umbra-062/app
 *
 * (UMBRA_TEST_CRYPTO=1 for all of them on a Node without ML-DSA and without the noble packages.)
 *
 * What 0.6.2 leaves behind: snapshots of one JSON text each, a block after the last of them,
 * receipts in its file of unclaimed ones, an unstake still waiting, a pay ledger with
 * customers in it, and a network whose rules are those of 0.6.2. What this release must
 * do with it: arrive at the same state root, claim the receipts, switch the four rules of
 * 1.0.0 on by signalling, take the open pay period over, give the unstaked coins back at
 * the height 0.6.2 promised, write snapshots in the new form, and get every state root
 * again when it applies the blocks from the genesis.
 */
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const [phase, appArg, root, olderArg] = process.argv.slice(2);
const PHASES = ['old', 'new', 'replay', 'quiet', 'back', 'forth', 'serve', 'older-client', 'mixed', 'mixed-older'];
if (!PHASES.includes(phase) || !appArg || !root || ((phase === 'serve' || phase === 'mixed') && !olderArg)) {
  console.error(
    'usage: node tools/upgrade-from-062.js old|new|replay <app folder> <test folder>   (see the top of this file)',
  );
  process.exit(2);
}
const app = path.resolve(appArg);
const req = (m) => require(path.join(app, m));
const C = req('src/core/crypto');
const { UmbraEngine } = req('src/core/engine');
const { Chain, DECIMALS, signReceipt, epochOf } = req('src/core/chain');
const { Keystore, newKeypair, serializePlain, deserializePlain } = req('src/core/wallet');
const U = req('src/core/upgrades');
const { PARAMS } = req('src/core/params');

const PASS = 'upgrade test passphrase';
// the rules that came with 1.0.0
const NEWER = ['unstake-wait', 'key-leaves', 'pay-leaves', 'fee-by-size'];
const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(40);
  }
  throw new Error('timed out waiting for: ' + what);
}
const file = (name) => path.join(root, name);
const readJson = (name) => JSON.parse(fs.readFileSync(file(name), 'utf8'));
const sid = () => require('crypto').randomBytes(16).toString('hex');
const findSnapDir = (dir) => {
  // wherever this version keeps them
  const found = [];
  const walk = (d, depth) => {
    for (const x of fs.readdirSync(d, { withFileTypes: true })) {
      if (x.isDirectory()) {
        if (x.name === 'snapshots') found.push(path.join(d, x.name));
        else if (depth < 4) walk(path.join(d, x.name), depth + 1);
      }
    }
  };
  walk(dir, 0);
  return found[0];
};

function engine(dir, genesis, port, more = {}) {
  return new UmbraEngine(dir, {
    ...more,
    mode: 'network',
    blockMs: FAST.blockMs,
    snapshotEvery: 10,
    segmentSize: 10, // (so that there are checkpoints, which come at the ends of segments)
    vpnServerExec: async (cmd) => (cmd === 'ip' ? 'default via 192.0.2.1 dev eth0 proto dhcp' : ''),
    network: { genesis, port, host: '127.0.0.1', seeds: [], timeouts: FAST.timeouts, blockMs: FAST.blockMs },
  });
}
const tipInfo = (e, h) => {
  const b = e.chain.getBlock(h);
  return { height: h, hash: b.hash, stateRoot: b.stateRoot || (b.header && b.header.stateRoot) };
};

(async () => {
  await C.init();
  console.log(`${phase}: ${req('package.json').version}, crypto ${C.provider().name}, node ${process.version}`);
  const port = 28800 + Math.floor(Math.random() * 300);

  if (phase === 'old') {
    fs.mkdirSync(root, { recursive: true });
    const dir = file('v0');
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    const custs = Array.from({ length: 4 }, () => newKeypair());
    fs.writeFileSync(file('customers.json'), JSON.stringify(custs.map(serializePlain)));
    const genesis = Chain.buildGenesis({
      chainId: 'umbra-upgrade',
      timestamp: Date.now(),
      founder: kp.address,
      founderPubKey: rec.publicKey,
      bootstrap: [
        {
          address: kp.address,
          pubKey: rec.publicKey,
          webhost: { endpoint: `127.0.0.1:${port}`, kemPub: rec.kemPublicKey },
        },
      ],
      sites: ['https://www.wikipedia.org'],
      // the rules of a 0.6.2 network, and upgrades that take 25 blocks instead of a day (a
      // webhost claims in the second half of a period: the switch is to fall inside one)
      params: {
        serviceEpoch: 20,
        serviceGrace: 3,
        features: U.standardFeatures(),
        upgradeWindow: 10,
        upgradeThreshold: 80,
        upgradeDelay: 15,
      },
    });
    fs.writeFileSync(file('genesis.json'), JSON.stringify(genesis));
    const e = engine(dir, genesis, port);
    await e.init();
    e.unlock(PASS);
    const me = e.wallet.address;
    const st = () => e.chain.state;
    const P = e.chain.params;
    await waitFor(() => e.chain.height >= 3, 20000, 'height 3');

    // customers with coins (two of them send a payment, so the chain has their keys), new accounts
    for (const c of custs) e.send({ to: c.address, amount: 300 });
    const friends = [1, 2, 3].map((i) => 'umb1' + i.toString(16).padStart(2, '0').repeat(20));
    for (const f of friends) e.send({ to: f, amount: 5 });
    await waitFor(() => custs.every((c) => st().bal(c.address) === 300 * DECIMALS), 20000, 'customers funded');
    e.stake({ amount: 1000 });
    const rcpt = (c, epoch, bytes) => signReceipt(c, { chainId: e.chainId, host: me, sid: sid(), epoch, bytes });

    // period 0 (blocks 0-19): four customers, three receipts each, as tunnels made them
    assert.equal(epochOf(e.chain.height + 1, P), 0, 'still in the first period');
    for (const c of custs) for (let i = 0; i < 3; i++) e.mesh.emit('receipt', rcpt(c, 0, 1000 + i));
    await waitFor(
      () => e.receipts.size === 0 && st().service[0] && Object.keys(st().service[0].clients).length === 4,
      20000,
      'claims of period 0',
    );
    assert.equal(Object.keys(st().service[0].sids).length, 12, 'the older rule keeps every receipt id');
    const before = st().bal(me);
    await waitFor(() => e.chain.height >= 24, 30000, 'the pay-out of period 0');
    assert.ok(!st().service[0], 'period 0 is paid out');
    ok(
      `0.6.2: period 0 claimed (12 receipts of 4 customers) and paid out by block ${e.chain.height} (webhost ${before / DECIMALS} -> ${st().bal(me) / DECIMALS} UMB)`,
    );

    // period 2 (blocks 40-59): two customers claimed, an unstake, then two customers' receipts
    // left unclaimed in the file, and a stop between two snapshots
    await waitFor(() => e.chain.height >= 41, 60000, 'period 2');
    for (const c of custs.slice(0, 2)) for (let i = 0; i < 3; i++) e.mesh.emit('receipt', rcpt(c, 2, 2000 + i));
    await waitFor(
      () => e.receipts.size === 0 && st().service[2] && Object.keys(st().service[2].clients).length === 2,
      20000,
      'claims of period 2',
    );
    e.unstake({ amount: 400 });
    await waitFor(() => st().unbonding.length === 1, 20000, 'the unstake');
    const unb = { ...st().unbonding[0] };
    await waitFor(() => e.chain.height >= 47, 20000, 'height 47');
    for (const c of custs.slice(2)) for (let i = 0; i < 3; i++) e.mesh.emit('receipt', rcpt(c, 2, 3000 + i));
    e._saveReceipts();
    const h = e.chain.height;
    await e.stop();
    const tip = tipInfo(e, h);
    const left = JSON.parse(fs.readFileSync(path.join(dir, 'service-receipts.json'), 'utf8'));
    assert.equal(left.length, 6, 'six receipts wait in the older file');
    const snapDir = findSnapDir(dir);
    const snaps = fs.readdirSync(snapDir).sort();
    assert.ok(snaps.length && snaps.every((x) => x.endsWith('.json')), 'snapshots as one JSON text each');
    assert.ok(h % 10 !== 0, 'stopped between two snapshots');
    const bal = {};
    for (const a of [me, ...custs.map((c) => c.address), ...friends]) bal[a] = st().bal(a);
    fs.writeFileSync(
      file('info.json'),
      JSON.stringify({ port, me, tip, bal, friends, unb, stake: st().stakes.get(me), snaps, service: st().service }),
    );
    ok(
      `0.6.2 stopped at block ${h}: snapshots ${snaps.join(', ')}; an unstake of 400 UMB waiting until block ${unb.release}; 6 receipts unclaimed; ledger of period 2 holds ${Object.keys(st().service[2].clients).length} customers`,
    );
    process.exit(0);
  }

  // Two validators, one on 0.6.2 (a process of its own) and one on this release.
  if (phase === 'mixed' || phase === 'mixed-older') {
    const me = phase === 'mixed' ? 'b' : 'a';
    if (me === 'b') {
      fs.rmSync(root, { recursive: true, force: true });
      fs.mkdirSync(root, { recursive: true });
    }
    const dir = file('mixed-' + me);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    const myPort = me === 'b' ? port : +readJson('mixed-b.json').port + 1;
    fs.writeFileSync(
      file(`mixed-${me}.json`),
      JSON.stringify({ address: kp.address, publicKey: rec.publicKey, port: myPort }),
    );
    let child = null;
    let out = '';
    if (me === 'b') {
      const { spawn } = require('child_process');
      child = spawn(process.execPath, [__filename, 'mixed-older', path.resolve(olderArg), root], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      child.stdout.on('data', (b) => (out += b));
      child.stderr.on('data', (b) => (out += b));
      child.on('exit', (c) => {
        if (c !== 0) {
          console.log(out);
          console.error('FAILED: the 0.6.2 validator stopped with', c);
          process.exit(1);
        }
      });
      await waitFor(() => fs.existsSync(file('mixed-a.json')), 30000, 'the 0.6.2 validator');
      const a = readJson('mixed-a.json');
      const genesis = Chain.buildGenesis({
        chainId: 'umbra-mixed',
        timestamp: Date.now(),
        founder: kp.address,
        founderPubKey: rec.publicKey,
        // half the stake each: every block needs both of them
        bootstrap: [
          { address: kp.address, pubKey: rec.publicKey },
          { address: a.address, pubKey: a.publicKey },
        ],
        sites: [],
        params: {
          features: ['pay-holders', 'shared-accounts', 'memos', 'strict-blocks', 'proposer-rotation'],
          upgradeWindow: 10,
          upgradeThreshold: 80,
          upgradeDelay: 15,
        },
      });
      fs.writeFileSync(file('mixed-genesis.json'), JSON.stringify(genesis));
    }
    await waitFor(() => fs.existsSync(file('mixed-genesis.json')), 30000, 'the genesis');
    const genesis = readJson('mixed-genesis.json');
    const other = readJson(`mixed-${me === 'b' ? 'a' : 'b'}.json`);
    const e = new UmbraEngine(dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      network: {
        genesis,
        port: myPort,
        host: '127.0.0.1',
        seeds: [`127.0.0.1:${other.port}`],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
      },
    });
    await e.init();
    e.unlock(PASS);
    const st = () => e.chain.state;
    if (me === 'a') {
      // pay something back once coins arrive, then report the chain at block 45
      await waitFor(() => st().bal(kp.address) >= 1000 * DECIMALS, 90000, 'coins from the other validator');
      e.send({ to: 'umb1' + 'a1'.repeat(20), amount: 7 });
      e.send({ to: other.address, amount: 100 });
      await waitFor(() => e.chain.height >= 45, 120000, 'block 45');
      fs.writeFileSync(
        file('mixed-a-done.json'),
        JSON.stringify({
          tip: tipInfo(e, 45),
          bal: st().bal('umb1' + 'a1'.repeat(20)),
          active: Object.keys(st().upgrades.active || {}),
        }),
      );
      await waitFor(() => fs.existsSync(file('mixed-b-done.json')), 60000, 'the other validator');
      await e.stop();
      process.exit(0);
    }
    await waitFor(() => e.chain.height >= 3, 60000, 'the first blocks, made by both');
    e.send({ to: other.address, amount: 1000 });
    for (let i = 0; i < 5; i++) e.send({ to: 'umb1' + String(i).padStart(2, '0').repeat(20), amount: 3 });
    await waitFor(() => fs.existsSync(file('mixed-a-done.json')), 150000, 'block 45 on the 0.6.2 validator');
    const a = readJson('mixed-a-done.json');
    await waitFor(() => e.chain.height >= 45, 30000, 'block 45');
    assert.deepEqual(tipInfo(e, 45), a.tip, 'the same block 45 on both validators');
    assert.equal(st().bal('umb1' + 'a1'.repeat(20)), 7 * DECIMALS, "the 0.6.2 validator's payment");
    assert.equal(a.bal, 7 * DECIMALS);
    for (let i = 0; i < 5; i++) assert.equal(st().bal('umb1' + String(i).padStart(2, '0').repeat(20)), 3 * DECIMALS);
    const proposers = new Set();
    let signalled = 0;
    for (let h = 1; h <= 45; h++) {
      const b = e.chain.getBlock(h);
      proposers.add(b.proposer);
      if (b.signal & (1 << U.FEATURES['pay-leaves'].bit)) signalled++;
    }
    assert.equal(proposers.size, 2, 'both validators proposed blocks');
    const newer = [...NEWER];
    const u = st().upgrades;
    assert.ok(
      !newer.some((x) => (u.active || {})[x] !== undefined || (u.pending || {})[x] !== undefined),
      'no new rule on its way',
    );
    ok(
      `two validators, one on 0.6.2 and one on ${req('package.json').version}, made 45 blocks together (each proposed some, each block needed both), with payments sent through each; ${signalled} of 45 blocks asked for the rules of 1.0.0, short of the 80% that switches them on, and none is on its way`,
    );
    fs.writeFileSync(file('mixed-b-done.json'), '{}');
    await new Promise((r) => {
      child.on('exit', r);
    });
    await e.stop();
    process.exit(0);
  }

  const info = readJson('info.json');
  const genesis = readJson('genesis.json');
  const custs = readJson('customers.json').map(deserializePlain);

  if (phase === 'new') {
    const dir = file('v0');
    const e = engine(dir, genesis, info.port);
    const st = () => e.chain.state;
    await e.init();
    e.unlock(PASS);
    // read back before a block is made (the chain is opened by unlock; blocks come from timers)
    assert.equal(e.chain.height, info.tip.height);
    assert.ok(
      e.chain.height >= info.tip.height,
      `the chain is at ${e.chain.height}, 0.6.2 left it at ${info.tip.height}`,
    );
    assert.deepEqual(
      tipInfo(e, info.tip.height),
      info.tip,
      'the same block and state root at the height 0.6.2 stopped at',
    );
    if (e.chain.height === info.tip.height) {
      for (const [a, v] of Object.entries(info.bal)) assert.equal(st().bal(a), v, 'balance of ' + a);
      assert.deepEqual(st().unbonding, [info.unb]);
      assert.equal(st().stakes.get(info.me), info.stake);
      assert.deepEqual(JSON.parse(JSON.stringify(st().service)), info.service, 'the pay ledger as 0.6.2 left it');
    }
    const from = Math.max(...info.snaps.map((x) => Number(x.replace(/\D/g, ''))).filter((x) => x <= info.tip.height));
    ok(
      `1.0.0 opened the folder: block ${info.tip.height} and its state root are the ones 0.6.2 left (its snapshot of block ${from}, one JSON text, then blocks ${from + 1}-${info.tip.height} applied again under the older rules)`,
    );
    assert.equal(e.receipts.size, 2, 'of six receipts in the older file, one per customer and period is kept');
    const me = e.wallet.address;
    const P = e.chain.params;
    const on = (name) => U.isOn(st().upgrades, name, e.chain.height + 1);
    assert.ok(!NEWER.some(on));

    // period 2 goes on under the older rule: the two receipts are claimed, the period paid out
    await waitFor(
      () => st().service[2] && Object.keys(st().service[2].clients).length === 4,
      20000,
      'the receipts from the older file claimed',
    );
    assert.equal(e.receipts.size, 0);
    ok('the receipts 0.6.2 had not claimed yet were claimed by 1.0.0, one per customer');
    const rcpt = (c, epoch, bytes) => signReceipt(c, { chainId: e.chainId, host: me, sid: sid(), epoch, bytes });

    // period 3 (blocks 60-79) starts under the older rule: two customers claimed before the
    // switch at block 75 (a webhost's node claims in the second half of a period)
    await waitFor(() => e.chain.height >= 69, 60000, 'the second half of period 3');
    assert.ok(!st().service[2], 'period 2 was paid out under the older rule');
    assert.equal(epochOf(e.chain.height + 1, P), 3);
    for (const c of custs.slice(0, 2)) e._onReceipt(rcpt(c, 3, 5000));
    await waitFor(
      () => (st().service[3] && Object.keys(st().service[3].clients).length === 2) || on('pay-leaves'),
      20000,
      'claims before the switch',
    );
    assert.ok(
      st().service[3] && Object.keys(st().service[3].clients).length === 2,
      'two customers counted under the older rule',
    );
    await waitFor(() => NEWER.every(on), 60000, 'the rules of 1.0.0');
    const at = {};
    for (const name of NEWER) at[name] = st().upgrades.active[name] ?? st().upgrades.pending[name];
    await waitFor(() => U.isOn(st().upgrades, 'pay-leaves', st().height), 20000, 'a block under the new rules');
    assert.deepEqual(st().service, {}, 'the older ledger is gone');
    assert.deepEqual(st().payHosts(3, custs[0].address), [me], 'a customer counted before the switch still counts');
    assert.equal(st().payCount(3), 2);
    assert.equal(st().payCountOf(3, me), 2);
    ok(
      `the four rules of 1.0.0 switched on by signalling on the upgraded chain (${JSON.stringify(at)}); the ledger of the open period was taken over: 2 customers`,
    );

    // after the switch: a second receipt of a counted customer is not kept, two more are claimed
    assert.equal(e._onReceipt(rcpt(custs[0], 3, 6000)), false, 'already counted for this webhost in this period');
    for (const c of custs.slice(2)) assert.equal(e._onReceipt(rcpt(c, 3, 7000)), true);
    await waitFor(() => st().payCount(3) === 4, 20000, 'claims after the switch');
    assert.equal(e.receipts.size, 0, 'receipts are dropped once the chain counts them');
    ok('after the switch: two more customers claimed (4 counted), a second receipt of a counted customer refused');

    // the unstake made under 0.6.2 keeps its two minutes; one made now waits 21 days
    const due = info.unb.release;
    assert.ok(e.chain.height < due, 'the older unstake is still waiting');
    e.unstake({ amount: 100 });
    await waitFor(() => st().waiting === 100 * DECIMALS, 20000, 'an unstake under the new rule');
    await waitFor(() => e.chain.height >= due, 60000, 'the release of the older unstake');
    assert.deepEqual(st().unbonding, [], 'released at the height 0.6.2 gave it');
    assert.equal(st().waiting, 100 * DECIMALS, 'the new one waits');
    ok(
      `the 400 UMB unstaked under 0.6.2 came back at block ${due} as promised; 100 UMB unstaked after the switch wait ${P.unbondingBlocks} blocks`,
    );

    // period 3 is paid out and cleared
    const before = st().bal(me);
    await waitFor(() => e.chain.height >= 84, 60000, 'the pay-out of period 3');
    assert.equal(st().payCount(3), 0, 'period 3 is cleared');
    assert.deepEqual(st().payHosts(3, custs[0].address), []);
    assert.equal(st().totalSupply(), PARAMS.TOTAL_SUPPLY);
    const snapDir = findSnapDir(dir);
    // (a snapshot is written off the main thread, and the oldest one goes when the newest is
    // whole: on a slow disk the one for block 80 can still be on its way at block 84)
    await waitFor(
      () => !fs.readdirSync(snapDir).some((x) => x.endsWith('.tmp')),
      30000,
      'the newest snapshot to be on disk',
    );
    const snaps = fs.readdirSync(snapDir).sort();
    assert.ok(
      snaps.includes('keys.bin') && snaps.some((x) => x.endsWith('.jsonl')),
      'snapshots in two files: ' + snaps.join(', '),
    );
    assert.ok(!snaps.some((x) => x.endsWith('.json')), 'the older snapshots made way: ' + snaps.join(', '));
    ok(
      `period 3 paid out under the new rule and cleared (webhost ${before / DECIMALS} -> ${st().bal(me) / DECIMALS} UMB); supply exact; snapshots now ${snaps.join(', ')}`,
    );
    await waitFor(() => e.chain.height >= 87 && e.chain.height % 10 !== 0, 20000, 'a height between snapshots');
    const h = e.chain.height;
    await e.stop();
    fs.writeFileSync(
      file('final.json'),
      JSON.stringify({ tip: tipInfo(e, h), bal: st().bal(me), waiting: st().waiting }),
    );

    // once more from the new snapshot
    const e2 = engine(dir, genesis, info.port);
    await e2.init();
    e2.unlock(PASS);
    assert.equal(e2.chain.height, h);
    assert.deepEqual(tipInfo(e2, h), readJson('final.json').tip);
    assert.equal(e2.chain.state.payCount(3), 0);
    await waitFor(() => e2.chain.height >= h + 3, 20000, 'three more blocks');
    await e2.stop();
    ok(`restarted from a snapshot in the new form at block ${h}, three more blocks made`);
    process.exit(0);
  }

  // Going back. This release runs the folder for a while without signalling for anything
  // (so no rule switches on), the older release opens it again, then this one once more.
  if (phase === 'quiet' || phase === 'back' || phase === 'forth') {
    const dir = file('v0');
    const last = phase === 'quiet' ? info.tip : readJson('back.json').tip;
    const e = engine(dir, genesis, info.port, { noSignal: 'all' });
    await e.init();
    e.unlock(PASS);
    assert.ok(e.chain.height >= last.height, `opened at block ${e.chain.height}, left at ${last.height}`);
    assert.deepEqual(tipInfo(e, last.height), last, 'the same block where the other release stopped');
    const opened = e.chain.height;
    const to = (Math.floor(last.height / 10) + 2) * 10 + 3; // two snapshots further, and three blocks
    await waitFor(() => e.chain.height >= to, 60000, 'block ' + to);
    const h = e.chain.height;
    await e.stop();
    const names = fs.readdirSync(findSnapDir(dir)).sort();
    fs.writeFileSync(file('back.json'), JSON.stringify({ tip: tipInfo(e, h) }));
    const u = e.chain.state.upgrades;
    assert.ok(
      !NEWER.some((x) => (u.active || {})[x] !== undefined || (u.pending || {})[x] !== undefined),
      'none of the new rules is on its way',
    );
    ok(
      `${req('package.json').version} opened the folder at block ${opened} (left at ${last.height} by the other release), made blocks to ${h}, no new rule on its way; snapshots: ${names.join(', ')}`,
    );
    process.exit(0);
  }

  // A node of 0.6.2 starting from a checkpoint this release serves.
  if (phase === 'serve') {
    const dir = file('v0');
    const e = engine(dir, genesis, info.port, { noSignal: 'all' });
    await e.init();
    e.unlock(PASS);
    const newer = NEWER.filter((x) => U.isOn(e.chain.state.upgrades, x, e.chain.height + 1));
    const from = e.chain.height;
    await waitFor(() => (e.checkpoint().height || 0) >= from + 10, 60000, 'a checkpoint in the new form');
    const cp = e.checkpoint();
    const older = path.resolve(olderArg);
    const client = file('older');
    fs.rmSync(client, { recursive: true, force: true });
    fs.writeFileSync(
      file('serve.json'),
      JSON.stringify({ checkpoint: cp.checkpoint, port: info.port, expect: newer.length ? 'refused' : 'served' }),
    );
    const { spawn } = require('child_process');
    const child = spawn(process.execPath, [__filename, 'older-client', older, root], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (b) => (out += b));
    child.stderr.on('data', (b) => (out += b));
    const code = await new Promise((r) => {
      child.on('exit', r);
    });
    if (code !== 0) {
      console.log(out);
      throw new Error('the 0.6.2 node failed');
    }
    const r = readJson('older.json');
    if (newer.length) {
      assert.match(r.error, /doesn't keep a snapshot/);
      assert.ok(
        !fs.existsSync(path.join(client, 'db', 'snapshots')) ||
          !fs.readdirSync(path.join(client, 'db', 'snapshots')).length,
      );
      ok(
        `with ${newer.join(', ')} in force, a node of 0.6.2 asking for the state at checkpoint ${cp.height} was told there is none for it (it said: "${r.error}") and wrote nothing`,
      );
    } else {
      assert.ok(r.tip.height >= cp.height + 5);
      assert.deepEqual(tipInfo(e, r.tip.height), r.tip, 'the 0.6.2 node is on the same chain');
      ok(
        `a node of 0.6.2 started from checkpoint ${cp.height}, served by this release as one text (0.6.2 stored it as ${r.text} bytes), checked it, and followed to block ${r.tip.height} on the same chain (catch-up from a node of this release)`,
      );
    }
    await e.stop();
    process.exit(0);
  }
  if (phase === 'older-client') {
    // (run by 'serve', with the code of 0.6.2)
    const sv = readJson('serve.json');
    const dir = file('older');
    const { stateSync } = req('scripts/lib/state-sync');
    const seeds = [`127.0.0.1:${sv.port}`];
    let text = 0;
    try {
      await stateSync({
        dataDir: dir,
        genesis,
        seeds,
        checkpoint: sv.checkpoint,
        segmentSize: 10,
        timeoutMs: sv.expect === 'refused' ? 15000 : 180000,
        log: (m) => console.log('  0.6.2:', m),
      });
    } catch (err) {
      if (sv.expect !== 'refused') throw err;
      fs.writeFileSync(file('older.json'), JSON.stringify({ error: err.message }));
      process.exit(0);
    }
    if (sv.expect === 'refused') throw new Error('0.6.2 got a state it cannot follow');
    const snaps = fs.readdirSync(findSnapDir(dir));
    text = fs.statSync(
      path.join(
        findSnapDir(dir),
        snaps.find((x) => x.endsWith('.json')),
      ),
    ).size;
    new Keystore(dir).create(PASS);
    const n = new UmbraEngine(dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      segmentSize: 10,
      network: { genesis, port: sv.port + 7, host: '127.0.0.1', seeds, timeouts: FAST.timeouts, blockMs: FAST.blockMs },
    });
    await n.init();
    n.unlock(PASS);
    const start = +sv.checkpoint.split(':')[0];
    await waitFor(() => n.chain.height >= start + 5, 60000, 'catching up from a node of the newer release');
    const h = n.chain.height;
    fs.writeFileSync(file('older.json'), JSON.stringify({ tip: tipInfo(n, h), text }));
    await n.stop();
    process.exit(0);
  }

  if (phase === 'replay') {
    // the blocks alone: every one of them applied again by the new code, the older rules
    // for the first 64, the switch, the new rules after it
    const final = readJson('final.json');
    const dir = file('replay');
    fs.rmSync(dir, { recursive: true, force: true });
    fs.cpSync(file('v0'), dir, { recursive: true });
    const snapDir = findSnapDir(dir);
    for (const x of fs.readdirSync(snapDir)) fs.rmSync(path.join(snapDir, x));
    const t0 = Date.now();
    const e = engine(dir, genesis, info.port + 1);
    await e.init();
    e.unlock(PASS);
    const replayed = e.chain.height;
    assert.ok(replayed >= final.tip.height, `replayed to ${replayed}`);
    assert.deepEqual(tipInfo(e, final.tip.height), final.tip);
    assert.deepEqual(tipInfo(e, info.tip.height), info.tip);
    await e.stop();
    ok(
      `without any snapshot: ${replayed} blocks applied again from the genesis in ${Date.now() - t0} ms, every state root as recorded (0.6.2's blocks, the switch, 1.0.0's blocks)`,
    );
    process.exit(0);
  }
})().catch((e) => {
  console.error('FAILED:', e && e.stack ? e.stack : e);
  process.exit(1);
});
