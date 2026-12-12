'use strict';
/* Headless self-test of the Umbra core. Run: npm test */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { UmbraEngine } = require('../src/core/engine');
const C = require('../src/core/crypto');
const { Chain, PARAMS, DECIMALS, RESERVE_ADDRESS, signTx, signVote, txId, signReceipt, headerOf, verifyStateProof } = require('../src/core/chain');
const { newKeypair } = require('../src/core/wallet');
const { BlockStore } = require('../src/storage/blockstore');
const { LightClient } = require('../src/light/client');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-test-'));
const PASS = 'correct horse battery staple';
let n = 0;
const ok = (msg) => console.log(`  ✓ ${++n}. ${msg}`);

(async () => {
  const e = new UmbraEngine(dir, { autostart: false });
  const st = await e.init();
  console.log(`crypto provider: ${st.crypto.provider} | ${st.crypto.sig} | ${st.crypto.kem}`);
  assert.equal(st.phase, 'setup');

  assert.throws(() => e.setup('short'), /at least 10/);
  e.setup(PASS);
  ok('founder keystore + genesis created');

  const o0 = e.overview();
  assert.equal(o0.supply, 1_000_000_000);
  assert.equal(o0.founder.balance, 100_000_000);
  assert.equal(o0.reserve, 860_000_000);
  assert.equal(o0.validators.length, 4);
  ok('genesis: 1,000,000,000 supply, 100,000,000 in founder wallet, 860M reserve, 4x10M bootstrap stake');

  const ks = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'), 'utf8'));
  // No 16-byte piece of the secret key may appear in the file. (An expanded ML-DSA key
  // starts with rho, which is public, so for those the first 32 bytes are skipped.)
  const skHex = Buffer.from(e.founder.secretKey).toString('hex');
  const ksText = JSON.stringify(ks);
  const from = skHex.length > 128 ? 64 : 0;
  for (let i = from; i + 32 <= skHex.length; i += 32) assert.ok(!ksText.includes(skHex.slice(i, i + 32)), 'secret key bytes found in the keystore');
  ok('founder secret key is only stored encrypted (scrypt + AES-256-GCM)');

  const produce = (k) => { for (let i = 0; i < k; i++) e.tryProduce(); };
  produce(5);
  assert.equal(e.chain.height, 5);
  ok('PoS proposers selected by stake and blocks signed/verified');

  const friend = newKeypair();
  e.send({ to: friend.address, amount: 1234.5 });
  e.stake({ amount: 10_000_000 });
  produce(1);
  let o = e.overview();
  assert.equal(o.founder.staked, 10_000_000);
  assert.ok(Math.abs(o.founder.balance - (100_000_000 - 1234.5 - 10_000_000 - 0.002)) < 1e-6);
  assert.equal(e.chain.state.bal(friend.address), 1234.5 * DECIMALS);
  ok('transfer + stake from founder wallet applied with fees');

  e.registerWebhost({ endpoint: 'me.umbra.devnet:7447' });
  produce(1);
  e.addSite({ url: 'https://www.example.org' });
  produce(1);
  o = e.overview();
  assert.ok(o.founder.isWebhost);
  assert.ok(o.sites.some((s) => s.url === 'https://www.example.org'));
  ok('founder registered as webhost and added a site to the registry');

  assert.throws(() => e.addSite({ url: 'ftp://nope' }), /bad url/);
  assert.throws(() => e.send({ to: friend.address, amount: 200_000_000 }), /insufficient/);
  const forged = signTx({ type: 'transfer', to: friend.address, amount: 5 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, friend, e.chainId);
  forged.from = e.founder.address; // steal from founder with friend's key
  assert.throws(() => e.chain.submitTx(forged), /pubKey does not match|tx id mismatch/);
  ok('rejects bad URLs, overspends and forged-sender transactions');

  produce(60);
  o = e.overview();
  assert.equal(o.supply, 1_000_000_000);
  assert.ok(o.founder.blocksProposed > 0, 'founder validator should win some slots');
  ok(`supply invariant holds after ${e.chain.height} blocks; your validator proposed ${o.founder.blocksProposed}`);

  e.unstake({ amount: 50_000 });
  produce(1);
  const before = e.chain.state.bal(e.founder.address);
  produce(PARAMS.UNBONDING_BLOCKS + 1);
  assert.ok(e.chain.state.bal(e.founder.address) >= before + 50_000 * DECIMALS);
  ok('unstake releases after unbonding period');

  // mesh: run ticks and confirm encounter-triggered tunnels with verified frames
  for (let i = 0; i < 400; i++) e.mesh.tick();
  const ms = e.mesh.stats;
  assert.ok(ms.coverLoads > 0 && ms.encounters > 0 && ms.tunnelsOpened > 0, JSON.stringify(ms));
  assert.ok(ms.framesVerified > 0 && ms.frameFailures === 0);
  ok(`mesh: ${ms.coverLoads} decoy loads, ${ms.encounters} encounters, ${ms.tunnelsOpened} tunnels, ${ms.framesVerified} encrypted frames verified`);

  // database: snapshots, restart, crash recovery
  while (e.chain.height < 205) produce(1);
  const tipHeight = e.chain.height;
  e.stop();
  assert.ok(new BlockStore(path.join(dir, 'db')).latestSnapshot(), 'snapshot written');
  const segs = fs.readdirSync(path.join(dir, 'db', 'blocks')).filter((f) => /^seg-\d+\.log$/.test(f)).sort();
  fs.appendFileSync(path.join(dir, 'db', 'blocks', segs[segs.length - 1]), Buffer.from([0, 0, 9, 9, 1, 2, 3])); // simulate a torn write
  const e2 = new UmbraEngine(dir, { autostart: false });
  await e2.init();
  assert.throws(() => e2.unlock('wrong passphrase!!'), /wrong passphrase/);
  e2.unlock(PASS);
  assert.equal(e2.chain.height, tipHeight);
  ok(`block database: restart from snapshot at #200 + replay to #${tipHeight}; torn write at the end of the log was repaired`);

  const all = [];
  for (let h = 0; h <= e2.chain.height; h++) all.push(JSON.parse(JSON.stringify(e2.chain.getBlock(h))));
  const t = JSON.parse(JSON.stringify(all));
  const victim = t.find((b) => b.txs && b.txs.some((x) => x.type === 'transfer'));
  victim.txs.find((x) => x.type === 'transfer').amount = 999_999 * DECIMALS;
  assert.throws(() => Chain.fromBlocks(t));
  const t2 = JSON.parse(JSON.stringify(all));
  t2[3].sig = t2[4].sig;
  assert.throws(() => Chain.fromBlocks(t2));
  ok('tampered transaction or swapped block signature is detected');

  // signature pruning: old blocks lose their transaction signatures, the chain stays verifiable
  {
    const pdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-prune-'));
    const st = new BlockStore(pdir, { segmentSize: 20, keepSignatures: 50 });
    for (const b of all) st.append(JSON.parse(JSON.stringify(b)));
    const before = st.sizeBytes();
    while (st.pruneStep(e2.chain.height, 64 * 1024)) { /* a little at a time, as the node does */ }
    const cut = Math.floor((e2.chain.height - 50 + 1) / 20) * 20;
    assert.equal(st.prunedBelow(), cut);
    const txsAt = (h) => st.get(h).txs || [];
    const signedOld = all.slice(1, cut).some((b) => b.txs && b.txs.length);
    assert.ok(signedOld, 'test needs transactions in old blocks');
    for (let h = 1; h < cut; h++) assert.ok(txsAt(h).every((t) => t.sig === undefined), `block ${h} still has signatures`);
    for (let h = cut; h <= e2.chain.height; h++) assert.ok(txsAt(h).every((t) => typeof t.sig === 'string'), `block ${h} lost signatures too early`);
    assert.ok(st.sizeBytes() < before, 'pruning freed space');
    const pruned = []; for (let h = 0; h <= e2.chain.height; h++) pruned.push(st.get(h));
    st.close();
    // a node syncing from scratch, or replaying its own store, reaches the same state
    assert.equal(Chain.fromBlocks(JSON.parse(JSON.stringify(pruned))).state.root(), e2.chain.state.root());
    const reopened = new BlockStore(pdir, { segmentSize: 20, keepSignatures: 50 });
    assert.equal(reopened.count(), all.length);
    const re = new Chain(all[0], { store: reopened });
    re.replayStored();
    assert.equal(re.state.root(), e2.chain.state.root());
    reopened.close();
    // tampering with a pruned transaction, or a pruned block without its commit, is refused
    const ph = pruned.findIndex((b, h) => h > 0 && h < cut && b.txs && b.txs.some((x) => x.type === 'transfer'));
    const t3 = JSON.parse(JSON.stringify(pruned));
    t3[ph].txs.find((x) => x.type === 'transfer').amount = 999_999 * DECIMALS;
    assert.throws(() => Chain.fromBlocks(t3));
    const t4 = JSON.parse(JSON.stringify(pruned)); delete t4[ph].commit;
    assert.throws(() => Chain.fromBlocks(t4));
    // a new proposal can't carry a transaction without its signature
    const upto = Chain.fromBlocks(JSON.parse(JSON.stringify(pruned.slice(0, ph))));
    assert.throws(() => upto.validateProposal(JSON.parse(JSON.stringify(pruned[ph])), { checkClock: false }), /unsigned tx/);
    // a crash half way through pruning leaves a working store
    const cdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-prune-crash-'));
    const cs = new BlockStore(cdir, { segmentSize: 20, keepSignatures: 50 });
    for (const b of all) cs.append(JSON.parse(JSON.stringify(b)));
    cs.pruneStep(e2.chain.height, 1); // starts a segment, writes one block, stops
    assert.ok(fs.readdirSync(path.join(cdir, 'blocks')).some((f) => f.endsWith('.tmp')));
    cs.close(); // the "crash"
    const cs2 = new BlockStore(cdir, { segmentSize: 20, keepSignatures: 50 });
    assert.equal(cs2.count(), all.length);
    assert.ok(!fs.readdirSync(path.join(cdir, 'blocks')).some((f) => f.endsWith('.tmp')));
    assert.equal(cs2.get(5).hash, all[5].hash);
    cs2.close();
    // a database in the older single-file layout is converted on first open
    const ldir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-legacy-'));
    const lf = fs.openSync(path.join(ldir, 'blocks.log'), 'w'); const xf = fs.openSync(path.join(ldir, 'blocks.idx'), 'w');
    let off = 0;
    for (const b of all) {
      const d = Buffer.from(JSON.stringify(b)); const r = Buffer.alloc(4 + d.length); r.writeUInt32BE(d.length, 0); d.copy(r, 4);
      fs.writeSync(lf, r); const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(off), 0); fs.writeSync(xf, ib); off += r.length;
    }
    fs.closeSync(lf); fs.closeSync(xf);
    const ls = new BlockStore(ldir, { segmentSize: 20 });
    assert.equal(ls.count(), all.length);
    assert.equal(ls.get(all.length - 1).hash, all[all.length - 1].hash);
    assert.ok(!fs.existsSync(path.join(ldir, 'blocks.log')));
    ls.close();
    ok(`signature pruning: blocks below #${cut} kept without transaction signatures (${before - st.sizeBytes()} bytes freed); replay and sync from them reach the same state; tampering, a missing commit and unsigned proposals refused; crash mid-way and old layout handled`);
  }

  // Merkle proofs + light client
  const st2 = e2.chain.state;
  const pr = st2.proof('a:' + e2.wallet.address);
  assert.ok(verifyStateProof(e2.chain.tip.stateRoot, pr));
  assert.ok(!verifyStateProof(e2.chain.tip.stateRoot, { ...pr, value: { ...pr.value, b: pr.value.b + 1 } }));
  const lc = new LightClient(e2.chain.genesis);
  for (let h = 1; h <= e2.chain.height; h++) { const b = all[h]; lc.apply({ header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals }); }
  const got = lc.verifyProofs({ height: st2.height, items: [pr] });
  assert.equal(got.get('a:' + e2.wallet.address).b, st2.bal(e2.wallet.address));
  const lc2 = new LightClient(e2.chain.genesis);
  const forgedH = headerOf(all[1]); forgedH.stateRoot = 'ff'.repeat(32);
  assert.throws(() => lc2.apply({ header: forgedH, hash: all[1].hash, sig: all[1].sig, commit: all[1].commit }));
  ok(`light client followed ${lc.height} headers by commits alone and verified the wallet balance by Merkle proof; forged header rejected`);
  e2.stop();

  // downtime: a validator that stops signing is slashed 0.1% and jailed, then can unjail
  {
    const P = { livenessWindow: 10, minSignedPercent: 50, downtimeSlashBps: 10, jailBlocks: 5 };
    const ks = [0, 1, 2, 3].map(() => newKeypair());
    const g = Chain.buildGenesis({ chainId: 'downtime-test', timestamp: Date.now() - 1e6, founder: ks[0].address, founderPubKey: C.toHex(ks[0].publicKey), bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })), sites: [], params: P });
    const ch = new Chain(g);
    let ts = g.timestamp;
    const step = (online, txs = []) => {
      for (const tx of txs) ch.submitTx(tx);
      for (let r = 0; r < 50; r++) {
        const who = ch.expectedProposer(r);
        const signer = online.find((k) => k.address === who);
        if (!signer) continue;
        const b = ch.buildProposal(signer, r, (ts += 1000));
        b.commit = { round: r, sigs: online.filter((k) => ch.state.valSet().stakes.has(k.address)).map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, r, 'precommit', b.hash).sig })) };
        return ch.addBlock(b);
      }
      throw new Error('no online proposer');
    };
    const before = ch.state.stake(ks[3].address);
    let jailedAt = null;
    for (let i = 0; i < 12 && jailedAt === null; i++) { const r = step(ks.slice(0, 3)); if (r.jailedNow.length) jailedAt = ch.height; }
    assert.ok(jailedAt, 'validator should be jailed');
    assert.equal(ch.state.stake(ks[3].address), before - Math.floor(before * 0.001));
    assert.ok(!ch.state.validators().some(([a]) => a === ks[3].address));
    step(ks.slice(0, 3), [signTx({ type: 'transfer', to: ks[3].address, amount: DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, ks[0], g.chainId)]);
    assert.throws(() => ch.submitTx(signTx({ type: 'unjail', nonce: 1, fee: PARAMS.MIN_FEE }, ks[3], g.chainId)), /still jailed/);
    while (ch.height < jailedAt + P.jailBlocks) step(ks.slice(0, 3));
    step(ks.slice(0, 3), [signTx({ type: 'unjail', nonce: 1, fee: PARAMS.MIN_FEE }, ks[3], g.chainId)]);
    assert.ok(ch.state.validators().some(([a]) => a === ks[3].address));
    ok(`downtime: offline validator jailed at #${jailedAt} and slashed 0.1%; unjail refused early, accepted after ${P.jailBlocks} blocks`);
  }

  // block reward split: 60% to the proposer, 40% to the webhost pool paid by customer receipts
  {
    const P = { serviceEpoch: 10, serviceGrace: 2 };
    const ks = [newKeypair(), newKeypair()];
    const kem = C.provider().kem.keygen();
    const g = Chain.buildGenesis({ chainId: 'pool-test', timestamp: Date.now() - 1e6, founder: ks[0].address, founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k, i) => ({ address: k.address, pubKey: C.toHex(k.publicKey), webhost: i === 1 ? { endpoint: 'h:7447', kemPub: C.toHex(kem.publicKey) } : undefined })), sites: [], params: P });
    const ch = new Chain(g);
    let ts = g.timestamp;
    const step = (txs = []) => {
      for (const tx of txs) ch.submitTx(tx);
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(signer, 0, (ts += 1000));
      b.commit = { round: 0, sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })) };
      return { res: ch.addBlock(b), proposer: signer.address };
    };
    const host = ks[1];
    const alice = newKeypair(), bob = newKeypair(), poor = newKeypair();
    const before = ch.state.bal(ks[0].address);
    const r1 = step([signTx({ type: 'transfer', to: alice.address, amount: 500 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, ks[0], g.chainId), signTx({ type: 'transfer', to: bob.address, amount: 500 * DECIMALS, nonce: 2, fee: PARAMS.MIN_FEE }, ks[0], g.chainId), signTx({ type: 'transfer', to: host.address, amount: 10 * DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId)]);
    assert.equal(r1.res.toStaking, 1.2 * DECIMALS); assert.equal(r1.res.toPool, 0.8 * DECIMALS);
    const rc = (w, sid, extra = {}) => signReceipt(w, { chainId: g.chainId, host: host.address, sid, epoch: 0, bytes: 4096, ...extra });
    const sid = (n) => n.toString(16).padStart(32, '0');
    const claim = (n, receipts) => signTx({ type: 'service_claim', data: { receipts }, nonce: n, fee: PARAMS.MIN_FEE }, host, g.chainId);
    assert.throws(() => ch.submitTx(claim(1, [rc(poor, sid(9))])), /less than 100 UMB/);
    assert.throws(() => ch.submitTx(claim(1, [signReceipt(host, { chainId: g.chainId, host: host.address, sid: sid(8), epoch: 0, bytes: 1 })])), /invalid receipt/);
    assert.throws(() => ch.submitTx(signTx({ type: 'service_claim', data: { receipts: [rc(alice, sid(7))] }, nonce: 4, fee: PARAMS.MIN_FEE }, ks[0], g.chainId)), /only registered webhosts/);
    step([claim(1, [rc(alice, sid(1)), rc(bob, sid(2))])]);
    assert.throws(() => ch.submitTx(claim(2, [rc(alice, sid(1))])), /already claimed/);
    const hostBefore = ch.state.bal(host.address);
    let payout = null, stakingEarned = 0;
    while (!payout) { const { res, proposer } = step(); if (proposer === host.address) stakingEarned += res.toStaking + res.fees; if (res.payouts.length) payout = res.payouts[0]; }
    assert.equal(ch.height, 12);
    assert.equal(payout.host, host.address); assert.equal(payout.customers, 2);
    assert.equal(payout.amount, 9 * 0.8 * DECIMALS); // blocks 1-9 of epoch 0, all claimed by one webhost
    assert.equal(ch.state.bal(host.address) - hostBefore, payout.amount + stakingEarned);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    assert.ok(!ch.state.service[0]);
    ok(`reward split: 1.2 UMB to the proposer + 0.8 UMB to the webhost pool per block; webhost paid ${payout.amount / DECIMALS} UMB for 2 customer receipts; fake, duplicate and under-funded receipts refused`);
  }

  // founder vesting lock: part of the founder allocation unlocks linearly
  {
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({ chainId: 'lock-test', timestamp: Date.now() - 1e6, founder: ks[0].address, founderPubKey: C.toHex(ks[0].publicKey), bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })), sites: [], founderLock: { amount: 60_000_000 * DECIMALS, endHeight: 100 } });
    const ch = new Chain(g);
    const to = newKeypair().address;
    assert.throws(() => ch.submitTx(signTx({ type: 'transfer', to, amount: 45_000_000 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, ks[0], g.chainId)), /still vesting/);
    ch.submitTx(signTx({ type: 'transfer', to, amount: 40_000_000 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, ks[0], g.chainId));
    assert.equal(ch.state.locked(ks[0].address, 50), 30_000_000 * DECIMALS);
    assert.equal(ch.state.locked(ks[0].address, 100), 0);
    ok('founder vesting lock: only the unlocked part can be transferred; 60M unlocks linearly to zero');
  }

  // compact transactions: base64, public key only on first use, old hex format still valid
  {
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({ chainId: 'fmt-test', timestamp: Date.now() - 1e6, founder: ks[0].address, founderPubKey: C.toHex(ks[0].publicKey), bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })), sites: [] });
    const ch = new Chain(g);
    const fresh = newKeypair();
    const to = newKeypair().address;
    // legacy (pre-v2) hex transaction is still accepted
    const legacy = { type: 'transfer', to: fresh.address, amount: 50 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE, chainId: g.chainId, from: ks[0].address, pubKey: C.toHex(ks[0].publicKey), timestamp: Date.now() };
    legacy.id = txId(legacy); legacy.sig = C.toHex(C.provider().dsa.sign(ks[0].secretKey, C.fromHex(legacy.id)));
    ch.submitTx(legacy);
    // a known sender can leave its key out
    const slim = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 2, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, { withPubKey: false });
    assert.equal(slim.pubKey, undefined);
    ch.submitTx(slim);
    // a brand-new address must include it
    assert.throws(() => ch.submitTx(signTx({ type: 'transfer', to, amount: 1, nonce: 1, fee: PARAMS.MIN_FEE }, fresh, g.chainId, { withPubKey: false })), /must include its public key/);
    // tampering is still caught, and a cached check for one tx never covers another
    const t2 = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, { withPubKey: false });
    assert.throws(() => ch.submitTx({ ...t2, amount: 2 * DECIMALS, id: txId({ ...t2, amount: 2 * DECIMALS }) }), /bad signature/);
    assert.throws(() => ch.submitTx({ ...t2, sig: t2.sig.replace(/=+$/, '') + 'A' }), /unsigned tx|non-canonical|bad signature/);
    assert.throws(() => ch.submitTx({ ...t2, v: 3 }), /tx id mismatch|unknown tx version/);
    // editing a transaction in place after its ID was worked out must not slip past the checks
    const edited = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, { withPubKey: false });
    assert.equal(txId(edited), edited.id);
    edited.amount = 40 * DECIMALS;
    assert.throws(() => ch.submitTx(edited), /tx id mismatch/);
    const resigned = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, { withPubKey: false });
    assert.throws(() => ch.submitTx({ ...resigned, sig: t2.sig }), /bad signature/); // another tx's signature
    ch.submitTx(t2);
    const signers = ks;
    const b = ch.buildProposal(signers.find((k) => k.address === ch.expectedProposer(0)), 0);
    b.commit = { round: 0, sigs: signers.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })) };
    ch.addBlock(JSON.parse(JSON.stringify(b)));
    assert.equal(b.txs.length, 3);
    assert.equal(ch.state.bal(fresh.address), 50 * DECIMALS);
    assert.ok(ch.knowsKey(ks[0].address) && !ch.knowsKey(fresh.address));
    const full = JSON.stringify(signTx({ type: 'transfer', to, amount: 1, nonce: 4, fee: PARAMS.MIN_FEE }, ks[0], g.chainId)).length;
    assert.ok(JSON.stringify(slim).length < full);
    ok('compact transactions: old hex format accepted, known senders omit their key, new senders must include it, tampering refused');
  }

  // customer edition: personal wallet on a preview network, funded by a local faucet
  const cdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-cust-'));
  const c = new UmbraEngine(cdir, { autostart: false, edition: 'customer' });
  await c.init();
  c.setup(PASS);
  assert.equal(c.chain.genesis.chainId, 'umbra-preview-1');
  assert.notEqual(c.chain.genesis.founder, c.founder.address);
  assert.equal(c.overview().founder.balance, 0);
  c.tryProduce();
  assert.equal(c.overview().founder.balance, 150_000);
  c.stake({ amount: 120_000 });
  c.tryProduce();
  c.registerWebhost({ endpoint: 'cust.umbra.devnet:7447' });
  c.tryProduce();
  assert.ok(c.overview().founder.isWebhost);
  assert.equal(c.overview().supply, 1_000_000_000);
  ok('customer edition: own wallet, 150,000 test UMB from preview faucet, can stake and run a webhost');
  c.stop();
  fs.rmSync(cdir, { recursive: true, force: true });
  fs.rmSync(dir, { recursive: true, force: true });
  console.log(`\nAll ${n} checks passed.`);
  process.exit(0);
})().catch((err) => { console.error(err); process.exit(1); });
