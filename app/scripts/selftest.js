'use strict';
/* Headless self-test of the Umbra core. Run: npm test */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { UmbraEngine } = require('../src/core/engine');
const C = require('../src/core/crypto');
const {
  Chain,
  PARAMS,
  DECIMALS,
  signTx,
  signVote,
  txId,
  signReceipt,
  headerOf,
  verifyStateProof,
  canonical,
} = require('../src/core/chain');
const { newKeypair } = require('../src/core/wallet');
const { BlockStore } = require('../src/storage/blockstore');
const M = require('../src/core/merkle');
const crypto = require('crypto');
const { LightClient } = require('../src/light/client');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-test-'));
const PASS = 'correct horse battery staple';
let n = 0;
const ok = (msg) => console.log(`  ✓ ${++n}. ${msg}`);

(async () => {
  // (unstaked coins wait 21 days on a real network and on a test network made by the app;
  // this one is made with 30 blocks so that the test sees them come back)
  const e = new UmbraEngine(dir, { autostart: false, devnetParams: { unbondingBlocks: 30 } });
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
  for (let i = from; i + 32 <= skHex.length; i += 32)
    assert.ok(!ksText.includes(skHex.slice(i, i + 32)), 'secret key bytes found in the keystore');
  // AES-GCM boxes open only with their full 16-byte tag (a cut-down tag is refused, not tried)
  {
    const key = crypto.randomBytes(32);
    const box = C.aeadSeal(key, C.utf8('tag length'), 'aad');
    assert.equal(Buffer.from(C.aeadOpen(key, box, 'aad')).toString(), 'tag length');
    assert.throws(() => C.aeadOpen(key, { ...box, tag: box.tag.slice(0, 8) }, 'aad'), /tag length/i);
  }
  ok('founder secret key is only stored encrypted (scrypt + AES-256-GCM, full-length tags only)');

  const produce = (k) => {
    for (let i = 0; i < k; i++) e.tryProduce();
  };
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
  const forged = signTx(
    { type: 'transfer', to: friend.address, amount: 5 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
    friend,
    e.chainId,
  );
  forged.from = e.founder.address; // steal from founder with friend's key
  assert.throws(() => e.chain.submitTx(forged), /pubKey does not match|tx id mismatch/);
  ok('rejects bad URLs, overspends and forged-sender transactions');

  produce(60);
  o = e.overview();
  assert.equal(o.supply, 1_000_000_000);
  assert.ok(o.founder.blocksProposed > 0, 'founder validator should win some slots');
  ok(`supply invariant holds after ${e.chain.height} blocks; your validator proposed ${o.founder.blocksProposed}`);

  assert.deepEqual([o.params.unbonding, o.params.unbondingHours], [30, 0]);
  e.unstake({ amount: 50_000 });
  produce(1);
  const unstakedAt = e.chain.height;
  assert.equal(e.overview().founder.unbonding, 50_000);
  assert.deepEqual(e.overview().founder.unbondingNext, {
    amount: 50_000,
    release: unstakedAt + 30,
    blocks: 30,
    hours: 0,
  });
  const before = e.chain.state.bal(e.founder.address);
  produce(29);
  assert.ok(e.chain.state.bal(e.founder.address) < before + 50_000 * DECIMALS, 'not a block early');
  assert.equal(e.overview().founder.unbondingNext.blocks, 1);
  produce(1);
  assert.ok(e.chain.state.bal(e.founder.address) >= before + 50_000 * DECIMALS);
  assert.deepEqual([e.overview().founder.unbonding, e.overview().founder.unbondingNext], [0, null]);
  ok(
    'unstaked coins wait the set number of blocks (21 days on a real network), not one less, and the wallet shows when they return',
  );

  // mesh: run ticks and confirm encounter-triggered tunnels with verified frames
  for (let i = 0; i < 400; i++) e.mesh.tick();
  const ms = e.mesh.stats;
  assert.ok(ms.coverLoads > 0 && ms.encounters > 0 && ms.tunnelsOpened > 0, JSON.stringify(ms));
  assert.ok(ms.framesVerified > 0 && ms.frameFailures === 0);
  ok(
    `mesh: ${ms.coverLoads} decoy loads, ${ms.encounters} encounters, ${ms.tunnelsOpened} tunnels, ${ms.framesVerified} encrypted frames verified`,
  );

  // database: snapshots, restart, crash recovery
  while (e.chain.height < 205) produce(1);
  const tipHeight = e.chain.height;
  e.stop();
  assert.ok(new BlockStore(path.join(dir, 'db')).latestSnapshot(), 'snapshot written');
  const segs = fs
    .readdirSync(path.join(dir, 'db', 'blocks'))
    .filter((f) => /^seg-\d+\.log$/.test(f))
    .sort();
  fs.appendFileSync(path.join(dir, 'db', 'blocks', segs[segs.length - 1]), Buffer.from([0, 0, 9, 9, 1, 2, 3])); // simulate a torn write
  const e2 = new UmbraEngine(dir, { autostart: false });
  await e2.init();
  assert.throws(() => e2.unlock('wrong passphrase!!'), /wrong passphrase/);
  e2.unlock(PASS);
  assert.equal(e2.chain.height, tipHeight);
  ok(
    `block database: restart from snapshot at #200 + replay to #${tipHeight}; torn write at the end of the log was repaired`,
  );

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

  // block records, format 2 (storage/blockcodec.js): signatures as bytes, lastCommit stored
  // once; every block reads back exactly, and peers get format 1
  {
    const { decodeBlock, FORMAT, FORMAT2 } = require('../src/storage/blockcodec');
    const fdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-fmt2-'));
    const plain = (b) => JSON.stringify(b, (k, v) => (k === 'id' ? undefined : v));
    const half = Math.floor(all.length / 2);
    let st = new BlockStore(fdir, { segmentSize: 20, keepSignatures: 1_000_000, syncWrites: true });
    for (const b of all.slice(0, half)) st.append(JSON.parse(JSON.stringify(b)));
    st.close();
    // reopened: the rest is appended after a restart (its first lastCommit read back from disk)
    st = new BlockStore(fdir, { segmentSize: 20, keepSignatures: 1_000_000, syncWrites: true });
    for (const b of all.slice(half)) st.append(JSON.parse(JSON.stringify(b)));
    st.close();
    st = new BlockStore(fdir, { segmentSize: 20, keepSignatures: 1_000_000 });
    let refs = 0;
    let txChecked = 0;
    for (let h = 1; h < all.length; h++) {
      assert.equal(plain(st.get(h)), plain(all[h]), `block ${h} reads back the same`);
      const { _txn, ...hd } = st.getHeader(h);
      const { txs, ...want } = all[h];
      assert.equal(plain(hd), plain(want), `header ${h}`);
      assert.equal(_txn, txs.length);
      for (let i = 0; i < txs.length; i++, txChecked++) assert.equal(plain(st.getTx(h, i)), plain(txs[i]));
      const raw = st.getRaw(h);
      assert.ok(raw[0] === FORMAT || raw[0] === 0x7b, 'peers get format 1');
      assert.equal(plain(decodeBlock(raw)), plain(all[h]), `block ${h} as sent to peers`);
      const ondisk = st._read(st._segFor(h), h % 20);
      if (ondisk[0] === FORMAT2 && ondisk.includes('"s":-1')) refs++;
    }
    assert.ok(refs > all.length / 2, `lastCommit stored once in most blocks (${refs})`);
    assert.ok(txChecked > 0, 'test needs transactions');
    // the same blocks in format 1 take far more room
    const one = all.slice(1).reduce((t, b) => t + require('../src/storage/blockcodec').blockRecord(b).length, 0);
    let two = 0;
    for (let h = 1; h < all.length; h++) two += st._read(st._segFor(h), h % 20).length;
    // (two thirds smaller with post-quantum signatures; about a third with the small test ones)
    assert.ok(two < one * 0.8, `format 2 is smaller (${two} vs ${one} bytes)`);
    // and back to format 1, for going back to a release before 1.4.6
    const conv = st.toFormat1();
    assert.ok(conv.records > 0 && conv.segments > 0);
    for (let h = 1; h < all.length; h++) {
      const r = st._read(st._segFor(h), h % 20);
      assert.ok(r[0] === FORMAT || r[0] === 0x7b, `block ${h} in format 1 after the rewrite`);
      assert.equal(plain(st.get(h)), plain(all[h]));
    }
    // and an older folder (format 1, as above) compacted to format 2: the same blocks, smaller
    const comp = st.rewriteFormat(2);
    assert.ok(comp.after < comp.before * 0.8 && comp.records > 0, `compacted ${comp.before} -> ${comp.after}`);
    for (let h = 1; h < all.length; h++) {
      assert.equal(st._read(st._segFor(h), h % 20)[0], FORMAT2, `block ${h} in format 2 after compacting`);
      assert.equal(plain(st.get(h)), plain(all[h]));
      assert.equal(plain(decodeBlock(st.getRaw(h))), plain(all[h]));
    }
    st.close();
    const again = new BlockStore(fdir, { segmentSize: 20, keepSignatures: 1_000_000 });
    for (let h = 1; h < all.length; h++) assert.equal(plain(again.get(h)), plain(all[h]), `block ${h} after reopening`);
    again.close();
    ok(
      `block records in format 2: ${all.length - 1} blocks, headers and ${txChecked} transactions read back exactly, across a restart; peers get format 1, and the folder converts back for older releases and forward again (compacting); ${Math.round((100 * (one - two)) / one)}% smaller`,
    );
  }

  // signature pruning: old blocks lose their transaction signatures, the chain stays verifiable
  {
    const pdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-prune-'));
    const st = new BlockStore(pdir, { segmentSize: 20, keepSignatures: 50, syncWrites: true });
    for (const b of all) st.append(JSON.parse(JSON.stringify(b)));
    const before = st.sizeBytes();
    const pruneAll = async (store, budget) => {
      // a little at a time, as the node does (the last flush runs in the background)
      for (let k = 0; k < 100_000 && store.pruneStep(e2.chain.height, budget); k++)
        await new Promise((r) => {
          setTimeout(r, 1);
        });
    };
    await pruneAll(st, 64 * 1024);
    const cut = Math.floor((e2.chain.height - 50 + 1) / 20) * 20;
    assert.equal(st.prunedBelow(), cut);
    const txsAt = (h) => st.get(h).txs || [];
    const signedOld = all.slice(1, cut).some((b) => b.txs && b.txs.length);
    assert.ok(signedOld, 'test needs transactions in old blocks');
    for (let h = 1; h < cut; h++)
      assert.ok(
        txsAt(h).every((t) => t.sig === undefined),
        `block ${h} still has signatures`,
      );
    for (let h = cut; h <= e2.chain.height; h++)
      assert.ok(
        txsAt(h).every((t) => typeof t.sig === 'string'),
        `block ${h} lost signatures too early`,
      );
    assert.ok(st.sizeBytes() < before, 'pruning freed space');
    const pruned = [];
    for (let h = 0; h <= e2.chain.height; h++) pruned.push(st.get(h));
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
    const t4 = JSON.parse(JSON.stringify(pruned));
    delete t4[ph].commit;
    assert.throws(() => Chain.fromBlocks(t4));
    // a new proposal can't carry a transaction without its signature
    const upto = Chain.fromBlocks(JSON.parse(JSON.stringify(pruned.slice(0, ph))));
    assert.throws(
      () => upto.validateProposal(JSON.parse(JSON.stringify(pruned[ph])), { checkClock: false }),
      /unsigned tx/,
    );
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
    const lf = fs.openSync(path.join(ldir, 'blocks.log'), 'w');
    const xf = fs.openSync(path.join(ldir, 'blocks.idx'), 'w');
    let off = 0;
    for (const b of all) {
      const d = Buffer.from(JSON.stringify(b));
      const r = Buffer.alloc(4 + d.length);
      r.writeUInt32BE(d.length, 0);
      d.copy(r, 4);
      fs.writeSync(lf, r);
      const ib = Buffer.alloc(8);
      ib.writeBigUInt64BE(BigInt(off), 0);
      fs.writeSync(xf, ib);
      off += r.length;
    }
    fs.closeSync(lf);
    fs.closeSync(xf);
    const ls = new BlockStore(ldir, { segmentSize: 20 });
    assert.equal(ls.count(), all.length);
    assert.equal(ls.get(all.length - 1).hash, all[all.length - 1].hash);
    assert.ok(!fs.existsSync(path.join(ldir, 'blocks.log')));
    ls.close();
    // binary records: exact round trip; headers, single transactions and raw records read on their own
    {
      const { headerOf: hOf } = require('../src/core/chain');
      const { decodeBlock } = require('../src/storage/blockcodec');
      // sample blocks (storage doesn't judge validity): some full of transfers, one holding a
      // transaction whose signature was removed, one with an older hex-format transaction
      // (that whole block is kept as JSON)
      const skp = newKeypair();
      const ks0addr = newKeypair().address;
      const sample = all.slice(0, 45).map((b0, n) => {
        const b = JSON.parse(JSON.stringify(b0));
        if (n % 5 === 1)
          for (let j = 0; j < 12; j++)
            b.txs.push(
              signTx(
                { type: 'transfer', to: ks0addr, amount: 1 + j, nonce: 100 + n * 20 + j, fee: PARAMS.MIN_FEE },
                skp,
                b.chainId,
                { withPubKey: j === 0 },
              ),
            );
        if (n === 7) {
          const t = signTx(
            { type: 'register_site', data: { url: 'https://x.example/é' }, nonce: 1, fee: PARAMS.MIN_FEE },
            skp,
            b.chainId,
          );
          delete t.sig;
          b.txs.push(t);
        }
        if (n === 12) {
          const lg = {
            type: 'transfer',
            to: ks0addr,
            amount: 5,
            nonce: 1,
            fee: PARAMS.MIN_FEE,
            chainId: b.chainId,
            from: skp.address,
            pubKey: C.toHex(skp.publicKey),
            timestamp: 1,
          };
          lg.id = txId(lg);
          lg.sig = C.toHex(C.provider().dsa.sign(skp.secretKey, C.fromHex(lg.id)));
          b.txs.push(lg);
        }
        return b;
      });
      const bdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-bin-'));
      const bs = new BlockStore(bdir, { segmentSize: 25 });
      for (const b of sample) bs.append(JSON.parse(JSON.stringify(b)));
      bs.close();
      const rs = new BlockStore(bdir, { segmentSize: 25 });
      assert.equal(rs.count(), sample.length);
      assert.equal(rs.getRaw(12)[0], 0x7b, 'a block with an older-format transaction is kept as JSON');
      assert.equal(rs.getRaw(6)[0], 1, 'others are binary');
      let txChecked = 0;
      for (const b of sample) {
        const got = rs.get(b.height);
        assert.equal(canonical(got), canonical(b), `block #${b.height} changed in storage`);
        const hd = rs.getHeader(b.height);
        assert.equal(canonical(hOf(hd)), canonical(hOf(b)));
        assert.equal(hd._txn, b.txs.length);
        assert.equal(canonical(decodeBlock(rs.getRaw(b.height), { txId })), canonical(b));
        b.txs.forEach((t, i) => {
          rs.cache.clear();
          rs.cacheBytes = 0;
          assert.equal(canonical(rs.getTx(b.height, i)), canonical(t));
          txChecked++;
        });
      }
      assert.ok(txChecked > 100, `only ${txChecked} transactions checked`);
      assert.equal(rs.getTx(7, rs.get(7).txs.length - 1).sig, undefined);
      for (const f of fs.readdirSync(path.join(bdir, 'blocks')).filter((x) => x.endsWith('.idx'))) {
        const k = parseInt(f.slice(4, 16), 10);
        assert.equal(
          fs.statSync(path.join(bdir, 'blocks', f)).size,
          8 * Math.min(25, sample.length - k),
          'index entries written exactly once',
        );
      }
      rs.close();
      // a crash before the background flush indexes new blocks: they are cut off on open,
      // everything indexed before stays readable, and writing carries on normally
      const cdir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-crash-'));
      const a1 = new BlockStore(cdir2, { segmentSize: 25 });
      for (const b of all.slice(0, 30)) a1.append(JSON.parse(JSON.stringify(b)));
      a1.flushSync();
      a1._flushAsync = () => {}; // the process "dies": nothing more reaches the index
      for (const b of all.slice(30, 40)) a1.append(JSON.parse(JSON.stringify(b)));
      const a2 = new BlockStore(cdir2, { segmentSize: 25 });
      assert.equal(a2.count(), 30, 'unindexed blocks are cut off after a crash');
      assert.equal(a2.get(29).hash, all[29].hash);
      for (const b of all.slice(30, 45)) a2.append(JSON.parse(JSON.stringify(b)));
      a2.close();
      const a3 = new BlockStore(cdir2, { segmentSize: 25 });
      assert.equal(a3.count(), 45);
      assert.equal(canonical(a3.get(44)), canonical(all[44]));
      a3.close();
      ok(
        `block store: binary records round-trip exactly; headers, single transactions (${txChecked}) and raw records read on their own; a crash before indexing loses only unindexed blocks`,
      );
    }
    ok(
      `signature pruning: blocks below #${cut} kept without transaction signatures (${before - st.sizeBytes()} bytes freed); replay and sync from them reach the same state; tampering, a missing commit and unsigned proposals refused; crash mid-way and old layout handled`,
    );
  }

  // Merkle proofs + light client
  const st2 = e2.chain.state;
  const pr = st2.proof('a:' + e2.wallet.address);
  assert.ok(verifyStateProof(e2.chain.tip.stateRoot, pr));
  assert.ok(!verifyStateProof(e2.chain.tip.stateRoot, { ...pr, value: { ...pr.value, b: pr.value.b + 1 } }));
  const lc = new LightClient(e2.chain.genesis);
  for (let h = 1; h <= e2.chain.height; h++) {
    const b = all[h];
    lc.apply({ header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals });
  }
  const got = lc.verifyProofs({ height: st2.height, items: [pr] });
  assert.equal(got.get('a:' + e2.wallet.address).b, st2.bal(e2.wallet.address));
  const lc2 = new LightClient(e2.chain.genesis);
  const forgedH = headerOf(all[1]);
  forgedH.stateRoot = 'ff'.repeat(32);
  assert.throws(() => lc2.apply({ header: forgedH, hash: all[1].hash, sig: all[1].sig, commit: all[1].commit }));
  ok(
    `light client followed ${lc.height} headers by commits alone and verified the wallet balance by Merkle proof; forged header rejected`,
  );
  e2.stop();

  // downtime: a validator that stops signing is slashed 0.1% and jailed, then can unjail
  {
    const P = { livenessWindow: 10, minSignedPercent: 50, downtimeSlashBps: 10, jailBlocks: 5 };
    const ks = [0, 1, 2, 3].map(() => newKeypair());
    const g = Chain.buildGenesis({
      chainId: 'downtime-test',
      timestamp: Date.now() - 1e6,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
      sites: [],
      params: P,
    });
    const ch = new Chain(g);
    let ts = g.timestamp;
    const step = (online, txs = []) => {
      for (const tx of txs) ch.submitTx(tx);
      for (let r = 0; r < 50; r++) {
        const who = ch.expectedProposer(r);
        const signer = online.find((k) => k.address === who);
        if (!signer) continue;
        const b = ch.buildProposal(signer, r, (ts += 1000));
        b.commit = {
          round: r,
          sigs: online
            .filter((k) => ch.state.valSet().stakes.has(k.address))
            .map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, r, 'precommit', b.hash).sig })),
        };
        return ch.addBlock(b);
      }
      throw new Error('no online proposer');
    };
    const before = ch.state.stake(ks[3].address);
    let jailedAt = null;
    for (let i = 0; i < 12 && jailedAt === null; i++) {
      const r = step(ks.slice(0, 3));
      if (r.jailedNow.length) jailedAt = ch.height;
    }
    assert.ok(jailedAt, 'validator should be jailed');
    assert.equal(ch.state.stake(ks[3].address), before - Math.floor(before * 0.001));
    assert.ok(!ch.state.validators().some(([a]) => a === ks[3].address));
    step(ks.slice(0, 3), [
      signTx(
        { type: 'transfer', to: ks[3].address, amount: DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      ),
    ]);
    assert.throws(
      () => ch.submitTx(signTx({ type: 'unjail', nonce: 1, fee: PARAMS.MIN_FEE }, ks[3], g.chainId)),
      /still jailed/,
    );
    while (ch.height < jailedAt + P.jailBlocks) step(ks.slice(0, 3));
    step(ks.slice(0, 3), [signTx({ type: 'unjail', nonce: 1, fee: PARAMS.MIN_FEE }, ks[3], g.chainId)]);
    assert.ok(ch.state.validators().some(([a]) => a === ks[3].address));
    // a commit padded with a forged signature for the offline validator doesn't count as its
    // signing: it is jailed at the same height as without the forgery
    {
      const ch2 = new Chain(g);
      let ts2 = g.timestamp;
      let jailed2 = null;
      for (let i = 0; i < 12 && jailed2 === null; i++) {
        let res = null;
        for (let r = 0; r < 50 && !res; r++) {
          const signer = ks.slice(0, 3).find((k) => k.address === ch2.expectedProposer(r));
          if (!signer) continue;
          const b = ch2.buildProposal(signer, r, (ts2 += 1000));
          const vs = ch2.state.valSet();
          const sigs = ks
            .slice(0, 3)
            .filter((k) => vs.stakes.has(k.address))
            .map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, r, 'precommit', b.hash).sig }));
          if (vs.stakes.has(ks[3].address)) sigs.push({ v: ks[3].address, s: 'ab'.repeat(3309) });
          b.commit = { round: r, sigs };
          res = ch2.addBlock(b);
        }
        if (res.jailedNow.length) jailed2 = ch2.height;
      }
      assert.equal(jailed2, jailedAt, 'a forged commit entry must not count as signing');
    }
    ok(
      `downtime: offline validator jailed at #${jailedAt} and slashed 0.1% (a forged signature in a commit doesn't spare it); unjail refused early, accepted after ${P.jailBlocks} blocks`,
    );
  }

  // block reward split: 60% to the proposer, 40% to the webhost pool paid by customer receipts
  {
    const P = { serviceEpoch: 10, serviceGrace: 2 };
    const ks = [newKeypair(), newKeypair()];
    const kem = C.provider().kem.keygen();
    const g = Chain.buildGenesis({
      chainId: 'pool-test',
      timestamp: Date.now() - 1e6,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k, i) => ({
        address: k.address,
        pubKey: C.toHex(k.publicKey),
        webhost: i === 1 ? { endpoint: 'h:7447', kemPub: C.toHex(kem.publicKey) } : undefined,
      })),
      sites: [],
      params: P,
    });
    const ch = new Chain(g);
    let ts = g.timestamp;
    const step = (txs = []) => {
      for (const tx of txs) ch.submitTx(tx);
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(signer, 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      return { res: ch.addBlock(b), proposer: signer.address };
    };
    const host = ks[1];
    const alice = newKeypair(),
      bob = newKeypair(),
      poor = newKeypair();
    const r1 = step([
      signTx(
        { type: 'transfer', to: alice.address, amount: 500 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      ),
      signTx(
        { type: 'transfer', to: bob.address, amount: 500 * DECIMALS, nonce: 2, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      ),
      signTx(
        { type: 'transfer', to: host.address, amount: 10 * DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      ),
    ]);
    assert.equal(r1.res.toStaking, 1.2 * DECIMALS);
    assert.equal(r1.res.toPool, 0.8 * DECIMALS);
    const rc = (w, sid, extra = {}) =>
      signReceipt(w, { chainId: g.chainId, host: host.address, sid, epoch: 0, bytes: 4096, ...extra });
    const sid = (n) => n.toString(16).padStart(32, '0');
    const claim = (n, receipts) =>
      signTx({ type: 'service_claim', data: { receipts }, nonce: n, fee: PARAMS.MIN_FEE }, host, g.chainId);
    assert.throws(() => ch.submitTx(claim(1, [rc(poor, sid(9))])), /less than 100 UMB/);
    assert.throws(
      () =>
        ch.submitTx(
          claim(1, [signReceipt(host, { chainId: g.chainId, host: host.address, sid: sid(8), epoch: 0, bytes: 1 })]),
        ),
      /invalid receipt/,
    );
    assert.throws(
      () =>
        ch.submitTx(
          signTx(
            { type: 'service_claim', data: { receipts: [rc(alice, sid(7))] }, nonce: 4, fee: PARAMS.MIN_FEE },
            ks[0],
            g.chainId,
          ),
        ),
      /only registered webhosts/,
    );
    step([claim(1, [rc(alice, sid(1)), rc(bob, sid(2))])]);
    assert.throws(() => ch.submitTx(claim(2, [rc(alice, sid(1))])), /already claimed/);
    const hostBefore = ch.state.bal(host.address);
    let payout = null,
      stakingEarned = 0;
    while (!payout) {
      const { res, proposer } = step();
      if (proposer === host.address) stakingEarned += res.toStaking + res.fees;
      if (res.payouts.length) payout = res.payouts[0];
    }
    assert.equal(ch.height, 12);
    assert.equal(payout.host, host.address);
    assert.equal(payout.customers, 2);
    assert.equal(payout.amount, 9 * 0.8 * DECIMALS); // blocks 1-9 of epoch 0, all claimed by one webhost
    assert.equal(ch.state.bal(host.address) - hostBefore, payout.amount + stakingEarned);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    assert.ok(!ch.state.service[0]);
    ok(
      `reward split: 1.2 UMB to the proposer + 0.8 UMB to the webhost pool per block; webhost paid ${payout.amount / DECIMALS} UMB for 2 customer receipts; fake, duplicate and under-funded receipts refused`,
    );
  }

  // founder vesting lock: part of the founder allocation unlocks linearly
  {
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({
      chainId: 'lock-test',
      timestamp: Date.now() - 1e6,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
      sites: [],
      founderLock: { amount: 60_000_000 * DECIMALS, endHeight: 100 },
    });
    const ch = new Chain(g);
    const to = newKeypair().address;
    assert.throws(
      () =>
        ch.submitTx(
          signTx(
            { type: 'transfer', to, amount: 45_000_000 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
            ks[0],
            g.chainId,
          ),
        ),
      /still vesting/,
    );
    ch.submitTx(
      signTx({ type: 'transfer', to, amount: 40_000_000 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE }, ks[0], g.chainId),
    );
    assert.equal(ch.state.locked(ks[0].address, 50), 30_000_000 * DECIMALS);
    assert.equal(ch.state.locked(ks[0].address, 100), 0);
    ok('founder vesting lock: only the unlocked part can be transferred; 60M unlocks linearly to zero');
  }

  // compact transactions: base64, public key only on first use, old hex format still valid
  {
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({
      chainId: 'fmt-test',
      timestamp: Date.now() - 1e6,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
      sites: [],
    });
    const ch = new Chain(g);
    const fresh = newKeypair();
    const to = newKeypair().address;
    // legacy (pre-v2) hex transaction is still accepted
    const legacy = {
      type: 'transfer',
      to: fresh.address,
      amount: 50 * DECIMALS,
      nonce: 1,
      fee: PARAMS.MIN_FEE,
      chainId: g.chainId,
      from: ks[0].address,
      pubKey: C.toHex(ks[0].publicKey),
      timestamp: Date.now(),
    };
    legacy.id = txId(legacy);
    legacy.sig = C.toHex(C.provider().dsa.sign(ks[0].secretKey, C.fromHex(legacy.id)));
    ch.submitTx(legacy);
    // a known sender can leave its key out
    const slim = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 2, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, {
      withPubKey: false,
    });
    assert.equal(slim.pubKey, undefined);
    ch.submitTx(slim);
    // a brand-new address must include it
    assert.throws(
      () =>
        ch.submitTx(
          signTx({ type: 'transfer', to, amount: 1, nonce: 1, fee: PARAMS.MIN_FEE }, fresh, g.chainId, {
            withPubKey: false,
          }),
        ),
      /must include its public key/,
    );
    // tampering is still caught, and a cached check for one tx never covers another
    const t2 = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, {
      withPubKey: false,
    });
    assert.throws(
      () => ch.submitTx({ ...t2, amount: 2 * DECIMALS, id: txId({ ...t2, amount: 2 * DECIMALS }) }),
      /bad signature/,
    );
    assert.throws(
      () => ch.submitTx({ ...t2, sig: t2.sig.replace(/=+$/, '') + 'A' }),
      /unsigned tx|non-canonical|bad signature/,
    );
    assert.throws(() => ch.submitTx({ ...t2, v: 3 }), /tx id mismatch|unknown tx version/);
    // editing a transaction in place after its ID was worked out must not slip past the checks
    const edited = signTx({ type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE }, ks[0], g.chainId, {
      withPubKey: false,
    });
    assert.equal(txId(edited), edited.id);
    edited.amount = 40 * DECIMALS;
    assert.throws(() => ch.submitTx(edited), /tx id mismatch/);
    const resigned = signTx(
      { type: 'transfer', to, amount: DECIMALS, nonce: 3, fee: PARAMS.MIN_FEE, timestamp: t2.timestamp + 1 },
      ks[0],
      g.chainId,
      { withPubKey: false },
    );
    assert.notEqual(resigned.id, t2.id);
    assert.throws(() => ch.submitTx({ ...resigned, sig: t2.sig }), /bad signature/); // another tx's signature
    ch.submitTx(t2);
    const signers = ks;
    const b = ch.buildProposal(
      signers.find((k) => k.address === ch.expectedProposer(0)),
      0,
    );
    b.commit = {
      round: 0,
      sigs: signers.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
    };
    ch.addBlock(JSON.parse(JSON.stringify(b)));
    assert.equal(b.txs.length, 3);
    assert.equal(ch.state.bal(fresh.address), 50 * DECIMALS);
    assert.ok(ch.knowsKey(ks[0].address) && !ch.knowsKey(fresh.address));
    const full = JSON.stringify(
      signTx({ type: 'transfer', to, amount: 1, nonce: 4, fee: PARAMS.MIN_FEE }, ks[0], g.chainId),
    ).length;
    assert.ok(JSON.stringify(slim).length < full);
    ok(
      'compact transactions: old hex format accepted, known senders omit their key, new senders must include it, tampering refused',
    );

    // the faster canonical JSON, Merkle hashing and ID memo give exactly the old results
    const canonicalOld = (v) => {
      if (Array.isArray(v)) return '[' + v.map(canonicalOld).join(',') + ']';
      if (v && typeof v === 'object')
        return (
          '{' +
          Object.keys(v)
            .sort()
            .filter((k) => v[k] !== undefined)
            .map((k) => JSON.stringify(k) + ':' + canonicalOld(v[k]))
            .join(',') +
          '}'
        );
      return JSON.stringify(v);
    };
    const H = (b) => Buffer.from(C.provider().hash(b)).toString('hex'); // the provider's own SHA3, not the fast path
    const leafOld = (d) => H(Buffer.concat([Buffer.from([0]), Buffer.from(d, 'utf8')]));
    const nodeOld = (l, r) => H(Buffer.concat([Buffer.from([1]), Buffer.from(l, 'hex'), Buffer.from(r, 'hex')]));
    let seed = 12345;
    const rand = () => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    const STR = [
      '',
      'a',
      'umb1' + 'f'.repeat(40),
      'quote"back\\slash',
      'nl\nctl\u0001',
      'é☃🙂',
      '\ud800lone',
      'k'.repeat(50),
    ];
    const NUM = [0, -0, 1, -1, 1.5, 1e21, 1e-7, 2 ** 53, NaN, Infinity, -Infinity, 123456789];
    const gen = (d) => {
      const r = rand();
      if (d > 3 || r < 0.35) {
        const p = rand();
        return p < 0.3
          ? STR[(rand() * STR.length) | 0]
          : p < 0.6
            ? NUM[(rand() * NUM.length) | 0]
            : p < 0.7
              ? null
              : p < 0.8
                ? undefined
                : p < 0.9
                  ? rand() < 0.5
                  : (rand() * 1e6) | 0;
      }
      if (r < 0.65) {
        const a = [];
        const n = (rand() * 5) | 0;
        for (let i = 0; i < n; i++) a.push(gen(d + 1));
        if (rand() < 0.1) a[n + 2] = 1;
        return a;
      }
      const o = {};
      const n = (rand() * 6) | 0;
      for (let i = 0; i < n; i++) o[STR[(rand() * STR.length) | 0] + ((rand() * 3) | 0)] = gen(d + 1);
      return o;
    };
    for (let i = 0; i < 4000; i++) {
      const v = gen(0);
      assert.equal(canonical(v), canonicalOld(v));
    }
    for (const blk of all) {
      assert.equal(canonical(blk), canonicalOld(blk));
      for (const t of blk.txs || []) assert.equal(canonical(t), canonicalOld(t));
    }
    for (const [k, v] of e2.chain.state.leaves()) assert.equal(canonical([k, v]), canonicalOld([k, v]));
    for (let i = 0; i < 500; i++) {
      const s = canonical(gen(0)) || '';
      assert.equal(M.leafHash(s), leafOld(s));
    }
    const hx = () => crypto.randomBytes(32).toString('hex');
    for (let i = 0; i < 500; i++) {
      const l = hx();
      const r = hx();
      assert.equal(M.nodeHash(l, r), nodeOld(l, r));
    }
    assert.equal(M.nodeHash('AB'.repeat(32), 'cd'.repeat(32)), nodeOld('AB'.repeat(32), 'cd'.repeat(32)));
    for (const n of [1, 2, 3, 7, 64, 1001]) {
      const leaves = Array.from({ length: n }, hx);
      let cur = leaves;
      while (cur.length > 1) {
        const nx = [];
        for (let i = 0; i < cur.length; i += 2) nx.push(i + 1 < cur.length ? nodeOld(cur[i], cur[i + 1]) : cur[i]);
        cur = nx;
      }
      assert.equal(M.root(leaves), cur[0]);
    }
    // a transaction's canonical text written straight out equals the general version, for
    // usual and unusual objects alike (extra keys, hidden or inherited ones, odd values)
    {
      const { txCanonical, stripSig } = require('../src/core/chain');
      const KEYS = ['amount', 'chainId', 'data', 'fee', 'from', 'nonce', 'pubKey', 'timestamp', 'to', 'type', 'v'];
      const odd = [
        0,
        -0,
        1.5,
        1e21,
        -7,
        NaN,
        Infinity,
        'x',
        'q"u\\o\nte',
        'é✓',
        true,
        null,
        undefined,
        [1, [2]],
        { b: 1, a: [null] },
      ];
      for (let i = 0; i < 3000; i++) {
        const t = rand() < 0.1 ? Object.create({ amount: 5 }) : {};
        for (const k of KEYS) if (rand() < 0.7) t[k] = odd[(rand() * odd.length) | 0];
        if (rand() < 0.3) t.sig = 'AAAA';
        if (rand() < 0.3) t.id = 'ab';
        if (rand() < 0.05) t.extra = 1;
        if (rand() < 0.05) Object.defineProperty(t, 'fee', { value: 9, enumerable: false });
        if (rand() < 0.05) t.data = gen(0);
        assert.equal(txCanonical(t), canonicalOld(stripSig(t)));
      }
      for (const blk of all) for (const t of blk.txs || []) assert.equal(txCanonical(t), canonicalOld(stripSig(t)));
    }
    // the ID memo notices edits anywhere, nested data included, and never mixes up objects
    const wt = signTx(
      { type: 'register_site', data: { url: 'https://a.example' }, nonce: 9, fee: PARAMS.MIN_FEE },
      ks[0],
      g.chainId,
    );
    const id0 = txId(wt);
    wt.data.url = 'https://b.example';
    assert.notEqual(txId(wt), id0);
    wt.data.url = 'https://a.example';
    assert.equal(txId(wt), id0);
    wt.extra = 1;
    assert.notEqual(txId(wt), id0);
    delete wt.extra;
    assert.equal(txId(wt), id0);
    wt.nonce = '9';
    assert.notEqual(txId(wt), id0);
    wt.nonce = 9;
    wt.data = '{"url":"https://a.example"}';
    assert.notEqual(txId(wt), id0);
    // the encoding memo: always the bytes a fresh encoding gives, and any edit is noticed
    {
      const { encodeTx, forgetEncoded } = require('../src/core/txcodec');
      const fresh = (t) => encodeTx(JSON.parse(JSON.stringify(t)));
      const et = signTx(
        { type: 'transfer', to: 'umb1' + 'ab'.repeat(20), amount: 3, nonce: 4, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      );
      const e1 = encodeTx(et);
      assert.ok(encodeTx(et) === e1 && e1.equals(fresh(et)));
      et.fee = PARAMS.MIN_FEE * 2;
      assert.ok(encodeTx(et).equals(fresh(et)) && !encodeTx(et).equals(e1));
      et.fee = PARAMS.MIN_FEE;
      assert.ok(encodeTx(et).equals(e1));
      et.amount = 0;
      const z = encodeTx(et);
      et.amount = -0;
      assert.ok(!encodeTx(et).equals(z)); // the sign bit is kept, as a fresh encoding keeps it
      et.amount = 3;
      et.extra = 1;
      assert.equal(encodeTx(et), null);
      delete et.extra;
      assert.ok(encodeTx(et).equals(e1));
      et.sig = et.sig.slice(0, -4) + 'AAAA';
      assert.ok(encodeTx(et).equals(fresh(et)) && !encodeTx(et).equals(e1));
      const wd = signTx(
        { type: 'register_site', data: { url: 'https://a.example' }, nonce: 9, fee: PARAMS.MIN_FEE },
        ks[0],
        g.chainId,
      );
      const d1 = encodeTx(wd);
      wd.data.url = 'https://b.example';
      assert.ok(encodeTx(wd).equals(fresh(wd)) && !encodeTx(wd).equals(d1));
      const w1 = encodeTx(wd);
      forgetEncoded([wd]);
      assert.ok(encodeTx(wd) !== w1 && encodeTx(wd).equals(w1));
      // decoding keeps the received bytes only when they are exactly the encoding; the
      // signature's bytes then come from them, with no base64 work
      const { decodeTx, sigBytesOf } = require('../src/core/txcodec');
      const fresh2 = (t) => encodeTx(JSON.parse(JSON.stringify(t)));
      const samples = [
        et,
        signTx(
          { type: 'transfer', to: 'umb1' + 'cd'.repeat(20), amount: 0, nonce: 5, fee: PARAMS.MIN_FEE },
          ks[1],
          g.chainId,
        ),
        signTx(
          {
            type: 'multi_transfer',
            data: {
              outputs: [
                ['umb1' + 'ab'.repeat(20), 7],
                ['umb1' + 'cd'.repeat(20), 9],
              ],
            },
            nonce: 6,
            fee: PARAMS.MIN_FEE,
          },
          ks[0],
          g.chainId,
          { withPubKey: false },
        ),
        signTx({ type: 'unjail', nonce: 7, fee: PARAMS.MIN_FEE }, ks[1], g.chainId),
      ];
      for (const t of samples) {
        const wire = Buffer.from(fresh2(t));
        const d = decodeTx(wire, g.chainId, { remember: true });
        d.id = txId(d);
        assert.equal(d.id, t.id);
        assert.ok(encodeTx(d).equals(wire) && encodeTx(d).equals(fresh2(d)));
        assert.ok(sigBytesOf(d).equals(Buffer.from(t.sig, 'base64')));
        d.fee += 1; // any change: neither the bytes nor the signature view is used any more
        assert.equal(sigBytesOf(d), null);
        assert.ok(encodeTx(d).equals(fresh2(d)) && !encodeTx(d).equals(wire));
      }
      // a change inside tx.data counts the same: an amount, a recipient, one output more or
      // fewer, a field added. (The memos remember the data by its shape and its leaves.)
      {
        const wire0 = Buffer.from(fresh2(samples[2]));
        const id0 = samples[2].id;
        const edits = [
          (x) => (x.data.outputs[1][1] += 1),
          (x) => (x.data.outputs[0][0] = x.data.outputs[1][0]),
          (x) => x.data.outputs.push(['umb1' + 'ef'.repeat(20), 1]),
          (x) => x.data.outputs.pop(),
          (x) => x.data.outputs.reverse(),
          (x) => (x.data.extra = 1),
          (x) => (x.data = { outputs: x.data.outputs, extra: undefined }),
        ];
        for (const edit of edits) {
          const x = decodeTx(Buffer.from(wire0), g.chainId, { remember: true });
          assert.equal(txId(x), id0);
          assert.ok(sigBytesOf(x) && encodeTx(x).equals(wire0));
          edit(x);
          assert.equal(sigBytesOf(x), null, 'the remembered bytes are dropped');
          const now = encodeTx(x);
          assert.ok(!now || !now.equals(wire0), 'and the transaction is encoded again');
          if (JSON.stringify(x.data) !== JSON.stringify(samples[2].data)) assert.notEqual(txId(x), id0);
          else assert.equal(txId(x), id0); // (a field that is undefined is no field: the same transaction)
        }
        // data with the same content in new objects is the same transaction, and nothing is redone wrongly
        const y = decodeTx(Buffer.from(wire0), g.chainId, { remember: true });
        assert.equal(txId(y), id0);
        y.data = JSON.parse(JSON.stringify(y.data));
        assert.equal(txId(y), id0);
        assert.ok(encodeTx(y).equals(wire0));
        // and the helper itself, on what it must and must not accept
        const { snapshot, unchanged } = require('../src/core/snap');
        const d = { nf: ['a', 'b'], rings: [[0, 5]], proof: 'p'.repeat(100) };
        const sn = snapshot(d);
        assert.ok(unchanged(d, sn) && unchanged(JSON.parse(JSON.stringify(d)), sn));
        for (const change of [
          (x) => (x.nf[1] = 'B'),
          (x) => (x.rings[0][1] = 6),
          (x) => (x.rings[0] = { 0: 0, 1: 5 }),
          (x) => (x.out = 1),
          (x) => delete x.proof,
          (x) => (x.proof += 'q'),
          (x) => (x.nf = 'a,b'),
        ]) {
          const x = JSON.parse(JSON.stringify(d));
          change(x);
          assert.ok(!unchanged(x, sn), String(change));
        }
        assert.ok(!unchanged({ rings: d.rings, nf: d.nf, proof: d.proof }, sn), 'another key order');
        assert.ok(!unchanged(0, snapshot(-0)) && !unchanged('1', snapshot(1)) && !unchanged(undefined, snapshot(null)));
        // what isn't plain data never counts as unchanged, so nothing is ever remembered for it
        for (const odd of [Buffer.from('a'), new Date(0), { f() {} }, Object.create({ inherited: 1 }), new Map()])
          assert.ok(!unchanged(odd, snapshot(odd)));
      }
      // a batch payment's unused amount field set to junk: decodes to the same transaction,
      // but those bytes aren't its encoding, so they aren't kept
      const junk = Buffer.from(fresh2(samples[2]));
      junk.writeDoubleBE(12345, 3 + 20);
      const dj = decodeTx(junk, g.chainId, { remember: true });
      assert.equal(txId(dj), samples[2].id);
      assert.equal(sigBytesOf(dj), null);
      assert.ok(!encodeTx(dj).equals(junk) && encodeTx(dj).equals(fresh2(samples[2])));
      assert.equal(sigBytesOf(decodeTx(fresh2(samples[1]), g.chainId)), null); // only when asked to keep them
    }
    ok(
      'faster canonical JSON, Merkle hashing, transaction-ID and encoding memos give byte-identical results (4,000 random structures, every block and state leaf)',
    );

    // copy-on-write state layers behave exactly like plain Maps through fork / change / merge cycles
    {
      const { LayerMap } = require('../src/core/layer-map');
      let rs = 99;
      const rnd = (n) => {
        rs = (rs * 1103515245 + 12345) % 2147483648;
        return rs % n;
      };
      const root = new LayerMap(null, null, true);
      const model = new Map();
      const same = (lm, m, what) => {
        assert.equal(lm.size, m.size, what + ' size');
        let sum = 0;
        for (const v of m.values()) sum += v;
        assert.equal(lm.sum, sum, what + ' sum');
        const got = new Map([...lm]);
        assert.equal(got.size, m.size, what + ' iteration count');
        for (const [k, v] of m) {
          assert.equal(lm.get(k), v);
          assert.ok(lm.has(k));
          assert.equal(got.get(k), v);
        }
      };
      let ops = 0;
      for (let cycle = 0; cycle < 60; cycle++) {
        const written = [];
        const f = root.fork((k) => written.push(k));
        const fm = new Map(model);
        for (let i = 0; i < 80; i++, ops++) {
          const k = 'k' + rnd(40);
          const r = rnd(10);
          if (r < 6) {
            const v = rnd(1000);
            f.set(k, v);
            fm.set(k, v);
          } else if (r < 9) {
            assert.equal(f.delete(k), fm.delete(k));
          } else if (rnd(8) === 0) {
            f.clear();
            fm.clear();
          }
          assert.equal(f.has(k), fm.has(k));
          assert.equal(f.get(k), fm.get(k));
        }
        same(root, model, 'base untouched by its fork');
        same(f, fm, 'fork');
        if (rnd(3)) {
          f.mergeIntoBase();
          for (const k of [...model.keys()]) model.delete(k);
          for (const [k, v] of fm) model.set(k, v);
        }
        same(root, model, 'after merge');
        assert.ok(written.length > 0);
      }
      ok(
        `copy-on-write state layers match plain Maps through ${ops.toLocaleString('en-US')} random changes, 60 fork/merge cycles (size, running sums, iteration, base untouched until merge)`,
      );
    }

    // batch payments: one signature, many recipients; every malformed batch refused
    {
      const { encodeTx, decodeTx } = require('../src/core/txcodec');
      const { batchPayment } = require('../src/core/engine');
      const gb = Chain.buildGenesis({
        chainId: 'batch-test',
        timestamp: Date.now() - 1e6,
        founder: ks[0].address,
        founderPubKey: C.toHex(ks[0].publicKey),
        bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
        sites: [],
        params: { maxTxsPerBlock: 100 },
      });
      const cb = new Chain(gb);
      const rcpt = Array.from({ length: 60 }, () => newKeypair().address);
      const commit = () => {
        const b = cb.buildProposal(
          ks.find((k) => k.address === cb.expectedProposer(0)),
          0,
        );
        b.commit = {
          round: 0,
          sigs: ks.map((k) => ({ v: k.address, s: signVote(k, gb.chainId, b.height, 0, 'precommit', b.hash).sig })),
        };
        cb.addBlock(JSON.parse(JSON.stringify(b)));
        return b;
      };
      let nonce = 0;
      const batchTx = (outs, extra = {}) => {
        const bp = batchPayment(outs);
        return signTx(
          { type: 'multi_transfer', data: bp.data, fee: bp.fee, nonce: ++nonce, ...extra },
          ks[0],
          gb.chainId,
        );
      };
      const bad = (outs, extra, re) => {
        let t;
        try {
          t = batchTx(outs, extra);
        } catch (e) {
          assert.match(e.message, re);
          return;
        } // the wallet refuses it first
        nonce--; // signed but refused by the chain: the next one reuses its nonce
        assert.throws(() => cb.submitTx(t), re);
      };
      const t1 = batchTx(rcpt.slice(0, 3).map((to, i) => ({ to, amount: i + 1 })));
      const before = cb.state.bal(ks[0].address);
      cb.submitTx(t1);
      const pb = commit();
      assert.deepEqual(
        rcpt.slice(0, 3).map((a) => cb.state.bal(a)),
        [1, 2, 3].map((x) => x * DECIMALS),
      );
      const earned =
        pb.proposer === ks[0].address
          ? (PARAMS.BLOCK_REWARD * cb.params.stakingRewardPercent) / 100 + PARAMS.MIN_FEE
          : 0; // the sender may have proposed it
      assert.equal(before - cb.state.bal(ks[0].address), 6 * DECIMALS + PARAMS.MIN_FEE - earned);
      bad(
        [
          { to: rcpt[0], amount: 1 },
          { to: rcpt[0], amount: 1 },
        ],
        {},
        /twice/,
      );
      bad([{ to: rcpt[0], amount: 1 }], {}, /2 to 500/);
      bad(
        Array.from({ length: 501 }, () => ({ to: newKeypair().address, amount: 1 })),
        {},
        /2 to 500/,
      );
      bad(
        rcpt.slice(0, 8).map((to) => ({ to, amount: 1 })),
        { fee: PARAMS.MIN_FEE },
        /fee too low/,
      );
      bad(
        rcpt.slice(0, 2).map((to) => ({ to, amount: 1 })),
        { amount: 5 },
        /amounts in its outputs/,
      );
      bad(
        [
          { to: 'umb1nothex', amount: 1 },
          { to: rcpt[1], amount: 1 },
        ],
        {},
        /not an Umbra address/,
      );
      bad(
        [
          { to: rcpt[0], amount: 0 },
          { to: rcpt[1], amount: 1 },
        ],
        {},
        /positive|more than 0/,
      );
      bad(
        rcpt.slice(0, 2).map((to) => ({ to, amount: 60_000_000 })),
        {},
        /insufficient|unlocked/,
      );
      const raw = {
        type: 'multi_transfer',
        data: {
          outputs: [
            [rcpt[0], 1],
            [rcpt[0], 2],
          ],
        },
        fee: PARAMS.MIN_FEE,
        nonce: nonce + 1,
      }; // straight to the chain, past the wallet's checks
      assert.throws(() => cb.submitTx(signTx(raw, ks[0], gb.chainId)), /twice/);
      // the binary form: 28 bytes per recipient, exact round trip
      const big = batchTx(rcpt.map((to) => ({ to, amount: 0.5 })));
      nonce--;
      const enc = encodeTx(big);
      const dec = decodeTx(enc, gb.chainId);
      assert.equal(txId(dec), big.id);
      assert.equal(canonical(dec.data), canonical(big.data));
      // signature + its first-use public key + 28 bytes per recipient
      assert.ok(enc.length < 3400 + 2000 + 60 * 30, `batch of 60 is ${enc.length} bytes`);
      // block weight: each recipient counts, so two batches of 60 don't fit a 100-payment block
      const b1 = batchTx(rcpt.map((to) => ({ to, amount: 0.25 })));
      const b2 = batchTx(rcpt.map((to) => ({ to, amount: 0.25 })));
      cb.submitTx(b1);
      cb.submitTx(b2);
      assert.equal(commit().txs.length, 1);
      assert.equal(commit().txs.length, 1);
      assert.equal(cb.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
      // block building: equal fees go nonce level by nonce level across senders; a sender
      // whose later transactions pay more gets them in right after the one they wait for
      {
        const sk = Array.from({ length: 60 }, () => newKeypair());
        cb.submitTx(batchTx(sk.map((k) => ({ to: k.address, amount: 50 }))));
        assert.equal(commit().txs.length, 1);
        const pay = (k, n, fee = PARAMS.MIN_FEE) =>
          signTx({ type: 'transfer', to: rcpt[0], amount: 10_000, nonce: n, fee }, k, gb.chainId, {
            withPubKey: n === 1,
          });
        for (let n = 1; n <= 3; n++) for (const k of sk) cb.submitTx(pay(k, n));
        let blk = commit();
        assert.equal(blk.txs.length, 100);
        assert.equal(blk.txs.filter((t) => t.nonce === 1).length, 60);
        assert.equal(blk.txs.filter((t) => t.nonce === 2).length, 40);
        assert.equal(commit().txs.length, 80);
        for (const k of sk) cb.submitTx(pay(k, 4));
        for (let n = 5; n <= 45; n++) cb.submitTx(pay(sk[0], n, PARAMS.MIN_FEE * (n - 3)));
        blk = commit();
        assert.equal(blk.txs.length, 100);
        assert.equal(blk.txs.filter((t) => t.from === sk[0].address).length, 42); // all of them, in nonce order
        assert.deepEqual(
          blk.txs.filter((t) => t.from === sk[0].address).map((t) => t.nonce),
          Array.from({ length: 42 }, (_, i) => i + 4),
        );
        assert.equal(cb.mempool.size, 1);
        assert.equal(commit().txs.length, 1);
        assert.equal(cb.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
      }
      // cover levels: "spam" runs three visit loops at once; no site gets more than its hourly share
      {
        const { CoverTraffic, PER_SITE_HOURLY } = require('../src/network/cover-traffic');
        const sites = ['https://a.example/', 'https://b.example/x'];
        const ct = new CoverTraffic(() => sites);
        const picks = [];
        for (let i = 0; i < 100; i++) {
          const u = ct._pick(sites);
          if (u) picks.push(new URL(u).host);
        }
        assert.ok(
          picks.length <= 2 * PER_SITE_HOURLY && picks.length >= 2 * PER_SITE_HOURLY - 2,
          `${picks.length} picks`,
        );
        for (const h of ['a.example', 'b.example']) assert.ok(picks.filter((x) => x === h).length <= PER_SITE_HOURLY);
        ct.setEnabled(true, 'spam');
        assert.equal(ct.timers.length, 3);
        ct.setEnabled(true, 'low');
        assert.equal(ct.timers.length, 1);
        ct.setEnabled(false);
        assert.equal(ct.timers.length, 0);
      }
      ok(
        `batch payments: one signature paid ${rcpt.length} recipients in ${enc.length} bytes (vs ~${(rcpt.length * 3386).toLocaleString('en-US')} as separate transfers); duplicates, bad sizes, low fees, stray amounts and overspends refused; each recipient counts towards the block limit; blocks fill by fee, each sender's nonces in order`,
      );
    }

    // network hardening: one peer's announcements can start at most 60,000 transaction
    // requests (fake IDs can't fill memory), and requests it answers free its budget again
    {
      const { TxRelay } = require('../src/network/txrelay');
      const { EventEmitter } = require('events');
      const p2p = new EventEmitter();
      p2p.peers = new Map();
      const peer = { id: 'umb1' + 'ee'.repeat(20), caps: new Set(['txrelay2']), send: () => {} };
      p2p.peers.set(peer.id, peer);
      const got = [];
      const relay = new TxRelay({
        p2p,
        chainId: 'x',
        txId: () => '',
        find: () => null,
        have: () => false,
        receive: (t) => got.push(t),
      });
      const ids = (n, k) =>
        Array.from({ length: n }, (_, i) => crypto.createHash('sha256').update(`${k}:${i}`).digest('hex'));
      for (let k = 0; k < 7; k++) relay.onDirect('inv', ids(10_000, k), peer);
      assert.equal(relay.requested.size, 60_000);
      const id0 = ids(1, 0)[0];
      relay._settle(id0); // delivered: room for one more
      relay.onDirect('inv', ids(2, 'more'), peer);
      assert.equal(relay.requested.size, 60_000);
      relay.stop();
      ok('relay bookkeeping: one peer can start at most 60,000 requests; answered ones free room again');
    }

    // ML-DSA-44 wallets next to ML-DSA-65 ones, and the off-main-thread signature checker
    // (OpenSSL's thread pool with native crypto, worker threads otherwise) agreeing with the chain
    {
      const { createVerifier } = require('../src/core/verify-pool');
      const { txSigJob } = require('../src/core/chain');
      const { encodeTx, decodeTx } = require('../src/core/txcodec');
      const { Keystore } = require('../src/core/wallet');
      const real = C.provider().name !== 'test-classical';
      const gs = Chain.buildGenesis({
        chainId: 'sig-test',
        timestamp: Date.now() - 1e6,
        founder: ks[0].address,
        founderPubKey: C.toHex(ks[0].publicKey),
        bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
        sites: [],
      });
      const cs = new Chain(gs);
      const commitS = () => {
        const b = cs.buildProposal(
          ks.find((k) => k.address === cs.expectedProposer(0)),
          0,
        );
        b.commit = {
          round: 0,
          sigs: ks.map((k) => ({ v: k.address, s: signVote(k, gs.chainId, b.height, 0, 'precommit', b.hash).sig })),
        };
        cs.addBlock(JSON.parse(JSON.stringify(b)));
        return b;
      };
      const fast = newKeypair({ sig: 'ml-dsa-44' });
      assert.throws(() => newKeypair({ sig: 'ml-dsa-87' }), /unknown signature parameter set/);
      cs.submitTx(
        signTx(
          { type: 'transfer', to: fast.address, amount: 1000 * DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
          ks[0],
          gs.chainId,
        ),
      );
      commitS();
      const pay = (n, withPubKey) =>
        signTx(
          { type: 'transfer', to: ks[1].address, amount: 5 * DECIMALS, nonce: n, fee: PARAMS.MIN_FEE },
          fast,
          gs.chainId,
          { withPubKey },
        );
      const f1 = pay(1, true);
      cs.submitTx(f1);
      assert.equal(commitS().txs.length, 1);
      const f2 = pay(2, false);
      cs.submitTx(f2);
      assert.equal(commitS().txs.length, 1);
      assert.equal(cs.state.bal(fast.address), 990 * DECIMALS - 2 * PARAMS.MIN_FEE);
      assert.equal(cs.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
      if (real) {
        assert.equal(fast.publicKey.length, 1312);
        assert.equal(Buffer.from(f2.sig, 'base64').length, 2420);
        assert.ok(encodeTx(f2).length < 2520); // vs about 3,390 bytes with ML-DSA-65
        // an ML-DSA-44 signature never passes for an ML-DSA-65 key, or the other way round
        assert.equal(C.provider().dsa.verify(ks[0].publicKey, C.fromHex(f2.id), Buffer.from(f2.sig, 'base64')), false);
      }
      // a keystore remembers the parameter set
      const kdir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-ks44-'));
      const kst = new Keystore(kdir);
      const made = kst.create(PASS, { sig: 'ml-dsa-44' });
      const back = kst.unlock(PASS);
      assert.equal(back.address, made.address);
      const m = C.utf8('keystore round trip');
      assert.ok(C.provider().dsa.verify(back.publicKey, m, C.provider().dsa.sign(back.secretKey, m)));
      if (real) assert.equal(kst.publicInfo().alg, 'ML-DSA-44');
      fs.rmSync(kdir, { recursive: true, force: true });

      // the checker: every kind of job, answers in the order asked (worker threads don't hold a
      // process open, so keep this one alive while it waits for them)
      const alive = setInterval(() => {}, 1000);
      const v = createVerifier(2);
      const known = (a) => cs.pubKeyOf(a);
      const stranger = newKeypair();
      const first = signTx(
        { type: 'transfer', to: ks[1].address, amount: 1, nonce: 1, fee: PARAMS.MIN_FEE },
        stranger,
        gs.chainId,
      );
      const wrongKey = { ...first, pubKey: Buffer.from(newKeypair().publicKey).toString('base64') };
      wrongKey.id = txId(wrongKey);
      const tampered = { ...f2, sig: Buffer.from(f2.sig, 'base64').reverse().toString('base64') };
      const wire = decodeTx(Buffer.from(encodeTx(pay(3, false))), gs.chainId, { remember: true });
      wire.id = txId(wire);
      const cases = [
        [f2, true], // ML-DSA-44, key from the chain
        [tampered, false],
        [signTx({ type: 'stake', amount: 1, nonce: 2, fee: PARAMS.MIN_FEE }, ks[0], gs.chainId), true], // ML-DSA-65
        [first, true], // key carried by the transaction
        [wrongKey, false], // carried key isn't the sender's
        [wire, true], // decoded from binary: checked from the received bytes
      ];
      const order = [];
      const answers = await Promise.all(
        cases.map(([t], i) =>
          v.check(txSigJob(t, known)).then((r) => {
            order.push(i);
            return r && r.ok;
          }),
        ),
      );
      assert.deepEqual(
        answers,
        cases.map(([, want]) => want),
      );
      assert.deepEqual(
        order,
        cases.map((_, i) => i),
      );
      const bad = await v.check({
        kenc: 'hex',
        key: 'zz',
        own: false,
        from: ks[0].address,
        msg: 'nothex',
        sig: 'x',
        v2: true,
      });
      assert.equal(bad && bad.ok, false);
      v.close();
      clearInterval(alive);
      ok(
        `ML-DSA-44 wallets work beside ML-DSA-65 ones${real ? ' (1,312-byte keys, 2,420-byte signatures)' : ''}; the signature checker (${v.native ? "OpenSSL's thread pool" : 'worker threads'}) agrees with the chain on every kind of job, in order`,
      );
    }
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
  // a test network made by the app has a real network's rules: unstaked coins wait 21 days
  assert.deepEqual([c.overview().params.unbonding, c.overview().params.unbondingHours], [453_600, 504]);
  c.unstake({ amount: 20_000 });
  c.tryProduce();
  assert.deepEqual(c.overview().founder.unbondingNext, {
    amount: 20_000,
    release: c.chain.height + 453_600,
    blocks: 453_600,
    hours: 504,
  });
  ok(
    'customer edition: own wallet, 150,000 test UMB from preview faucet, can stake and run a webhost; what it unstakes returns after 21 days',
  );
  c.stop();
  fs.rmSync(cdir, { recursive: true, force: true });
  fs.rmSync(dir, { recursive: true, force: true });
  // Electron's crypto library has no SHA-3: everything asks core/crypto.js for it (and the proofs zk/keccak.js)
  const srcDir = path.join(__dirname, '..', 'src');
  const direct = fs
    .readdirSync(srcDir, { recursive: true })
    .map((f) => String(f).replace(/\\/g, '/'))
    .filter((f) => f.endsWith('.js') && !['core/crypto.js', 'zk/keccak.js'].includes(f))
    .filter((f) => /['"`](sha3-|shake)\d/.test(fs.readFileSync(path.join(srcDir, f), 'utf8')));
  assert.deepEqual(direct, []);
  ok('no part of the app asks the runtime for a hash that Electron does not have');
  console.log(`\nAll ${n} checks passed.`);
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
