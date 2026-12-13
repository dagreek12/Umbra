'use strict';
/**
 * Tests for the 0.6.0 features: network upgrades without a flag day, shared accounts,
 * webhost pay that counts only real holders, private notes, recovery phrases, receive
 * addresses and payment requests, QR codes, and the wallet tools in the engine.
 *
 *   node scripts/featuretest.js        (UMBRA_TEST_CRYPTO=1 where no post-quantum library is installed)
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const {
  Chain,
  MemoryStore,
  PARAMS,
  DECIMALS,
  signTx,
  signVote,
  signReceipt,
  __applyTx: applyTx,
} = require('../src/core/chain');
const U = require('../src/core/upgrades');
const { sharedAddress, LIMITS } = require('../src/core/shared');
const { newKeypair, Keystore } = require('../src/core/wallet');
const { toPhrase, fromPhrase, chooseAlg } = require('../src/core/phrase');
const HD = require('../src/core/hd');
const { sealMemo, openMemo } = require('../src/core/memo');
const { makeRequest, parseRequest } = require('../src/core/payreq');
const QR = require('../src/core/qr');

let n = 0;
const ok = (msg) => console.log(`  ✓ ${++n}. ${msg}`);
const UMB = (x) => Math.round(x * DECIMALS);

/** A chain with `count` validators; step(txs, {signal}) makes and commits one block. */
function testChain({ params = {}, count = 4, noSignal = {} } = {}) {
  const ks = Array.from({ length: count }, () => newKeypair());
  const g = Chain.buildGenesis({
    chainId: 'feature-test',
    timestamp: Date.now() - 1e7,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
    sites: [],
    params,
  });
  const store = new MemoryStore();
  const ch = new Chain(g, { store });
  let ts = g.timestamp;
  const nonces = new Map();
  const step = (txs = [], { signal } = {}) => {
    for (const tx of txs) ch.submitTx(tx);
    const signer = ks.find((k) => k.address === ch.expectedProposer(0));
    ch.setSignal(noSignal[signer.address] || 'none');
    let b = ch.buildProposal(signer, 0, (ts += 1000));
    if (signal !== undefined) {
      // a proposer that puts something else in the field (an older or a hostile release)
      b = { ...b, signal };
      b.hash = require('../src/core/chain').blockHash(b);
      b.sig = C.toHex(C.provider().dsa.sign(signer.secretKey, C.fromHex(b.hash)));
    }
    b.commit = {
      round: 0,
      sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
    };
    return ch.addBlock(b);
  };
  const sign = (k, fields, nonce) =>
    signTx({ fee: PARAMS.MIN_FEE, ...fields, nonce }, k, g.chainId, {
      withPubKey: !ch.knowsKey(k.address) && !nonces.has(k.address),
    });
  /** A transaction from k with its next nonce (counted, so several can go into one block). */
  const tx = (k, fields) => {
    const nonce = (nonces.get(k.address) ?? ch.nextNonce(k.address) - 1) + 1;
    const t = sign(k, fields, nonce);
    nonces.set(k.address, nonce);
    return t;
  };
  /** The same, without using the nonce up: for transactions that are expected to be refused. */
  const peek = (k, fields) => sign(k, fields, (nonces.get(k.address) ?? ch.nextNonce(k.address) - 1) + 1);
  return { ch, ks, g, store, step, tx, peek };
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  const real = C.provider().quantumSafe;

  /* ---------------- network upgrades ---------------- */
  {
    const params = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 };
    const { ch, ks, step, tx, peek, store, g } = testChain({ params });
    const member = newKeypair();
    const shared = { type: 'shared_create', data: { members: [ks[0].address, member.address], need: 2 } };
    // before lock-in: every validator signals, nothing changes in the state tree
    for (let h = 1; h <= 9; h++) {
      const res = step();
      assert.equal(ch.tip.signal, 0b111, 'a validator signals the features it knows');
      assert.equal(res.state.leafValue('x:upgrades'), undefined);
    }
    assert.throws(() => ch.submitTx(peek(ks[0], shared)), /not switched on/);
    step(); // block 10 ends the first window: all three lock in
    let st = ch.upgradeStatus();
    assert.deepEqual(
      st.features.map((f) => f.state),
      ['locked-in', 'locked-in', 'locked-in', 'signaling'],
    );
    // the experimental one (private payments) is known but not voted for unless an operator asks
    assert.deepEqual(
      [
        st.features[3].name,
        st.features[3].experimental,
        st.features[3].thisNodeSignals,
        st.features[3].window.signaled,
      ],
      ['shielded', true, false, 0],
    );
    assert.equal(st.features[1].activatesAt, 15);
    assert.equal(ch.state.leafValue('x:upgrades'), undefined, 'a locked-in feature is not in the state root yet');
    // a 0.5.0 node that saved its state before 0.6.0 rebuilds the same bookkeeping from headers
    {
      const snap = JSON.parse(JSON.stringify(ch.snapshot()));
      delete snap.state.upgrades;
      const again = new Chain(g, { store, snapshot: snap });
      assert.deepEqual(again.state.upgrades, ch.state.upgrades);
    }
    for (let h = 11; h <= 14; h++) {
      const res = step();
      assert.equal(res.state.leafValue('x:upgrades'), undefined);
      assert.ok(!ch.tip.signal, 'nothing left to signal for');
    }
    assert.ok(ch.featureOn('shared-accounts'), 'the mempool already uses the next block (15) rules');
    const res15 = step(); // block 15: active, and from here the state tree says so
    assert.deepEqual(res15.state.leafValue('x:upgrades'), { 'pay-holders': 15, 'shared-accounts': 15, memos: 15 });
    step([tx(ks[0], shared)]);
    assert.equal(ch.state.shared.size, 1);
    ok(
      'network upgrades: signalled in block headers, locked in at 80% of a 10-block window, active 5 blocks later; the state root only changes at activation, so older nodes follow until then; a 0.5.0 snapshot rebuilds the same count from headers',
    );
  }
  {
    // validators that opt out, and proposers that put junk or unknown bits in the field
    const params = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 };
    // two of five validators decline shared accounts; the other features get every block's vote
    const t2 = testChain({ params, count: 5 });
    const no = new Set(t2.ks.slice(0, 2).map((k) => k.address));
    const t2b = testChain({
      params,
      count: 5,
      noSignal: Object.fromEntries([...no].map((a) => [a, 'shared-accounts'])),
    });
    let yes = 0;
    for (let h = 1; h <= 10; h++) {
      t2b.step();
      if (!no.has(t2b.ch.tip.proposer)) yes++;
      else assert.equal(t2b.ch.tip.signal, 0b101, 'declining one feature still signals the others');
    }
    const st2 = t2b.ch.upgradeStatus().features;
    assert.equal(st2.find((f) => f.name === 'memos').state, 'locked-in');
    assert.equal(st2.find((f) => f.name === 'shared-accounts').state, yes >= 8 ? 'locked-in' : 'signaling');
    void t2;
    const t3 = testChain({ params });
    t3.step([], { signal: 'lots' });
    t3.step([], { signal: -5 });
    t3.step([], { signal: 2 ** 40 });
    t3.step([], { signal: 1 << 20 }); // a bit no release knows yet
    for (let h = 5; h <= 10; h++) t3.step([], { signal: 1 << 20 });
    assert.equal(t3.ch.height, 10, 'odd signal values never make a block invalid');
    assert.deepEqual(t3.ch.state.upgrades.foreign, {}, '7 of 10 is under the threshold');
    for (let h = 11; h <= 20; h++) t3.step([], { signal: 1 << 20 });
    assert.deepEqual(t3.ch.state.upgrades.foreign, { 20: 20 });
    assert.equal(t3.ch.upgradeStatus().unknownLockedIn[0].activatesAround, 25);
    assert.deepEqual(
      t3.ch.upgradeStatus().features.map((f) => f.state),
      ['signaling', 'signaling', 'signaling', 'signaling'],
    );
    // a genesis can switch features on from the start; unknown names are refused
    const t4 = testChain({ params: { features: ['shared-accounts', 'memos'] } });
    assert.ok(t4.ch.featureOn('shared-accounts') && t4.ch.featureOn('memos') && !t4.ch.featureOn('pay-holders'));
    assert.equal(t4.ch.tip.height, 0);
    assert.equal(U.signalFor(t4.ch.state.upgrades, new Set()), 1, 'only what is not on yet is signalled');
    assert.throws(() => testChain({ params: { features: ['teleport'] } }), /doesn't know: update Umbra/);
    assert.throws(() => testChain({ params: { upgradeThreshold: 60 } }), /67-100/);
    ok(
      'upgrade signals: junk values are ignored (never a reason to refuse a block); a bit this release does not know is reported when it locks in; validators can decline to signal; genesis can switch features on',
    );
  }

  /* ---------------- shared accounts ---------------- */
  {
    const { ch, ks, step, tx, peek } = testChain({ params: { features: ['shared-accounts'] } });
    const [a, b, c] = [newKeypair(), newKeypair(), newKeypair()]; // not validators: their balances move only by what they send
    const outsider = newKeypair();
    const payee = newKeypair().address;
    step([
      tx(ks[0], { type: 'transfer', to: a.address, amount: UMB(2000) }),
      tx(ks[0], { type: 'transfer', to: b.address, amount: UMB(10) }),
      tx(ks[0], { type: 'transfer', to: c.address, amount: UMB(10) }),
      tx(ks[0], { type: 'transfer', to: outsider.address, amount: UMB(10) }),
    ]);
    const createTx = tx(a, {
      type: 'shared_create',
      data: { members: [a.address, b.address, c.address], need: 2 },
      amount: UMB(1000),
    });
    const acct = sharedAddress(a.address, createTx.nonce);
    step([createTx]);
    assert.equal(ch.state.bal(acct), UMB(1000));
    assert.deepEqual(ch.state.shared.get(acct).members, [a.address, b.address, c.address].sort());
    const bad = (k, fields, re) =>
      assert.throws(() => applyTx(ch.state.clone(), peek(k, fields), ch.height + 1, ch.chainId, ch.params), re);
    bad(outsider, { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(1) } }, /only members/);
    bad(a, { type: 'shared_create', data: { members: [a.address], need: 1 } }, /2 to 16 members/);
    bad(a, { type: 'shared_create', data: { members: [a.address, a.address], need: 1 } }, /same member twice/);
    bad(a, { type: 'shared_create', data: { members: [a.address, b.address], need: 3 } }, /1 to 2/);
    bad(
      a,
      { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(1) }, amount: 5 },
      /in the proposal/,
    );
    // propose (counts as the first approval), then a second member approves: it runs
    const ids = [];
    const before = ch.state.bal(a.address);
    step([tx(a, { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(250) } })]);
    ids.push(1);
    assert.equal(ch.state.bal(payee), 0, 'one approval of two: nothing moves');
    assert.throws(
      () => ch.submitTx(peek(a, { type: 'shared_approve', data: { account: acct, id: 1 } })),
      /already approved/,
    );
    step([tx(b, { type: 'shared_approve', data: { account: acct, id: 1 } })]);
    assert.equal(ch.state.bal(payee), UMB(250));
    assert.equal(ch.state.bal(acct), UMB(750));
    assert.equal(before - ch.state.bal(a.address), PARAMS.MIN_FEE, 'each member pays only its own fee');
    assert.equal(ch.state.bal(b.address), UMB(10) - PARAMS.MIN_FEE);
    assert.throws(
      () => ch.submitTx(peek(c, { type: 'shared_approve', data: { account: acct, id: 1 } })),
      /no open proposal/,
    );
    // more than the account holds: the final approval fails and changes nothing
    step([tx(c, { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(5000) } })]);
    const snapshotRoot = ch.state.root();
    assert.throws(
      () =>
        applyTx(
          ch.state,
          peek(b, { type: 'shared_approve', data: { account: acct, id: 2 } }),
          ch.height + 1,
          ch.chainId,
          ch.params,
        ),
      /holds only 750 UMB/,
    );
    assert.equal(ch.state.root(), snapshotRoot, 'a failed approval leaves the state untouched');
    // only the proposer cancels
    assert.throws(
      () => ch.submitTx(peek(a, { type: 'shared_cancel', data: { account: acct, id: 2 } })),
      /only the member who proposed/,
    );
    step([tx(c, { type: 'shared_cancel', data: { account: acct, id: 2 } })]);
    assert.deepEqual(ch.state.shared.get(acct).open, {});
    // one member can't crowd out the others
    for (let i = 0; i < LIMITS.OPEN_PER_MEMBER; i++)
      step([tx(c, { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(1) } })]);
    assert.throws(
      () => ch.submitTx(peek(c, { type: 'shared_propose', data: { account: acct, to: payee, amount: UMB(1) } })),
      /already have 4 open/,
    );
    // a new member list: needs `need` approvals, then clears every open proposal
    step([tx(a, { type: 'shared_propose', data: { account: acct, members: [a.address, b.address], need: 2 } })]);
    const openIds = Object.keys(ch.state.shared.get(acct).open);
    const memberId = Number(openIds[openIds.length - 1]);
    step([tx(b, { type: 'shared_approve', data: { account: acct, id: memberId } })]);
    const rec = ch.state.shared.get(acct);
    assert.deepEqual(rec.members, [a.address, b.address].sort());
    assert.deepEqual(rec.open, {});
    assert.throws(
      () => ch.submitTx(peek(c, { type: 'shared_propose', data: { account: acct, to: c.address, amount: UMB(1) } })),
      /only members/,
    );
    // nothing can sign for the account itself
    const fake = signTx(
      { type: 'transfer', to: payee, amount: 1, nonce: 1, fee: PARAMS.MIN_FEE },
      outsider,
      ch.chainId,
    );
    fake.from = acct;
    assert.throws(() => ch.submitTx(fake), /pubKey does not match|tx id mismatch|public key/);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    ok(
      'shared accounts: 2-of-3 payment runs on the second approval; non-members, double approvals, over-spends, other members cancelling and proposal spam are refused; a new member list clears open proposals; no key can spend the account',
    );
  }
  {
    // proposals expire
    const { ch, ks, step, tx } = testChain({ params: { features: ['shared-accounts'] } });
    const b = newKeypair();
    step([tx(ks[0], { type: 'transfer', to: b.address, amount: UMB(5) })]);
    const ctx = tx(ks[0], {
      type: 'shared_create',
      data: { members: [ks[0].address, b.address], need: 2 },
      amount: UMB(10),
    });
    const acct = sharedAddress(ks[0].address, ctx.nonce);
    step([ctx, tx(ks[0], { type: 'shared_propose', data: { account: acct, to: b.address, amount: UMB(1) } })]);
    const until = ch.state.shared.get(acct).open[1].until;
    assert.equal(until, ch.height + LIMITS.TTL);
    const late = ch.state.clone();
    assert.throws(
      () =>
        applyTx(
          late,
          tx(b, { type: 'shared_approve', data: { account: acct, id: 1 } }),
          until + 1,
          ch.chainId,
          ch.params,
        ),
      /no open proposal/,
    );
    ok(`shared-account proposals expire after ${LIMITS.TTL.toLocaleString('en-US')} blocks (7 days)`);
  }

  /* ---------------- webhost pay: holders only ---------------- */
  for (const on of [false, true]) {
    const P = { serviceEpoch: 10, serviceGrace: 2, ...(on ? { features: ['pay-holders'] } : {}) };
    const ks = [newKeypair(), newKeypair()];
    const kem = C.provider().kem.keygen();
    const g = Chain.buildGenesis({
      chainId: 'pool-holders',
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
      for (const t of txs) ch.submitTx(t);
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(signer, 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      return ch.addBlock(b);
    };
    const host = ks[1];
    // one holder of 100 UMB pretends to be three customers by moving the same coins along
    const w = [newKeypair(), newKeypair(), newKeypair()];
    const honest = newKeypair();
    const fee = PARAMS.MIN_FEE;
    step([
      signTx({ type: 'transfer', to: w[0].address, amount: UMB(100) + 2 * fee, nonce: 1, fee }, ks[0], g.chainId),
      signTx({ type: 'transfer', to: honest.address, amount: UMB(100), nonce: 2, fee }, ks[0], g.chainId),
      signTx({ type: 'transfer', to: host.address, amount: UMB(10), nonce: 3, fee }, ks[0], g.chainId), // for its claim fees
    ]);
    const rc = (k, s) =>
      signReceipt(k, {
        chainId: g.chainId,
        host: host.address,
        sid: s.toString(16).padStart(32, '0'),
        epoch: 0,
        bytes: 1,
      });
    const claim = (nonce, receipts) =>
      signTx({ type: 'service_claim', data: { receipts }, nonce, fee }, host, g.chainId);
    step([claim(1, [rc(w[0], 1), rc(honest, 9)])]);
    step([signTx({ type: 'transfer', to: w[1].address, amount: UMB(100) + fee, nonce: 1, fee }, w[0], g.chainId)]);
    step([claim(2, [rc(w[1], 2)])]);
    step([signTx({ type: 'transfer', to: w[2].address, amount: UMB(100), nonce: 1, fee }, w[1], g.chainId)]);
    step([claim(3, [rc(w[2], 3)])]);
    let payout = null;
    while (!payout) {
      const res = step();
      if (res.payouts.length) payout = res.payouts[0];
    }
    assert.equal(payout.customers, on ? 2 : 4);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    if (on)
      ok(
        'webhost pay with "pay-holders" on: one 100 UMB balance moved through 3 wallets counts once (2 customers paid, not 4); without it the old rule still applies',
      );
  }

  /* ---------------- private notes ---------------- */
  {
    const seedWallet = newKeypair();
    const m = HD.masterOf(seedWallet.secretKey);
    const r1 = HD.receiveKey(m, 1);
    const mk = HD.memoKey(m, 1);
    const memo = sealMemo(mk.publicKey, r1.address, 'Order 77: blue, size M. Thanks!');
    assert.equal(openMemo(mk.secretKey, r1.address, memo), 'Order 77: blue, size M. Thanks!');
    assert.equal(openMemo(HD.memoKey(m, 2).secretKey, r1.address, memo), null, 'another key opens nothing');
    assert.equal(openMemo(mk.secretKey, HD.receiveKey(m, 2).address, memo), null, 'bound to the recipient address');
    const t = Buffer.from(memo, 'base64');
    t[t.length - 5] ^= 1;
    assert.equal(openMemo(mk.secretKey, r1.address, t.toString('base64')), null, 'a changed byte is caught');
    assert.equal(sealMemo(mk.publicKey, r1.address, 'a').length, memo.length, 'every note is the same size');
    assert.throws(() => sealMemo(mk.publicKey, r1.address, 'x'.repeat(257)), /at most 256 bytes/);
    // on chain: the long form needs "memos" on, and then only as {memo} (a real ML-KEM note is
    // always the long form; the stand-in test crypto's is short, so a note-sized blob stands in)
    const onChain =
      JSON.stringify({ memo }).length > PARAMS.MAX_TX_DATA_BYTES
        ? memo
        : require('crypto').randomBytes(1374).toString('base64');
    for (const on of [false, true]) {
      const { ch, ks, tx, peek } = testChain({ params: on ? { features: ['memos'] } : {} });
      const t1 = (on ? tx : peek)(ks[0], { type: 'transfer', to: r1.address, amount: UMB(1), data: { memo: onChain } });
      if (on) ch.submitTx(t1);
      else assert.throws(() => ch.submitTx(t1), /data too large/);
      const junk = peek(ks[0], { type: 'transfer', to: r1.address, amount: UMB(1), data: { x: 'y'.repeat(1500) } });
      assert.throws(() => ch.submitTx(junk), on ? /encrypted memo/ : /data too large/);
    }
    ok(
      `private notes: ${real ? 'ML-KEM-768' : 'stand-in KEM'} + AES-256-GCM, ${memo.length} characters on the payment whatever the text; only the recipient's key opens them; on chain only once "memos" is on`,
    );
  }

  /* ---------------- recovery phrase and derived keys ---------------- */
  {
    const algs = real ? ['ml-dsa-65', 'ml-dsa-44'] : ['ml-dsa-65'];
    for (const sig of algs) {
      const kp = newKeypair({ sig });
      const m = HD.masterOf(kp.secretKey);
      const words = toPhrase(m.seed, m.alg);
      assert.equal(words.length, 24);
      const back = fromPhrase(words.join(' '));
      assert.ok(back.algs.includes(m.alg));
      assert.equal(HD.mainKey(back.seed, m.alg).address, kp.address, 'the phrase gives back the same wallet');
      // the first four letters are enough; a wrong word is caught by the checksum
      assert.equal(HD.mainKey(fromPhrase(words.map((w) => w.slice(0, 4)).join(' ')).seed, m.alg).address, kp.address);
      const wrong = [...words];
      wrong[5] = wrong[5] === 'abandon' ? 'ability' : 'abandon';
      assert.throws(() => fromPhrase(wrong.join(' ')), /mistake|not in/);
      assert.equal(HD.receiveKey(m, 3).address, HD.receiveKey(HD.masterOf(kp.secretKey), 3).address);
    }
    assert.throws(() => fromPhrase('abandon '.repeat(23)), /24 words/);
    assert.throws(() => fromPhrase('abandon '.repeat(23) + 'zzzz'), /not in the recovery-phrase word list/);
    // the BIP-39 test vector: 32 zero bytes -> "abandon" x23 + "art"
    assert.equal(toPhrase(new Uint8Array(32)).join(' '), 'abandon '.repeat(23) + 'art');
    // the rare phrase whose checksum fits both parameter sets needs a choice
    let both = null;
    for (let i = 0; i < 5000 && !both; i++) {
      const s = new Uint8Array(require('crypto').randomBytes(32));
      const r = fromPhrase(toPhrase(s, 'ml-dsa-65').join(' '));
      if (r.algs.length === 2) both = r;
    }
    assert.ok(both, 'about 1 phrase in 256 fits both');
    assert.throws(() => chooseAlg(both.algs), /fits both/);
    assert.equal(chooseAlg(both.algs, 'ml-dsa-44'), 'ml-dsa-44');
    // a keystore restored from the phrase has the same address
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-restore-'));
    const orig = new Keystore(path.join(d, 'a')).create('first passphrase!');
    const m = HD.masterOf(orig.secretKey);
    const restored = new Keystore(path.join(d, 'b')).restore(
      'another passphrase',
      fromPhrase(toPhrase(m.seed, m.alg).join(' ')).seed,
      m.alg,
    );
    assert.equal(restored.address, orig.address);
    fs.rmSync(d, { recursive: true, force: true });
    // The rare phrase again, through a wallet. Restoring it without naming the kind of wallet is
    // refused with the reason. The app and the command line therefore first ask which wallets
    // the words can stand for, show both addresses, and restore the one the owner picks.
    // (Tests that restore a wallet met such a phrase by chance once; this checks the case every time.)
    {
      const { UmbraEngine: Engine } = require('../src/core/engine');
      const words = toPhrase(both.seed, 'ml-dsa-65').join(' ');
      const dr = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-both-'));
      const er = new Engine(dr, { autostart: false });
      await er.init();
      assert.throws(
        () => er.restore({ password: 'a passphrase for this', words }),
        /fits both ML-DSA-65 and ML-DSA-44/,
      );
      const choice = er.restoreChoices({ words }).wallets;
      assert.deepEqual(
        choice.map((w) => w.sig),
        ['ML-DSA-65', 'ML-DSA-44'],
      );
      assert.equal(choice[0].address, HD.mainKey(both.seed, 'ml-dsa-65').address);
      if (real) assert.ok(/^umb1[0-9a-f]{40}$/.test(choice[1].address) && choice[1].address !== choice[0].address);
      // ordinary words stand for one wallet; words that are no phrase are refused as restore refuses them
      assert.deepEqual(er.restoreChoices({ words: 'abandon '.repeat(23) + 'art' }).wallets, [
        { sig: 'ML-DSA-65', address: HD.mainKey(new Uint8Array(32), 'ml-dsa-65').address },
      ]);
      assert.throws(
        () => er.restoreChoices({ words: 'abandon '.repeat(23) + 'zzzz' }),
        /not in the recovery-phrase word list/,
      );
      assert.throws(() => er.restoreChoices({}), /24 words/);
      er.restore({ password: 'a passphrase for this', words, sig: choice[0].sig });
      assert.equal(er.wallet.address, choice[0].address);
      // when its phrase is shown, the wallet says that the kind has to be noted beside the words
      const again = er.recoveryPhrase({ password: 'a passphrase for this' });
      assert.deepEqual([again.sig, again.fitsBoth, again.words.join(' ')], ['ML-DSA-65', true, words]);
      er.stop();
      fs.rmSync(dr, { recursive: true, force: true });
    }
    ok(
      `recovery phrase: 24 BIP-39 words (standard word list and test vector), typos caught by the checksum, 4-letter prefixes accepted${real ? ', ML-DSA-65 and ML-DSA-44 told apart' : ''}; restoring gives the same address and the same receive addresses; the one phrase in 256 that fits both kinds of wallet is offered as two addresses and restored as the one chosen`,
    );
  }

  /* ---------------- payment requests and QR codes ---------------- */
  {
    const k = newKeypair();
    const kem = C.provider().kem.keygen();
    const u = makeRequest({
      address: k.address,
      chainId: 'umbra-1',
      amount: '12.5',
      label: 'Invoice 7',
      kemPub: kem.publicKey,
    });
    const r = parseRequest(u, 'umbra-1');
    assert.equal(r.address, k.address);
    assert.equal(r.amount, UMB(12.5));
    assert.equal(r.label, 'Invoice 7');
    assert.deepEqual(Buffer.from(r.kemPub), Buffer.from(kem.publicKey));
    assert.throws(() => parseRequest(u, 'umbra-test'), /for the network "umbra-1"/);
    assert.throws(() => parseRequest('umbra:umb1xyz'), /not an Umbra payment request/);
    assert.throws(() => parseRequest(`umbra:${k.address}?amount=-3`), /positive amount/);
    assert.throws(() => parseRequest(`umbra:${k.address}?steal=1`), /unknown field/);
    // QR: structure of what the encoder makes (tools/qr-check.py decodes every version and level)
    const finder = (q, x0, y0) => {
      for (let y = 0; y < 7; y++)
        for (let x = 0; x < 7; x++) {
          const d = Math.max(Math.abs(x - 3), Math.abs(y - 3));
          if (q.dark(x0 + x, y0 + y) !== (d !== 2)) return false;
        }
      return true;
    };
    for (const [text, ecc] of [
      ['hello', 'M'],
      [u, 'L'],
      ['x'.repeat(2900), 'L'],
    ]) {
      const q = QR.encode(text, { ecc });
      assert.equal(q.size, q.version * 4 + 17);
      assert.ok(finder(q, 0, 0) && finder(q, q.size - 7, 0) && finder(q, 0, q.size - 7), 'finder patterns');
      assert.ok(q.dark(8, q.size - 8), 'the dark module');
      for (let i = 8; i < q.size - 8; i++) assert.equal(q.dark(i, 6), i % 2 === 0, 'timing pattern');
    }
    assert.equal(QR.encode('x'.repeat(17), { ecc: 'L' }).version, 1);
    assert.equal(QR.encode('x'.repeat(18), { ecc: 'L' }).version, 2);
    assert.throws(() => QR.encode('x'.repeat(2954), { ecc: 'L' }), /too much/);
    ok(
      'payment requests: address, amount, label and note key round-trip; other networks, bad amounts and unknown fields refused; QR codes have the standard structure and capacities',
    );
  }

  /* ---------------- light wallets: proving that something doesn't exist ---------------- */
  {
    const { verifyAbsence, verifyStateProof } = require('../src/core/chain');
    const { bucketOf } = require('../src/core/state-tree');
    const { ch, ks, step, tx } = testChain({ params: { features: ['shared-accounts'] } });
    const known = [];
    for (let i = 0; i < 40; i++) known.push(newKeypair().address);
    step(known.map((a) => tx(ks[0], { type: 'transfer', to: a, amount: 1000 })));
    const st = ch.state;
    const root = ch.tip.stateRoot;
    const nobody = newKeypair().address;
    const a = st.absenceProof('a:' + nobody);
    assert.ok(a && verifyAbsence(root, a), 'a missing account is proven missing');
    assert.equal(st.absenceProof('a:' + known[3]), null, 'no absence proof for an account that exists');
    assert.ok(verifyStateProof(root, st.proof('a:' + known[3])));
    // forgeries. First the one that matters most: hide an account that exists by sending its
    // bucket without it
    const victim = 'a:' + known[0];
    const tree = st._t;
    const bp = tree.bucketProof(victim);
    const without = bp.keys.filter((k) => k !== victim).map((k) => [k, st.leafValue(k)]);
    assert.ok(
      !verifyAbsence(root, { key: victim, absent: true, bucket: without, path: bp.path }),
      'hiding an entry breaks the root',
    );
    const withIt = bp.keys.map((k) => [k, st.leafValue(k)]);
    assert.ok(
      !verifyAbsence(root, { key: victim, absent: true, bucket: withIt, path: bp.path }),
      'the key is right there',
    );
    void bucketOf;
    const forged = (f) => {
      const c = JSON.parse(JSON.stringify(a));
      f(c);
      return verifyAbsence(root, c);
    };
    assert.ok(!forged((c) => (c.key = victim)), "a key from another bucket can't use this proof");
    assert.ok(!forged((c) => c.path.reverse()), 'path sides must match the bucket');
    assert.ok(!forged((c) => c.bucket.push(['a:' + newKeypair().address, { b: 1 }])), 'an extra entry breaks the root');
    if (a.bucket.length) {
      assert.ok(!forged((c) => c.bucket.pop()), 'a hidden entry breaks the root');
      assert.ok(!forged((c) => (c.bucket[0][1] = { b: 999 })), 'a changed value breaks the root');
    }
    // the light client: with a peer that can prove absence, a bare "absent" proves nothing
    const { LightClient } = require('../src/light/client');
    const lc = new LightClient(ch.genesis);
    lc.rootAt = () => root;
    const bare = { height: ch.height, items: [{ key: victim, absent: true }, a, st.proof('a:' + known[3])] };
    const strict = lc.verifyProofs(bare, { strict: true });
    assert.ok(!strict.has(victim), 'an unproven "absent" is unknown, not zero');
    assert.equal(strict.get('a:' + nobody), null);
    assert.ok(strict.get('a:' + known[3]).b === 1000);
    assert.equal(lc.verifyProofs(bare).get(victim), null, 'older peers: as before');
    assert.throws(
      () =>
        lc.verifyProofs(
          { height: ch.height, items: [{ key: victim, absent: true, bucket: without, path: bp.path }] },
          { strict: true },
        ),
      /absence proof/,
    );
    ok(
      'light wallets: a node can prove an account does not exist (its bucket and path), and forged absence proofs (hidden or changed entries, another bucket, a key that exists) are refused; a light wallet treats an unproven "absent" as unknown',
    );
  }

  /* ---------------- body pruning and starting from a checkpoint ---------------- */
  {
    const { BlockStore } = require('../src/storage/blockstore');
    const { verifySnapshot } = require('./lib/state-sync');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-prune-'));
    const ks = [newKeypair(), newKeypair()];
    const g = Chain.buildGenesis({
      chainId: 'prune-test',
      timestamp: Date.now() - 1e7,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
      sites: [],
      params: { features: ['shared-accounts'] },
    });
    const opts = { segmentSize: 10, keepSignatures: 15, keepBodies: 25, syncWrites: true };
    let store = new BlockStore(path.join(root, 'a'), opts);
    let ch = new Chain(g, { store });
    let ts = g.timestamp;
    const all = [g];
    let nonce = 0;
    const step = (c = ch) => {
      const to = newKeypair().address;
      c.submitTx(signTx({ type: 'transfer', to, amount: 1000, nonce: ++nonce, fee: PARAMS.MIN_FEE }, ks[0], g.chainId));
      const signer = ks.find((k) => k.address === c.expectedProposer(0));
      const b = c.buildProposal(signer, 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      c.addBlock(b);
      all.push(JSON.parse(JSON.stringify(b)));
      if (b.height % 10 === 0) store.saveSnapshot(c.snapshot(), 2, { sync: true });
    };
    for (let i = 0; i < 64; i++) step();
    while (store.pruneStep(ch.height)) await new Promise((r) => setTimeout(r, 20));
    assert.equal(store.firstFullBlock(), 30, 'segments wholly older than 25 blocks keep headers only');
    assert.equal(store.get(12), null);
    assert.equal(store.getHeader(12).hash, all[12].hash);
    assert.equal(store.getHeader(12)._txn, 1);
    assert.equal(store.get(0).hash, g.hash, 'genesis stays whole');
    assert.ok(
      store.get(35).txs[0].sig === undefined && store.get(60).txs[0].sig,
      'older signatures removed, newer kept',
    );
    store.close();
    // reopened: same view; the chain resumes from its snapshot
    store = new BlockStore(path.join(root, 'a'), opts);
    ch = new Chain(g, { store, snapshot: store.latestSnapshot() });
    ch.replayStored();
    assert.equal(ch.height, 64);
    assert.equal(store.getHeader(5).hash, all[5].hash);
    assert.deepEqual(store.checkpointHeights(), [40, 50, 60]);
    // a new node starts from the checkpoint at 50: everything checked against the hash alone
    const cp = { height: 50, hash: all[50].hash };
    const text = store.snapshotText(50);
    const { _txn, ...prev } = store.getHeader(49);
    void _txn;
    const block = store.get(50);
    const snap = verifySnapshot(g, cp, block, prev, text);
    const tampered = JSON.parse(text);
    tampered.state.balances[0][1] += 1;
    assert.throws(() => verifySnapshot(g, cp, block, prev, JSON.stringify(tampered)), /state root|supply/);
    assert.throws(() => verifySnapshot(g, { ...cp, hash: all[51].hash }, block, prev, text), /checkpoint hash/);
    assert.throws(() => verifySnapshot(g, cp, block, store.getHeader(48), text), /parent/);
    const fresh = new BlockStore(path.join(root, 'b'), opts);
    fresh.initBase(g, block);
    fresh.saveSnapshot(snap, 2, { sync: true });
    fresh.close();
    const st2 = new BlockStore(path.join(root, 'b'), opts);
    const ch2 = new Chain(g, { store: st2, snapshot: st2.latestSnapshot() });
    assert.equal(ch2.height, 50);
    for (let h = 51; h <= 64; h++) ch2.addBlock(all[h]);
    assert.equal(ch2.state.root(), ch.state.root());
    assert.equal(st2.get(30), null);
    assert.equal(st2.getHeader(30), null);
    assert.equal(st2.get(0).hash, g.hash);
    st2.close();
    store.close();
    fs.rmSync(root, { recursive: true, force: true });
    ok(
      'storage: old segments keep headers only (genesis whole, old signatures removed); a new node starts from a checkpoint (height + block hash): the snapshot, block, parent header and commit are checked, tampering is caught, and it then follows the chain to the same state root',
    );
  }

  /* ---------------- state sync over the network ---------------- */
  {
    const { UmbraEngine } = require('../src/core/engine');
    const { stateSync } = require('./lib/state-sync');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-ss-'));
    const PASS = 'state sync passphrase';
    const kp = new Keystore(path.join(root, 'v')).create(PASS);
    const g = Chain.buildGenesis({
      chainId: 'umbra-ss-test',
      timestamp: Date.now(),
      founder: kp.address,
      founderPubKey: C.toHex(kp.publicKey),
      bootstrap: [{ address: kp.address, pubKey: C.toHex(kp.publicKey) }],
      sites: [],
    });
    const port = 34000 + Math.floor(Math.random() * 1000);
    const common = { mode: 'network', segmentSize: 10, snapshotEvery: 10, blockMs: 200 };
    const v = new UmbraEngine(path.join(root, 'v'), {
      ...common,
      network: { genesis: g, port, host: '127.0.0.1', seeds: [], blockMs: 200 },
    });
    await v.init();
    v.unlock(PASS);
    const until = async (f, ms, what) => {
      const end = Date.now() + ms;
      while (!f()) {
        if (Date.now() > end) throw new Error('timed out: ' + what);
        await new Promise((r) => setTimeout(r, 50));
      }
    };
    await until(() => v.checkpoint().height >= 20, 60_000, 'validator checkpoint');
    const nd = path.join(root, 'n');
    new Keystore(nd).create(PASS);
    await assert.rejects(
      stateSync({
        dataDir: nd,
        genesis: g,
        seeds: [`127.0.0.1:${port}`],
        checkpoint: `${v.checkpoint().height}:${'0'.repeat(64)}`,
        segmentSize: 10,
        timeoutMs: 8000,
      }),
      /does not match the checkpoint/,
    );
    const cp = v.checkpoint();
    await stateSync({
      dataDir: nd,
      genesis: g,
      seeds: [`127.0.0.1:${port}`],
      checkpoint: cp.checkpoint,
      segmentSize: 10,
    });
    const n2 = new UmbraEngine(nd, {
      ...common,
      network: { genesis: g, port: port + 1, host: '127.0.0.1', seeds: [`127.0.0.1:${port}`], blockMs: 200 },
    });
    await n2.init();
    n2.unlock(PASS);
    assert.equal(n2.chain.store.firstFullBlock(), cp.height);
    const target = v.chain.height + 5;
    await until(() => n2.chain.height >= target, 60_000, 'catching up after the checkpoint');
    assert.equal(n2.chain.getHeader(target).hash, v.chain.getHeader(target).hash);
    v.stop();
    n2.stop();
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(root, { recursive: true, force: true });
    ok(
      `state sync over the network: a new node fetched the state at checkpoint #${cp.height} from a running validator (a wrong hash was refused), then caught up block by block`,
    );
  }

  /* ---------------- signed releases ---------------- */
  {
    const R = require('../src/core/release');
    const { checkForUpdate } = require('../src/core/updates');
    const kp = newKeypair();
    const other = newKeypair();
    const body = Buffer.from('installer bytes');
    const m = {
      app: 'umbra',
      version: '99.0.0',
      date: '2026-12-13',
      notes: 'test',
      files: [
        {
          name: 'Umbra.dmg',
          size: body.length,
          sha256: require('crypto').createHash('sha256').update(body).digest('hex'),
        },
      ],
    };
    const doc = R.signManifest(m, kp);
    const keys = [C.toHex(kp.publicKey)];
    assert.equal(R.verifyManifest(doc, keys).version, '99.0.0');
    assert.throws(() => R.verifyManifest(doc, [C.toHex(other.publicKey)]), /does not trust/);
    assert.throws(() => R.verifyManifest({ ...doc, manifest: { ...m, version: '99.0.1' } }, keys), /not valid/);
    assert.throws(() => R.verifyManifest(doc, []), /no release key/);
    // the app's check: with no key built in yet, a manifest from the internet is never believed
    const fake = async () => ({ ok: true, text: async () => JSON.stringify(doc) });
    await assert.rejects(checkForUpdate({ url: 'x', fetchImpl: fake }), /no release key/);
    const f = path.join(os.tmpdir(), `umbra-dl-${process.pid}`);
    fs.writeFileSync(f, body);
    assert.ok(R.checkFile(m, f, 'Umbra.dmg').ok);
    fs.writeFileSync(f, Buffer.from('installer bytez'));
    assert.ok(!R.checkFile(m, f, 'Umbra.dmg').ok);
    fs.rmSync(f);
    ok(
      'signed releases: a manifest signed with the ML-DSA release key is accepted; another key, a changed version or no built-in key is refused; installers are checked against the signed SHA-256',
    );
  }

  /* ---------------- the wallet tools in the engine ---------------- */
  {
    const { UmbraEngine } = require('../src/core/engine');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-wt-'));
    const e = new UmbraEngine(dir, { autostart: false });
    await e.init();
    e.setup('correct horse battery staple');
    const produce = (k = 1) => {
      for (let i = 0; i < k; i++) e.tryProduce();
    };
    // the local test network switches every feature on from its first block
    assert.ok(e.upgrades().features.every((f) => f.state === 'active'));
    const req = e.newReceiveAddress({ label: 'Invoice 7', amount: 25 });
    assert.equal(req.index, 1);
    assert.ok(req.uri.startsWith('umbra:' + req.address + '?'));
    assert.ok(req.qr && req.qr.path.startsWith('M') && req.shortQr.version < req.qr.version);
    const seen = e.readRequest({ request: req.uri });
    assert.equal(seen.amount, 25);
    assert.ok(seen.canAttachNote);
    e.payRequest({ request: req.uri, note: 'thanks for the quick delivery' });
    produce();
    const list = e.receiveAddresses().addresses;
    assert.equal(list[1].balance, 25);
    const notes = e.notes();
    assert.equal(notes.notes.length, 1);
    assert.equal(notes.notes[0].text, 'thanks for the quick delivery');
    assert.equal(notes.notes[0].from, e.wallet.address);
    // send from the receive address, then sweep the rest home
    e.sendFrom({ fromIndex: 1, to: newKeypair().address, amount: 5 });
    produce();
    assert.ok(Math.abs(e.receiveAddresses().addresses[1].balance - (20 - 0.001)) < 1e-9);
    e.sweep({ index: 1 });
    produce();
    assert.equal(e.receiveAddresses().addresses[1].balance, 0);
    // after a restore the wallet finds its used receive addresses again
    e.meta.receive = [];
    const found = await e.findUsedAddresses();
    assert.deepEqual(
      found.found.map((x) => x.index),
      [1],
    );
    assert.equal(e.receiveAddresses().addresses[1].address, req.address);
    // contacts and labels are stored encrypted: the file never shows an address or a name
    const friend = newKeypair().address;
    e.saveContact({ name: 'Rosa (supplier)', address: friend });
    const metaText = fs.readFileSync(path.join(dir, 'wallet-meta.json'), 'utf8');
    assert.ok(!metaText.includes(friend) && !metaText.includes('Rosa') && !metaText.includes(req.address));
    // shared account through the engine
    const other = newKeypair();
    const sc = e.sharedCreate({ members: [e.wallet.address, other.address], need: 1, amount: 50 });
    produce();
    e.sharedPropose({ account: sc.account, to: friend, amount: 12 });
    produce();
    const sa = e.sharedAccounts().accounts[0];
    assert.equal(sa.address, sc.account);
    assert.equal(sa.balance, 38);
    assert.equal(e.chain.state.bal(friend), UMB(12));
    // the recovery phrase needs the passphrase again; restoring it elsewhere gives the same wallet and addresses
    assert.throws(() => e.recoveryPhrase({ password: 'nope nope nope' }), /wrong passphrase/);
    const ph = e.recoveryPhrase({ password: 'correct horse battery staple' });
    assert.equal(ph.words.length, 24);
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-wt2-'));
    const e2 = new UmbraEngine(dir2, { autostart: false });
    await e2.init();
    // (one phrase in 256 fits both kinds of wallet, so the restore names the kind, as the app does then)
    e2.restore({ password: 'a different passphrase', words: ph.words.join(' '), sig: ph.sig });
    assert.equal(e2.wallet.address, e.wallet.address);
    e2.meta.receive.push({ i: 1, label: '', created: 0 });
    assert.equal(e2.receiveAddresses().addresses[1].address, req.address);
    e.stop();
    e2.stop();
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
    ok(
      'wallet: fresh receive address with payment request and QR code, paid with a private note that the wallet reads back; send and sweep from it; used addresses found again after a restore; contacts stored encrypted; a 1-of-2 shared account pays out; the recovery phrase restores the same wallet and receive addresses',
    );
  }

  console.log(`\nAll ${n} feature checks passed.`);
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
