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
  signTxWithFee,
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
// (the votes for private payments that every validator casts from 1.15.1 are left out of test chains unless asked
// for: they would lock in alongside whatever a test looks at)
const PRIVATE_VOTES = 'private-limit,private-expiry,shielded,private-room';
function testChain({ params = {}, count = 4, noSignal = {}, stakes = null, privateVotes = false } = {}) {
  const ks = Array.from({ length: count }, () => newKeypair());
  const g = Chain.buildGenesis({
    chainId: 'feature-test',
    timestamp: Date.now() - 1e7,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k, i) => ({
      address: k.address,
      pubKey: C.toHex(k.publicKey),
      stake: stakes ? stakes[i] : undefined,
    })),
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
    const skip = [noSignal[signer.address], privateVotes ? null : PRIVATE_VOTES].filter(Boolean).join(',');
    ch.setSignal(skip || 'none');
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

  /* ---------------- coins in and out of private notes in standard parts ---------------- */
  {
    const { addShieldedParts, partsOf, SIZES, MAX_PARTS, LATE_MS } = require('../src/core/shielded-parts');
    const sizes = (umb) => partsOf(umb * DECIMALS).parts.map((x) => x / DECIMALS);
    assert.deepEqual(sizes(1234.5), [1000, 100, 100, 10, 10, 10]);
    assert.equal(partsOf(1234.5 * DECIMALS).rest, 4.5 * DECIMALS);
    assert.deepEqual([sizes(9.99), sizes(10), sizes(250_000).length], [[], [10], 7]);
    assert.equal(partsOf(99_999 * DECIMALS).parts.length, 36);
    assert.equal(partsOf(9_999_990 * DECIMALS).parts, null, 'never more than it says');
    assert.ok(SIZES.every((x, i) => !i || SIZES[i - 1] === 10 * x) && MAX_PARTS === 40);

    // a wallet with everything around the list replaced: what it is asked to send is recorded
    class Wallet {
      constructor() {
        Object.assign(this, { opts: {}, running: true, _sh: {}, sent: [], saved: 0, n: 0, free: 5000 * DECIMALS });
        this.meta = { shielded: { chain: 'c', notes: [], log: [] } };
        this.wallet = { address: 'umb1' + 'aa'.repeat(20) };
      }
      _shNeed() {}
      _shxOn() {
        return true;
      }
      _shxChainKey() {
        return 'c';
      }
      _shMeta() {
        return this.meta.shielded;
      }
      _shxView() {
        return { limited: true, pool: 999_000 * DECIMALS };
      }
      _shxPublicFree() {
        return this.free;
      }
      _shFree() {
        return [{ v: 700 * DECIMALS }, { v: 700 * DECIMALS }];
      }
      _shSave() {
        this.saved++;
        this.disk = JSON.stringify(this.meta);
      }
      _log() {}
      newReceiveAddress() {
        return { address: 'umb1' + (0x10 + ++this.n).toString(16).repeat(20) };
      }
      async shield({ amount }) {
        return this.pay('made private', amount);
      }
      async unshield({ amount, to }) {
        return this.pay('made public', amount, to);
      }
      pay(kind, amount, to) {
        if (this.fail) throw new Error(this.fail);
        const id = 'tx' + this.sent.length;
        this.sent.push({ kind, amount, to });
        this._shMeta().log.push({ t: this.at, tx: id, kind, amount, at: 1 });
        return { id };
      }
    }
    addShieldedParts(Wallet);
    const HOUR = 3_600_000;
    /** Let the list run its course, a minute at a time; every payment is in a block a minute later. */
    const run = async (w, minutes, from = Date.now()) => {
      for (let i = 0; i <= minutes; i++) {
        w.at = from + i * 60_000;
        for (const l of w._shMeta().log) if (l.h === undefined && !l.lost && l.t < w.at) l.h = 2;
        await w._partsTick(w.at);
      }
      return from + minutes * 60_000;
    };
    {
      const w = new Wallet();
      assert.throws(() => w.startParts({ dir: 'in', amount: 9 }), /smallest standard amount is 10 UMB/);
      assert.throws(() => w.startParts({ dir: 'in', amount: 6000 }), /not enough public balance/);
      assert.throws(() => w.startParts({ dir: 'in', amount: 1100 }), /hold at most 1,000,000 UMB/);
      assert.throws(() => w.startParts({ dir: 'out', amount: 1400 }), /not enough private balance/);
      assert.throws(() => w.startParts({ dir: 'in', amount: 100, hours: 0 }), /choose a time/);
      assert.throws(() => w.startParts({ dir: 'out', amount: 100, to: 'x' }), /not a public Umbra address/);
      assert.throws(() => w.startParts({ dir: 'sideways', amount: 100 }), /in or out/);
      assert.equal(w.meta.shielded.plan, undefined);
      const t0 = Date.now();
      const p = w.startParts({ dir: 'in', amount: '234.5', hours: 24 });
      assert.deepEqual([p.parts, p.rest, p.fee], [[100, 100, 10, 10, 10], 4.5, 0.125]);
      const steps = w.meta.shielded.plan.steps;
      assert.ok(steps.every((s) => s.at >= t0 && s.at <= t0 + 24 * HOUR + 1000));
      assert.throws(() => w.startParts({ dir: 'in', amount: 10 }), /still moving an earlier amount/);
      await run(w, 24 * 60 + 5);
      assert.deepEqual(w.sent.map((x) => x.amount).sort(), [10, 10, 10, 100, 100]);
      assert.equal(w.partsView(), null, 'and the list is gone');
      assert.deepEqual([w.meta.shielded.lastPlan.parts, w.meta.shielded.lastPlan.amount], [5, 230]);
    }
    {
      // where and when: not the same order or the same moments twice (one chance in millions)
      const picks = Array.from({ length: 12 }, () => {
        const w = new Wallet();
        w.startParts({ dir: 'in', amount: 555 });
        return w.meta.shielded.plan.steps.map((s) => s.v / DECIMALS).join() + w.meta.shielded.plan.steps[0].at;
      });
      assert.ok(new Set(picks).size > 6);
    }
    {
      // the wallet is closed for two days: nothing leaves at once when it is opened again
      const w = new Wallet();
      w.startParts({ dir: 'out', amount: 330, hours: 24, fresh: true });
      const back = Date.now() + 48 * HOUR;
      w.at = back;
      await w._partsTick(back);
      assert.equal(w.sent.length, 0);
      assert.ok(w.meta.shielded.plan.steps.every((s) => s.at >= back + 60_000 && s.at <= back + 5 * HOUR));
      await run(w, 6 * 60, back);
      assert.equal(w.sent.length, 6);
      assert.equal(new Set(w.sent.map((x) => x.to)).size, 6, 'each part to an address of its own');
    }
    {
      // no block took a part: it goes again, at another time. A fault keeps it waiting and says why
      const w = new Wallet();
      w.startParts({ dir: 'in', amount: 10, hours: 0.01 });
      const t = Date.now() + 40_000;
      w.at = t;
      await w._partsTick(t);
      assert.equal(w.sent.length, 1);
      w._shMeta().log[0].lost = true;
      await w._partsTick(t + 5000);
      assert.equal(w.sent.length, 1, 'not at once');
      w.fail = 'no route right now';
      await w._partsTick(t + 5000 + LATE_MS);
      assert.equal(w.partsView().why, 'no route right now');
      w.fail = null;
      await run(w, 10, t + 5000 + LATE_MS);
      assert.equal(w.sent.length, 2);
      assert.equal(w.partsView(), null);
    }
    {
      // the program ends right after a part left, before it was noted: not sent a second time
      const w = new Wallet();
      w.startParts({ dir: 'in', amount: 20, hours: 0.01 });
      const t = Date.now() + 40_000;
      w.at = t;
      await w._partsTick(t);
      const after = new Wallet();
      after.meta = JSON.parse(JSON.stringify(w.meta));
      const s = after.meta.shielded.plan.steps.find((x) => x.tx);
      delete s.tx;
      s.going = t;
      after.sent = w.sent;
      await run(after, 10, t + 1000);
      assert.equal(after.sent.length, 2, 'the one that left, and the other');
      // ...and when it ended before the part left, the part does go
      const never = new Wallet();
      never.startParts({ dir: 'in', amount: 10, hours: 0.01 });
      never.meta.shielded.plan.steps[0].going = t;
      await run(never, 10, t);
      assert.equal(never.sent.length, 1);
      // stopped: what has not left stays
      const w2 = new Wallet();
      w2.startParts({ dir: 'in', amount: 230 });
      assert.deepEqual(w2.stopParts(), { stopped: true, left: 5 });
      await run(w2, 24 * 60);
      assert.equal(w2.sent.length, 0);
      assert.throws(() => w2.stopParts(), /nothing is being moved/);
    }
    ok(
      'coins in and out of private notes in standard parts: the sizes everyone uses, random times and order, one at a time; a wallet that was closed sends nothing at once when it opens; a part no block took goes again, one that left before the program ended does not; too much, too little and a full pool are refused before anything starts',
    );
  }

  /* ---------------- the VPN helper for Windows, as far as it can be looked at anywhere ---------------- */
  {
    // (with real packets: scripts/winvpntest.js, on a Windows build machine)
    const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
    const cs = read('deploy/vpn/windows/UmbraVpnHelper.cs');
    const js = read('scripts/vpn-helper.js');
    const body = js.slice(js.indexOf('  async handle(cmd) {'), js.indexOf('\nfunction serve('));
    const ops = [...body.matchAll(/^ {6}case '([a-z-]+)'/gm)].map((m) => m[1]).sort();
    const theirs = [...cs.matchAll(/^ {16}case "([a-z-]+)":/gm)].map((m) => m[1]).sort();
    assert.ok(ops.length === 10);
    assert.deepEqual(theirs, ops, 'it knows the same commands');
    const H = require('./vpn-helper');
    assert.equal(+/const int VERSION = (\d+);/.exec(cs)[1], H.VERSION);
    // no command line with anything in it but constants and checked values
    assert.ok(!/cmd\.exe|UseShellExecute = true/.test(cs));
const patterns = cs.split('\n').filter((l) => l.includes('new Regex(') || l.includes('Regex.IsMatch('));
    assert.ok(patterns.length >= 5 && patterns.every((l) => l.includes('\\A') && l.includes('\\z')), 'each covers the whole text');
    // the interface's figures come with the helper's answer
    const { TunnelMeter } = require('../src/vpn/meter');
    const vpn = Object.assign(new (require('events').EventEmitter)(), {
      routing: true,
      info: () => ({ enabled: true, state: 'connected' }),
      helper: {
        handle: async () => ({
          version: 4,
          up: true,
          iface: {
            ...{ name: 'umbra0', mtu: 1420, rxBytes: 10, txBytes: 20, rxPackets: 1, txPackets: 2 },
            ...{ rxDropped: 0, txDropped: 0, rxErrors: 0, txErrors: 0 },
          },
        }),
      },
    });
    const m = new TunnelMeter({ vpn, platform: 'win32' });
    assert.deepEqual((await m.read('umbra0')).txBytes, 20);
    vpn.helper.handle = async () => ({ version: 4, up: false });
    assert.equal(await m.read('umbra0'), null);
    ok('the VPN helper for Windows takes the same commands, by the same version number, as the one for Linux and macOS');
  }

  /* ---------------- a private address for each payer ---------------- */
  {
    const nodeCrypto = require('crypto');
    const HD = require('../src/core/hd');
    const Z = require('../src/zk/transfer');
    const { addShieldedWallet, decodeAddress, sealNote } = require('../src/core/shielded-wallet');
    const seed = nodeCrypto.randomBytes(32);
    class Wallet {
      constructor(fromPhrase) {
        Object.assign(this, { running: true, opts: {}, _fromPhrase: fromPhrase, hd: { alg: 'ml-dsa-65', seed } });
        this.meta = {};
      }
      _shxChainKey() {
        return 'c';
      }
      _wtSaveMeta() {}
      _partsWatch() {}
      _log() {}
    }
    addShieldedWallet(Wallet);
    const w = new Wallet(false);
    w._shInit();
    const addrs = [w._sh.address, ...['Ann', 'Ben', 'Eve'].map((label) => w.newPrivateAddress({ label }).address)];
    const parts = addrs.map(decodeAddress);
    assert.equal(new Set(parts.map((x) => x.owner.toString('hex'))).size, 4);
    assert.equal(new Set(parts.map((x) => Buffer.from(x.kemPub).toString('hex'))).size, 4);
    // (the main address is the one wallets have had since 0.6.0)
    assert.ok(Buffer.from(HD.shieldedKeys(w.hd).spend).equals(Buffer.from(w._sh.sk)));
    /** The record of a payment of `value` to `dest`. */
    const record = (t, dest, value) => {
      const nf = [nodeCrypto.randomBytes(32)];
      const enc = [];
      const cm = [0, 1].map((j) => {
        const d = j ? decodeAddress(new Wallet(false)._shKey.call({ hd: { alg: 'x', seed: nodeCrypto.randomBytes(32) } }, 0).address) : dest;
        const r = nodeCrypto.randomBytes(32);
        const c = Z.commitmentOf(value, d.owner, Z.rhoOf(nf, j), r);
        enc.push(sealNote(d.kemPub, c, { value, r }));
        return c.toString('hex');
      });
      return { t, h: 10 + t, id: 'tx' + t, nf: nf.map((x) => x.toString('hex')), cm, enc };
    };
    const records = [record(0, parts[0], 5), record(1, parts[3], 7), record(2, parts[1], 9)];
    for (const x of records) w._shTake(x);
    assert.deepEqual(w._shMeta().notes.map((x) => [x.v, x.a || 0]), [
      [5, 0],
      [7, 3],
      [9, 1],
    ]);
    for (const x of w._shMeta().notes)
      assert.equal(x.nf, Z.nullifierOf(w._shKeyOf(x.a || 0).sk, Buffer.from(x.rho, 'hex')).toString('hex'));
    // the same words on another computer: the addresses are found by what arrived on them
    const again = new Wallet(true);
    again._shInit();
    for (const x of records) again._shTake(x);
    assert.deepEqual(again._shMeta().notes.map((x) => x.nf), w._shMeta().notes.map((x) => x.nf));
    assert.deepEqual(again.meta.privateAddrs.map((x) => x.i), [1, 3]);
    assert.equal(again.newPrivateAddress({ label: 'next' }).index, 4, 'and none is given out twice');
    // a wallet that has not given them out does not try them: a plain wallet's work stays as it was
    const plain = new Wallet(false);
    plain._shInit();
    assert.equal(plain._shKeys().length, 1);
    for (let i = 3; i < 50; i++) w.newPrivateAddress({ label: 'x' });
    assert.throws(() => w.newPrivateAddress({ label: 'one more' }), /at most 50/);
    ok(
      'a private address for each payer: they share nothing, what arrives on any is one balance and can be spent, and a wallet restored from its words finds the ones that were used',
    );
  }

  /* ---------------- the locked screen, the clipboard, screenshots ---------------- */
  {
    const { PrivacyLock, FREE_TRIES } = require('../src/app/privacy-lock');
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-lock-')), 'privacy.json');
    let now = 1000;
    let clip = '';
    const told = [];
    const hidden = [];
    const make = () =>
      new PrivacyLock({
        file,
        now: () => now,
        check: (p) => {
          if (p !== 'right') throw new Error('wrong passphrase');
        },
        clipboard: { readText: () => clip, writeText: (t) => (clip = t), clear: () => (clip = '') },
        protect: (on) => hidden.push(on),
        onChange: (l) => told.push(l),
      });
    const g = make();
    assert.deepEqual(g.view(), { lockMinutes: 15, clearClipboard: true, hideWindow: false, locked: false });
    now += 14 * 60_000;
    g.tick(false);
    assert.ok(!g.locked);
    g.used();
    now += 14 * 60_000;
    g.tick(false);
    assert.ok(!g.locked, 'counted from the last use');
    now += 60_000;
    g.copy('umb1 address');
    g.showing(true);
    g.tick(false);
    assert.ok(g.locked && told.join() === 'true');
    assert.equal(clip, '', 'what was copied goes with the lock');
    assert.deepEqual(hidden, [true, false]);
    // wrong passphrases: five, then a wait that doubles; the right one is refused too until it is over
    for (let i = 0; i < FREE_TRIES; i++) assert.throws(() => g.unlock('wrong'), /^Error: wrong passphrase$/);
    assert.throws(() => g.unlock('right'), /try again in 5 seconds/);
    now += 5000;
    assert.throws(() => g.unlock('wrong'), /wrong passphrase/);
    assert.throws(() => g.unlock('right'), /try again in 10 seconds/);
    now += 10_000;
    assert.equal(g.unlock('right').locked, false);
    assert.throws(() => g.unlock.call({ ...g, locked: true, now: () => now, check: g.check, waitUntil: 0 }), /wrong/);
    // the clipboard: only what was copied here is taken off
    g.copy('mine');
    clip = 'something else';
    g.wipe();
    assert.equal(clip, 'something else');
    assert.throws(() => g.copy(''), /nothing to copy/);
    assert.throws(() => g.copy({}), /nothing to copy/);
    // the choices are kept; anything else in the file or the request is left out
    g.change({ lockMinutes: 0, hideWindow: true, clearClipboard: false, locked: true, lockMinutesx: 3 });
    assert.deepEqual(make().view(), { lockMinutes: 0, clearClipboard: false, hideWindow: true, locked: false });
    g.change({ lockMinutes: 7, hideWindow: 'yes' });
    assert.deepEqual([g.view().lockMinutes, g.view().hideWindow], [0, true]);
    now += 1e9;
    g.tick(false);
    assert.ok(!g.locked, '"never" means never');
    g.copy('stays');
    assert.equal(g.clipTimer, null);
    fs.writeFileSync(file, '[broken');
    assert.equal(make().view().lockMinutes, 15);
    ok(
      'the locked screen: after a time without use, opened only by the passphrase, with a wait after five wrong ones; what was copied is taken off the clipboard unless something else is there; the window is left out of captures while the recovery phrase shows',
    );
  }

  /* ---------------- an upgrade that comes after another ---------------- */
  {
    // asked for private payments, a validator votes for the ceiling on them first, and for
    // private payments themselves only from the block after the ceiling has locked in
    const t = testChain({ params: { features: U.standardFeatures(), upgradeWindow: 10, upgradeDelay: 25 }, privateVotes: true });
    const bit = (name) => 1 << U.FEATURES[name].bit;
    const of = (name) => t.ch.upgradeStatus().features.find((f) => f.name === name);
    t.ch.setSignal('none', 'shielded');
    assert.deepEqual([of('shielded').thisNodeSignals, of('shielded').waitsFor], [false, 'private-expiry']);
    assert.deepEqual([of('private-limit').thisNodeSignals, of('private-limit').waitsFor], [true, undefined]);
    for (let h = 1; h <= 10; h++) t.step();
    assert.equal(t.ch.tip.signal, bit('private-limit'));
    assert.deepEqual([of('private-limit').state, of('private-limit').activatesAt], ['locked-in', 35]);
    assert.deepEqual([of('shielded').thisNodeSignals, of('private-expiry').thisNodeSignals], [false, true]);
    for (let h = 11; h <= 20; h++) t.step();
    assert.equal(t.ch.tip.signal, bit('private-expiry'));
    assert.equal(of('private-expiry').activatesAt, 45);
    assert.deepEqual([of('shielded').thisNodeSignals, of('shielded').waitsFor], [true, undefined]);
    for (let h = 21; h <= 30; h++) t.step();
    assert.equal(t.ch.tip.signal, bit('shielded'));
    assert.equal(of('shielded').activatesAt, 55);
    // then for the doubled room (1.15.1), which can only switch on after private payments
    for (let h = 31; h <= 40; h++) t.step();
    assert.equal(t.ch.tip.signal, bit('private-room'));
    assert.equal(of('private-room').activatesAt, 65);
    for (let h = 41; h <= 54; h++) t.step();
    assert.ok(!t.ch.tip.signal && of('private-expiry').state === 'active' && of('shielded').state === 'locked-in');
    t.step();
    const { active } = t.ch.state.upgrades;
    assert.deepEqual(
      [active['private-limit'], active['private-expiry'], active.shielded],
      [35, 45, 55],
      'the ceiling and the last block are there before the first private payment can be',
    );
    // votes for it by validators that skip the order (an older release) change nothing for the
    // others; one that declines the ceiling votes for neither
    const u = U.initial({ features: [] });
    const both = bit('private-limit') | bit('private-expiry') | bit('shielded');
    assert.equal(U.signalFor(u, new Set(), U.alsoSet('shielded')) & both, bit('private-limit'));
    assert.equal(U.signalFor(u, U.skipSet('private-limit'), U.alsoSet('shielded')) & both, 0);
    assert.equal(U.signalFor(u, new Set(), U.alsoSet('private-limit')) & both, bit('private-limit'));
    // from 1.15.1 every validator votes for them unless its operator leaves them out (--no-signal)
    assert.equal(U.signalFor(u, new Set(), new Set()) & both, bit('private-limit'), 'voted for by default');
    const all4 = 'private-limit,private-expiry,shielded,private-room';
    assert.equal(U.signalFor(u, U.skipSet(all4), new Set()) & (both | bit('private-room')), 0);
    // the room doubles once it is on, and not before
    {
      const room = t.ch.shieldedRoomBase;
      assert.equal(t.ch.shieldedRoom, room);
      for (let h = 56; h <= 64; h++) t.step();
      assert.equal(t.ch.shieldedRoom, 2 * room, 'block 65 has twice the room');
      assert.equal(t.ch.maxBlockTxs, t.ch.maxTxsPerBlock + Math.floor((2 * room) / require('../src/core/shielded').MIN_UNITS));
    }
    ok(
      'an upgrade that comes after another: a validator asked to vote for private payments votes for the ceiling on them first, then for their last block, and the three can only switch on in that order',
    );
  }

  /* ---------------- network upgrades ---------------- */
  {
    const params = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 };
    const { ch, ks, step, tx, peek, store, g } = testChain({ params });
    const member = newKeypair();
    const shared = { type: 'shared_create', data: { members: [ks[0].address, member.address], need: 2 } };
    // before lock-in: every validator signals, nothing changes in the state tree
    for (let h = 1; h <= 9; h++) {
      const res = step();
      assert.equal(ch.tip.signal, 0b111111110100111, 'a validator signals the features it knows');
      assert.equal(res.state.leafValue('x:upgrades'), undefined);
    }
    assert.throws(() => ch.submitTx(peek(ks[0], shared)), /not switched on/);
    step(); // block 10 ends the first window: all three lock in
    let st = ch.upgradeStatus();
    assert.deepEqual(
      st.features.map((f) => f.state),
      [
        'locked-in',
        'locked-in',
        'locked-in',
        'signaling',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'locked-in',
        'signaling', // hash locks: experimental too
        'signaling', // the ceiling on coins held privately: voted for with private payments
        'signaling', // the last block of a private payment: the same
        'signaling', // twice the room for them (1.15.1): after private payments
      ],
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
    assert.equal(ch.state.rot, null, 'proposers are still drawn the old way');
    assert.equal(ch.state.leafValue('x:rotation'), undefined);
    const res15 = step(); // block 15: active, and from here the state tree says so
    assert.deepEqual(res15.state.leafValue('x:upgrades'), {
      'pay-holders': 15,
      'shared-accounts': 15,
      memos: 15,
      'strict-blocks': 15,
      'proposer-rotation': 15,
      'key-leaves': 15,
      'pay-leaves': 15,
      'fee-by-size': 15,
      'faster-proofs': 15,
      'webhost-stake-10k': 15,
      'webhost-stake-2k': 15,
      'unstake-wait': 15,
    });
    // the rotation starts with the block that switches it on: block 16 is the first whose
    // proposer it picks, and every validator starts level
    assert.deepEqual(
      ch.state.rot.vals.map((v) => v[0]),
      ch.state.validators().map((v) => v[0]),
    );
    assert.equal(ch.expectedProposer(0), ch.state.rot.who);
    assert.deepEqual(ch.state.leafValue('x:rotation'), ch.state.rot);
    step([tx(ks[0], shared)]);
    assert.equal(ch.tip.proposer, res15.state.rot.who);
    assert.equal(ch.state.shared.size, 1);
    const turnsTaken = new Map();
    for (let i = 0; i < 7; i++) {
      step();
      turnsTaken.set(ch.tip.proposer, (turnsTaken.get(ch.tip.proposer) || 0) + 1);
    }
    // blocks 16 to 23: eight turns among four equal validators, two each
    turnsTaken.set(res15.state.rot.who, (turnsTaken.get(res15.state.rot.who) || 0) + 1);
    assert.deepEqual([...turnsTaken.values()], [2, 2, 2, 2]);
    ok(
      'network upgrades: signalled in block headers, locked in at 80% of a 10-block window, active 5 blocks later; the state root only changes at activation, so older nodes follow until then; a 0.5.0 snapshot rebuilds the same count from headers; the proposer rotation starts with the block that switches it on',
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
      else assert.equal(t2b.ch.tip.signal, 0b111110100101, 'declining one feature still signals the others');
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
      [
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
        'signaling',
      ],
    );
    // a genesis can switch features on from the start; unknown names are refused
    const t4 = testChain({ params: { features: ['shared-accounts', 'memos'] } });
    assert.ok(t4.ch.featureOn('shared-accounts') && t4.ch.featureOn('memos') && !t4.ch.featureOn('pay-holders'));
    assert.equal(t4.ch.tip.height, 0);
    assert.equal(
      U.signalFor(t4.ch.state.upgrades, U.skipSet(PRIVATE_VOTES)),
      0b111111110100001,
      'only what is not on yet is signalled',
    );
    assert.throws(() => testChain({ params: { features: ['teleport'] } }), /doesn't know: update Umbra/);
    assert.throws(() => testChain({ params: { upgradeThreshold: 60 } }), /67-100/);
    ok(
      'upgrade signals: junk values are ignored (never a reason to refuse a block); a bit this release does not know is reported when it locks in; validators can decline to signal; genesis can switch features on',
    );
  }

  /* ---------------- unstaked coins wait, and the penalty for signing twice still reaches them ---------------- */
  {
    const { RESERVE_ADDRESS, verifyStateProof, verifyAbsence } = require('../src/core/chain');
    const { hoursOf, waitingView } = require('../src/core/amount');
    const WAIT = 20;
    /** Two votes of one validator for different blocks in the same slot. */
    const proofOf = (g, k, height, type = 'prevote', round = 0) => ({
      a: signVote(k, g.chainId, height, round, type, 'aa'.repeat(32)),
      b: signVote(k, g.chainId, height, round, type, 'bb'.repeat(32)),
    });
    const share = (x) => Math.floor((x * PARAMS.SLASH_PERCENT) / 100);
    {
      const t = testChain({
        params: { features: ['proposer-rotation', 'unstake-wait'], unbondingBlocks: WAIT },
        count: 6,
      });
      const { ch, ks, g, step, tx, peek } = t;
      const st = () => ch.state;
      assert.equal(ch.unstakeWait(), WAIT);
      // a staker that is no validator: nothing but its own transactions moves its balance
      const s1 = newKeypair();
      step([tx(ks[0], { type: 'transfer', to: s1.address, amount: UMB(10_000) })]);
      step([tx(s1, { type: 'stake', amount: UMB(9_000) })]);
      const bal = () => st().bal(s1.address);
      const b0 = bal();
      step([tx(s1, { type: 'unstake', amount: UMB(1_000) }), tx(s1, { type: 'unstake', amount: UMB(500) })]);
      const h1 = ch.height;
      const first = [UMB(1_500), h1 + WAIT, h1, 0];
      assert.deepEqual(st().unbondsOf(s1.address), [first], 'two unstakes in one block wait as one');
      assert.equal(bal(), b0 - 2 * PARAMS.MIN_FEE, 'nothing is back yet');
      assert.equal(st().stake(s1.address), UMB(7_500));
      assert.equal(st().unbonding.length, 0);
      assert.equal(st().leafValue('x:unbonding'), undefined, 'the one list for everybody is not used any more');
      assert.deepEqual(st().leafValue('u:' + s1.address), [first]);
      assert.equal(st().leafValue('d:' + (h1 + WAIT)), 1);
      assert.equal(st().leafValue(`d:${h1 + WAIT}:0`), s1.address);
      assert.equal(st().waiting, UMB(1_500));
      // what a wallet is shown: its own leaf, by proof (and proof that an address has nothing waiting)
      assert.ok(verifyStateProof(ch.tip.stateRoot, st().proof('u:' + s1.address)));
      assert.ok(verifyAbsence(ch.tip.stateRoot, st().absenceProof('u:' + ks[5].address)));
      assert.equal(st().absenceProof('u:' + s1.address), null);
      assert.deepEqual(waitingView([], st().unbondsOf(s1.address), ch.height, 4000), {
        unbonding: 1_500,
        unbondingNext: { amount: 1_500, release: h1 + WAIT, blocks: WAIT, hours: 0 },
      });
      assert.deepEqual([hoursOf(64_800, 4000), hoursOf(PARAMS.UNBONDING_BLOCKS, 4000)], [72, 0]);
      // at most 8 wait per address; one more in a block that already has one joins it
      for (let i = 0; i < 6; i++) step([tx(s1, { type: 'unstake', amount: UMB(100) })]);
      step([tx(s1, { type: 'unstake', amount: UMB(100) }), tx(s1, { type: 'unstake', amount: UMB(50) })]);
      assert.equal(st().unbondsOf(s1.address).length, PARAMS.MAX_UNSTAKES_WAITING);
      assert.deepEqual(st().unbondsOf(s1.address)[7], [UMB(150), ch.height + WAIT, ch.height, 0]);
      assert.throws(
        () => ch.submitTx(peek(s1, { type: 'unstake', amount: UMB(1) })),
        /8 unstakes of this address are waiting already/,
      );
      // a node that stops and starts again has the same state
      {
        const again = new Chain(g, { store: t.store, snapshot: JSON.parse(JSON.stringify(ch.snapshot())) });
        assert.equal(again.state.root(), ch.state.root());
        assert.equal(again.state.waiting, st().waiting);
        assert.equal(again.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
      }
      // not a block early
      while (ch.height < h1 + WAIT - 1) step();
      assert.equal(st().unbondsOf(s1.address).length, 8);
      const b1 = bal();
      step(); // block h1 + WAIT begins by releasing what is due
      assert.equal(bal(), b1 + UMB(1_500));
      assert.equal(st().unbondsOf(s1.address).length, 7);
      assert.equal(st().leafValue('d:' + (h1 + WAIT)), undefined);
      assert.equal(st().leafValue(`d:${h1 + WAIT}:0`), undefined);
      // and there is room for the next (the block that takes it also releases the second one)
      step([tx(s1, { type: 'unstake', amount: UMB(1) })]);
      assert.equal(st().unbondsOf(s1.address).length, 7);
      assert.deepEqual(st().unbondsOf(s1.address)[6], [UMB(1), ch.height + WAIT, ch.height, 0]);

      /* --- signing twice, then unstaking: the penalty finds the coins --- */
      const evidence = (k, height, type, round) =>
        tx(ks[0], { type: 'evidence', data: proofOf(g, k, height, type, round) });
      const V = ks[1];
      const S = st().stake(V.address);
      const H = ch.height + 1; // V signs two blocks at this height, and its whole stake leaves in that very block
      step([tx(V, { type: 'unstake', amount: S })]);
      assert.equal(ch.height, H);
      assert.deepEqual(st().unbondsOf(V.address), [[S, H + WAIT, H, 0]]);
      step();
      {
        // (exact amounts on a copy of the state: a block also pays its reward out of the reserve)
        const c = st().clone();
        const r0 = c.bal(RESERVE_ADDRESS);
        applyTx(c, peek(ks[0], { type: 'evidence', data: proofOf(g, V, H) }), ch.height + 1, ch.chainId, ch.params);
        assert.equal(c.bal(RESERVE_ADDRESS) - r0, share(S), 'the penalty goes to the reserve');
        assert.equal(c.waiting, st().waiting - share(S));
      }
      step([evidence(V, H)]);
      const hV = ch.height;
      assert.deepEqual(st().unbondsOf(V.address), [[S - share(S), H + WAIT, H, 1]], '5% of the coins that left');
      assert.equal(st().stake(V.address), 0);
      // the record of it is a leaf of its own (the list every block had to read is not used)
      assert.equal(st().leafValue(`k:${V.address}:${H}:0:prevote`), 1);
      assert.equal(st().slashed.size, 0);
      assert.equal(st().leafValue('x:slashed'), undefined);
      // more proof of the same incident (another vote, another round) finds nothing left to
      // act on and is not taken: no coin pays twice, and nobody fills blocks with it
      for (const again of [proofOf(g, V, H, 'precommit'), proofOf(g, V, H, 'prevote', 1)])
        assert.throws(
          () => ch.submitTx(peek(ks[0], { type: 'evidence', data: again })),
          /nothing at stake behind these votes/,
        );
      assert.throws(() => ch.submitTx(peek(ks[0], { type: 'evidence', data: proofOf(g, V, H) })), /already slashed/);
      // nor is proof against an address that never staked, or votes that are no real votes
      const stranger = newKeypair();
      step([tx(ks[0], { type: 'transfer', to: stranger.address, amount: UMB(5) })]);
      step([tx(stranger, { type: 'transfer', to: ks[0].address, amount: UMB(1) })]); // (its key is known now)
      assert.throws(
        () => ch.submitTx(peek(ks[0], { type: 'evidence', data: proofOf(g, stranger, ch.height) })),
        /nothing at stake behind these votes/,
      );
      for (const odd of [ch.height - 0.5, String(ch.height)])
        assert.throws(
          () => ch.submitTx(peek(ks[0], { type: 'evidence', data: proofOf(g, ks[5], odd) })),
          /bad vote in evidence/,
        );
      assert.throws(
        () => ch.submitTx(peek(ks[0], { type: 'evidence', data: proofOf(g, ks[5], ch.height, 'prevote', -1) })),
        /bad vote in evidence/,
      );
      assert.deepEqual(st().unbondsOf(V.address), [[S - share(S), H + WAIT, H, 1]]);
      assert.equal(st().proven.size, 1);
      assert.ok(hV > H);

      // coins that left the stake before the offence did not stand behind it
      const W = ks[2];
      const SW = st().stake(W.address);
      const q = UMB(250_000);
      step([tx(W, { type: 'unstake', amount: q })]);
      const hq = ch.height;
      step();
      const HW = ch.height + 1; // W signs twice here
      step();
      step([evidence(W, HW)]);
      const hW = ch.height;
      const rest = SW - q;
      assert.deepEqual(st().unbondsOf(W.address), [
        [q, hq + WAIT, hq, 0],
        [rest - share(rest), hW + WAIT, hW, 1],
      ]);
      assert.equal(st().stake(W.address), 0);
      assert.ok(
        !st()
          .validators()
          .some(([a]) => a === W.address || a === V.address),
      );

      // proof is taken as long as the coins wait, to the block
      const X = ks[3];
      const Y = ks[4];
      const [SX, SY] = [st().stake(X.address), st().stake(Y.address)];
      const H3 = ch.height + 1;
      step([tx(X, { type: 'unstake', amount: SX }), tx(Y, { type: 'unstake', amount: SY })]);
      assert.equal(ch.height, H3);
      while (ch.height < H3 + WAIT - 2) step();
      const [bx, by] = [st().bal(X.address), st().bal(Y.address)];
      step([evidence(X, H3)]); // block H3 + WAIT - 1: the last that takes it
      assert.equal(ch.height, H3 + WAIT - 1);
      assert.deepEqual(st().unbondsOf(X.address), [[SX - share(SX), H3 + WAIT, H3, 1]]);
      assert.throws(
        () => ch.submitTx(peek(ks[0], { type: 'evidence', data: proofOf(g, Y, H3) })),
        /evidence too old/,
        'block H + wait is too late: it begins by releasing those coins',
      );
      step();
      assert.equal(st().bal(X.address), bx + SX - share(SX));
      assert.equal(st().bal(Y.address), by + SY);
      assert.equal(st().unbondsOf(X.address).length + st().unbondsOf(Y.address).length, 0);
      // everything else comes back too, and nothing is left behind in the tree
      while (st().unbonds.size) step();
      assert.equal(st().due.size, 0);
      assert.equal(st().waiting, 0);
      assert.equal(st().totalSupply(), PARAMS.TOTAL_SUPPLY);
      assert.equal(ch.height, H3 + WAIT, 'the last of them were the newest');
    }
    {
      // the rule before it, unchanged while "unstake-wait" is off: the coins are back after 30
      // blocks, and a validator that unstaked before the proof arrived lost nothing
      const t = testChain({ params: { features: ['proposer-rotation'] }, count: 5 });
      const { ch, ks, g, step, tx } = t;
      assert.equal(ch.unstakeWait(), PARAMS.UNBONDING_BLOCKS);
      const V = ks[1];
      step([tx(ks[0], { type: 'transfer', to: V.address, amount: UMB(10) })]); // (for its fee)
      const S = ch.state.stake(V.address);
      const H = ch.height + 1;
      step([tx(V, { type: 'unstake', amount: S })]);
      assert.deepEqual(ch.state.unbonding, [{ address: V.address, amount: S, release: H + PARAMS.UNBONDING_BLOCKS }]);
      assert.equal(ch.state.unbonds.size + ch.state.due.size, 0);
      step([tx(ks[0], { type: 'evidence', data: proofOf(g, V, H) })]);
      assert.equal(ch.state.unbonding[0].amount, S, 'nothing taken');
      assert.ok(ch.state.slashed.has(`${V.address}:${H}:0:prevote`));
      assert.equal(ch.state.proven.size, 0);
    }
    {
      // switched on by the validators of a running network: what was waiting keeps its two
      // minutes, what is unstaked from then on waits the new time
      const params = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5, unbondingBlocks: 40 };
      const t = testChain({ params });
      const { ch, ks, step, tx } = t;
      const s1 = newKeypair();
      step([tx(ks[0], { type: 'transfer', to: s1.address, amount: UMB(1_000) })]);
      step([tx(s1, { type: 'stake', amount: UMB(900) })]);
      while (ch.height < 11) step();
      step([tx(s1, { type: 'unstake', amount: UMB(100) })]); // block 12: locked in, not active yet
      assert.deepEqual(ch.state.unbonding, [
        { address: s1.address, amount: UMB(100), release: 12 + PARAMS.UNBONDING_BLOCKS },
      ]);
      assert.equal(ch.unstakeWait(), PARAMS.UNBONDING_BLOCKS);
      while (ch.height < 14) step();
      assert.equal(ch.unstakeWait(), 40, 'the mempool already uses the rules of block 15');
      while (ch.height < 15) step();
      step([tx(s1, { type: 'unstake', amount: UMB(200) })]); // block 16
      assert.deepEqual(ch.state.unbondsOf(s1.address), [[UMB(200), 56, 16, 0]]);
      assert.equal(ch.state.unbonding.length, 1);
      assert.deepEqual(waitingView(ch.state.unbonding, ch.state.unbondsOf(s1.address), ch.height, 4000), {
        unbonding: 300,
        unbondingNext: { amount: 100, release: 42, blocks: 26, hours: 0 },
      });
      while (ch.height < 41) step();
      const b0 = ch.state.bal(s1.address);
      step();
      assert.equal(ch.state.bal(s1.address), b0 + UMB(100));
      assert.equal(ch.state.leafValue('x:unbonding'), undefined);
      while (ch.height < 55) step();
      assert.equal(ch.state.bal(s1.address), b0 + UMB(100));
      step();
      assert.equal(ch.state.bal(s1.address), b0 + UMB(300));
      assert.equal(ch.state.unbonds.size + ch.state.due.size, 0);
    }
    assert.throws(
      () => testChain({ params: { unbondingBlocks: 5 } }),
      /unbondingBlocks must be a whole number 10-10,000,000/,
    );
    assert.throws(() => testChain({ params: { unbondingBlocks: 64_800.5 } }), /unbondingBlocks/);
    assert.equal(new Chain(testChain().g).params.unbondingBlocks, 453_600, '21 days at one block every 4 seconds');
    ok(
      `unstaked coins wait ("unstake-wait"): released after the set number of blocks (21 days by default) and not one earlier, each address's waiting coins in a leaf of its own, at most ${PARAMS.MAX_UNSTAKES_WAITING} at a time; a validator that signs twice and unstakes loses ${PARAMS.SLASH_PERCENT}% of the coins that left, once (further proof of the incident, proof against an address with nothing at stake and votes that are no real votes are refused); coins that left before the offence are not touched; proof is taken until the block before the coins are released; each penalty's record is a leaf of its own; the earlier rule is unchanged until the validators switch this one on`,
    );
  }

  /* ---------------- an account's public key in a leaf of its own ---------------- */
  {
    const { verifyStateProof, verifyAbsence } = require('../src/core/chain');
    const { State } = require('../src/core/state');
    /** The same two payments on a chain with the given rules: a new account is paid, then pays (its key is known from there). */
    const run = (features) => {
      const t = testChain({ params: { features } });
      const a = newKeypair();
      t.step([t.tx(t.ks[0], { type: 'transfer', to: a.address, amount: UMB(50) })]);
      t.step([t.tx(a, { type: 'transfer', to: t.ks[1].address, amount: UMB(1) })]);
      return { ...t, a };
    };
    const rebuilt = (ch) => State.fromJSON(JSON.parse(JSON.stringify(ch.state.toJSON())), true).root();
    const off = run(['proposer-rotation']);
    const on = run(['proposer-rotation', 'key-leaves']);
    const key = (t) => t.ch.state.pubkeys.get(t.a.address);
    // under the first rule the key is in the account's leaf
    const before = off.ch.state.leafValue('a:' + off.a.address);
    assert.equal(before.k, key(off));
    assert.equal(off.ch.state.leafValue('p:' + off.a.address), undefined);
    assert.equal(off.ch.state.proof('p:' + off.a.address), null);
    assert.ok(verifyAbsence(off.ch.tip.stateRoot, off.ch.state.absenceProof('p:' + off.a.address)));
    // with "key-leaves" the account's leaf says the key is known, and the key is a leaf of its own
    const after = on.ch.state.leafValue('a:' + on.a.address);
    assert.deepEqual({ ...after, k: 0 }, { ...before, k: 0 }, 'nothing else about the account differs');
    assert.equal(after.k, 1);
    assert.equal(on.ch.state.leafValue('p:' + on.a.address), key(on));
    assert.equal(JSON.stringify(before).length - JSON.stringify(after).length, key(on).length + 1);
    assert.equal(
      on.ch.state.leafValue('p:' + on.ks[1].address),
      C.toHex(on.ks[1].publicKey),
      'a key from the genesis too',
    );
    assert.equal(on.ch.state.leafValue('p:' + newKeypair().address), undefined);
    for (const k of ['a:' + on.a.address, 'p:' + on.a.address, 'p:' + on.ks[0].address])
      assert.ok(verifyStateProof(on.ch.tip.stateRoot, on.ch.state.proof(k)));
    assert.ok(verifyStateProof(off.ch.tip.stateRoot, off.ch.state.proof('a:' + off.a.address)));
    // what a light wallet is sent to check a balance
    const proofBytes = (t) => JSON.stringify(t.ch.state.proof('a:' + t.a.address)).length;
    assert.ok(proofBytes(on) < proofBytes(off) - key(on).length + 8);
    // the tree a node keeps from block to block is the tree of the state it would save, under both rules
    assert.equal(rebuilt(off.ch), off.ch.state.root());
    assert.equal(rebuilt(on.ch), on.ch.state.root());
    assert.notEqual(on.ch.state.root(), off.ch.state.root());
    {
      // switched on by the validators of a running chain: the block that does it carries the
      // tree in its new form, and a node that stopped before it gets there too
      const t = testChain({ params: { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 } });
      const a = newKeypair();
      t.step([t.tx(t.ks[0], { type: 'transfer', to: a.address, amount: UMB(50) })]);
      t.step([t.tx(a, { type: 'transfer', to: t.ks[1].address, amount: UMB(1) })]);
      while (t.ch.height < 14) t.step();
      assert.equal(t.ch.state.leafValue('a:' + a.address).k, t.ch.state.pubkeys.get(a.address));
      const stopped = JSON.parse(JSON.stringify(t.ch.snapshot()));
      t.step(); // block 15
      assert.equal(t.ch.state.leafValue('a:' + a.address).k, 1);
      assert.equal(t.ch.state.leafValue('p:' + a.address), t.ch.state.pubkeys.get(a.address));
      assert.equal(rebuilt(t.ch), t.ch.state.root());
      const again = new Chain(t.g, { store: t.store, snapshot: stopped });
      assert.equal(again.height, 14);
      again.replayStored();
      assert.deepEqual([again.height, again.state.root()], [15, t.ch.state.root()]);
      // from there on a new account gets both leaves as it goes
      const b = newKeypair();
      t.step([t.tx(t.ks[0], { type: 'transfer', to: b.address, amount: UMB(5) })]);
      assert.equal(t.ch.state.leafValue('a:' + b.address).k, undefined);
      assert.equal(t.ch.state.leafValue('p:' + b.address), undefined);
      t.step([t.tx(b, { type: 'transfer', to: a.address, amount: UMB(1) })]);
      assert.equal(t.ch.state.leafValue('a:' + b.address).k, 1);
      assert.ok(verifyStateProof(t.ch.tip.stateRoot, t.ch.state.proof('p:' + b.address)));
      assert.equal(rebuilt(t.ch), t.ch.state.root());
    }
    ok(
      `an account's public key in a leaf of its own ("key-leaves"): the account's leaf says only that the key is known, so a light wallet's proof of a balance is ${proofBytes(on).toLocaleString('en-US')} bytes instead of ${proofBytes(off).toLocaleString('en-US')} and a change of balance hashes that much less; both leaves prove against the state root, the tree kept from block to block equals one rebuilt from a saved state under either rule, and the switch on a running chain gives every node the same root`,
    );
  }

  /* ---------------- whose turn it is to propose ---------------- */
  {
    const R = require('../src/core/rotation');
    const { selectProposer, verifyStateProof } = require('../src/core/chain');
    const addr = (i) => 'umb1' + String(i).padStart(40, '0');
    const coins = (x) => x * 100_000 * DECIMALS;
    const run = (rot, vals, turns, seen = []) => {
      for (let i = 0; i < turns; i++) {
        rot = R.advance(rot, vals);
        seen.push(rot.who);
      }
      return rot;
    };
    // the rotation on its own: exact shares, an even spread, the same answer every time
    for (const shares of [
      [1, 1, 1, 1],
      [1, 2, 3, 4],
      [5, 1, 1],
      [7, 3, 11, 2, 2],
    ]) {
      const vals = shares.map((x, i) => [addr(i), coins(x)]);
      const total = shares.reduce((a, b) => a + b, 0);
      const seen = [];
      const rot = run(null, vals, 3 * total, seen);
      const count = shares.map((_, i) => seen.filter((a) => a === addr(i)).length);
      assert.deepEqual(
        count,
        shares.map((x) => 3 * x),
        'turns in exact proportion to stake',
      );
      assert.ok(
        rot.vals.every((v) => v[2] === '0'),
        'after a full cycle every priority is back where it started',
      );
      // never more than one turn ahead of or behind the exact share
      const got = shares.map(() => 0);
      seen.forEach((a, t) => {
        got[+a.slice(4)]++;
        shares.forEach((x, i) => assert.ok(Math.abs(got[i] - ((t + 1) * x) / total) < 1));
      });
      const again = [];
      run(null, vals, 3 * total, again);
      assert.deepEqual(again, seen);
      assert.ok(R.wellFormed(rot));
    }
    {
      // equal validators go in address order; a later round is the next turn of the same rotation
      const vals = [0, 1, 2, 3].map((i) => [addr(i), coins(1)]);
      const seen = [];
      let rot = run(null, vals, 4, seen);
      assert.deepEqual(seen, [0, 1, 2, 3].map(addr));
      for (let i = 0; i < 12; i++) {
        const later = [1, 2, 3, 4, 5].map((r) => R.proposerAt(rot, r));
        const next = [];
        run(rot, vals, 5, next);
        assert.deepEqual(later, next);
        rot = R.advance(rot, vals);
      }
      assert.equal(R.proposerAt(rot, 0), rot.who);
      // a round that isn't one has no proposer (and nothing throws inside a consensus timer)
      for (const r of [-1, 1.5, NaN, '1', R.MAX_ROUND + 1]) assert.equal(R.proposerAt(rot, r), null);
      assert.equal(typeof R.proposerAt(rot, R.MAX_ROUND), 'string');
      assert.deepEqual(R.advance(rot, []), { who: null, vals: [] });
      assert.equal(R.proposerAt({ who: null, vals: [] }, 3), null);
    }
    {
      // a validator that joins starts behind everyone; leaving and coming back never brings a turn forward
      const vals = [0, 1, 2, 3].map((i) => [addr(i), coins(1)]);
      let rot = run(null, vals, 6);
      const joined = [...vals, [addr(9), coins(1)]];
      rot = R.advance(rot, joined);
      const p = new Map(rot.vals.map((v) => [v[0], BigInt(v[2])]));
      assert.ok(
        [0, 1, 2, 3].every((i) => p.get(addr(i)) > p.get(addr(9))),
        'the newcomer has the lowest priority',
      );
      const seen = [rot.who];
      run(rot, joined, 4, seen);
      assert.ok(!seen.slice(0, 4).includes(addr(9)), 'and waits for the others first');
      for (let at = 0; at < 8; at++) {
        // the same validator, staying or stepping out for one block at each point of the cycle
        const base = run(null, vals, 4 + at);
        const turnsUntil = (r, set) => {
          for (let t = 1; t < 200; t++) {
            r = R.advance(r, set);
            if (r.who === addr(2)) return t;
          }
          return Infinity;
        };
        const staying = turnsUntil(base, vals);
        const out = R.advance(
          base,
          vals.filter((v) => v[0] !== addr(2)),
        );
        assert.ok(1 + turnsUntil(out, vals) >= staying, 'coming back is never sooner than staying');
      }
    }
    {
      // stake near the whole supply, and a large validator leaving (priorities far apart are pulled back in)
      const big = [
        [addr(0), 600_000_000 * DECIMALS],
        [addr(1), 300_000_000 * DECIMALS],
        [addr(2), 100_000 * DECIMALS],
      ];
      let rot = run(null, big, 50);
      assert.ok(R.wellFormed(rot) && rot.vals.every((v) => String(BigInt(v[2])) === v[2]));
      rot = R.advance(rot, big.slice(1));
      const ps = rot.vals.map((v) => BigInt(v[2]));
      const span = ps.reduce((a, b) => (a > b ? a : b)) - ps.reduce((a, b) => (a < b ? a : b));
      const total = BigInt(big[1][1] + big[2][1]);
      assert.ok(span <= 4n * total, 'priorities stay within reach of each other');
      const seen = [];
      run(rot, big.slice(1), 6002, seen);
      const small = seen.filter((a) => a === addr(2)).length;
      assert.ok(small === 1 || small === 2 || small === 3, 'the small validator still gets its turns (2 in 6,002)');
    }
    for (const bad of [
      null,
      [],
      { who: addr(0) },
      { who: addr(0), vals: [[addr(0), 5, '0']], more: 1 },
      { who: addr(1), vals: [[addr(0), 5, '0']] },
      { who: addr(0), vals: [[addr(0), 5, 0]] },
      { who: addr(0), vals: [[addr(0), 5, '00']] },
      { who: addr(0), vals: [[addr(0), 5, '1e3']] },
      { who: addr(0), vals: [[addr(0), -5, '0']] },
      { who: addr(0), vals: [[addr(0), 5.5, '0']] },
      {
        who: addr(0),
        vals: [
          [addr(1), 5, '0'],
          [addr(0), 5, '0'],
        ],
      },
      {
        who: addr(0),
        vals: [
          [addr(0), 5, '0'],
          [addr(0), 5, '0'],
        ],
      },
      { who: null, vals: [[addr(0), 5, '0']] },
      { who: addr(0), vals: [] },
    ])
      assert.ok(!R.wellFormed(bad), JSON.stringify(bad));
    assert.ok(R.wellFormed({ who: null, vals: [] }) && R.wellFormed({ who: addr(0), vals: [[addr(0), 5, '-12']] }));

    // on a chain. First the old rule, to show what the rotation is for: the block's own
    // proposer decides who comes next, by its choice of timestamp
    const stakes = [4, 8, 12, 16].map((x) => x * 1_000_000 * DECIMALS);
    const nextAfter = (t, signer, ts) => {
      const b = t.ch.buildProposal(signer, 0, ts);
      const res = t.ch.validateProposal(b);
      return selectProposer(res.state, b.hash, b.height + 1, 0);
    };
    {
      const old = testChain({ stakes });
      old.step();
      assert.equal(old.ch.state.rot, null);
      const signer = old.ks.find((k) => k.address === old.ch.expectedProposer(0));
      const ts = old.ch.tip.timestamp;
      const outcomes = new Set();
      let mine = 0;
      for (let i = 1; i <= 200; i++) {
        const next = nextAfter(old, signer, ts + i);
        outcomes.add(next);
        if (next === signer.address) mine++;
      }
      assert.ok(
        outcomes.size > 1 && mine > 0,
        'under the old rule a proposer can pick a timestamp that draws itself again',
      );
    }
    const t = testChain({ stakes, params: { features: ['proposer-rotation'] } });
    const { ch, ks, step, g, store } = t;
    assert.ok(ch.state.rot && ch.state.rot.who === ch.expectedProposer(0), 'on from the first block');
    {
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const ts = ch.tip.timestamp;
      const outcomes = new Set();
      for (let i = 1; i <= 60; i++) outcomes.add(nextAfter(t, signer, ts + i));
      // (a transaction in the block changes its hash and its state root, and still not the turn)
      ch.submitTx(t.tx(ks[0], { type: 'transfer', to: newKeypair().address, amount: UMB(1) }));
      outcomes.add(nextAfter(t, signer, ts + 61));
      assert.equal(outcomes.size, 1, 'nothing in a block changes whose turn is next');
      assert.equal([...outcomes][0], R.proposerAt(ch.state.rot, 1));
      // and nobody else can take the turn
      const other = ks.find((k) => k !== signer);
      assert.throws(() => ch.buildProposal(other, 0, ts + 1000), /not this validator's turn/);
      const b = ch.buildProposal(signer, 0, ts + 1000);
      const forged = { ...b, proposer: other.address, proposerPub: C.toHex(other.publicKey) };
      forged.hash = require('../src/core/chain').blockHash(forged);
      forged.sig = C.toHex(C.provider().dsa.sign(other.secretKey, C.fromHex(forged.hash)));
      assert.throws(() => ch.validateProposal(forged), /wrong proposer for slot/);
    }
    const count = new Map(ks.map((k) => [k.address, 0]));
    for (let i = 0; i < 40; i++) {
      const predicted = [ch.expectedProposer(0), ch.expectedProposer(1)];
      step();
      assert.equal(ch.tip.proposer, predicted[0]);
      assert.equal(ch.expectedProposer(0), predicted[1], 'round 1 of a block is round 0 of the next');
      count.set(ch.tip.proposer, count.get(ch.tip.proposer) + 1);
    }
    assert.deepEqual(
      ks.map((k) => count.get(k.address)),
      [4, 8, 12, 16],
      'forty blocks, shared 1:2:3:4 like the stake',
    );
    // the record is part of the state: proved by the root, saved and restored with it
    assert.ok(verifyStateProof(ch.tip.stateRoot, ch.state.proof('x:rotation')));
    const snap = JSON.parse(JSON.stringify(ch.snapshot()));
    const again = new Chain(g, { store, snapshot: snap });
    assert.deepEqual(again.state.rot, ch.state.rot);
    assert.deepEqual(
      [0, 1, 2, 3].map((r) => again.expectedProposer(r)),
      [0, 1, 2, 3].map((r) => ch.expectedProposer(r)),
    );
    const moved = JSON.parse(JSON.stringify(snap));
    moved.state.rot.who = ks.find((k) => k.address !== snap.state.rot.who).address;
    assert.throws(() => new Chain(g, { store, snapshot: moved }), /state root mismatch/);
    const broken = JSON.parse(JSON.stringify(snap));
    broken.state.rot.vals[0][2] = 12;
    assert.throws(() => new Chain(g, { store, snapshot: broken }), /bad proposer rotation/);
    const dropped = JSON.parse(JSON.stringify(snap));
    delete dropped.state.rot;
    assert.throws(() => new Chain(g, { store, snapshot: dropped }), /state root mismatch/);
    {
      // a block decided in round 1 (its first proposer was away): the next block's turn is the
      // rotation's next one, whoever stepped in
      const rot = ch.state.rot;
      const second = ks.find((k) => k.address === ch.expectedProposer(1));
      const b = ch.buildProposal(second, 1, ch.tip.timestamp + 5000);
      b.commit = {
        round: 1,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 1, 'precommit', b.hash).sig })),
      };
      ch.addBlock(b);
      assert.equal(ch.expectedProposer(0), R.proposerAt(rot, 1));
    }
    {
      // a validator that joins: last in line, and the validator list in the record follows the state
      const fresh = newKeypair();
      step([t.tx(ks[0], { type: 'transfer', to: fresh.address, amount: UMB(4_000_000) })]);
      step([signTx({ type: 'stake', amount: UMB(3_999_000), nonce: 1, fee: PARAMS.MIN_FEE }, fresh, g.chainId)]);
      assert.ok(ch.state.validators().some(([a]) => a === fresh.address));
      const p = new Map(ch.state.rot.vals.map((v) => [v[0], BigInt(v[2])]));
      assert.equal(p.size, 5);
      assert.ok(ks.every((k) => p.get(k.address) > p.get(fresh.address)));
      assert.ok(![0, 1, 2].map((r) => ch.expectedProposer(r)).includes(fresh.address));
      // it does get its turns: about one block in eleven once it has caught up
      let turnsOfFresh = 0;
      const all = [...ks, fresh];
      for (let i = 0; i < 60; i++) {
        const signer = all.find((k) => k.address === ch.expectedProposer(0));
        const b = ch.buildProposal(signer, 0, ch.tip.timestamp + 1000);
        b.commit = {
          round: 0,
          sigs: all.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
        };
        ch.addBlock(b);
        if (signer === fresh) turnsOfFresh++;
      }
      assert.ok(turnsOfFresh >= 3 && turnsOfFresh <= 6, `the newcomer proposed ${turnsOfFresh} of 60`);
    }
    ok(
      "proposer rotation: turns in exact proportion to stake and never more than one turn off; a block's timestamp and contents no longer decide who proposes next (under the old rule they do); later rounds follow the same rotation; a validator that joins starts last, and leaving never brings a turn forward; the record is proved by the state root and restored from a snapshot",
    );
  }

  /* ---------------- nothing extra in blocks and transactions ---------------- */
  {
    const { txId, txBytes, blockHash, headerOf } = require('../src/core/chain');
    const { encodeTx } = require('../src/core/txcodec');
    const junk = 'x'.repeat(200_000);
    const resign = (b, signer) => {
      b.hash = blockHash(b);
      b.sig = C.toHex(C.provider().dsa.sign(signer.secretKey, C.fromHex(b.hash)));
      return b;
    };
    const commitFor = (t, b) => ({
      round: 0,
      sigs: t.ks.map((k) => ({ v: k.address, s: signVote(k, t.g.chainId, b.height, 0, 'precommit', b.hash).sig })),
    });
    /** The next block of t, built by its proposer and then changed by `change` (which may re-sign it). */
    const nextBlock = (t, change = () => {}) => {
      const signer = t.ks.find((k) => k.address === t.ch.expectedProposer(0));
      const b = t.ch.buildProposal(signer, 0, t.ch.tip.timestamp + 1000);
      return change(b, signer) || b;
    };
    for (const strict of [false, true]) {
      const t = testChain({ params: { features: strict ? ['strict-blocks', 'proposer-rotation'] : [] } });
      const { ch, ks, g } = t;
      t.step();
      t.step();
      // a transaction with a field of somebody's invention: the same ID and signature, 60 times the size
      const real = t.tx(ks[0], { type: 'transfer', to: ks[1].address, amount: UMB(5) });
      const padded = { ...real, hash: junk };
      assert.equal(txId(padded), real.id);
      assert.ok(txBytes(padded) > 50 * txBytes(real) && !encodeTx(padded));
      // no node takes it as a new payment, whatever the network's rules
      assert.throws(() => ch.submitTx(padded), /carries only its own fields/);
      assert.throws(() => ch.submitTx({ ...real, memo: 'hello' }), /tx id mismatch|carries only its own fields/);
      ch.submitTx(real);
      // in a block (only its proposer can put it there: the block's size is counted with it)
      const withPadded = nextBlock(t, (b) => ({ ...b, txs: b.txs.map((x) => (x.id === real.id ? padded : x)) }));
      assert.equal(withPadded.txs.length, 1);
      if (strict) assert.throws(() => ch.validateProposal(withPadded), /carries only its own fields/);
      else ch.validateProposal(withPadded);
      // a header with something extra in it (covered by the hash, so signed by the proposer)
      const fat = nextBlock(t, (b, signer) => resign({ ...b, note: junk }, signer));
      if (strict) assert.throws(() => ch.validateProposal(fat), /block header too large/);
      else ch.validateProposal(fat);
      ch.validateProposal(nextBlock(t, (b, signer) => resign({ ...b, note: 'x'.repeat(2000) }, signer))); // a small unknown field is still fine: later releases add fields this way
      // the previous block's commit, as the proposer lists it: with strangers' entries, a second
      // entry for a validator, a signature that isn't one, or a field too many
      const stranger = newKeypair();
      const lastCommitWith = (change) =>
        nextBlock(t, (b, signer) => {
          const lc = JSON.parse(JSON.stringify(b.lastCommit));
          change(lc);
          return resign({ ...b, lastCommit: lc }, signer);
        });
      // (each of these leaves the downtime count as it was, so under the old rules the block is still right)
      const cases = [
        (lc) => lc.sigs.push({ v: stranger.address, s: junk }),
        (lc) => lc.sigs.push({ ...lc.sigs[0] }),
        (lc) => (lc.sigs[0].extra = junk),
        (lc) => (lc.extra = junk),
      ];
      for (const c of cases) {
        const b = lastCommitWith(c);
        if (strict) assert.throws(() => ch.validateProposal(b), /valid precommits only/);
        else ch.validateProposal(b);
      }
      // a signature that isn't the validator's: refused for what it is with the feature on;
      // under the old rules it counts as a missed block, which this block's state root doesn't say
      const forged = lastCommitWith((lc) => (lc.sigs[3] = { v: lc.sigs[3].v, s: lc.sigs[2].s }));
      assert.throws(() => ch.validateProposal(forged), strict ? /valid precommits only/ : /stateRoot mismatch/);
      // What the block's hash doesn't cover, anyone who passes the block on can change: the
      // block's own commit and stray fields. A node keeps and passes on the plain form.
      const b = nextBlock(t);
      const loaded = {
        ...b,
        id: junk,
        commit: {
          ...commitFor(t, b),
          extra: junk,
        },
      };
      loaded.commit.sigs.push({ v: stranger.address, s: junk }, { ...loaded.commit.sigs[0] });
      loaded.commit.sigs[1] = { ...loaded.commit.sigs[1], extra: junk };
      ch.addBlock(loaded);
      const kept = t.store.get(ch.height);
      assert.equal(kept.id, undefined);
      assert.deepEqual(Object.keys(kept.commit), ['round', 'sigs']);
      assert.equal(kept.commit.sigs.length, 4);
      assert.ok(kept.commit.sigs.every((x) => Object.keys(x).join() === 'v,s' && ks.some((k) => k.address === x.v)));
      assert.ok(JSON.stringify(kept).length < 80_000, 'none of the 800 KB that were hung on it');
      assert.equal(kept.txs[0], real);
      // and the block after it is built on that plain commit
      const after = nextBlock(t);
      assert.deepEqual(after.lastCommit, kept.commit);
      ch.validateProposal(after);
      if (!strict) {
        // under the old rules a block may hold the padded transaction; a node still stores the plain one
        t.step();
        const again = t.tx(ks[0], { type: 'transfer', to: ks[1].address, amount: UMB(1) });
        ch.submitTx(again);
        const blk = nextBlock(t, (x) => ({
          ...x,
          txs: x.txs.map((y) => (y.id === again.id ? { ...again, hash: junk } : y)),
        }));
        blk.commit = commitFor(t, blk);
        ch.addBlock(blk);
        assert.deepEqual(Object.keys(t.store.get(ch.height).txs[0]).sort(), Object.keys(again).sort());
        assert.equal(ch.state.nonce(ks[0].address), again.nonce);
      }
      void headerOf;
      void g;
    }
    ok(
      'nothing extra: a transaction with a field of its own (same ID and signature, 60 times the size) is taken by no node as a new payment; with "strict-blocks" on, no block may hold one, a header is limited in size and the previous commit in it lists valid precommits only (under the old rules all of that is still valid); either way a node keeps and passes on a block\'s own commit and its transactions in their plain form',
    );
  }

  /* ---------------- "webhost-stake-10k": webhosts from 10,000 UMB ---------------- */
  {
    const stakes = [UMB(19_940_000), UMB(50_000), UMB(10_000), UMB(20_000_000)];
    const host = (n) => ({
      type: 'register_webhost',
      data: { endpoint: `h${n}.example.org:7447`, kemPub: 'ab'.repeat(1184) },
    });
    // without the rule: 100,000 UMB, as always
    const off = testChain({ stakes });
    off.step([off.tx(off.ks[0], { type: 'transfer', to: off.ks[1].address, amount: UMB(10) })]);
    assert.throws(() => off.ch.submitTx(off.peek(off.ks[1], host(1))), /requires 100,000 UMB staked/);
    // with it: 10,000 UMB registers, and falling below it unregisters
    const on = testChain({ stakes, params: { features: ['webhost-stake-10k'] } });
    on.step([
      on.tx(on.ks[0], { type: 'transfer', to: on.ks[1].address, amount: UMB(10) }),
      on.tx(on.ks[0], { type: 'transfer', to: on.ks[2].address, amount: UMB(10) }),
    ]);
    on.step([on.tx(on.ks[2], host(2)), on.tx(on.ks[1], host(1))]);
    assert.ok(on.ch.state.webhosts.has(on.ks[2].address) && on.ch.state.webhosts.has(on.ks[1].address));
    on.step([on.tx(on.ks[2], { type: 'unstake', amount: UMB(1) })]);
    assert.ok(!on.ch.state.webhosts.has(on.ks[2].address), 'below 10,000 UMB: no longer a webhost');
    assert.ok(on.ch.state.webhosts.has(on.ks[1].address));
    const S = require('../src/core/upgrades');
    assert.ok(S.standardFeatures().includes('webhost-stake-10k'), 'a new genesis has it from its first block');
    ok(
      'webhosts from 10,000 UMB ("webhost-stake-10k"): refused below 100,000 UMB without the rule; with it 10,000 UMB registers a webhost, and an unstake below that takes it off; new networks have it from the first block',
    );
  }

  /* ---------------- "webhost-stake-2k": webhosts from 2,000 UMB ---------------- */
  {
    const stakes = [UMB(19_993_000), UMB(5_000), UMB(2_000), UMB(20_000_000)];
    const host = (n) => ({
      type: 'register_webhost',
      data: { endpoint: `h${n}.example.org:7447`, kemPub: 'ab'.repeat(1184) },
    });
    const fund = (c) =>
      c.step([
        c.tx(c.ks[0], { type: 'transfer', to: c.ks[1].address, amount: UMB(10) }),
        c.tx(c.ks[0], { type: 'transfer', to: c.ks[2].address, amount: UMB(10) }),
      ]);
    // with only the 10,000 rule on, 5,000 UMB is still too little
    const ten = testChain({ stakes, params: { features: ['webhost-stake-10k'] } });
    fund(ten);
    assert.throws(() => ten.ch.submitTx(ten.peek(ten.ks[1], host(1))), /requires 10,000 UMB staked/);
    // with the 2,000 rule on too, 2,000 UMB registers, and falling below it unregisters
    const on = testChain({ stakes, params: { features: ['webhost-stake-10k', 'webhost-stake-2k'] } });
    fund(on);
    on.step([on.tx(on.ks[2], host(2)), on.tx(on.ks[1], host(1))]);
    assert.ok(on.ch.state.webhosts.has(on.ks[2].address) && on.ch.state.webhosts.has(on.ks[1].address));
    on.step([on.tx(on.ks[2], { type: 'unstake', amount: UMB(1) })]);
    assert.ok(!on.ch.state.webhosts.has(on.ks[2].address), 'below 2,000 UMB: no longer a webhost');
    assert.ok(on.ch.state.webhosts.has(on.ks[1].address));
    // the 2,000 rule on its own counts too (a network may switch it on first)
    const alone = testChain({ stakes, params: { features: ['webhost-stake-2k'] } });
    fund(alone);
    alone.step([alone.tx(alone.ks[2], host(2))]);
    assert.ok(alone.ch.state.webhosts.has(alone.ks[2].address));
    assert.ok(require('../src/core/upgrades').standardFeatures().includes('webhost-stake-2k'));
    ok(
      'webhosts from 2,000 UMB ("webhost-stake-2k"): with only the 10,000 rule, 5,000 UMB is refused; with the 2,000 rule, 2,000 UMB registers a webhost, alone or with the other, and an unstake below that takes it off; new networks have it from the first block',
    );
  }

  /* ---------------- switching to another wallet file (app: Security > Wallet file) ---------------- */
  {
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const { Keystore } = require('../src/core/wallet');
    const WS = require('../src/core/wallet-switch');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-ws-'));
    const app = path.join(root, 'app');
    const keys = path.join(root, 'keys');
    fs.mkdirSync(app);
    fs.mkdirSync(keys);
    new Keystore(app).create('first passphrase'); // the wallet in use, with its own files
    const first = JSON.parse(fs.readFileSync(path.join(app, WS.KEYSTORE))).address;
    fs.writeFileSync(path.join(app, 'wallet-meta.json'), '{"contacts":["first"]}');
    fs.writeFileSync(path.join(app, 'notes.json'), '{"notes":1}');
    fs.writeFileSync(path.join(app, 'light-headers.json'), '{"network":true}'); // the network's, not the wallet's
    new Keystore(keys).create('second passphrase'); // a key made elsewhere
    const chosen = path.join(keys, WS.KEYSTORE);
    const second = JSON.parse(fs.readFileSync(chosen)).address;
    const before = fs.readFileSync(chosen);
    // not wallets: refused, and nothing moves
    fs.writeFileSync(path.join(keys, 'public.json'), JSON.stringify({ address: second, publicKey: 'ab' }));
    assert.throws(() => WS.switchWallet(app, path.join(keys, 'public.json')), /not an Umbra wallet keystore/);
    fs.writeFileSync(path.join(keys, 'junk.json'), 'not json');
    assert.throws(() => WS.switchWallet(app, path.join(keys, 'junk.json')), /not JSON/);
    const forged = JSON.parse(before);
    forged.address = first;
    fs.writeFileSync(path.join(keys, 'forged.json'), JSON.stringify(forged));
    assert.throws(() => WS.switchWallet(app, path.join(keys, 'forged.json')), /doesn't match its key/);
    assert.throws(() => WS.switchWallet(app, path.join(app, WS.KEYSTORE)), /already using/);
    assert.equal(JSON.parse(fs.readFileSync(path.join(app, WS.KEYSTORE))).address, first);
    // the switch: the chosen key is in use, the old wallet is kept whole, the network's files stay
    const r = WS.switchWallet(app, chosen);
    assert.deepEqual([r.address, r.previous, r.restoredFiles], [second, first, false]);
    assert.equal(JSON.parse(fs.readFileSync(path.join(app, WS.KEYSTORE))).address, second);
    assert.ok(!fs.existsSync(path.join(app, 'wallet-meta.json')) && !fs.existsSync(path.join(app, 'notes.json')));
    assert.ok(fs.existsSync(path.join(app, 'light-headers.json')));
    assert.equal(
      fs.readFileSync(path.join(app, 'wallets', first, 'wallet-meta.json'), 'utf8'),
      '{"contacts":["first"]}',
    );
    assert.deepEqual(fs.readFileSync(chosen), before, 'the chosen file is copied, not moved or changed');
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(app, WS.KEYSTORE)).mode & 0o777, 0o600);
    assert.deepEqual(
      WS.shelved(app).map((w) => w.address),
      [first],
    );
    assert.equal(new Keystore(app).unlock('second passphrase').address, second);
    // and back: the first wallet comes back with its addresses, contacts and notes
    fs.writeFileSync(path.join(app, 'wallet-meta.json'), '{"contacts":["second"]}');
    const back = WS.switchWallet(app, WS.shelved(app)[0].file);
    assert.deepEqual([back.address, back.previous, back.restoredFiles], [first, second, true]);
    assert.equal(fs.readFileSync(path.join(app, 'wallet-meta.json'), 'utf8'), '{"contacts":["first"]}');
    assert.equal(fs.readFileSync(path.join(app, 'notes.json'), 'utf8'), '{"notes":1}');
    assert.equal(
      fs.readFileSync(path.join(app, 'wallets', second, 'wallet-meta.json'), 'utf8'),
      '{"contacts":["second"]}',
    );
    assert.equal(new Keystore(app).unlock('first passphrase').address, first);
    // (the shelf still keeps the first wallet's old keystore copy; the app lists only the others)
    assert.deepEqual(
      WS.shelved(app)
        .map((w) => w.address)
        .filter((x) => x !== first),
      [second],
    );
    fs.rmSync(root, { recursive: true, force: true });
    ok(
      'another wallet file: a keystore is checked first (public.json, junk and a key under the wrong address are refused, the wallet in use is untouched); the switch keeps the old wallet with its addresses, contacts and notes, copies the chosen file in (private to this user, the original unchanged), and switching back brings everything back',
    );
  }
  // a wallet backup: one file that restores, checked when it is made and before it is used
  {
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const { Keystore } = require('../src/core/wallet');
    const WS = require('../src/core/wallet-switch');
    const B = require('../src/core/backup');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-backup-'));
    const app = path.join(root, 'app');
    const out = path.join(root, 'usb');
    fs.mkdirSync(app);
    fs.mkdirSync(path.join(app, 'walletd'));
    new Keystore(app).create('first passphrase');
    const first = JSON.parse(fs.readFileSync(path.join(app, WS.KEYSTORE))).address;
    const keystoreBytes = fs.readFileSync(path.join(app, WS.KEYSTORE));
    fs.writeFileSync(path.join(app, 'wallet-meta.json'), '{"contacts":["first"]}');
    fs.writeFileSync(path.join(app, 'walletd', 'requests.jsonl'), '{"id":"w-1","txid":"ab"}\n');
    fs.writeFileSync(path.join(app, 'walletd', 'ledger.jsonl'), '{"history":"the chain gives it back"}\n');
    fs.writeFileSync(path.join(app, 'light-headers.json'), '{"network":true}'); // the network's, not the wallet's
    fs.writeFileSync(path.join(app, 'node-key.json'), '{"a node is not a wallet":1}');

    // made: whole, private, named for whose it is and when, and read back before it is called saved
    const when = new Date(Date.UTC(2026, 11, 23, 10, 11, 12));
    const name = B.backupName(first, when);
    assert.equal(name, `umbra-backup-${first.slice(0, 12)}-20261223-101112.umbrabackup`);
    assert.equal(
      B.backupName(first, when, '../../etc/x y'),
      `umbra-backup-${first.slice(0, 12)}-20261223-101112-etcxy.umbrabackup`,
    );
    assert.throws(
      () => B.writeBackup(app, path.join(out, name), { passphrase: 'not the passphrase' }),
      /wrong passphrase/,
    );
    assert.ok(!fs.existsSync(path.join(out, name)), 'a backup nobody can open is not written');
    const made = B.writeBackup(app, path.join(out, name), {
      passphrase: 'first passphrase',
      chainId: 'umbra-5',
      app: '1.6.0',
      now: when,
    });
    assert.deepEqual(
      made.files.map((f) => f.name),
      [WS.KEYSTORE, 'wallet-meta.json', 'walletd/requests.jsonl'],
      'the wallet, and nothing of the network or the node',
    );
    assert.ok(
      made.verified && made.address === first && made.file === path.join(out, name) && made.skipped.length === 0,
    );
    if (process.platform !== 'win32') assert.equal(fs.statSync(made.file).mode & 0o777, 0o600);
    assert.throws(() => B.writeBackup(app, made.file, { passphrase: 'first passphrase' }), /exists already/);
    assert.throws(
      () => B.writeBackup(app, path.join(app, 'wallet-meta.json'), { overwrite: true }),
      /one of the wallet's own files/,
    );
    const text = fs.readFileSync(made.file, 'utf8');
    assert.ok(!text.includes('first passphrase'), 'the passphrase is nowhere in it');
    assert.ok(
      text.includes(keystoreBytes.toString('base64')),
      'the keystore is in it exactly as it is on disk: still sealed',
    );

    // checked: whose it is, what it holds, whether a passphrase opens it
    let b = B.readBackup(made.file);
    assert.deepEqual(
      [b.address, b.created, b.app, b.chainId, b.opens],
      [first, when.toISOString(), '1.6.0', 'umbra-5', null],
    );
    assert.equal(B.readBackup(made.file, { passphrase: 'first passphrase' }).opens, true);
    assert.equal(B.readBackup(made.file, { passphrase: 'another passphrase' }).opens, false);
    assert.equal(B.readBackup(fs.readFileSync(made.file)).address, first, 'from bytes as from a file');

    // damaged, cut short, tampered with, or not a backup at all: refused, with what is wrong
    const doc = JSON.parse(text);
    const bad = (change, re) => {
      const d = JSON.parse(text);
      change(d);
      assert.throws(() => B.readBackup(Buffer.from(JSON.stringify(d))), re);
    };
    assert.throws(() => B.readBackup(Buffer.from(text.slice(0, text.length - 40))), /not an Umbra wallet backup/);
    assert.throws(() => B.readBackup(keystoreBytes), /keystore, not a backup/);
    assert.throws(() => B.readBackup(Buffer.from('{"format":"something else"}')), /not an Umbra wallet backup/);
    bad((d) => (d.version = 2), /newer Umbra/);
    bad(
      (d) => (d.files['wallet-meta.json'].data = Buffer.from('{"contacts":["evil"]}').toString('base64')),
      /wallet-meta\.json is not what it was/,
    );
    bad((d) => delete d.files['wallet-meta.json'], /not what it was when it was made/);
    bad((d) => delete d.files[WS.KEYSTORE], /holds no wallet/);
    bad((d) => (d.created = '2020-01-01T00:00:00.000Z'), /not what it was when it was made/);
    bad((d) => (d.address = 'umb1' + '0'.repeat(40)), /not what it was when it was made/);
    // (a name that is not one of a wallet's files could be made to write anywhere: never read)
    for (const evil of ['../../.bashrc', '/etc/passwd', 'node-key.json', 'walletd/../../x'])
      bad((d) => (d.files[evil] = doc.files['wallet-meta.json']), /a file Umbra does not know/);
    // (another wallet's keystore under this backup's name)
    const other = path.join(root, 'other');
    fs.mkdirSync(other);
    new Keystore(other).create('second passphrase');
    const second = JSON.parse(fs.readFileSync(path.join(other, WS.KEYSTORE))).address;
    bad((d) => {
      const k = fs.readFileSync(path.join(other, WS.KEYSTORE));
      d.files[WS.KEYSTORE] = {
        bytes: k.length,
        sha256: require('crypto').createHash('sha256').update(k).digest('hex'),
        data: k.toString('base64'),
      };
    }, /not what it was when it was made/);

    // restored on another computer: the wallet with its records, opened by the same passphrase
    const fresh = path.join(root, 'fresh');
    assert.throws(() => B.restoreBackup(fresh, made.file, { passphrase: 'another passphrase' }), /wrong passphrase/);
    assert.ok(!fs.existsSync(path.join(fresh, WS.KEYSTORE)), 'a wrong passphrase touches nothing');
    let r = B.restoreBackup(fresh, made.file, { passphrase: 'first passphrase' });
    assert.deepEqual([r.address, r.previous], [first, null]);
    assert.deepEqual(fs.readFileSync(path.join(fresh, WS.KEYSTORE)), keystoreBytes);
    assert.equal(fs.readFileSync(path.join(fresh, 'wallet-meta.json'), 'utf8'), '{"contacts":["first"]}');
    assert.equal(fs.readFileSync(path.join(fresh, 'walletd', 'requests.jsonl'), 'utf8'), '{"id":"w-1","txid":"ab"}\n');
    assert.ok(
      !fs.existsSync(path.join(fresh, 'walletd', 'ledger.jsonl')) && !fs.existsSync(path.join(fresh, 'node-key.json')),
    );
    assert.equal(new Keystore(fresh).unlock('first passphrase').address, first);
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(fresh, WS.KEYSTORE)).mode & 0o777, 0o600);

    // restored where another wallet is in use: that one is kept, whole
    fs.writeFileSync(path.join(other, 'wallet-meta.json'), '{"contacts":["second"]}');
    r = B.restoreBackup(other, made.file, { passphrase: 'first passphrase' });
    assert.deepEqual([r.address, r.previous], [first, second]);
    assert.equal(
      fs.readFileSync(path.join(other, 'wallets', second, 'wallet-meta.json'), 'utf8'),
      '{"contacts":["second"]}',
    );
    assert.equal(new Keystore(path.join(other, 'wallets', second)).unlock('second passphrase').address, second);
    assert.equal(fs.readFileSync(path.join(other, 'wallet-meta.json'), 'utf8'), '{"contacts":["first"]}');
    assert.deepEqual(
      WS.shelved(other).map((w) => w.address),
      [second],
      'and the app can switch back to it',
    );
    // restored over the same wallet (an older backup): what was in use is kept aside too
    fs.writeFileSync(path.join(app, 'wallet-meta.json'), '{"contacts":["first","added later"]}');
    r = B.restoreBackup(app, made.file);
    assert.deepEqual([r.address, r.previous], [first, first]);
    assert.equal(fs.readFileSync(path.join(app, 'wallet-meta.json'), 'utf8'), '{"contacts":["first"]}');
    assert.equal(
      fs.readFileSync(path.join(app, 'wallets', first, 'wallet-meta.json'), 'utf8'),
      '{"contacts":["first","added later"]}',
    );
    assert.equal(
      fs.readFileSync(path.join(app, 'wallets', first, 'walletd', 'requests.jsonl'), 'utf8'),
      '{"id":"w-1","txid":"ab"}\n',
    );
    assert.ok(
      fs.existsSync(path.join(app, 'light-headers.json')) && fs.existsSync(path.join(app, 'walletd', 'ledger.jsonl')),
      "the network's files stay",
    );
    // no wallet, nothing to back up; a part too large to take is left out and named
    assert.throws(() => B.makeBackup(path.join(root, 'empty')), /no wallet here/);
    fs.writeFileSync(path.join(app, 'notes.json'), Buffer.alloc((1 << 20) + 1, 0x20));
    const big = B.makeBackup(app);
    assert.deepEqual(big.skipped, [{ name: 'notes.json', bytes: (1 << 20) + 1 }]);
    fs.rmSync(root, { recursive: true, force: true });
    ok(
      "a wallet backup is one file with the sealed keys and the wallet's own records, written only if the passphrase opens it and read back before it counts; a damaged, altered or foreign file is refused before anything moves; restoring keeps the wallet that was in use",
    );
  }

  /* ---------------- a distant validator's late precommits still count ---------------- */
  {
    // four large validators close together and a 2,000 UMB one 300 ms from all of them:
    // the commit is cut when 2/3 has signed, before its precommit arrives, so it used to be
    // in no lastCommit, counted as down every block and jailed at the end of each window
    // (2 s between blocks, half the network's 4: room for slow test machines, where checking
    // signatures in plain JavaScript takes most of a second; before the fix it was in none)
    const r = await require('../tools/latecommit').run(6, 300, { commitDelayMs: 2000 });
    assert.ok(r.listed >= r.counted - 1, `the far validator in ${r.listed} of ${r.counted} lastCommits`);
    assert.ok(r.missed <= 1, `counted as down ${r.missed} times`);
    ok(
      `a validator 300 ms from the others is in every lastCommit (${r.listed}/${r.counted}) and isn't counted as down: precommits that arrive after the commit is cut are added to it`,
    );
  }

  /* ---------------- network recovery: a chain stopped by jailing goes on ---------------- */
  {
    const sim = require('../tools/recoverysim');
    const r = await sim.run();
    assert.ok(r.resumedTo > r.stoppedAt && r.lightAt === r.resumedTo);
    assert.equal(await sim.jailLimit(false), 3);
    assert.equal(await sim.jailLimit(true), 0);
    ok(
      `network recovery: 4 of 7 validators jailed and one more offline stops the chain at #${r.stoppedAt}; with the recovery point for that block the next is made with them back (jails cleared), the chain goes on to #${r.resumedTo}, a light wallet follows it and refuses a recovery block from keys it never knew; afterwards one window's jailing can't take a third of the stake at once (3 jailed before, 0 after)`,
    );
  }

  /* ---------------- countries for the map from addresses (network/geoip.js) ---------------- */
  {
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const zlib = require('zlib');
    const { GeoIP } = require('../src/network/geoip');
    const { TrafficBook } = require('../src/network/traffic');
    const csv = [
      '1.0.0.0,1.0.0.255,AU',
      '"45.77.0.0","45.77.255.255","US"',
      '209.250.224.0,209.250.255.255,NL',
      '10.0.0.0,10.255.255.255,ZZ',
      '2001:19f0::,2001:19f0:ffff:ffff:ffff:ffff:ffff:ffff,US',
      '2a05:f480::,2a05:f480:ffff:ffff:ffff:ffff:ffff:ffff,DE',
    ].join('\n');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-geo-'));
    fs.writeFileSync(path.join(dir, 'c.csv.gz'), zlib.gzipSync(csv));
    for (const g of [new GeoIP(csv), GeoIP.load(path.join(dir, 'c.csv.gz'))]) {
      assert.equal(g.lookup('45.77.231.63'), 'US');
      assert.equal(g.lookup('209.250.248.212'), 'NL');
      assert.equal(g.lookup('::ffff:1.0.0.7'), 'AU');
      assert.equal(g.lookup('2a05:f480:1c00::1'), 'DE');
      assert.equal(g.lookup('[2001:19f0:5:1::9]'), 'US');
      assert.equal(g.lookup('10.1.2.3'), null); // unknown (ZZ): not placed
      assert.equal(g.lookup('127.0.0.1'), null);
      assert.equal(g.lookup('not an address'), null);
    }
    fs.rmSync(dir, { recursive: true, force: true });
    const book = new TrafficBook();
    const base = {
      v: 2,
      chainId: 'x',
      wallet: 'umb1' + '0'.repeat(40),
      t: Date.now(),
      window: 60,
      up: 6000,
      down: 6000,
      tunnel: 0,
      tunnels: 0,
      peers: 1,
      links: {},
    };
    book.add({ ...base, node: 'nodeA', region: 'DE' });
    book.add({ ...base, node: 'nodeB', region: null });
    const plain = book.snapshot();
    assert.equal(plain.totals.unplaced, 1);
    const placed = book.snapshot(Date.now(), (n) => (n === 'nodeB' ? 'US' : null));
    assert.equal(placed.totals.unplaced, 0);
    assert.deepEqual(placed.regions.map((g) => g.cc).sort(), ['DE', 'US']);
    assert.ok(!JSON.stringify(placed).includes('45.77'), 'no address in what the map gets');
    ok(
      'countries from addresses: IPv4, IPv6 and mapped addresses looked up from a DB-IP style file (plain or gzipped), unknown and private ones left out; a node with no --region is placed on the map by its address, and only the country code is published',
    );
  }

  /* ---------------- daily bandwidth limit (network/bandwidth.js) ---------------- */
  {
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const { DailyBudget } = require('../src/network/bandwidth');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-bw-'));
    const file = path.join(dir, 'bandwidth.json');
    const t0 = Date.parse('2026-12-21T10:00:00Z');
    const b = new DailyBudget(1000, file, t0);
    assert.equal(b.level, 'ok');
    assert.deepEqual(b.add(800, t0), { level: 'ok', changed: false });
    assert.deepEqual(b.add(60, t0), { level: 'soft', changed: true }); // 86%: cover off
    assert.deepEqual(b.add(200, t0), { level: 'over', changed: true }); // 106%: no new tunnels
    b.save();
    // a restart the same day keeps the count; the next UTC day starts again
    const again = new DailyBudget(1000, file, t0 + 3_600_000);
    assert.equal(again.used, 1060);
    assert.equal(again.level, 'over');
    assert.deepEqual(again.add(5, Date.parse('2026-12-22T00:00:01Z')), { level: 'ok', changed: true });
    assert.equal(again.used, 5);
    assert.equal(new DailyBudget(1000, file, Date.parse('2026-12-23T08:00:00Z')).used, 0); // an old file
    fs.rmSync(dir, { recursive: true, force: true });
    ok(
      'daily bandwidth limit: cover off from 85%, no new tunnels at 100%, kept across a restart, a new UTC day starts again',
    );
  }

  /* ---------------- the public API: a taken port, and visitors behind a proxy ---------------- */
  {
    const http = require('http');
    const { startApi } = require('../src/api/server');
    const logs = [];
    const engine = { chain: null, _log: (k, t) => logs.push(`${k}: ${t}`) };
    const port = 18555 + Math.floor(Math.random() * 1000);
    const get = (headers) =>
      new Promise((done) => {
        http
          .get({ host: '127.0.0.1', port, path: '/api/none', headers }, (r) => {
            r.resume();
            r.on('end', () => done(r.statusCode));
          })
          .on('error', (e) => done(e.code));
      });
    const a = startApi(engine, { port, host: '127.0.0.1' });
    await new Promise((r) => {
      a.once('listening', r);
    });
    // a second API on the same port: an error in the log, and the node goes on
    const b = startApi(engine, { port, host: '127.0.0.1' });
    await new Promise((r) => {
      b.once('error', () => setImmediate(r));
    });
    assert.ok(logs.some((t) => /could not start .*already in use/.test(t)));
    // behind a local proxy each visitor has the limit to itself
    let last;
    for (let i = 0; i < 241; i++) last = await get({ 'x-forwarded-for': '203.0.113.5' });
    assert.equal(last, 429, 'one visitor past 240 a minute');
    assert.equal(await get({ 'x-forwarded-for': '198.51.100.7' }), 404, 'another visitor is still answered');
    a.close();
    b.close();
    // --api-unlimited: no limit per visitor (an API for the operator's own tools)
    await new Promise((r) => a.once('close', r));
    const u = startApi(engine, { port, host: '127.0.0.1', unlimited: true });
    await new Promise((r) => u.once('listening', r));
    for (let i = 0; i < 300; i++) last = await get({ 'x-forwarded-for': '203.0.113.5' });
    assert.equal(last, 404, 'still answered after 300 in a minute');
    u.close();
    ok(
      'the public API: a port already taken is reported in the log and the node goes on without it; behind a proxy on the same machine, each visitor has its own limit of 240 requests a minute, and none with --api-unlimited',
    );
  }

  /* ---------------- who is a validator: the network's stake, and how many ---------------- */
  {
    // a genesis that names neither keeps what every network had: 100,000 UMB, no limit
    const old = testChain();
    assert.deepEqual([old.ch.minValidatorStake, old.ch.maxValidators], [UMB(100_000), 0]);
    // one made with 1.2.0's make-genesis: 2,000 UMB, and the largest stakes up to a limit
    const stakes = [UMB(12_000_000), UMB(10_000_000), UMB(8_000_000), UMB(6_000_000), UMB(2_000_000), UMB(2_000_000)];
    const t = testChain({ count: 6, stakes, params: { minValidatorStake: UMB(2000), maxValidators: 4 } });
    const st = t.ch.state;
    const top = t.ks
      .slice(0, 4)
      .map((k) => k.address)
      .sort();
    assert.deepEqual(
      st.validators().map(([a]) => a),
      top,
      'the four largest stakes sign',
    );
    assert.ok(top.includes(t.ch.expectedProposer(0)));
    // below the stake: not a validator, at it: one (with no limit)
    const { State } = require('../src/core/state');
    const s = new State();
    s.setValidatorRules(UMB(2000), 0);
    const addr = Array.from({ length: 6 }, (_, i) => `u${i}${'0'.repeat(37)}`);
    for (const a of addr) s.pubkeys.set(a, '00'.repeat(32));
    s.setStake(addr[0], UMB(1999.999999));
    s.setStake(addr[1], UMB(2000));
    s.setStake(addr[2], UMB(5000));
    assert.deepEqual(
      s.validators().map(([a]) => a),
      [addr[1], addr[2]],
    );
    // a limit of 2 with three at the stake: the two largest; equal stakes go to the lower address
    s.setStake(addr[3], UMB(5000));
    s.setValidatorRules(UMB(2000), 2);
    assert.deepEqual(
      s.validators().map(([a]) => a),
      [addr[2], addr[3]],
    );
    s.setStake(addr[4], UMB(5000));
    assert.deepEqual(
      s.validators().map(([a]) => a),
      [addr[2], addr[3]],
      'equal stakes: the lower addresses',
    );
    s.setStake(addr[5], UMB(9000));
    assert.deepEqual(
      s.validators().map(([a]) => a),
      [addr[2], addr[5]],
    );
    // a copy keeps the rules, and so does a state read back (as state sync reads it)
    const c = s.clone();
    assert.deepEqual(c.validators(), s.validators());
    const back = State.fromJSON(JSON.parse(JSON.stringify(s.toJSON())), false);
    assert.notEqual(back.valHash(), s.valHash(), 'read back without the rules: another list');
    back.setValidatorRules(UMB(2000), 2);
    assert.equal(back.valHash(), s.valHash());
    // out-of-range settings are refused
    for (const bad of [
      { minValidatorStake: 0 },
      { minValidatorStake: UMB(0.5) },
      { maxValidators: 3 },
      { maxValidators: 1001 },
    ])
      assert.throws(() => testChain({ params: bad }), /minValidatorStake|maxValidators/);
    ok(
      'who is a validator: a network made with 1.2.0 says 2,000 UMB and the 100 largest stakes (here 4); one that names neither keeps 100,000 UMB and no limit; equal stakes at the limit go to the lower address; copies and states read back keep the rules',
    );
  }

  /* ---------------- how long a light wallet's trust lasts ---------------- */
  {
    const { LightClient, trustWindowMs, parseCheckpoint } = require('../src/light/client');
    const { headerOf } = require('../src/core/chain');
    const t = testChain({ params: { features: U.standardFeatures() } });
    const { ch, g, store } = t;
    const sets = [ch.state.validators().map(([a, st]) => [a, st, ch.state.pubkeys.get(a)])];
    for (let i = 0; i < 20; i++) {
      t.step();
      sets.push(ch.state.validators().map(([a, st]) => [a, st, ch.state.pubkeys.get(a)]));
    }
    const one = (h) => {
      const b = store.get(h);
      return JSON.parse(
        JSON.stringify({ header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals }),
      );
    };
    const cpItem = (h) => {
      const b = store.get(h);
      return JSON.parse(JSON.stringify({ header: headerOf(b), hash: b.hash, vals: sets[h] }));
    };
    const W = trustWindowMs(g);
    assert.equal(W, 14 * 86_400_000, 'two thirds of 21 days');
    let now = Date.now();
    const lc = new LightClient(g, null, { now: () => now });
    for (let h = 1; h <= 10; h++) lc.apply(one(h));
    const t10 = store.get(10).timestamp;
    assert.equal(lc.trust().until, t10 + W);
    assert.equal(lc.trust().expired, false);
    // away for longer than the window: neither the next header nor a jump is taken
    now = t10 + W + 1;
    assert.throws(
      () => lc.apply(one(11)),
      (e) => e.code === 'EXPIRED',
    );
    const tip = { ...one(20), prev: headerOf(store.get(19)), signers: sets[19] };
    assert.throws(
      () => lc.skipTo(JSON.parse(JSON.stringify(tip))),
      (e) => e.code === 'EXPIRED',
    );
    assert.equal(lc.height, 10);
    assert.equal(lc.trust().expired, true);
    // a checkpoint from a trusted source: "height:hash"
    const b15 = store.get(15);
    const cp = parseCheckpoint(` 15:${b15.hash.toUpperCase()} `);
    assert.deepEqual(cp, { height: 15, hash: b15.hash });
    assert.throws(() => parseCheckpoint('15:abc'), /a checkpoint is a block height and its hash/);
    const refused = (item, re, c = cp) => {
      const before = JSON.stringify(lc.trusted);
      assert.throws(() => lc.useCheckpoint(c, item), re);
      assert.equal(JSON.stringify(lc.trusted), before, 'nothing changed');
    };
    refused(cpItem(14), /not the checkpoint/);
    refused(cpItem(15), (e) => e.code === 'OTHER_BLOCK', { height: 15, hash: store.get(14).hash });
    const forged = cpItem(15);
    forged.header.stateRoot = '00'.repeat(32);
    refused(forged, (e) => e.code === 'OTHER_BLOCK');
    const wrongVals = cpItem(15);
    wrongVals.vals[0][1] += 1;
    refused(wrongVals, /validator set does not match the checkpoint/);
    // a checkpoint itself too old to start from
    const later = now;
    now = b15.timestamp + W + 1;
    refused(cpItem(15), (e) => e.code === 'OLD');
    now = later;
    lc.useCheckpoint(cp, cpItem(15));
    assert.equal(lc.height, 15);
    assert.equal(lc.trusted.stateRoot, b15.stateRoot);
    assert.deepEqual(lc.trusted.valList, sets[15]);
    assert.equal(lc.trust().until, b15.timestamp + W);
    for (let h = 16; h <= 20; h++) lc.apply(one(h)); // and follows from there
    assert.equal(lc.trusted.hash, store.get(20).hash);
    // a new wallet on a network older than the window needs one from the start
    const oldNet = new LightClient(g, null, { now: () => g.timestamp + W + 60_000 });
    assert.equal(oldNet.trust().expired, true);
    assert.equal(new LightClient(g).trust().expired, false, 'one made a few hours ago does not');
    ok(
      `a light wallet's trust lasts two thirds of the unstaking wait (14 days with the default 21-day wait) from the last header it took, after which it takes no header and no jump until it is given a checkpoint ("height:hash" from a source its user trusts); a checkpoint's block must have that hash, its validators the header's hash, and be younger than the window; a new wallet on an older network needs one too`,
    );
  }

  /* ---------------- a light wallet that was away ---------------- */
  {
    const { LightClient } = require('../src/light/client');
    const { headerOf, blockHash, verifyStateProof: proves } = require('../src/core/chain');
    const t = testChain({ params: { features: ['proposer-rotation'] } });
    const { ch, ks, g, store } = t;
    const signers = [...ks];
    const sets = [ch.state.validators().map(([a, st]) => [a, st, ch.state.pubkeys.get(a)])]; // sets[h]: the validators after block h
    const step = (txs = []) => {
      for (const x of txs) ch.submitTx(x);
      const who = signers.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(who, 0, ch.tip.timestamp + 1000);
      b.commit = {
        round: 0,
        sigs: signers
          .filter((k) => ch.state.valSet().stakes.has(k.address))
          .map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      ch.addBlock(b);
      sets.push(ch.state.validators().map(([a, st]) => [a, st, ch.state.pubkeys.get(a)]));
    };
    /** What a node answers to 'gettip' when its newest block is h. */
    const tipAt = (h) => {
      const b = store.get(h);
      const prev = store.get(h - 1);
      const item = {
        header: headerOf(b),
        hash: b.hash,
        sig: b.sig,
        commit: b.commit,
        prev: headerOf(prev),
        signers: sets[h - 1],
      };
      if (b.valHash !== prev.valHash) item.vals = sets[h];
      return JSON.parse(JSON.stringify(item));
    };
    const one = (h) => {
      const b = store.get(h);
      return JSON.parse(
        JSON.stringify({ header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals }),
      );
    };
    for (let i = 0; i < 30; i++) step();
    // away for 30 blocks: one step instead of 30 headers, to the same place
    const lc = new LightClient(g);
    lc.skipTo(tipAt(30));
    assert.equal(lc.height, 30);
    assert.deepEqual(
      [lc.trusted.hash, lc.trusted.stateRoot, lc.trusted.valList],
      [store.get(30).hash, store.get(30).stateRoot, sets[30]],
    );
    assert.ok(proves(lc.rootAt(30), ch.state.proof('a:' + ks[0].address)), 'state is read by proof from there');
    const slow = new LightClient(g);
    for (let h = 1; h <= 30; h++) slow.apply(one(h));
    assert.deepEqual(slow.trusted, lc.trusted, 'exactly what reading every header gives');
    assert.equal(lc.headers.length, 2, 'it holds the first block and the newest');
    step();
    lc.apply(one(31)); // and goes on header by header from there
    const again = new LightClient(g, JSON.parse(JSON.stringify(lc.save())));
    assert.equal(again.height, 31);
    const size = (x) => JSON.stringify(x).length;
    const read = Array.from({ length: 30 }, (_, i) => size(one(i + 1))).reduce((a, b) => a + b, 0);
    assert.ok(size(tipAt(30)) < read / 8, 'an eighth of the bytes, or less');

    // what is refused
    const fresh = () => new LightClient(g);
    const bad = (change, why, h = 30) => {
      const item = tipAt(h);
      change(item);
      const c = fresh();
      assert.throws(() => c.skipTo(item), why);
      assert.equal(c.height, 0, 'nothing was trusted');
    };
    bad((x) => (x.header.timestamp += 1), /header hash mismatch/);
    bad((x) => (x.header.stateRoot = '00'.repeat(32)), /header hash mismatch/);
    bad((x) => (x.prev.timestamp += 1), /not its parent/);
    bad((x) => (x.prev = headerOf(store.get(28))), /do not belong together/);
    bad((x) => (x.signers[0][1] += 1), /does not match the header before/);
    bad((x) => (x.signers = x.signers.slice(1)), /does not match the header before/);
    bad((x) => (x.signers = 'none'), /does not match the header before/);
    bad((x) => (x.commit.sigs = x.commit.sigs.slice(0, 2)), /too few of the validators this wallet trusts/);
    // (one signature of four may be wrong: three are still more than 2/3; two may not)
    {
      const item = tipAt(30);
      item.commit.sigs[0].s = item.commit.sigs[1].s;
      const c = fresh();
      c.skipTo(item);
      assert.equal(c.height, 30);
    }
    bad((x) => {
      for (const i of [0, 2]) x.commit.sigs[i].s = x.commit.sigs[1].s;
    }, /too few of the validators this wallet trusts/);
    bad((x) => delete x.prev, /incomplete header/);
    bad((x) => (x.sig = x.commit.sigs[0].s), /bad proposer signature/);
    assert.throws(() => lc.skipTo(tipAt(31)), /nothing to skip/); // (it is there already)
    assert.throws(() => fresh().skipTo(tipAt(1)), /nothing to skip/); // (the next header is read, not skipped to)
    {
      // A made-up chain: someone with keys of their own builds a block 30 and the header before
      // it, names their own validators as its signers and signs a full commit. Every hash fits.
      // No validator the wallet trusts signed it, so it is refused.
      const fake = [0, 1, 2, 3].map(() => newKeypair());
      const { valHashOf } = require('../src/core/chain');
      /** list: [[address, stake, key hex]]; keyOf(address): the key pair that signs for it. */
      const forge = (list, keyOf) => {
        const real = tipAt(30);
        const boss = keyOf(list[0][0]);
        const prev = { ...real.prev, valHash: valHashOf(list) };
        const header = {
          ...real.header,
          prevHash: blockHash({ ...prev, txs: [] }),
          proposer: list[0][0],
          proposerPub: C.toHex(boss.publicKey),
        };
        const hash = blockHash({ ...header, txs: [] });
        return {
          header,
          hash,
          sig: C.toHex(C.provider().dsa.sign(boss.secretKey, C.fromHex(hash))),
          commit: {
            round: 0,
            sigs: list.map(([a]) => ({
              v: a,
              s: signVote({ ...keyOf(a), address: a }, g.chainId, 30, 0, 'precommit', hash).sig,
            })),
          },
          prev,
          signers: list,
        };
      };
      const refusedFor = (item) => {
        const c = fresh();
        let err = null;
        try {
          c.skipTo(item);
        } catch (e) {
          err = e;
        }
        assert.equal(c.height, 0, 'nothing was trusted');
        return err ? err.code || err.message : 'accepted';
      };
      const theirs = fake.map((k) => [k.address, 10_000_000 * DECIMALS, C.toHex(k.publicKey)]).sort();
      assert.equal(
        refusedFor(forge(theirs, (a) => fake.find((k) => k.address === a))),
        'OVERLAP',
        'a commit by strangers is not enough',
      );
      // The same with the trusted validators' addresses and the forger's keys behind them. The
      // forger's own list checks out against itself; the wallet checks the trusted validators'
      // signatures with the keys it already holds, and none fits. (A proposer's key must hash to
      // its address, so the forger still proposes under an address of its own.)
      const masked = [
        ...sets[0].map(([a, st], i) => [a, st, C.toHex(fake[i].publicKey)]),
        [fake[0].address, 1_000_000 * DECIMALS, C.toHex(fake[0].publicKey)],
      ].sort();
      const keyFor = (a) => (a === fake[0].address ? fake[0] : fake[sets[0].findIndex((v) => v[0] === a)]);
      const own = masked.findIndex((v) => v[0] === fake[0].address);
      // (forge() makes the first entry the proposer; the order of a list only the forger has to like is the forger's choice)
      const reordered = [masked[own], ...masked.filter((_, i) => i !== own)];
      assert.equal(
        refusedFor(forge(reordered, keyFor)),
        'OVERLAP',
        'known addresses with other keys behind them are not enough either',
      );
    }
    {
      // the validators change while the wallet is away. Two join with a large stake: the four it
      // trusts still sign, so one step is enough, and it learns the new set
      const big = [newKeypair(), newKeypair()];
      step(big.map((k) => t.tx(ks[0], { type: 'transfer', to: k.address, amount: UMB(30_000_001) })));
      step(
        big.map((k) => signTx({ type: 'stake', amount: UMB(30_000_000), nonce: 1, fee: PARAMS.MIN_FEE }, k, g.chainId)),
      );
      signers.push(...big);
      for (let i = 0; i < 6; i++) step();
      const c = new LightClient(g);
      // (the four it trusts are not enough by themselves: the block must be final for the
      // validators it was made under, and the four hold 40% of that stake now)
      const fourOnly = tipAt(ch.height);
      fourOnly.commit.sigs = fourOnly.commit.sigs.filter((x) => ks.some((k) => k.address === x.v));
      assert.equal(fourOnly.commit.sigs.length, 4);
      assert.throws(() => c.skipTo(fourOnly), /commit lacks 2\/3/);
      assert.equal(c.height, 0);
      c.skipTo(tipAt(ch.height));
      assert.equal(c.trusted.valList.length, 6);
      // then two of the original four leave: of the stake a wallet from the start trusts,
      // only half still signs. It must read the headers; a wallet that looked after the two
      // joined still gets there in one step
      const recent = new LightClient(g);
      recent.skipTo(tipAt(ch.height));
      const at = ch.height;
      step([0, 1].map((i) => t.tx(ks[i], { type: 'unstake', amount: ch.state.stake(ks[i].address) })));
      for (let i = 0; i < 5; i++) step();
      assert.equal(ch.state.validators().length, 4);
      const old = new LightClient(g);
      let err = null;
      try {
        old.skipTo(tipAt(ch.height));
      } catch (e) {
        err = e;
      }
      assert.ok(err && err.code === 'OVERLAP' && old.height === 0);
      for (let h = 1; h <= ch.height; h++) old.apply(one(h));
      recent.skipTo(tipAt(ch.height));
      assert.equal(recent.height, ch.height);
      assert.ok(recent.height - at > 2);
      assert.deepEqual(recent.trusted, old.trusted);
    }
    ok(
      `a light wallet that was away catches up in one step: the newest block, the header before it and its validators (${Math.round(size(tipAt(30)) / 1024)} KB against ${Math.round(read / 1024)} KB for 30 headers) give the same trusted state as reading every header; changed headers, validator lists and commits are refused, and so is a made-up chain signed by keys the wallet doesn't trust; when too many trusted validators have left, it reads the headers one by one as before`,
    );
  }

  /* ---------------- hash locks ---------------- */
  {
    const HL = require('../src/core/htlc');
    const TXC = require('../src/core/txcodec');
    // off by default, also on a new network: it is experimental
    {
      const { ch, ks, peek } = testChain();
      assert.equal(ch.featureOn('hash-locks'), false);
      const f = { type: 'htlc_lock', to: ks[1].address, amount: UMB(1), data: { hash: 'ab'.repeat(32), until: 50 } };
      assert.throws(() => ch.submitTx(peek(ks[0], f)), /not switched on/);
    }
    const { ch, ks, step, tx, peek } = testChain({ params: { features: ['hash-locks'] } });
    const [a, b, poor, other] = [newKeypair(), newKeypair(), newKeypair(), newKeypair()];
    step([
      tx(ks[0], { type: 'transfer', to: a.address, amount: UMB(500) }),
      tx(ks[0], { type: 'transfer', to: other.address, amount: UMB(10) }),
    ]);
    const secret = 'c3'.repeat(32);
    const hash = require('crypto').createHash('sha256').update(Buffer.from(secret, 'hex')).digest('hex');
    assert.equal(HL.hashOf(secret), hash);
    const bad = (k, fields, re) =>
      assert.throws(() => applyTx(ch.state.clone(), peek(k, fields), ch.height + 1, ch.chainId, ch.params), re);
    const lock = (to, amount, until) => ({ type: 'htlc_lock', to, amount, data: { hash, until } });

    // what a lock must say
    bad(a, lock(b.address, UMB(100), ch.height + 1), /until/);
    bad(a, lock(b.address, UMB(100), ch.height + 1 + HL.LIMITS.MAX_BLOCKS + 1), /until/);
    bad(a, lock(b.address, UMB(100), 12.5), /until/);
    bad(a, lock(b.address, 0, ch.height + 20), /holds an amount/);
    bad(a, lock(b.address, UMB(500), ch.height + 20), /insufficient balance/);
    bad(a, lock('umb1zz', UMB(1), ch.height + 20), /bad recipient/);
    bad(a, { ...lock(b.address, UMB(1), ch.height + 20), data: { hash: 'xyz', until: ch.height + 20 } }, /hash/);
    bad(
      a,
      { ...lock(b.address, UMB(1), ch.height + 20), data: { hash, until: ch.height + 20, extra: 1 } },
      /takes data/,
    );

    // 1. lock, then the recipient (who has no coins at all) claims with the secret
    const until1 = ch.height + 10;
    const l1 = tx(a, lock(poor.address, UMB(100), until1));
    const id1 = HL.lockId(a.address, l1.nonce);
    assert.deepEqual(TXC.decodeTx ? TXC.decodeTx(TXC.encodeTx(l1)).data : l1.data, l1.data);
    step([l1]);
    assert.equal(ch.state.bal(a.address), UMB(400) - PARAMS.MIN_FEE);
    assert.equal(ch.state.bal(id1), UMB(100));
    assert.deepEqual(ch.state.htlcs.get(id1), {
      from: a.address,
      to: poor.address,
      amount: UMB(100),
      hash,
      until: until1,
    });
    assert.deepEqual(ch.state.leafValue('t:' + id1), ch.state.htlcs.get(id1));
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    // no key spends the lock's address; nobody else gets the coins
    bad(a, { type: 'htlc_claim', data: { id: id1, secret: 'c4'.repeat(32) } }, /not the secret/);
    bad(a, { type: 'htlc_claim', data: { id: id1, secret: 'c3' } }, /secret/);
    bad(a, { type: 'htlc_claim', data: { id: a.address, secret } }, /no such open/);
    bad(a, { type: 'htlc_claim', amount: 5, data: { id: id1, secret } }, /names the lock only/);
    bad(a, { type: 'htlc_refund', data: { id: id1 } }, /too early/);
    bad(poor, { type: 'htlc_refund', data: { id: id1 } }, /insufficient balance for fee/);
    bad(poor, { type: 'htlc_claim', data: { id: id1, secret: 'c4'.repeat(32) } }, /insufficient balance for fee/);
    bad(poor, { type: 'transfer', to: a.address, amount: 1 }, /insufficient balance for fee/);
    const fake = peek(a, { type: 'transfer', to: a.address, amount: UMB(1) });
    fake.from = id1;
    assert.throws(() => ch.submitTx(fake), /pubKey does not match|tx id mismatch|public key/);
    step([tx(poor, { type: 'htlc_claim', data: { id: id1, secret } })]);
    assert.equal(ch.state.bal(poor.address), UMB(100) - PARAMS.MIN_FEE, 'the claim paid its own fee');
    assert.equal(ch.state.bal(id1), 0);
    assert.equal(ch.state.htlcs.get(id1), undefined);
    assert.equal(ch.state.leafValue('t:' + id1), undefined);
    assert.equal(ch.state.leafValue('a:' + id1), undefined, 'nothing is left of the lock');
    bad(poor, { type: 'htlc_claim', data: { id: id1, secret } }, /no such open/);

    // 2. anyone may send the claim; the coins still go to the recipient
    const l2 = tx(a, lock(b.address, UMB(50), ch.height + 10));
    const id2 = HL.lockId(a.address, l2.nonce);
    assert.notEqual(id2, id1);
    step([l2]);
    step([tx(other, { type: 'htlc_claim', data: { id: id2, secret } })]);
    assert.equal(ch.state.bal(b.address), UMB(50));
    assert.equal(ch.state.bal(other.address), UMB(10) - PARAMS.MIN_FEE);

    // 3. a lock nobody claims: no claim from its last block on, and the refund goes to the sender
    const until3 = ch.height + 4;
    const l3 = tx(a, lock(b.address, UMB(70), until3));
    const id3 = HL.lockId(a.address, l3.nonce);
    step([l3]);
    const before = ch.state.bal(a.address);
    while (ch.height + 1 < until3) {
      bad(other, { type: 'htlc_refund', data: { id: id3 } }, /too early/);
      step();
    }
    assert.equal(ch.height + 1, until3);
    bad(b, { type: 'htlc_claim', data: { id: id3, secret } }, /too late/);
    step([tx(other, { type: 'htlc_refund', data: { id: id3 } })]); // (anyone may send it)
    assert.equal(ch.state.bal(a.address), before + UMB(70));
    assert.equal(ch.state.bal(b.address), UMB(50));
    assert.equal(ch.state.htlcs.get(id3), undefined);

    // 4. coins sent to a lock's address before the lock exists don't stop it, and are not part of it
    const l4 = peek(a, lock(b.address, UMB(5), ch.height + 10));
    const id4 = HL.lockId(a.address, l4.nonce);
    step([tx(other, { type: 'transfer', to: id4, amount: UMB(1) })]);
    step([tx(a, lock(b.address, UMB(5), ch.height + 10))]);
    assert.equal(ch.state.bal(id4), UMB(6));
    step([tx(b, { type: 'htlc_claim', data: { id: id4, secret } })]);
    assert.equal(ch.state.bal(id4), UMB(1));
    assert.equal(ch.state.bal(b.address), UMB(55) - PARAMS.MIN_FEE);

    // an open lock survives a restart from a snapshot, with the same state root
    const l5 = tx(a, lock(b.address, UMB(3), ch.height + 50));
    step([l5]);
    const snap = JSON.parse(JSON.stringify(ch.snapshot()));
    assert.ok(snap.state.htlcs.length === 1);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);

    // What the explorer shows of all that (core/explorer.js): a lock under its own id, and a claim
    // or refund with whom it pays, also on the pages of the lock's sender and recipient.
    {
      const { UmbraEngine } = require('../src/core/engine');
      const { fmt } = require('../src/core/amount');
      const engineOn = () =>
        Object.assign(Object.create(UmbraEngine.prototype), { chain: ch, chainId: ch.chainId, running: true });
      const sent = (type, id) => {
        for (let h = ch.height; h > 0; h--)
          for (const t of ch.getBlock(h).txs)
            if (t.type === type && (type === 'htlc_lock' ? HL.lockId(t.from, t.nonce) : t.data.id) === id) return t;
        throw new Error(`no ${type} for ${id}`);
      };
      // (coins someone sends to an open lock's address are not the lock's business)
      step([tx(other, { type: 'transfer', to: HL.lockId(a.address, l5.nonce), amount: UMB(1) })]);
      const e = engineOn(); // its index is built by scanning back from the tip
      const c1 = sent('htlc_claim', id1);
      const c2 = sent('htlc_claim', id2);
      const r3 = sent('htlc_refund', id3);
      const id5 = HL.lockId(a.address, l5.nonce);
      try {
        // the lock: its id, the hash and until when
        let v = e.publicTx(l1.id);
        assert.equal(v.type, 'htlc_lock');
        assert.deepEqual([v.from, v.to, v.amount], [a.address, poor.address, 100]);
        assert.deepEqual(v.data, { lock: id1, hash, until: until1 });
        // its claim: the secret, and whom the lock's terms pay
        v = e.publicTx(c1.id);
        assert.deepEqual([v.type, v.from, v.to, v.amount], ['htlc_claim', poor.address, poor.address, 100]);
        assert.deepEqual(v.data, {
          lock: id1,
          secret,
          lockedBy: a.address,
          lockedFor: poor.address,
          hash,
          until: until1,
        });
        v = e.publicTx(c2.id); // sent by someone else: it still pays the recipient
        assert.deepEqual([v.from, v.to, v.amount], [other.address, b.address, 50]);
        v = e.publicTx(r3.id); // a refund pays the sender back
        assert.deepEqual(
          [v.type, v.from, v.to, v.amount, v.data.secret],
          ['htlc_refund', other.address, a.address, 70, undefined],
        );
        assert.equal(e.block({ height: ch.height - 1 }).txs[0].data.lock, id5, 'block pages use the same view');

        // a lock's own page
        let p = e.publicAddress(id1);
        assert.deepEqual(p.hashLock, {
          state: 'claimed',
          from: a.address,
          to: poor.address,
          amount: 100,
          hash,
          until: until1,
          secret,
          closedBy: c1.id,
        });
        assert.equal(p.known, true);
        assert.deepEqual(
          p.txs.map((t) => [t.type, t.direction]),
          [
            ['htlc_claim', 'out'],
            ['htlc_lock', 'in'],
          ],
        );
        assert.deepEqual(
          [e.publicAddress(id3).hashLock.state, e.publicAddress(id3).hashLock.closedBy],
          ['refunded', r3.id],
        );
        p = e.publicAddress(id5);
        assert.deepEqual(p.hashLock, {
          state: 'open',
          from: a.address,
          to: b.address,
          amount: 3,
          hash,
          until: l5.data.until,
          refundable: false,
        });
        assert.equal(p.balance, 4, 'the coins sit on the lock while it is open, beside what someone else sent there');
        assert.deepEqual(
          p.txs.map((t) => t.type),
          ['transfer', 'htlc_lock'],
        );
        for (const who of [a.address, b.address])
          assert.ok(
            !e.publicAddress(who).txs.some((t) => t.type === 'transfer' && t.to === id5),
            'that payment is not on the pages of the lock’s sender or recipient',
          );
        assert.equal(e.publicAddress(newKeypair().address).hashLock, null);
        assert.deepEqual(e.publicSearch(id1), { kind: 'address', address: id1 });

        // the pages of the people involved
        const of = (addr) =>
          e
            .publicAddress(addr)
            .txs.filter((t) => t.type.startsWith('htlc_'))
            .map((t) => `${t.type} ${t.data.lock.slice(0, 12)} ${t.direction}`);
        const lk = (id) => id.slice(0, 12);
        assert.deepEqual(of(poor.address), [`htlc_claim ${lk(id1)} in`, `htlc_lock ${lk(id1)} in`]);
        // b never sent a claim for the second lock, and the refund of the third wasn't b's either
        assert.deepEqual(of(b.address), [
          `htlc_lock ${lk(id5)} in`,
          `htlc_claim ${lk(id4)} in`,
          `htlc_lock ${lk(id4)} in`,
          `htlc_refund ${lk(id3)} none`,
          `htlc_lock ${lk(id3)} in`,
          `htlc_claim ${lk(id2)} in`,
          `htlc_lock ${lk(id2)} in`,
        ]);
        assert.deepEqual(of(a.address), [
          `htlc_lock ${lk(id5)} out`,
          `htlc_claim ${lk(id4)} none`,
          `htlc_lock ${lk(id4)} out`,
          `htlc_refund ${lk(id3)} in`,
          `htlc_lock ${lk(id3)} out`,
          `htlc_claim ${lk(id2)} none`,
          `htlc_lock ${lk(id2)} out`,
          `htlc_claim ${lk(id1)} none`,
          `htlc_lock ${lk(id1)} out`,
        ]);
        assert.deepEqual(of(other.address), [`htlc_refund ${lk(id3)} fee`, `htlc_claim ${lk(id2)} fee`]);
        // open locks an address is part of
        assert.deepEqual(e.publicAddress(a.address).hashLocks, [
          { id: id5, role: 'sender', with: b.address, amount: 3, hash, until: l5.data.until },
        ]);
        assert.deepEqual(
          e.publicAddress(b.address).hashLocks.map((x) => [x.id, x.role, x.with]),
          [[id5, 'recipient', a.address]],
        );
        assert.deepEqual(e.publicAddress(poor.address).hashLocks, []);

        // an index kept up to date block by block (as a running node's is) lists the same
        const live = engineOn();
        live._ex = {
          tx: new Map(),
          hash: new Map(),
          addr: new Map(),
          locks: new Map(),
          counts: new Map(),
          low: 0,
          building: false,
        };
        for (let h = 0; h <= ch.height; h++) live._indexBlock(ch.getBlock(h));
        for (const addr of [a.address, b.address, poor.address, other.address, id1, id2, id3, id4, id5])
          assert.deepEqual(
            live.publicAddress(addr).txs.map((t) => [t.id, t.direction]),
            e.publicAddress(addr).txs.map((t) => [t.id, t.direction]),
            addr,
          );
        assert.equal(fmt(c1.fee), e.publicTx(c1.id).fee);

        // a light wallet's block page uses the same view, and knows a lock made in the same block
        const lv = HL.viewOf(c1, fmt, null);
        assert.deepEqual(
          [lv.to, lv.amount, lv.data],
          [null, 0, { lock: id1, secret }],
          'without the lock, a claim shows its id and secret only',
        );
      } finally {
        clearTimeout(e._exTimer);
      }
    }
    ok(
      'hash locks: off unless switched on; the recipient claims with the secret (an empty wallet pays the fee from the claim), anyone may send a claim or refund but the coins go only to the recipient or back to the sender; no claim after the end, no refund before it; wrong secrets, bad limits and over-spends are refused; nothing is left when a lock closes',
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
      signTxWithFee({ type: 'service_claim', data: { receipts }, nonce, fee }, host, g.chainId);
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

  /* ---------------- fees by size ---------------- */
  {
    const { sizeFee, txBytes } = require('../src/core/chain');
    const std = U.standardFeatures();
    assert.ok(std.includes('fee-by-size'), 'a new network has it from its first block');
    const t = testChain({ params: { features: std } });
    const t0 = testChain({ params: { features: std.filter((x) => x !== 'fee-by-size') } });
    // every ordinary payment is under 8 KB: the first one from an address, with its key and
    // the longest note there is room for, still pays the least fee
    const fresh = newKeypair();
    t.step([t.tx(t.ks[0], { type: 'transfer', to: fresh.address, amount: UMB(5) })]);
    const memo = 'A'.repeat(2036);
    const first = t.tx(fresh, { type: 'transfer', to: t.ks[1].address, amount: UMB(1), data: { memo } });
    // (7.4 KB with ML-DSA-65; the stand-in crypto of a Node without ML-DSA has smaller keys)
    assert.ok(
      first.pubKey && (txBytes(first) > 7000 || !real) && txBytes(first) < PARAMS.FEE_BYTES,
      String(txBytes(first)),
    );
    assert.equal(sizeFee(first), PARAMS.MIN_FEE);
    t.step([first]);
    assert.equal(t.ch.state.bal(t.ks[1].address) > 0, true);
    // a claim of three receipts (each with its customer's key: about 35 KB) pays for each started 8 KB
    // (with the stand-in crypto, whose keys and signatures are small, twenty: over 8 KB)
    const host = t.ks[2];
    const receipts = [];
    for (let i = 0; i < 20 && (i < 3 || JSON.stringify(receipts).length < 2.5 * PARAMS.FEE_BYTES); i++) {
      const c = i < t.ks.length ? t.ks[i] : newKeypair();
      receipts.push(
        signReceipt(c, {
          chainId: t.g.chainId,
          host: host.address,
          sid: String(i % 10).repeat(32),
          epoch: 0,
          bytes: 1000,
        }),
      );
    }
    const fields = { type: 'service_claim', data: { receipts } };
    const cheap = t.peek(host, fields);
    const units = Math.ceil(txBytes(cheap) / PARAMS.FEE_BYTES);
    assert.ok(units >= (real ? 3 : 2), String(txBytes(cheap)));
    const why = `fee too low for its size: ${txBytes(cheap)} bytes of a block pay at least ${(units * PARAMS.MIN_FEE) / DECIMALS} UMB`;
    assert.throws(
      () => t.ch.submitTx(cheap),
      (e) => e.message === why,
    );
    const paid = signTxWithFee({ ...fields, nonce: t.ch.nextNonce(host.address) }, host, t.g.chainId, {
      withPubKey: false,
    });
    assert.equal(paid.fee, units * PARAMS.MIN_FEE);
    assert.equal(txBytes(paid), txBytes(cheap), 'the fee does not change the size');
    assert.throws(
      () => t.ch.submitTx(paid),
      (e) => !/fee too low/.test(e.message),
      'refused only for its receipts',
    );
    // a fee asked for that is more stays; a batch payment keeps its own rule (more than its size asks)
    const more = signTxWithFee({ ...fields, nonce: 9, fee: UMB(1) }, host, t.g.chainId);
    assert.equal(more.fee, UMB(1));
    const outs = Array.from({ length: 40 }, (_, i) => [newKeypair().address, 1 + i]);
    const batch = t.tx(t.ks[0], { type: 'multi_transfer', data: { outputs: outs }, fee: PARAMS.MIN_FEE * 10 });
    assert.ok(sizeFee(batch) < batch.fee);
    t.step([batch]);
    assert.equal(t.ch.state.bal(outs[39][0]), 40);
    // without the rule the claim's fee is not looked at for its size
    assert.throws(
      () =>
        t0.ch.submitTx(signTx({ ...fields, nonce: 1, fee: PARAMS.MIN_FEE }, host, t0.g.chainId, { withPubKey: false })),
      (e) => !/fee too low/.test(e.message),
    );
    ok(
      `fees by size ("fee-by-size"): a transaction pays 0.001 UMB for every started 8 KB of a block it takes; every ordinary payment is under that (the first from an address, with its key and the longest note: ${txBytes(first)} bytes); a claim of ${receipts.length} receipts (${txBytes(cheap)} bytes) pays ${(units * PARAMS.MIN_FEE) / DECIMALS} UMB and is refused with less; the signer works it out, and a batch payment keeps its own rule`,
    );
  }

  /* ---------------- webhost pay: the ledger in leaves of its own ---------------- */
  {
    const { State, verifyStateProof, verifyAbsence } = require('../src/core/state');
    const RESERVE = require('../src/core/chain').RESERVE_ADDRESS;
    const kem = C.provider().kem.keygen();
    const ks = Array.from({ length: 4 }, () => newKeypair());
    const hosts = ks.slice(1); // three webhosts
    const cs = Array.from({ length: 10 }, () => newKeypair()); // customers
    const fee = PARAMS.MIN_FEE;
    const chainId = 'pay-leaves';
    const make = (features, extra = {}) => {
      const g = Chain.buildGenesis({
        chainId,
        timestamp: Date.now() - 1e7,
        founder: ks[0].address,
        founderPubKey: C.toHex(ks[0].publicKey),
        bootstrap: ks.map((k, i) => ({
          address: k.address,
          pubKey: C.toHex(k.publicKey),
          webhost: i ? { endpoint: `h${i}:7447`, kemPub: C.toHex(kem.publicKey) } : undefined,
        })),
        sites: [],
        params: { serviceEpoch: 10, serviceGrace: 2, features, ...extra },
      });
      const store = new MemoryStore();
      const ch = new Chain(g, { store });
      let ts = g.timestamp;
      const step = (txs = []) => {
        for (const t of txs) ch.submitTx(t);
        const signer = ks.find((k) => k.address === ch.expectedProposer(0));
        const b = ch.buildProposal(signer, 0, (ts += 1000));
        b.commit = {
          round: 0,
          sigs: ks.map((k) => ({ v: k.address, s: signVote(k, chainId, b.height, 0, 'precommit', b.hash).sig })),
        };
        return ch.addBlock(b);
      };
      return { g, ch, store, step };
    };
    let sidN = 0;
    const rc = (customer, host, epoch) =>
      signReceipt(customer, {
        chainId,
        host: host.address,
        sid: (++sidN).toString(16).padStart(32, '0'),
        epoch,
        bytes: 4096,
      });
    const hostNonce = new Map();
    const claim = (host, receipts) => {
      const nonce = (hostNonce.get(host.address) || 0) + 1;
      hostNonce.set(host.address, nonce);
      return signTxWithFee({ type: 'service_claim', data: { receipts }, nonce, fee }, host, chainId);
    };
    // One list of transactions for both rules: who is counted for whom over three periods,
    // one customer that never held enough, one that moves its coins away before the pay-out,
    // one claimed in the two blocks after its period ended.
    let fn = 0;
    const fund = (k, umb) =>
      signTx({ type: 'transfer', to: k.address, amount: UMB(umb), nonce: ++fn, fee }, ks[0], chainId);
    const plan = new Map(); // height -> transactions
    const at = (h, ...txs) => plan.set(h, [...(plan.get(h) || []), ...txs]);
    const slim = (r) => {
      const { clientPub, ...rest } = r;
      void clientPub;
      return rest;
    };
    at(1, ...cs.slice(0, 9).map((c) => fund(c, 102)), fund(cs[9], 50), ...hosts.map((h) => fund(h, 10)));
    at(
      2,
      claim(
        hosts[0],
        [0, 1, 2, 3, 4].map((i) => rc(cs[i], hosts[0], 0)),
      ),
    );
    at(
      3,
      claim(
        hosts[1],
        [0, 2, 5].map((i) => rc(cs[i], hosts[1], 0)),
      ),
    );
    at(
      4,
      claim(
        hosts[2],
        [5, 6, 7].map((i) => rc(cs[i], hosts[2], 0)),
      ),
      claim(hosts[0], [rc(cs[6], hosts[0], 0)]),
    );
    at(
      6,
      signTx({ type: 'transfer', to: cs[9].address, amount: UMB(40), nonce: 1, fee }, cs[7], chainId), // 7 no longer holds 100
      signTx({ type: 'transfer', to: cs[9].address, amount: UMB(1), nonce: 1, fee }, cs[2], chainId), // (the chain has 2's key from here on)
    );
    at(10, claim(hosts[2], [rc(cs[8], hosts[2], 0)])); // period 0, claimed in the grace blocks of period 1
    at(
      11,
      claim(
        hosts[1],
        [1, 3].map((i) => rc(cs[i], hosts[1], 1)),
      ),
    );
    at(
      13,
      claim(
        hosts[0],
        [3, 4, 8].map((i) => rc(cs[i], hosts[0], 1)),
      ),
      claim(hosts[2], [rc(cs[3], hosts[2], 1)]),
    );
    // a receipt without the customer's key, which the chain has: the new rule takes it, the older one needs the key
    const full = rc(cs[2], hosts[1], 1);
    const lean = slim(full);
    const leanNonce = (hostNonce.get(hosts[1].address) || 0) + 1;
    at(14, claim(hosts[1], [lean]));
    const offPlan14 = [
      signTxWithFee({ type: 'service_claim', data: { receipts: [full] }, nonce: leanNonce, fee }, hosts[1], chainId),
    ];
    at(24, claim(hosts[1], [rc(cs[0], hosts[1], 2)]));
    const everyone = [...ks, ...cs].map((k) => k.address).concat(RESERVE);
    const run = (t, upTo) => {
      const log = [];
      while (t.ch.height < upTo) {
        const res = t.step(plan.get(t.ch.height + 1) || []);
        assert.equal(t.ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
        log.push({ h: t.ch.height, bal: everyone.map((a) => t.ch.state.bal(a)), payouts: res.payouts });
      }
      return log;
    };
    // (with "proposer-rotation" both chains have the same proposer for each block, so the same fees and rewards)
    const off = make(['pay-holders', 'proposer-rotation']);
    const on = make(['pay-holders', 'proposer-rotation', 'pay-leaves']);
    const a = run(off, 9);
    const b = run(on, 9);
    assert.deepEqual(b, a);
    // the ledger under each rule, part-way through period 0
    const st = on.ch.state;
    assert.equal(st.leafValue('x:service'), undefined, 'no ledger in one leaf');
    assert.equal(
      Object.keys(off.ch.state.leafValue('x:service')[0].sids).length,
      12,
      'the older rule keeps every receipt number',
    );
    assert.equal(st.payCount(0), 8);
    assert.deepEqual(
      [st.payCountOf(0, hosts[0].address), st.payCountOf(0, hosts[1].address), st.payCountOf(0, hosts[2].address)],
      [6, 3, 3],
    );
    assert.deepEqual(st.payHosts(0, cs[5].address), [hosts[1].address, hosts[2].address]);
    assert.deepEqual(
      st.leafValue('q:0:0'),
      [0, 1, 2, 3, 4, 5, 6, 7].map((i) => cs[i].address),
      'the queue: the order they came in',
    );
    for (const k of ['q:0', 'q:0:0', `q:0:#${hosts[1].address}`, `h:0:${cs[5].address}`, 'v:0'])
      assert.ok(verifyStateProof(on.ch.tip.stateRoot, st.proof(k)), k);
    assert.ok(verifyAbsence(on.ch.tip.stateRoot, st.absenceProof(`h:0:${cs[8].address}`)), 'not counted: provably');
    assert.equal(
      State.fromJSON(JSON.parse(JSON.stringify(st.toJSON())), true).root(),
      st.root(),
      'a saved state has the same tree',
    );
    // what the rule refuses (the older one takes all of these, and keeps their numbers)
    const tryClaim = (host, receipts, ch = on.ch) =>
      ch.submitTx(
        signTxWithFee(
          { type: 'service_claim', data: { receipts }, nonce: ch.nextNonce(host.address), fee },
          host,
          chainId,
        ),
      );
    assert.throws(
      () => tryClaim(hosts[0], [rc(cs[2], hosts[0], 0)]),
      /already claimed/,
      'another receipt of a customer that counts',
    );
    assert.throws(
      () => tryClaim(hosts[2], [rc(cs[1], hosts[2], 0), rc(cs[1], hosts[2], 0)]),
      /already claimed/,
      'the same customer twice in one claim',
    );
    assert.throws(() => tryClaim(hosts[2], [rc(cs[9], hosts[2], 0)]), /holds less than/);
    // a receipt may leave out the customer's key when the chain has it
    assert.throws(
      () => tryClaim(hosts[1], [slim(rc(cs[4], hosts[1], 0))]),
      /invalid receipt signature/,
      'no key on the chain for this one',
    );
    assert.throws(
      () => tryClaim(hosts[1], [slim(rc(cs[2], hosts[1], 0))], off.ch),
      /invalid receipt signature/,
      'and never under the older rule',
    );
    assert.throws(
      () => tryClaim(hosts[1], [{ ...slim(rc(cs[2], hosts[2], 0)), host: hosts[1].address }]),
      /invalid receipt signature/,
      'signed for another webhost',
    );
    assert.throws(
      () => tryClaim(hosts[2], [{ ...slim(rc(cs[2], hosts[2], 0)), client: cs[6].address }]),
      /invalid receipt signature/,
      "another customer's name on it",
    );
    const withKey = JSON.stringify(full).length;
    // on from here: the same pay-outs under both rules, block for block
    const runOff = () => {
      const log = [];
      while (off.ch.height < 34) {
        const h = off.ch.height + 1;
        const res = off.step(h === 14 ? offPlan14 : plan.get(h) || []);
        log.push({ h, bal: everyone.map((x) => off.ch.state.bal(x)), payouts: res.payouts });
      }
      return log;
    };
    const a2 = runOff();
    const b2 = run(on, 34);
    assert.deepEqual(b2, a2);
    const paid = b2.filter((x) => x.payouts.length);
    assert.deepEqual(
      paid.map((x) => x.h),
      [12, 22, 32],
    );
    const counted = new Map(paid[0].payouts.map((x) => [x.host, x.customers]));
    assert.deepEqual(
      hosts.map((h) => counted.get(h.address)),
      [6, 3, 3],
      'customer 7 moved its coins away: not counted',
    );
    // once a period is paid out, nothing of it is left in the tree
    assert.equal(on.ch.state.payCount(0), 0);
    for (const k of ['q:0', 'q:0:0', 'q:old', 'v:0', `q:0:#${hosts[0].address}`, `h:0:${cs[0].address}`, 'q:1', 'v:2'])
      assert.equal(on.ch.state.leafValue(k), undefined, k);
    assert.equal([...on.ch.state.served.keys()].length + [...on.ch.state.payq.keys()].length, 0);

    // 65 webhosts for one customer: the 65th is refused
    {
      const t = make(['pay-holders', 'proposer-rotation', 'pay-leaves']);
      t.step();
      const s0 = t.ch.state; // (set up by hand: 64 webhosts would each need a stake)
      s0.balances.set(cs[0].address, UMB(100));
      s0.balances.set(hosts[0].address, UMB(1));
      s0.balances.set(ks[0].address, s0.bal(ks[0].address) - UMB(101));
      for (let i = 0; i < PARAMS.MAX_HOSTS_PER_CUSTOMER; i++) s0.payAdd(0, cs[0].address, newKeypair().address);
      assert.throws(
        () =>
          t.ch.submitTx(
            signTxWithFee(
              { type: 'service_claim', data: { receipts: [rc(cs[0], hosts[0], 0)] }, nonce: 1, fee },
              hosts[0],
              chainId,
            ),
          ),
        /counts for 64 webhosts/,
      );
    }
    // a period with more customers than one block clears: 512 a block, newest first, the period after it next
    {
      const s1 = new State();
      s1.treeV2 = true;
      const who = Array.from({ length: 1300 }, (_, i) => 'umb1' + i.toString(16).padStart(40, '0'));
      for (const c of who) s1.payAdd(7, c, hosts[0].address);
      for (const c of who.slice(0, 100)) s1.payAdd(7, c, hosts[1].address);
      for (const c of who.slice(0, 70)) s1.payAdd(8, c, hosts[2].address);
      s1.pools.set('7', 5);
      const seen = [];
      s1.payEach(7, (c, hs) => seen.push([c, hs.length]));
      assert.deepEqual(
        seen,
        who.map((c, i) => [c, i < 100 ? 2 : 1]),
      );
      assert.equal(
        s1.leaves().filter(([k]) => k.startsWith('q:7:') && !k.includes('#')).length,
        21,
        '64 customers to a leaf of the queue',
      );
      s1.payClose(7);
      s1.payClose(8);
      const left = [];
      for (let i = 0; i < 4; i++) {
        s1.payClear(PARAMS.PAY_CLEAR_PER_BLOCK);
        left.push([s1.payCount(7), s1.payCount(8), [...s1.served.keys()].length]);
        assert.equal(State.fromJSON(JSON.parse(JSON.stringify(s1.toJSON())), true).root(), s1.root());
      }
      assert.deepEqual(left, [
        [788, 70, 858],
        [276, 70, 346],
        [0, 0, 0],
        [0, 0, 0],
      ]);
      assert.equal(s1.leaves().length, 0, 'nothing left');
    }
    // switched on by the validators of a running chain: what the older ledger holds is taken
    // over in the block that does it, and the period is paid out as it would have been
    {
      const up = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 };
      const base = ['pay-holders', 'proposer-rotation'];
      const kept = make(base, { ...up, serviceEpoch: 20, serviceGrace: 2 });
      const sw = make(base, { ...up, serviceEpoch: 20, serviceGrace: 2 });
      let f2 = 0;
      const hn = new Map();
      const cl = (host, receipts) => {
        const nonce = (hn.get(host.address) || 0) + 1;
        hn.set(host.address, nonce);
        return signTxWithFee({ type: 'service_claim', data: { receipts }, nonce, fee }, host, chainId);
      };
      const plan2 = new Map([
        [
          1,
          [
            ...cs
              .slice(0, 6)
              .map((c) =>
                signTx({ type: 'transfer', to: c.address, amount: UMB(100.01), nonce: ++f2, fee }, ks[0], chainId),
              ),
            ...hosts.map((h) =>
              signTx({ type: 'transfer', to: h.address, amount: UMB(10), nonce: ++f2, fee }, ks[0], chainId),
            ),
          ],
        ],
        [
          3,
          [
            cl(
              hosts[0],
              [0, 1, 2].map((i) => rc(cs[i], hosts[0], 0)),
            ),
            cl(hosts[1], [rc(cs[1], hosts[1], 0), rc(cs[3], hosts[1], 0)]),
          ],
        ],
        [17, [cl(hosts[2], [rc(cs[4], hosts[2], 0)])]], // after the switch at block 15
      ]);
      const go = (t, signal) => {
        const log = [];
        while (t.ch.height < 24) {
          t.ch.setSignal(signal);
          const res = t.step(plan2.get(t.ch.height + 1) || []);
          log.push({ bal: everyone.map((x) => t.ch.state.bal(x)), payouts: res.payouts });
          if (t.ch.height === 14 && signal !== 'all') {
            assert.ok(t.ch.state.leafValue('x:service'), 'the older ledger until the switch');
            t.stopped = JSON.parse(JSON.stringify(t.ch.snapshot()));
          }
          if (t.ch.height === 15 && signal !== 'all') {
            assert.equal(t.ch.state.leafValue('x:service'), undefined);
            assert.equal(t.ch.state.payCount(0), 4);
            assert.deepEqual(
              t.ch.state.leafValue('q:0:0'),
              [0, 1, 2, 3].map((i) => cs[i].address).sort(),
              'taken over in the order of the addresses',
            );
            assert.deepEqual(t.ch.state.payHosts(0, cs[1].address), [hosts[0].address, hosts[1].address]);
            assert.equal(t.ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
          }
        }
        return log;
      };
      const l1 = go(kept, 'all'); // (signals for nothing: the ledger stays as it was)
      const l2 = go(sw, 'none');
      assert.ok(!U.isOn(kept.ch.state.upgrades, 'pay-leaves', 24) && U.isOn(sw.ch.state.upgrades, 'pay-leaves', 24));
      assert.deepEqual(l2, l1, 'the same pay-out whether or not the ledger moved in between');
      assert.equal(l2[21].payouts.length, 3);
      // a node that stopped before the switch gets there too
      const again = new Chain(sw.g, { store: sw.store, snapshot: sw.stopped });
      again.replayStored();
      assert.deepEqual([again.height, again.state.root()], [24, sw.ch.state.root()]);
    }
    ok(
      `the pay ledger in leaves of its own ("pay-leaves"): the same pay-outs as the older rule over three periods, block for block; a customer counts once for a webhost in a period and a second receipt is refused, where the older rule took and kept every one; a receipt may leave out the customer's key when the chain has it (${JSON.stringify(lean).length.toLocaleString('en-US')} bytes instead of ${withKey.toLocaleString('en-US')}); head counts and entries prove against the state root; a paid-out period is cleared 512 customers a block; the switch on a running chain takes the older ledger over`,
    );
  }

  /* ---------------- a webhost's node and its receipts ---------------- */
  for (const leaves of [false, true]) {
    const { UmbraEngine } = require('../src/core/engine');
    const kem = C.provider().kem.keygen();
    const ks = [newKeypair(), newKeypair()];
    const host = ks[1];
    const cs = Array.from({ length: 7 }, () => newKeypair());
    const fee = PARAMS.MIN_FEE;
    const chainId = 'receipts';
    const g = Chain.buildGenesis({
      chainId,
      timestamp: Date.now() - 1e7,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: ks.map((k, i) => ({
        address: k.address,
        pubKey: C.toHex(k.publicKey),
        webhost: i ? { endpoint: 'h:7447', kemPub: C.toHex(kem.publicKey) } : undefined,
      })),
      sites: [],
      params: {
        serviceEpoch: 30,
        serviceGrace: 3,
        maxReceiptsPerClaim: 4,
        features: ['pay-holders', ...(leaves ? ['pay-leaves'] : [])],
      },
    });
    const ch = new Chain(g);
    let ts = g.timestamp;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-rc-'));
    // the engine's own code for holding and claiming receipts, on a chain made by hand
    const logs = [];
    const e = Object.assign(Object.create(UmbraEngine.prototype), {
      chain: ch,
      chainId,
      wallet: host,
      running: true,
      mode: 'test',
      receiptsFile: path.join(dir, 'service-receipts.log'),
      receiptsOldFile: path.join(dir, 'service-receipts.json'),
      receipts: new Map(),
      receiptFor: new Map(),
      receiptsWait: new Map(),
      receiptsChecked: new WeakSet(),
      receiptsStale: 0,
      _log: (kind, text) => logs.push(`${kind}: ${text}`),
      _ownTx: () => {},
    });
    const claims = []; // the claims that made it into blocks
    const step = (txs = []) => {
      for (const t of txs) ch.submitTx(t);
      const signer = ks.find((k) => k.address === ch.expectedProposer(0));
      const b = ch.buildProposal(signer, 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: ks.map((k) => ({ v: k.address, s: signVote(k, chainId, b.height, 0, 'precommit', b.hash).sig })),
      };
      const res = ch.addBlock(b);
      for (const t of b.txs) if (t.type === 'service_claim') claims.push(t);
      e._maybeClaim(); // (as the engine does after every block)
      return { res, block: b };
    };
    let sidN = 0;
    const rc = (c, epoch = 0) =>
      signReceipt(c, { chainId, host: host.address, sid: (++sidN).toString(16).padStart(32, '0'), epoch, bytes: 1 });
    const arrive = (r) => e._onReceipt(r); // (what the mesh hands the engine when a customer's tunnel closes)
    let fn = 0;
    step([
      ...cs
        .slice(0, 6)
        .map((c) => signTx({ type: 'transfer', to: c.address, amount: UMB(101), nonce: ++fn, fee }, ks[0], chainId)),
      signTx({ type: 'transfer', to: host.address, amount: UMB(5), nonce: ++fn, fee }, ks[0], chainId),
    ]);
    // every tunnel of a customer ends with a receipt: one per customer and period is kept
    assert.ok(arrive(rc(cs[0])));
    for (let i = 0; i < 5; i++)
      assert.ok(!arrive(rc(cs[0])), 'a second receipt of the same customer in the same period');
    for (const c of cs.slice(1, 6)) assert.ok(arrive(rc(c)));
    assert.ok(arrive(rc(cs[6])), 'a customer that does not hold the minimum yet: kept for later');
    assert.equal(e.receipts.size, 7);
    // customer 5 sends its coins on in the block the first claim is waiting for: the claim is dropped whole
    step(); // the engine claims four (the most in one claim here)
    const first = [...ch.mempool.values()].filter((t) => t.type === 'service_claim');
    assert.equal(first.length, 1);
    assert.equal(first[0].data.receipts.length, 4);
    assert.equal(e.receipts.size, 7, 'receipts are held until the chain counts them');
    const counted = () =>
      leaves
        ? ch.state.payCountOf(0, host.address)
        : Object.keys((ch.state.service[0] || { clients: {} }).clients).length;
    step();
    assert.equal(counted(), 4);
    assert.equal(e.receipts.size, 3, 'the four the chain counts are let go');
    // more receipts of customers already counted: nothing to keep
    assert.ok(!arrive(rc(cs[1])));
    // the next claim holds a receipt that has gone bad (its customer's coins are on their way
    // out in a transaction that is waiting): refused, tried in halves, the good one claimed
    ch.submitTx(signTx({ type: 'transfer', to: cs[6].address, amount: UMB(50), nonce: 1, fee }, cs[5], chainId));
    e._claimMost = 2; // (two are enough for a claim, so that one is made now)
    e._maybeClaim();
    assert.ok(
      logs.some((l) => /Service claim failed: customer wallet holds less than/.test(l)),
      logs.join(' | '),
    );
    assert.equal(e.receipts.size, 3, 'nothing is let go because a claim was refused');
    e._maybeClaim(); // half of it: customer 4 alone
    const second = [...ch.mempool.values()].filter((t) => t.type === 'service_claim');
    assert.deepEqual(
      second.map((t) => t.data.receipts.map((r) => r.client)),
      [[cs[4].address]],
    );
    step();
    assert.equal(counted(), 5, 'customer 4 is counted although the claim it first went in was refused');
    assert.equal(e.receipts.size, 2);
    // a claim that was sent keeps the customer's key only where the chain lacks it
    const sent = [...first[0].data.receipts];
    assert.ok(
      sent.every((r) => typeof r.clientPub === 'string'),
      'no customer has sent a payment yet',
    );
    if (leaves) {
      // customer 3 has a key on the chain now (it pays someone): its receipt for the next period goes without
      step([signTx({ type: 'transfer', to: cs[2].address, amount: UMB(0.5), nonce: 1, fee }, cs[3], chainId)]);
      while (ch.height < 29) step();
      assert.ok(arrive(rc(cs[3], 1)));
      assert.ok(arrive(rc(cs[2], 1)));
      while (ch.state.payCountOf(1, host.address) < 2 && ch.height < 45) step();
      assert.equal(ch.state.payCountOf(1, host.address), 2);
      const by = new Map(claims.flatMap((t) => t.data.receipts.filter((r) => r.epoch === 1)).map((r) => [r.client, r]));
      assert.equal(by.get(cs[3].address).clientPub, undefined);
      assert.equal(typeof by.get(cs[2].address).clientPub, 'string');
    }
    // what is held is on disk, a line each, and a restart reads it back (one per customer and period)
    {
      const again = Object.assign(Object.create(UmbraEngine.prototype), {
        receiptsFile: e.receiptsFile,
        receiptsOldFile: e.receiptsOldFile,
        receipts: new Map(),
        receiptFor: new Map(),
        receiptsWait: new Map(),
        receiptsChecked: new WeakSet(),
        receiptsStale: 0,
      });
      again._loadReceipts();
      for (const sid of e.receipts.keys()) assert.ok(again.receipts.has(sid), 'a held receipt is in the journal');
      assert.equal(again.receiptFor.size, again.receipts.size);
    }
    // the period closes: what is still held for it is let go
    while (ch.height < 36) step();
    assert.equal([...e.receipts.values()].filter((r) => r.epoch === 0).length, 0);
    assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    fs.rmSync(dir, { recursive: true, force: true });
    if (leaves)
      ok(
        "a webhost's node keeps one receipt per customer and period (a customer signs one for every tunnel), holds it until the chain counts that customer, and finds the receipt that has gone bad in a refused claim by halves, so the others are claimed; under both ledger rules",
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
      // (The checksum of 24 words is 8 bits: one wrong word in 256 passes it. This check used
      // to change a single word and so failed one run in 256 for each kind of key; it tries
      // forty words now, of which at most a few may pass.)
      let caught = 0;
      const tried = require('../src/core/bip39-english')
        .slice(0, 41)
        .filter((w) => w !== words[5])
        .slice(0, 40);
      for (const w of tried) {
        const wrong = [...words];
        wrong[5] = w;
        try {
          fromPhrase(wrong.join(' '));
        } catch (e) {
          assert.match(e.message, /mistake|not in/);
          caught++;
        }
      }
      assert.ok(caught >= tried.length - 4, `a wrong word is caught by the checksum (${caught} of ${tried.length})`);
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
    // How many buckets the tree has is the genesis's to say (params.stateTreeBits), and a
    // light wallet takes it from there. A network with a million buckets:
    {
      const { State } = require('../src/core/state');
      const big = testChain({ params: { stateTreeBits: 20 } });
      const some = Array.from({ length: 30 }, () => newKeypair().address);
      big.step(some.map((x) => big.tx(big.ks[0], { type: 'transfer', to: x, amount: 1000 })));
      const r20 = big.ch.tip.stateRoot;
      const s20 = big.ch.state;
      assert.equal(s20._t.bits, 20);
      const here = s20.proof('a:' + some[7]);
      assert.ok(verifyStateProof(r20, here));
      assert.ok(here.proof.length >= 20, 'twenty levels above the bucket');
      const gone = s20.absenceProof('a:' + nobody);
      assert.equal(gone.path.length, 20);
      assert.ok(verifyAbsence(r20, gone, 20));
      assert.ok(!verifyAbsence(r20, gone), 'not with the 65,536 buckets of a genesis that names no number');
      assert.ok(!verifyAbsence(r20, gone, 21) && !verifyAbsence(r20, gone, 19) && !verifyAbsence(r20, gone, 99));
      assert.ok(!verifyAbsence(root, a, 20), 'nor the other way round');
      const lc20 = new LightClient(big.ch.genesis);
      lc20.rootAt = () => r20;
      assert.equal(
        lc20.verifyProofs({ height: big.ch.height, items: [gone, here] }, { strict: true }).get('a:' + nobody),
        null,
      );
      const lc16 = new LightClient(ch.genesis); // (a wallet of the other network)
      lc16.rootAt = () => r20;
      assert.throws(
        () => lc16.verifyProofs({ height: big.ch.height, items: [gone] }, { strict: true }),
        /absence proof/,
      );
      assert.equal(
        State.fromJSON(JSON.parse(JSON.stringify(s20.toJSON())), true, 20).root(),
        r20,
        'a saved state has the same tree',
      );
      assert.notEqual(
        State.fromJSON(JSON.parse(JSON.stringify(s20.toJSON())), true).root(),
        r20,
        'which depends on the number',
      );
      const again = new Chain(big.g, { store: big.store, snapshot: JSON.parse(JSON.stringify(big.ch.snapshot())) });
      assert.equal(again.state.root(), r20);
      for (const bad of [
        { stateTreeBits: 15 },
        { stateTreeBits: 25 },
        { stateTreeBits: 16.5 },
        { stateTree: 1, stateTreeBits: 20 },
      ])
        assert.throws(() => testChain({ params: bad }), /stateTreeBits/);
    }
    // Why never from the proof itself: a path one step longer, begun at one of the two
    // leaves of a bucket, hashes up to the same root. A check that took the tree to have
    // as many levels as the path is long would accept it as proof that the other leaf is
    // absent whenever the next bit of the two keys' hashes fits (one case in four).
    {
      const { State } = require('../src/core/state');
      const { canonical } = require('../src/core/canonical');
      const M = require('../src/core/merkle');
      const s2 = new State();
      s2.treeV2 = true;
      const keys = Array.from({ length: 1500 }, (_, i) => 'a:umb1' + C.hashHex('pair' + i).slice(0, 40));
      for (const k of keys) s2.balances.set(k.slice(2), 7);
      const r2 = s2.root();
      let tried = 0;
      let passed17 = 0;
      for (const k of keys) {
        const bp2 = s2._t.bucketProof(k);
        if (bp2.keys.length !== 2 || bp2.keys[0] !== k) continue; // (each two-leaf bucket once)
        const [k1, k2] = bp2.keys;
        const leaf = (x) => M.leafHash(canonical([x, s2.leafValue(x)]));
        // "k1 is absent": the bucket is said to hold k2 alone, one level further down
        const hideFirst = {
          key: k1,
          absent: true,
          bucket: [[k2, s2.leafValue(k2)]],
          path: [['L', leaf(k1)], ...bp2.path],
        };
        const hideSecond = {
          key: k2,
          absent: true,
          bucket: [[k1, s2.leafValue(k1)]],
          path: [['R', leaf(k2)], ...bp2.path],
        };
        for (const f of [hideFirst, hideSecond]) {
          tried++;
          assert.ok(!verifyAbsence(r2, f), 'a key that is there, "proven" absent');
          if (verifyAbsence(r2, f, 17)) passed17++;
        }
      }
      assert.ok(tried >= 8, `two-leaf buckets to try: ${tried}`);
      assert.ok(passed17 > 0, 'the forgery is a real one: it passes a check that takes the size from the proof');
    }
    ok(
      'light wallets: a node can prove an account does not exist (its bucket and path), and forged absence proofs (hidden or changed entries, another bucket, a key that exists, a path of another length than the network\'s tree) are refused; the number of buckets comes from the genesis (a network with a million of them is checked end to end); a light wallet treats an unproven "absent" as unknown',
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
    while (store.pruneStep(ch.height))
      await new Promise((r) => {
        setTimeout(r, 20);
      });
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
    const { _txn, ...prev } = store.getHeader(49);
    void _txn;
    const block = store.get(50);
    const snap = verifySnapshot(g, cp, block, prev, store.readSnapshot(50));
    const text = JSON.stringify(store.readSnapshot(50)); // (as one text: how releases before 1.0.0 sent it)
    assert.equal(verifySnapshot(g, cp, block, prev, text).height, 50);
    const tampered = JSON.parse(text);
    tampered.state.balances[0][1] += 1;
    assert.throws(() => verifySnapshot(g, cp, block, prev, tampered), /state root|supply/);
    const otherKey = store.readSnapshot(50);
    otherKey.state.pubkeys[0][1] = otherKey.state.pubkeys[1][1];
    assert.throws(() => verifySnapshot(g, cp, block, prev, otherKey), /state root/, "a key that is not the account's");
    assert.throws(() => verifySnapshot(g, { ...cp, hash: all[51].hash }, block, prev, text), /checkpoint hash/);
    assert.throws(() => verifySnapshot(g, cp, block, store.getHeader(48), text), /parent/);
    // the two files a node starting there is sent, a part at a time
    const info = store.snapshotInfo(50);
    assert.ok(info && info.lines > 0 && info.keys > 0 && info.keyCount === snap.state.pubkeys.length);
    assert.equal(store.snapshotInfo(45), null, 'no snapshot at that height');
    const fetched = { lines: [], keys: [] };
    for (const f of ['lines', 'keys'])
      for (let o = 0; o < info[f]; o += 1000) fetched[f].push(store.snapshotPart(50, f, o, 1000, info[f]));
    assert.equal(Buffer.concat(fetched.lines).length, info.lines);
    assert.equal(Buffer.concat(fetched.keys).length, info.keys, 'no more of the key log than belongs to this snapshot');
    assert.equal(store.snapshotPart(50, 'keys', info.keys, 1000, info.keys), null, 'nothing past the end');
    // (the lines have no list of keys: the only keys in them are the validators', in the list of who signed)
    assert.ok(!Buffer.concat(fetched.lines).toString().includes('"f":"pubkeys"'), 'the keys are not in the lines');
    // for a node of a release before 1.0.0: the same snapshot as one text, made from the two files
    const quick = { maxChars: 64 * 1024 * 1024, part: 1000, pause: async () => {} };
    const older = await store.olderSnapshotText(50, { ...quick, check: () => {} });
    assert.ok(older.parts.length > 3 && older.parts.every((x) => x.length && x.length <= 1000));
    assert.deepEqual(JSON.parse(older.parts.join('')), JSON.parse(text), 'what releases before 1.0.0 sent');
    assert.equal(verifySnapshot(g, cp, block, prev, older.parts.join('')).height, 50);
    await assert.rejects(store.olderSnapshotText(50, { ...quick, maxChars: 4000 }), /too large/);
    const refuse = () => {
      throw new Error('not for this network');
    };
    await assert.rejects(store.olderSnapshotText(50, { ...quick, check: refuse }), /not for this network/);
    assert.equal(await store.olderSnapshotText(45, quick), null, 'no snapshot at that height');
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
      'storage: old segments keep headers only (genesis whole, old signatures removed); a new node starts from a checkpoint (height + block hash): the snapshot, block, parent header and commit are checked, tampering is caught, and it then follows the chain to the same state root; a node of a release before 1.0.0 is given the same snapshot as one text',
    );
  }

  /* ---------------- snapshots: two files, keys written once ---------------- */
  {
    const { BlockStore } = require('../src/storage/blockstore');
    const { State } = require('../src/core/state');
    const { KeyMap } = require('../src/core/layer-map');
    const { keyRecord, readKeys } = require('../src/storage/snapfile');
    const nodeCrypto = require('crypto');
    const addr = (i) => 'umb1' + C.hashHex('snap' + i).slice(0, 40);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-snap-'));
    const snapDir = path.join(dir, 'db', 'snapshots');
    const open = () => new BlockStore(path.join(dir, 'db'), { syncWrites: true, segmentSize: 10 });
    let store = open();
    // a state larger than one line of every kind: accounts, keys of both sizes, the older pay ledger, an old list
    const s = new State();
    s.treeV2 = true;
    s.height = 10;
    s.lastHash = 'ab'.repeat(32);
    const N = 5000;
    for (let i = 0; i < N; i++) {
      s.balances.set(addr(i), 1000 + i);
      if (i % 2) {
        s.nonces.set(addr(i), i);
        s.pubkeys.set(addr(i), nodeCrypto.randomBytes(i % 4 === 1 ? 1952 : 1312).toString('hex'));
      }
    }
    s.service = { 3: { pool: 77, clients: {}, sids: {} }, 4: { pool: 5, clients: {}, sids: {} } };
    for (let i = 0; i < 4500; i++) {
      s.service[3].clients[addr(i)] = [addr(i + 1), addr(i + 2)];
      s.service[3].sids[nodeCrypto.randomBytes(16).toString('hex')] = 1;
      s.service[3].sids[nodeCrypto.randomBytes(16).toString('hex')] = 1;
    }
    for (let i = 0; i < 3000; i++) s.slashed.add(addr(i) + ':5:0:prevote');
    const root1 = s.root();
    // (a node hands its keys over as bytes; a tool that made the snapshot into JSON first, as text: both are taken)
    const snap = (rawKeys) => ({ height: s.height, state: s.toJSON({ rawKeys }), prevVals: [[addr(1), 5, 'aa']] });
    assert.equal(store.saveSnapshot(snap(true)), true);
    const keyFile = path.join(snapDir, 'keys.bin');
    const kb1 = fs.statSync(keyFile).size;
    const asText = store.latestSnapshot(Infinity, { keyBytes: false });
    assert.deepEqual(
      JSON.parse(JSON.stringify(asText)),
      JSON.parse(JSON.stringify(snap(false))),
      'everything comes back as it went in',
    );
    assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), root1, 'and with the keys as bytes');
    const lines = fs.readFileSync(path.join(snapDir, 'snap-000000000010.jsonl'), 'utf8').split('\n');
    const longest = Math.max(...lines.map((l) => l.length));
    assert.ok(longest < 1 << 20, 'no line over a megabyte');
    assert.ok(lines.length > 12 && !lines.some((l) => l.includes('"pubkeys"')));
    // 300 accounts later: the key log grows by their keys and by nothing else
    for (let i = N; i < N + 300; i++) {
      s.balances.set(addr(i), 5);
      s.pubkeys.set(addr(i), nodeCrypto.randomBytes(1952).toString('hex'));
    }
    s.height = 20;
    store.saveSnapshot(snap(false));
    const kb2 = fs.statSync(keyFile).size;
    assert.equal(kb2 - kb1, 300 * (1 + 44 + 5 + 1952));
    assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    assert.equal(
      State.fromJSON(store.readSnapshot(10).state, true).root(),
      root1,
      'the older one names a shorter part of the same log',
    );
    // damage: a snapshot file cut short is passed over; so is one whose keys the log no longer has
    const f20 = path.join(snapDir, 'snap-000000000020.jsonl');
    const whole = fs.readFileSync(f20);
    fs.writeFileSync(f20, whole.subarray(0, whole.length - 30));
    assert.equal(store.latestSnapshot().height, 10);
    const all20 = whole.toString('utf8').split('\n');
    fs.writeFileSync(f20, all20.filter((_, i) => i !== 5).join('\n')); // a line gone from the middle
    assert.equal(store.latestSnapshot().height, 10);
    fs.writeFileSync(f20, whole);
    const keysWhole = fs.readFileSync(keyFile);
    store.close();
    fs.writeFileSync(keyFile, keysWhole.subarray(0, kb2 - 10));
    store = open();
    assert.equal(store.latestSnapshot().height, 10);
    store.close();
    // a changed byte in a key: the snapshot reads, and its state root gives it away (the chain then starts over)
    const damaged = Buffer.from(keysWhole);
    damaged[60] ^= 1;
    fs.writeFileSync(keyFile, damaged);
    store = open();
    assert.notEqual(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    store.forgetKeys(); // (what the engine does when a snapshot turns out unusable)
    store.saveSnapshot(snap(true));
    assert.ok(fs.readFileSync(keyFile).equals(keysWhole), 'the key log is written out again, the same');
    assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    // a key log that was written for another list of keys (a tool that read a snapshot and then
    // saved some other state) is noticed and written anew
    {
      const other = new State();
      other.treeV2 = true;
      other.height = 25;
      for (let i = 0; i < 40; i++) {
        other.balances.set(addr(9000 + i), 3);
        other.pubkeys.set(addr(9000 + i), nodeCrypto.randomBytes(1312).toString('hex'));
      }
      store.latestSnapshot(); // (the log is in step with the 5,300 keys of that snapshot)
      store.saveSnapshot({ height: 25, state: other.toJSON({ rawKeys: true }), prevVals: null });
      assert.equal(State.fromJSON(store.readSnapshot(25).state, true).root(), other.root());
      fs.rmSync(path.join(snapDir, 'snap-000000000025.jsonl'));
      store.forgetKeys();
      store.saveSnapshot(snap(true)); // (and back, for what follows)
      assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    }
    // a snapshot from before 1.0.0 (one text of everything) is still read; the next one starts the key log afresh
    s.height = 30;
    fs.writeFileSync(path.join(snapDir, 'snap-000000000030.json'), JSON.stringify(snap(false)));
    assert.equal(store.latestSnapshot().height, 30);
    assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    s.height = 40;
    store.saveSnapshot(snap(true));
    assert.equal(State.fromJSON(store.latestSnapshot().state, true).root(), s.root());
    assert.deepEqual(store.checkpointHeights(), [20, 40], 'the older kind is not offered to new nodes');
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
    // the records of the key log: any value comes back exactly
    {
      const vals = [
        'ab'.repeat(10),
        'AB'.repeat(10),
        'abc',
        '',
        'zz',
        'ab cd',
        'é'.repeat(5),
        '00',
        Buffer.from([1, 2, 3]),
      ];
      const f = path.join(os.tmpdir(), `umbra-keys-${process.pid}.bin`);
      fs.writeFileSync(f, Buffer.concat(vals.map((v, i) => keyRecord('umb1' + i, v))));
      const size = fs.statSync(f).size;
      const read = (count, bytes, asBytes) => {
        const fd = fs.openSync(f, 'r');
        try {
          return readKeys(fd, count, bytes, asBytes);
        } finally {
          fs.closeSync(fd);
        }
      };
      read(vals.length, size).forEach(([, v], i) =>
        assert.strictEqual(v, Buffer.isBuffer(vals[i]) ? vals[i].toString('hex') : vals[i]),
      );
      assert.ok(Buffer.isBuffer(read(vals.length, size, true)[0][1]));
      assert.throws(() => read(vals.length - 1, size), /more keys|does not end/);
      assert.throws(() => read(vals.length, size - 1), /does not end/);
      assert.throws(() => read(vals.length - 1, size - 1), /does not end/, 'part of another record after the last');
      assert.throws(() => read(vals.length, size + 1), /ends before/);
      fs.rmSync(f, { force: true });
    }
    // the map the state keeps its keys in: hex text out, whatever went in; bytes for the signature check
    {
      const m = new KeyMap();
      const big = Array.from({ length: 700 }, (_, i) => nodeCrypto.randomBytes(1952).toString('hex')); // more than one slab
      big.forEach((k, i) => m.set('a' + i, k));
      m.set('caps', 'AB'.repeat(8));
      m.set('odd', 'xyz');
      assert.ok(m.slabs.length >= 2);
      big.forEach((k, i) => assert.strictEqual(m.get('a' + i), k));
      assert.ok(m.bytes('a5').equals(Buffer.from(big[5], 'hex')));
      assert.strictEqual(m.get('caps'), 'AB'.repeat(8), 'text that is not lower-case hex is kept as it is');
      assert.strictEqual(m.get('odd'), 'xyz');
      assert.strictEqual(m.get('nobody'), undefined);
      assert.strictEqual(m.bytes('nobody'), undefined);
      const f = m.fork();
      const fresh = nodeCrypto.randomBytes(1312);
      f.set('new', fresh);
      assert.ok(f.has('new') && !m.has('new') && f.get('a3') === big[3] && f.size === m.size + 1);
      assert.strictEqual(f.bytes('new'), fresh, 'a layer above holds the bytes it was given');
      const merged = f.mergeIntoBase();
      assert.strictEqual(merged, m);
      assert.strictEqual(m.get('new'), fresh.toString('hex'));
      assert.equal([...m].length, 703);
      assert.deepEqual([...m.keptEntries()].slice(-1)[0][1], fresh);
      assert.throws(() => m.set('x', 5), /hex text or bytes/);
    }
    ok(
      `snapshots: a state's public keys are written once, as bytes, to a log that only grows, and a snapshot is the rest of the state in lines (the longest ${longest.toLocaleString('en-US')} characters) naming how much of the log is its own; damaged files are passed over or given away by the state root; snapshots from before 1.0.0 are still read`,
    );
  }

  /* ---------------- public keys on disk ---------------- */
  {
    const { BlockStore } = require('../src/storage/blockstore');
    const { PLACE } = require('../src/storage/snapfile');
    const ks = [newKeypair()];
    const g = Chain.buildGenesis({
      chainId: 'keys-on-disk',
      timestamp: Date.now() - 1e7,
      founder: ks[0].address,
      founderPubKey: C.toHex(ks[0].publicKey),
      bootstrap: [{ address: ks[0].address, pubKey: C.toHex(ks[0].publicKey) }],
      sites: [],
      params: { features: U.standardFeatures(), stateTreeBits: 18 },
    });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-keys-'));
    const opts = { syncWrites: true, segmentSize: 10 };
    let store = new BlockStore(path.join(dir, 'db'), opts);
    let ch = new Chain(g, { store });
    const ref = new Chain(g); // the same chain with its keys in memory
    const keyFile = path.join(dir, 'db', 'snapshots', 'keys.bin');
    const km = () => ch.state.pubkeys;
    assert.ok(km().store && km().slabs.length === 0, 'a chain with a block store keeps its keys on disk');
    assert.ok(!ref.state.pubkeys.store && ref.state.pubkeys.slabs.length > 0);
    assert.equal(typeof km().own.get(ks[0].address), 'number', 'the map holds where a key is, not the key');
    // accounts that send for the first time: their keys come with their payments
    const people = Array.from({ length: 30 }, (_, i) => newKeypair(i % 3 ? {} : { sig: 'ml-dsa-44' }));
    let ts = g.timestamp;
    let nonce = 0;
    const blocks = [];
    const make = (txs) => {
      for (const t of txs) ch.submitTx(t);
      const b = ch.buildProposal(ks[0], 0, (ts += 1000));
      b.commit = {
        round: 0,
        sigs: [{ v: ks[0].address, s: signVote(ks[0], g.chainId, b.height, 0, 'precommit', b.hash).sig }],
      };
      ch.addBlock(b);
      ref.addBlock(JSON.parse(JSON.stringify(b)));
      blocks.push(JSON.parse(JSON.stringify(b)));
      assert.equal(ch.state.root(), ref.state.root(), 'the same state root as with the keys in memory');
    };
    const pay = (from, to, umb, n, withPubKey) =>
      signTx({ type: 'transfer', to, amount: UMB(umb), nonce: n, fee: PARAMS.MIN_FEE }, from, g.chainId, {
        withPubKey,
      });
    make(people.map((p) => pay(ks[0], p.address, 10, ++nonce, nonce === 1)));
    const before = fs.statSync(keyFile).size;
    make(people.slice(0, 20).map((p) => pay(p, ks[0].address, 1, 1, true)));
    const rec = (p) => 1 + p.address.length + 5 + p.publicKey.length;
    assert.equal(
      fs.statSync(keyFile).size - before,
      people.slice(0, 20).reduce((t, p) => t + rec(p), 0),
      'written as the block is',
    );
    for (const p of people.slice(0, 20)) {
      assert.equal(km().get(p.address), C.toHex(p.publicKey));
      assert.ok(km().bytes(p.address).equals(Buffer.from(p.publicKey)));
      assert.equal(km().bytes(p.address), km().bytes(p.address), 'the same bytes object each time it is asked for');
      const at = km().own.get(p.address);
      assert.equal(at % PLACE, p.publicKey.length);
    }
    // a second payment from them needs no key: it is read from disk to check the signature
    make(people.slice(0, 10).map((p) => pay(p, ks[0].address, 1, 2, false)));
    for (let i = 0; i < 8; i++) make(i === 3 ? people.slice(20).map((p) => pay(p, ks[0].address, 1, 1, true)) : []);
    assert.equal(ch.height, 11);
    // a snapshot names its part of the log and writes no key
    const size11 = fs.statSync(keyFile).size;
    assert.equal(store.saveSnapshot(ch.snapshot({ rawKeys: true }), 2, { sync: true }), true);
    assert.equal(fs.statSync(keyFile).size, size11);
    assert.equal(store.snapshotInfo(11).keys, size11, 'all of the log so far is its own');
    const later = people.map((p) => newKeypair());
    make(later.slice(0, 5).map((p) => pay(ks[0], p.address, 3, ++nonce, false)));
    make(later.slice(0, 5).map((p) => pay(p, ks[0].address, 1, 1, true)));
    const size13 = fs.statSync(keyFile).size;
    const root13 = ch.state.root();
    // a chain opened after this one on the same store takes the log over
    const ch2 = new Chain(g, { store, snapshot: store.latestSnapshot(Infinity, { keyBytes: 'places' }) });
    assert.throws(() => km().get(later[0].address), /taken over/);
    assert.equal(ch2.height, 11, 'from the snapshot');
    assert.equal(fs.statSync(keyFile).size, size11, 'the log cut back to the snapshot');
    ch2.replayStored();
    assert.equal(ch2.height, 13);
    assert.equal(ch2.state.root(), root13);
    assert.equal(fs.statSync(keyFile).size, size13, 'and the keys after it written again');
    assert.ok(fs.readFileSync(keyFile).length === size13);
    store.close();
    assert.equal(
      ch2.state.pubkeys.get(later[0].address),
      C.toHex(later[0].publicKey),
      'still readable once the store is closed',
    );
    // a restart after a crash that left part of a record at the end of the log
    fs.appendFileSync(keyFile, Buffer.from([44, 1, 2, 3, 4, 5]));
    store = new BlockStore(path.join(dir, 'db'), opts);
    ch = new Chain(g, { store, snapshot: store.latestSnapshot(Infinity, { keyBytes: 'places' }) });
    ch.replayStored();
    assert.equal(ch.state.root(), root13);
    assert.equal(fs.statSync(keyFile).size, size13, 'what came after the snapshot was cut and written again');
    // a key log damaged inside the snapshot's part: the state root says so
    store.close();
    const whole = fs.readFileSync(keyFile);
    const bad = Buffer.from(whole);
    bad[200] ^= 1;
    fs.writeFileSync(keyFile, bad);
    store = new BlockStore(path.join(dir, 'db'), opts);
    assert.throws(
      () => new Chain(g, { store, snapshot: store.latestSnapshot(Infinity, { keyBytes: 'places' }) }),
      /state root mismatch/,
    );
    // and then (as the engine does) from the genesis: the log is written anew from the blocks
    ch = new Chain(g, { store });
    ch.replayStored();
    assert.equal(ch.state.root(), root13);
    assert.ok(fs.readFileSync(keyFile).equals(whole), 'the same log as before the damage');
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
    ok(
      `public keys on disk: a node's committed keys stay in the key log, and its memory holds where each lies (${people.length + 6} accounts here, keys of both sizes); state roots equal those of a chain with its keys in memory; a key is written when its block is, a snapshot only names its part of the log, a restart cuts the log back to the snapshot and adds the later keys again (also after a crash left half a record), a damaged key is caught by the state root`,
    );
  }

  /* ---------------- a claim's receipts in binary ---------------- */
  {
    const TXC = require('../src/core/txcodec');
    const { txId, txBytes } = require('../src/core/chain');
    const host = newKeypair();
    const cs = Array.from({ length: 4 }, () => newKeypair());
    const chainId = 'codec';
    const rc = (c, i) =>
      signReceipt(c, { chainId, host: host.address, sid: i.toString(16).padStart(32, '0'), epoch: 3, bytes: 4096 * i });
    const slim = (r) => {
      const { clientPub, ...rest } = r;
      void clientPub;
      return rest;
    };
    const receipts = [rc(cs[0], 1), slim(rc(cs[1], 2)), rc(cs[2], 3), slim(rc(cs[3], 4))];
    const mk = () =>
      signTxWithFee(
        { type: 'service_claim', data: { receipts: receipts.map((r) => ({ ...r })) }, nonce: 7, fee: 1000 },
        host,
        chainId,
      );
    const plainJson = (t) => JSON.parse(JSON.stringify({ ...t, id: undefined }));
    TXC.compactClaims(false); // (as on a network without "pay-leaves")
    const a = mk();
    const long = TXC.encodeTx(a);
    assert.ok(!(long[2] & 128) && long[2] & 4, 'receipts as JSON: the form every release reads');
    assert.deepEqual(plainJson(TXC.decodeTx(long, chainId)), plainJson(a));
    TXC.compactClaims(true); // (and with it)
    const b = mk();
    const short = TXC.encodeTx(b);
    assert.ok(short[2] & 128);
    const back = TXC.decodeTx(short, chainId, { remember: true });
    assert.deepEqual(plainJson(back), plainJson(b));
    assert.equal(txId(back), txId(b));
    assert.ok(TXC.encodeTx(back).equals(short));
    // a block counts the same room for it whichever form a node holds or writes
    assert.equal(txBytes(b), long.length);
    assert.equal(txBytes(back), long.length);
    assert.equal(txBytes(TXC.decodeTx(long, chainId, { remember: true })), long.length);
    TXC.compactClaims(false);
    assert.equal(txBytes(mk()), long.length);
    const readOff = TXC.decodeTx(short, chainId, { remember: true });
    assert.equal(txId(readOff), txId(b), 'the short form is read whether or not this node writes it');
    assert.ok(!(TXC.encodeTx(readOff)[2] & 128), 'and passed on the long way while the rule is off');
    TXC.compactClaims(true);
    // shapes with no short form go the long way and come back as they were
    const odd = [
      (t) => (t.data.receipts[0].extra = 1),
      (t) => (t.data.receipts[0].sig = t.data.receipts[0].sig.toUpperCase()),
      (t) => (t.data.receipts[0].epoch = 1.5),
      (t) => (t.data.receipts[0].bytes = -1),
      (t) => (t.data.receipts[0].host = cs[3].address),
      (t) => (t.data.receipts[0].chainId = 'other'),
      (t) => (t.data.receipts[0].sid = 'zz'),
      (t) => (t.data.more = 1),
      (t) => (t.data.receipts = []),
      (t) => (t.data.receipts[1].clientPub = ''),
      (t) => delete t.data.receipts[0].sid,
      (t) => (t.data.receipts[0] = [1]),
    ];
    for (const f of odd) {
      const t = mk();
      f(t);
      const e = TXC.encodeTx(t);
      assert.ok(e && !(e[2] & 128), String(f));
      assert.deepEqual(plainJson(TXC.decodeTx(e, chainId)), plainJson(t));
    }
    // bytes that no transaction encodes to are refused
    let at = 3 + 20 + 32;
    if (short[2] & 2) at += 2 + short.readUInt16BE(at);
    assert.equal(short[at], 4, 'four receipts');
    const changed = (f) => () => {
      const x = Buffer.from(short);
      f(x);
      return TXC.decodeTx(x, chainId);
    };
    assert.throws(
      changed((x) => (x[at] = 0)),
      /bad transaction encoding|truncated|trailing/,
    );
    assert.throws(
      changed((x) => (x[at + 21] = 2)),
      /bad transaction encoding|truncated|trailing/,
    );
    // (the second receipt has no key: a mark that means nothing there would otherwise be read past)
    const first = 20 + 1 + 2 + receipts[0].clientPub.length / 2 + 16 + 16 + 2 + receipts[0].sig.length / 2;
    assert.equal(short[at + 1 + first + 20], 0);
    assert.throws(
      changed((x) => (x[at + 1 + first + 20] = 2)),
      /bad transaction encoding/,
    );
    assert.throws(
      changed((x) => (x[1] = 0)),
      /bad transaction encoding/,
      'receipts on a payment',
    );
    assert.throws(() => TXC.decodeTx(short.subarray(0, short.length - 5), chainId), /truncated/);
    TXC.compactClaims(false);
    ok(
      `a claim's receipts in binary once "pay-leaves" is on: ${short.length.toLocaleString('en-US')} bytes for a claim of 4 (2 without the customer's key) instead of ${long.length.toLocaleString('en-US')}; read by every node at any time, written the long way before the rule, and counted against a block's room as the long form either way`,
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
        await new Promise((r) => {
          setTimeout(r, 50);
        });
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
    await new Promise((r) => {
      setTimeout(r, 300);
    });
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

  {
    // A node that started from a checkpoint (state sync) has no blocks below it. recentHeaders gave
    // null for those, and the node's status (engine.status, line "b.height") stopped on the first one.
    const synced = Object.create(Chain.prototype);
    const have = new Map([129000, 129001, 129002].map((h) => [h, { height: h, timestamp: h * 4000 }]));
    Object.defineProperty(synced, 'height', { value: 129002 });
    synced.getHeader = (h) => have.get(h) || null;
    const r = synced.recentHeaders(60);
    assert.deepEqual(r.map((b) => b.height), [129002, 129001, 129000]);
    assert.ok(r.every(Boolean));
    ok('recent headers after a state sync: the ones the node has, newest first, and no empty places for the blocks below its checkpoint');
  }
  {
    // Who a node lets in (1.4.8, p2p/node.js). Connections from the same machine always (a full
    // node used to turn away even the wallet on its own server); every other node only while it has
    // fewer than maxPeers, unless it serves the API, which lets in all. The disguised (WebSocket)
    // entrance stands for other machines here: those links all come through Apache, from 127.0.0.1,
    // so none counts as local.
    const { P2PNode } = require('../src/p2p/node');
    const node = (o) =>
      new P2PNode({ chainId: 'peer-limit-test', genesisHash: 'cd'.repeat(32), identity: newKeypair(), ...o });
    const pause = (ms) => new Promise((r) => setTimeout(r, ms));
    const until = async (f, what) => {
      for (const end = Date.now() + 20000; Date.now() < end; await pause(50)) if (f()) return;
      throw new Error(`timed out waiting for ${what}`);
    };
    const all = [];
    const start = async (o) => {
      const x = node(o);
      all.push(x);
      await x.start();
      return x;
    };
    const join = async (server, n, how) => {
      const cs = [];
      for (let i = 0; i < n; i++) {
        const c = await start({ listen: false, maxPeers: 1 });
        c.dial(how === 'ws' ? `ws://127.0.0.1:${server.ws.port}/p` : `127.0.0.1:${server.port}`);
        cs.push(c);
        await pause(150);
      }
      return cs;
    };
    try {
      const WS = 27000 + Math.floor(Math.random() * 2000);
      const shut = await start({
        port: 0,
        host: '127.0.0.1',
        maxPeers: 2,
        ws: { port: WS, host: '127.0.0.1', path: '/p' },
      });
      const local = await join(shut, 5, 'tcp');
      await until(() => shut.peers.size === 5 && local.every((c) => c.peers.size === 1), 'five local nodes to connect');
      const far = await join(shut, 3, 'ws');
      await pause(2500);
      assert.equal(shut.peers.size, 5, 'a node without the API lets no other machine in past maxPeers');
      assert.ok(far.every((c) => c.peers.size === 0));
      const open = await start({
        port: 0,
        host: '127.0.0.1',
        maxPeers: 2,
        openInbound: true,
        ws: { port: WS + 1, host: '127.0.0.1', path: '/p' },
      });
      const many = await join(open, 6, 'ws');
      await until(
        () => open.peers.size === 6 && many.every((c) => c.peers.size === 1),
        'six other machines to connect to the open node',
      );
      // its own connections out still keep to maxPeers
      local[0].dial(`127.0.0.1:${open.port}`);
      await pause(2000);
      assert.equal(local[0].peers.size, 1, 'a node dials out to no more than maxPeers');
    } finally {
      for (const x of all) x.stop();
    }
    ok(
      'peers: with maxPeers 2, a node lets in 5 connections from its own machine but none from others past 2; one serving the API lets in all 6; and either dials out to no more than maxPeers',
    );
  }

  console.log(`\nAll ${n} feature checks passed.`);
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
