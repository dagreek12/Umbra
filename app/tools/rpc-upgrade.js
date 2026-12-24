'use strict';
/*
 * An exchange node's folder as an older release leaves it, taken over by this release:
 * does the wallet RPC (src/rpc/wallet-rpc.js) answer the same, and pay nothing twice?
 *
 * It needs the older release's code next to this one, which the repository has under its tag:
 *
 *   mkdir /tmp/umbra-149 && git archive v1.4.9 app | tar -x -C /tmp/umbra-149
 *   node tools/rpc-upgrade.js old /tmp/umbra-149/app /tmp/rpc-upgrade   # the older release runs
 *   node tools/rpc-upgrade.js new . /tmp/rpc-upgrade                    # this release opens the same folders
 *
 * (UMBRA_TEST_CRYPTO=1 for both on a Node without ML-DSA and without the noble packages.)
 *
 * What the older release leaves behind: a validator and an exchange node (--plain, wallet
 * RPC) with three deposit addresses, deposits that were swept to the main account, a
 * withdrawal that is in a block, and a second withdrawal that was signed and stored but
 * was in no block when the node stopped. What this release must do with it: list the same
 * transactions with the same fields, know the same addresses, answer each withdrawal's
 * request_id with the transaction it had, send the stored withdrawal once and only once,
 * credit and sweep new deposits to an old address and to a new one, find nothing new when
 * it reads every block again, and stay out of the private route as a --plain node does.
 */
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const [phase, appArg, root] = process.argv.slice(2);
if (!['old', 'new'].includes(phase) || !appArg || !root) {
  console.error('usage: node tools/rpc-upgrade.js old|new <app folder> <test folder>   (see the top of this file)');
  process.exit(2);
}
const app = path.resolve(appArg);
const req = (m) => require(path.join(app, m));
const C = req('src/core/crypto');
const { UmbraEngine } = req('src/core/engine');
const { Chain } = req('src/core/chain');
const { Keystore } = req('src/core/wallet');
const { WalletRpc } = req('src/rpc/wallet-rpc');
const VERSION = req('package.json').version;

const PASS = 'rpc upgrade passphrase';
const RPC_PASS = 'rpc-upgrade-password-0123456789';
const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };
const MICRO = 1e6;
const micro = (umb) => Math.round(Number(umb) * MICRO);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for: ' + what);
}
function client(port) {
  const auth = 'Basic ' + Buffer.from('umbra:' + RPC_PASS).toString('base64');
  let id = 0;
  const call = async (method, ...params) => {
    const r = await fetch(`http://127.0.0.1:${port}/`, {
      method: 'POST',
      headers: { authorization: auth, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '1.0', id: ++id, method, params }),
    });
    const body = await r.json();
    if (body.error) throw Object.assign(new Error(body.error.message), { code: body.error.code });
    return body.result;
  };
  return { call };
}
const file = (name) => path.join(root, name);
const readJson = (name) => JSON.parse(fs.readFileSync(file(name), 'utf8'));
const dirOf = (name) => path.join(root, name);
/** Every transaction of the wallet, sweeps included, oldest first. */
const ledger = async (rpc) => {
  const list = await rpc.call('listtransactions', '*', 10_000, 0, true);
  return list.slice().sort((a, b) => (a.blockheight || 1e15) - (b.blockheight || 1e15) || a.txid.localeCompare(b.txid));
};
const keyOf = (t) => `${t.txid}:${t.vout ?? 0}:${t.category}`;

(async () => {
  await C.init();
  console.log(`release ${VERSION}, crypto provider: ${C.provider().name}`);

  let genesis;
  let BASE;
  if (phase === 'old') {
    fs.rmSync(root, { recursive: true, force: true });
    fs.mkdirSync(root, { recursive: true });
    BASE = 27100 + Math.floor(Math.random() * 400);
    const mk = (name) => {
      const ks = new Keystore(dirOf(name));
      const kp = ks.create(PASS);
      const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
      return { address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
    };
    const V = mk('validator');
    mk('exchange');
    genesis = Chain.buildGenesis({
      chainId: 'umbra-rpc-upgrade',
      timestamp: Date.now(),
      founder: V.address,
      founderPubKey: V.pubKey,
      bootstrap: [
        { address: V.address, pubKey: V.pubKey, webhost: { endpoint: `127.0.0.1:${BASE}`, kemPub: V.kemPub } },
      ],
      sites: ['https://www.wikipedia.org'],
      // (rules every release from 1.4.7 on knows)
      params: { features: ['strict-blocks', 'fee-by-size', 'proposer-rotation'], stateTreeBits: 20 },
    });
    fs.writeFileSync(file('genesis.json'), JSON.stringify(genesis));
    fs.writeFileSync(file('ports.json'), JSON.stringify({ base: BASE }));
  } else {
    genesis = readJson('genesis.json');
    BASE = readJson('ports.json').base;
  }
  const start = async (name, i, extra = {}) => {
    const e = new UmbraEngine(dirOf(name), {
      mode: 'network',
      blockMs: FAST.blockMs,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
        meshTickMs: 150,
        ...extra,
      },
    });
    await e.init();
    e.unlock(PASS);
    return e;
  };
  const rpcOf = async (engine, name, more = {}) => {
    const r = new WalletRpc(engine, { dir: path.join(dirOf(name), 'walletd'), port: 0, password: RPC_PASS, ...more });
    await r.start();
    return r;
  };
  const swept = (X1) => async () => micro((await X1.call('getbalances')).on_deposit_addresses) === 0;

  if (phase === 'old') {
    const v = await start('validator', 0);
    const x = await start('exchange', 1, { plain: true, listen: false });
    await waitFor(() => v.p2p.peers.size >= 1 && x.chain.height >= 3, 40000, 'the two nodes to be linked');
    const xr = await rpcOf(x, 'exchange');
    const vr = await rpcOf(v, 'validator', { sweep: false });
    const X1 = client(xr.port);
    const V1 = client(vr.port);

    // three customers' deposit addresses, a deposit to each, all swept to the main account
    const labels = ['alice', 'bob', 'carol'];
    const amounts = ['100', '250.5', '7'];
    const deposit = [];
    for (const l of labels) deposit.push(await X1.call('getnewaddress', l));
    const paid = [];
    for (let i = 0; i < 3; i++) paid.push(await V1.call('sendtoaddress', deposit[i], amounts[i]));
    await waitFor(
      async () => (await ledger(X1)).filter((t) => t.category === 'receive' && t.confirmations >= 1).length === 3,
      40000,
      'the three deposits',
    );
    await waitFor(swept(X1), 40000, 'the deposits to be swept');
    // a withdrawal that is in a block
    const payee1 = 'umb1' + '5a'.repeat(20);
    const wd1 = await X1.call('sendtoaddress', payee1, '12.345678', 'withdrawal 1', '', false, 'wd-1');
    await waitFor(async () => (await X1.call('gettransaction', wd1)).confirmations >= 1, 40000, 'the first withdrawal');
    await waitFor(async () => (await ledger(X1)).every((t) => t.confirmations >= 1), 40000, 'everything in a block');
    const settled = { balances: await X1.call('getbalances'), balance: await X1.call('getbalance') };
    const list = await ledger(X1);
    const tip = await X1.call('getblockchaininfo');
    // a second withdrawal, signed and stored, that is in no block when this release stops: the
    // only validator has stopped first
    vr.stop();
    v.stop();
    await sleep(600);
    const height = x.chain.height;
    const payee2 = 'umb1' + '6b'.repeat(20);
    const wd2 = await X1.call('sendtoaddress', payee2, '3.21', 'withdrawal 2', '', false, 'wd-2');
    const waiting = await X1.call('gettransaction', wd2);
    assert.ok(!(waiting.confirmations > 0), 'the second withdrawal is in no block');
    fs.writeFileSync(
      file('expect.json'),
      JSON.stringify({
        version: VERSION,
        height,
        tip: tip.bestblockhash,
        list,
        settled,
        addresses: await X1.call('listaddresses'),
        wallet: await X1.call('getwalletinfo'),
        deposit,
        paid,
        payee1,
        payee2,
        wd1,
        wd2,
        files: fs.readdirSync(path.join(dirOf('exchange'), 'walletd')).sort(),
      }),
    );
    xr.stop();
    x.stop();
    ok(
      `${VERSION}: an exchange node (--plain, wallet RPC) with 3 deposit addresses, ${list.filter((t) => t.category === 'receive').length} deposits swept (${list.filter((t) => t.category === 'internal').length} entries of sweeps), a withdrawal in block ${list.find((t) => t.txid === wd1).blockheight}, and a second withdrawal signed and stored but in no block; stopped at block ${height}`,
    );
    await sleep(300);
    process.exit(0);
  }

  /* ---------------------------------------------------------------- this release */
  const E = readJson('expect.json');
  const v = await start('validator', 0);
  await waitFor(() => v.chain.height >= E.height, 40000, 'the validator to open its chain');
  const x = await start('exchange', 1, { plain: true, listen: false });
  const xr = await rpcOf(x, 'exchange');
  const vr = await rpcOf(v, 'validator', { sweep: false });
  const X1 = client(xr.port);
  const V1 = client(vr.port);
  assert.ok(x.chain.height >= E.height, 'the exchange node opened its chain where the other release left it');
  ok(
    `${VERSION} opened both folders that ${E.version} left at block ${E.height} (the exchange node is at ${x.chain.height})`,
  );

  // the same ledger: every transaction the older release listed, field for field
  {
    const now = await ledger(X1);
    const byKey = new Map(now.map((t) => [keyOf(t), t]));
    const added = new Set();
    for (const was of E.list) {
      const is = byKey.get(keyOf(was));
      assert.ok(is, `still listed: ${keyOf(was)}`);
      for (const [k, val] of Object.entries(was)) {
        if (k === 'confirmations') assert.ok(is.confirmations >= val, 'confirmations only grow');
        else assert.deepStrictEqual(is[k], val, `${keyOf(was)}: "${k}" as it was`);
      }
      for (const k of Object.keys(is)) if (!(k in was)) added.add(k);
    }
    const known = new Set(E.list.map(keyOf));
    const more = now.filter((t) => !known.has(keyOf(t)));
    assert.ok(
      more.every((t) => t.txid === E.wd2),
      'nothing else is listed but the withdrawal that was waiting',
    );
    assert.deepStrictEqual(await X1.call('listaddresses'), E.addresses, 'the same deposit addresses and labels');
    const w = await X1.call('getwalletinfo');
    assert.strictEqual(w.main_address, E.wallet.main_address);
    ok(
      `the same ledger: all ${E.list.length} entries the older release listed, with every field as it was${added.size ? ` (new fields beside them: ${[...added].join(', ')})` : ''}; the same deposit addresses and main account`,
    );
  }

  // each withdrawal once: the one in a block is not paid again, the stored one goes out once
  {
    const count = (await ledger(X1)).length;
    assert.strictEqual(
      await X1.call('sendtoaddress', E.payee1, '12.345678', 'withdrawal 1', '', false, 'wd-1'),
      E.wd1,
      'the same request_id: the same transaction',
    );
    assert.strictEqual(await X1.call('sendtoaddress', E.payee2, '3.21', 'withdrawal 2', '', false, 'wd-2'), E.wd2);
    await waitFor(
      async () => (await X1.call('gettransaction', E.wd2)).confirmations >= 1,
      60000,
      'the stored withdrawal to go out',
    );
    await sleep(1500); // (a second copy, were there one, would be in a block by now)
    assert.strictEqual(v.chain.state.bal(E.payee1), micro('12.345678'), 'the first payee was paid once');
    assert.strictEqual(v.chain.state.bal(E.payee2), micro('3.21'), 'the second payee was paid once');
    assert.strictEqual(await X1.call('sendtoaddress', E.payee2, '3.21', 'withdrawal 2', '', false, 'wd-2'), E.wd2);
    const now = await ledger(X1);
    assert.strictEqual(now.filter((t) => t.txid === E.wd2 && t.category === 'send').length, 1);
    assert.ok(now.length <= count + 1, 'and nothing else was sent');
    const b = await X1.call('getbalances');
    // (0.001 UMB: the fee of a payment)
    assert.strictEqual(micro(b.main), micro(E.settled.balances.main) - micro('3.21') - micro('0.001'));
    ok(
      `each withdrawal was paid once: "wd-1" answers with the transaction ${E.version} made and sends nothing; "wd-2", signed by ${E.version} and in no block when it stopped, went out once under ${VERSION} (block ${(await X1.call('gettransaction', E.wd2)).blockheight}); the main account holds what it held, less that payment and its fee`,
    );
  }

  // what came after the upgrade, asked for by the last block the older release saw
  {
    const since = await X1.call('listsinceblock', E.tip, 1, true);
    const later = since.transactions.filter((t) => t.confirmations >= 1);
    assert.ok(later.length >= 1 && later.every((t) => t.blockheight > E.height));
    assert.ok(since.transactions.some((t) => t.txid === E.wd2));
    // new deposits: to an address the older release made, and to one made now
    const dave = await X1.call('getnewaddress', 'dave');
    assert.ok(!E.deposit.includes(dave) && (await X1.call('validateaddress', dave)).ismine);
    const d1 = await V1.call('sendtoaddress', E.deposit[0], '5');
    const d2 = await V1.call('sendtoaddress', dave, '6');
    await waitFor(
      async () => {
        const l = await ledger(X1);
        return [d1, d2].every((id) => l.some((t) => t.txid === id && t.category === 'receive' && t.confirmations >= 1));
      },
      40000,
      'the new deposits',
    );
    await waitFor(swept(X1), 40000, 'the new deposits to be swept');
    const l = await ledger(X1);
    assert.strictEqual(l.find((t) => t.txid === d1 && t.category === 'receive').label, 'alice');
    assert.strictEqual(l.find((t) => t.txid === d2 && t.category === 'receive').label, 'dave');
    const b = await X1.call('getbalances');
    // (0.001 UMB for each of the two sweeps)
    assert.strictEqual(
      micro(b.main),
      micro(E.settled.balances.main) - micro('3.21') - micro('0.001') + micro('11') - 2 * micro('0.001'),
    );
    // every block read again: nothing new, nothing twice
    await waitFor(async () => (await ledger(X1)).every((t) => t.confirmations >= 1), 40000, 'everything in a block');
    const before = (await ledger(X1)).length;
    const re = await X1.call('rescanblockchain', 0);
    assert.strictEqual(re.found, 0, 'a rescan finds nothing new');
    assert.strictEqual((await ledger(X1)).length, before, 'and lists nothing twice');
    ok(
      'after the upgrade: listsinceblock from the last block the older release saw returns only what came later; a deposit to an address the older release made and one to a new address were credited to their customers and swept; reading every block again (those the older release made too) finds nothing new and lists nothing twice',
    );
  }

  // the node itself: plain as before, and no part of what is new on the network
  {
    const net = await X1.call('getnetworkinfo');
    assert.strictEqual(net.plain, true);
    const seen = [...v.p2p.peers.values()].map((p) => p.wallet);
    assert.ok(!seen.includes(x.wallet.address), 'peers are not told its wallet');
    const said = [];
    if (x.route) {
      // the private route (1.7.0): a --plain node does not offer to pass cells on, passes none on, sends none
      const st = x.route.status();
      assert.ok(!x.p2p.caps.includes('mix1'));
      assert.deepStrictEqual([st.mode, st.relaying, st.coverSent, st.sent], ['off', false, 0, 0]);
      assert.ok([...x.p2p.peers.values()].every((p) => !p.cellIn && !p.cellOut));
      said.push('it takes no part in the private route (it offers to pass no cells on and has sent none)');
    }
    const methods = typeof xr.methods === 'function' ? Object.keys(xr.methods()) : [];
    if (methods.includes('listhtlcs')) {
      // hash locks (1.5.0) are a rule this chain has not switched on: asked for, they are refused, nothing breaks
      assert.deepStrictEqual(await X1.call('listhtlcs'), []);
      let refused = null;
      try {
        await X1.call('htlclock', E.payee1, '1', 'ab'.repeat(32), x.chain.height + 50);
      } catch (e) {
        refused = e;
      }
      assert.ok(refused && typeof refused.code === 'number', 'a hash lock is refused where the rule is not on');
      said.push(`a hash lock is refused on this chain, where that rule is not switched on ("${refused.message}")`);
    }
    if (process.platform !== 'win32') {
      const dir = path.join(dirOf('exchange'), 'walletd');
      for (const f of fs.readdirSync(dir)) assert.strictEqual(fs.statSync(path.join(dir, f)).mode & 0o077, 0, f);
      for (const f of E.files) assert.ok(fs.existsSync(path.join(dir, f)), `${f} is still there`);
    }
    ok(
      `the node is plain as before: peers are not told its wallet${said.length ? '; ' + said.join('; ') : ''}; the RPC's files are the ones ${E.version} left, readable by their owner only`,
    );
  }

  xr.stop();
  vr.stop();
  x.stop();
  v.stop();
  console.log(`\nAll ${n} checks passed: ${E.version} -> ${VERSION}.`);
  setTimeout(() => process.exit(0), 300);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
