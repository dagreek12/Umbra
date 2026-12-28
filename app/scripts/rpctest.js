'use strict';
/*
 * Wallet RPC test (src/rpc/wallet-rpc.js) and --plain nodes, on a small local network:
 * a validator (also a webhost), an exchange node (--plain, wallet RPC) and an ordinary node.
 * Every call goes over HTTP with Basic auth, as an exchange's code would make it.
 *
 *   node scripts/rpctest.js          (UMBRA_TEST_CRYPTO=1 for small test signatures)
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const nodeCrypto = require('crypto');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { Chain } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');
const { WalletRpc } = require('../src/rpc/wallet-rpc');

const PASS = 'rpc test passphrase';
const RPC_PASS = 'rpc-test-password-0123456789';
const BASE = 28440 + Math.floor(Math.random() * 400);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-rpc-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for: ' + what);
}
const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };

function client(port, pass = RPC_PASS) {
  const auth = 'Basic ' + Buffer.from('umbra:' + pass).toString('base64');
  const post = async (body) => {
    const r = await fetch(`http://127.0.0.1:${port}/`, {
      method: 'POST',
      headers: { authorization: auth, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: r.status, body: await r.json() };
  };
  let id = 0;
  const call = async (method, ...params) => {
    const r = await post({ jsonrpc: '1.0', id: ++id, method, params });
    if (r.body.error) throw Object.assign(new Error(r.body.error.message), { code: r.body.error.code });
    return r.body.result;
  };
  return { call, post };
}
async function rejects(p, code, what) {
  try {
    await p;
  } catch (e) {
    assert.strictEqual(e.code, code, `${what}: code ${e.code} (${e.message})`);
    return e;
  }
  throw new Error(`${what}: expected error ${code}`);
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);

  const mk = (name) => {
    const dir = path.join(root, name);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  };
  const V = mk('validator');
  const X = mk('exchange');
  const N = mk('ordinary');
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-rpctest',
    timestamp: Date.now(),
    founder: V.address,
    founderPubKey: V.pubKey,
    bootstrap: [{ address: V.address, pubKey: V.pubKey, webhost: { endpoint: `127.0.0.1:${BASE}`, kemPub: V.kemPub } }],
    sites: ['https://www.wikipedia.org'],
    params: {
      features: ['strict-blocks', 'fee-by-size', 'proposer-rotation', 'hash-locks', 'shielded'],
      stateTreeBits: 20,
    },
  });
  const start = async (o, i, extra = {}) => {
    const e = new UmbraEngine(o.dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
        meshTickMs: 150, // chance contacts often, so a --plain node not making any shows
        ...extra,
      },
    });
    await e.init();
    e.unlock(PASS);
    return e;
  };
  const v = await start(V, 0);
  const x = await start(X, 1, { plain: true, listen: false });
  const o = await start(N, 2, { listen: false });
  await waitFor(() => v.p2p.peers.size >= 2 && x.chain.height >= 3 && o.chain.height >= 3, 40000, 'nodes connected');

  // --plain: no wallet proof to peers, no chance contacts or tunnels, no chaff
  {
    await sleep(2500);
    const seen = [...v.p2p.peers.values()].map((p) => p.wallet);
    // (nor, since 1.10.0, any node that is neither a validator nor a webhost)
    assert.ok(!seen.includes(X.address) && !seen.includes(N.address), 'peers are not told whose nodes these are');
    assert.ok(
      [...x.p2p.peers.values()].some((p) => p.wallet === V.address),
      "a validator's they are",
    );
    assert.strictEqual(x.mesh.stats.dials, 0, 'no chance contacts');
    assert.strictEqual(x.mesh.stats.encounters, 0, 'no chance tunnels');
    assert.ok(o.mesh.stats.dials > 0, 'an ordinary node does make them');
    assert.ok(x.p2p.quiet && x.mesh.refuseTunnels, 'no chaff, no tunnels hosted');
    assert.throws(() => x.setLiveCover({ enabled: true, intensity: 'low' }), /--plain/);
    // the private route (1.7.0, network/route.js): a --plain node takes no part in it. It does
    // not offer to pass cells on, passes none on, sends none (no cover cells either), and the
    // choice cannot be switched on for it
    assert.ok(!x.p2p.caps.includes('mix1'), 'it does not offer to pass cells on');
    assert.ok(o.p2p.caps.includes('mix1'), 'an ordinary node does');
    const peerX = [...v.p2p.peers.values()].find((p) => p.id === x.p2p.id);
    assert.ok(peerX && !peerX.caps.has('mix1'), 'and its peers hear nothing of it');
    const route = x.route.status();
    assert.deepStrictEqual(
      [route.mode, route.ready, route.relaying, route.coverSent, route.sent],
      ['off', false, false, 0, 0],
      'the route is off',
    );
    assert.ok(
      [...x.p2p.peers.values()].every((p) => p.cellIn === 0 && p.cellOut === 0),
      'no cell came or went',
    );
    assert.throws(() => x.setPrivateRoute({ mode: 'prefer' }), /--plain/);
    await assert.rejects(
      start(mk('bad'), 3, { plain: true, cover: 'low' }),
      /--plain leaves out/,
      'cover with --plain is refused',
    );
    ok(
      '--plain: peers are not told its wallet; no chance contacts, tunnels, chaff or cover (an ordinary node makes them); no part in the private route: it offers to pass no cells on and sends none',
    );
  }

  // the exchange's wallet RPC, and one on the validator to pay deposits from
  const xr = new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS });
  const vr = new WalletRpc(v, { dir: path.join(V.dir, 'walletd'), port: 0, password: RPC_PASS, sweep: false });
  await xr.start();
  await vr.start();
  const X1 = client(xr.port);
  const V1 = client(vr.port);
  assert.throws(() => new WalletRpc(x, { dir: root, port: 0, password: 'short' }), /16 or more/);

  // authentication
  {
    const bad = client(xr.port, 'wrong-password-wrong-password');
    const r = await bad.post({ method: 'getblockcount', params: [], id: 1 });
    assert.strictEqual(r.status, 401);
    const raw = await fetch(`http://127.0.0.1:${xr.port}/`, { method: 'POST', body: '{}' });
    assert.strictEqual(raw.status, 401);
    // five wrong passwords in a minute: that address waits
    for (let i = 0; i < 4; i++) await bad.post({ method: 'getblockcount', id: 1 });
    assert.strictEqual((await bad.post({ method: 'getblockcount', id: 1 })).status, 429);
    assert.strictEqual((await X1.post({ method: 'getblockcount', id: 1 })).status, 429, 'the whole address waits');
    xr.authFails.clear();
    ok('a wrong or missing password gets 401, and five in a minute lock that address out for a minute');
  }

  // basics
  {
    const info = await X1.call('getblockchaininfo');
    assert.strictEqual(info.chain, 'umbra-rpctest');
    assert.ok(info.blocks >= 3 && info.bestblockhash.length === 64);
    // (a block may arrive while the answer is on its way)
    const from = x.chain.height;
    const count = await X1.call('getblockcount');
    assert.ok(count >= from && count <= x.chain.height, `${from} <= ${count} <= ${x.chain.height}`);
    const w = await X1.call('getwalletinfo');
    assert.strictEqual(w.main_address, X.address);
    assert.strictEqual(w.watch_only, false);
    assert.strictEqual((await X1.call('getnetworkinfo')).plain, true);
    await rejects(X1.call('nosuchmethod'), -32601, 'unknown method');
    const r2 = await X1.post({ jsonrpc: '2.0', id: 'a', method: 'getblockcount' });
    assert.ok(
      r2.body.jsonrpc === '2.0' && r2.body.id === 'a' && typeof r2.body.result === 'number' && !('error' in r2.body),
    );
    const batch = await X1.post([
      { id: 1, method: 'getblockcount' },
      { id: 2, method: 'validateaddress', params: { address: 'umb1nope' } },
    ]);
    assert.ok(Array.isArray(batch.body) && batch.body[1].result.isvalid === false);
    const parse = await fetch(`http://127.0.0.1:${xr.port}/`, {
      method: 'POST',
      headers: { authorization: 'Basic ' + Buffer.from('umbra:' + RPC_PASS).toString('base64') },
      body: '{nope',
    });
    assert.strictEqual((await parse.json()).error.code, -32700);
    await rejects(X1.call('getreceivedbyaddress', 'x'), -5, 'bad address');
    const named = await X1.post({ id: 3, method: 'listtransactions', params: { count: 5, bogus: 1 } });
    assert.strictEqual(named.body.error.code, -32602);
    ok('getblockchaininfo, getwalletinfo, JSON-RPC 1.0 and 2.0, batches, named parameters, and the error codes');
  }

  // deposit addresses
  const dep = [];
  for (let i = 0; i < 3; i++) dep.push(await X1.call('getnewaddress', `customer-${i + 1}`));
  {
    assert.strictEqual(new Set(dep).size, 3);
    const va = await X1.call('validateaddress', dep[1]);
    assert.ok(va.isvalid && va.ismine && va.index === 2 && va.label === 'customer-2');
    assert.strictEqual((await X1.call('validateaddress', N.address)).ismine, false);
    const list = await X1.call('listaddresses');
    assert.strictEqual(list.length, 4);
    // the same addresses come from the recovery phrase (as after a restore)
    assert.strictEqual(x._wtKey(3).address, dep[2]);
    ok('getnewaddress makes one deposit address per customer, from the recovery phrase; validateaddress knows them');
  }

  // deposits: payments to them are listed with their txid, block and confirmations, then swept
  const amounts = ['125.5', '0.25', '3000'];
  const depTx = [];
  for (let i = 0; i < 3; i++) depTx.push(await V1.call('sendtoaddress', dep[i], amounts[i]));
  // and a batch payment that pays two deposit addresses and someone else
  const batchTx = await V1.call('sendmany', '', { [dep[0]]: 10, [dep[2]]: '0.5', [N.address]: 7 });
  await waitFor(
    async () => (await X1.call('listtransactions', '*', 100)).filter((t) => t.category === 'receive').length === 5,
    30000,
    'the deposits listed',
  );
  {
    const recv = (await X1.call('listtransactions', '*', 100)).filter((t) => t.category === 'receive');
    for (let i = 0; i < 3; i++) {
      const t = recv.find((r) => r.txid === depTx[i]);
      assert.ok(t, 'deposit listed');
      assert.strictEqual(t.address, dep[i]);
      assert.strictEqual(t.amount, Number(amounts[i]));
      assert.strictEqual(t.from, V.address);
      assert.strictEqual(t.label, `customer-${i + 1}`);
      assert.ok(t.confirmations >= 1 && t.blockhash.length === 64 && t.blockheight > 0 && t.status === 'confirmed');
      assert.strictEqual(x.chain.getBlock(t.blockheight).txs[t.blockindex].id, t.txid);
    }
    const fromBatch = recv.filter((r) => r.txid === batchTx);
    assert.deepStrictEqual(
      fromBatch.map((r) => [r.address, r.amount]).sort(),
      [
        [dep[0], 10],
        [dep[2], 0.5],
      ].sort(),
    );
    assert.strictEqual(await X1.call('getreceivedbyaddress', dep[0]), 135.5);
    assert.strictEqual(await X1.call('getreceivedbyaddress', dep[2], 1), 3000.5);
    const big = await X1.call('getreceivedbyaddress', dep[2], 1_000_000);
    assert.strictEqual(big, 0, 'minconf counts confirmations');
    const byAddr = await X1.call('listreceivedbyaddress');
    assert.strictEqual(byAddr.length, 3);
    const tx = await X1.call('gettransaction', depTx[2]);
    assert.ok(tx.amount === 3000 && tx.confirmations >= 1 && tx.details.length === 1 && tx.status === 'confirmed');
    ok('deposits (and a batch payment to two of them) are listed with txid, block, position, confirmations and label');
  }
  // the sweeps move them to the main account; they are internal, never deposits
  await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 0, 30000, 'deposits swept');
  {
    const b = await X1.call('getbalances');
    const sweeps = (await X1.call('listtransactions', '*', 100, 0, true)).filter((t) => t.category === 'internal');
    // (an address is swept after each block that paid it. Two of the three were paid twice, by
    // a payment of their own and by the batch: one sweep each when both landed in one block,
    // two when they did not. Which it is depends on the machine's speed, not on the wallet.)
    assert.ok(sweeps.length >= 3 && sweeps.length <= 5, `a sweep per deposit address and block: ${sweeps.length}`);
    const fees = sweeps.reduce((t, s) => t + -(s.fee || 0), 0);
    assert.strictEqual(Math.round((b.main + fees) * 1e6), Math.round(3136.25 * 1e6), 'deposits less sweep fees');
    assert.strictEqual(b.total, b.main);
    assert.strictEqual(await X1.call('getbalance'), b.main);
    const visible = await X1.call('listtransactions', '*', 100);
    assert.ok(!visible.some((t) => t.category === 'internal'), 'sweeps are hidden by default');
    assert.strictEqual(visible.filter((t) => t.category === 'receive').length, 5, 'and never count as deposits');
    ok(
      `deposits are swept to the main account (${sweeps.length} sweeps, ${fees} UMB in fees), listed only with include_internal`,
    );
  }

  // coins paid out of the private pool to a deposit address (1.15.2): their recipient and amount
  // are public, so they are a deposit like any other, from nobody the chain names; then swept
  {
    const pd = await X1.call('getnewaddress', 'private payer');
    await v.shield({ amount: '40' });
    await waitFor(() => v.shieldedOverview().balance >= 39, 60000, 'coins in the private pool');
    const out = await v.unshield({ amount: '12.5', to: pd });
    await waitFor(
      async () => (await X1.call('listtransactions', '*', 100)).some((t) => t.address === pd),
      60000,
      'the private payout listed',
    );
    const t = (await X1.call('listtransactions', '*', 100)).find((r) => r.address === pd);
    assert.strictEqual(t.category, 'receive');
    assert.strictEqual(t.amount, 12.5);
    assert.strictEqual(t.from, null, 'the payer of a private payment is not public');
    assert.strictEqual(t.label, 'private payer');
    assert.ok(t.confirmations >= 1 && t.status === 'confirmed');
    const inBlock = x.chain.getBlock(t.blockheight).txs[t.blockindex];
    assert.ok(inBlock.type === 'shielded' && inBlock.id === t.txid && (!out.id || out.id === t.txid));
    assert.strictEqual(await X1.call('getreceivedbyaddress', pd), 12.5);
    assert.strictEqual((await X1.call('gettransaction', t.txid)).amount, 12.5);
    await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 0, 30000, 'it swept too');
    // coins moved into the pool by someone else, and payments between notes, are nobody's deposit
    const all = await X1.call('listtransactions', '*', 1000, 0, true);
    const privIds = new Set();
    for (let h = 1; h <= x.chain.height; h++)
      for (const y of x.chain.getBlock(h).txs) if (y.type === 'shielded') privIds.add(y.id);
    assert.deepStrictEqual(
      all.filter((r) => privIds.has(r.txid)).map((r) => r.txid),
      [t.txid],
      'only the payout to its address',
    );
    ok(
      'a payment out of the private pool to a deposit address is listed as a deposit (from: null), counted and swept; other private payments are not listed',
    );
  }

  // a deposit that arrives while the sweep of an earlier one is still on its way: both are
  // swept, the second once the first sweep is in a block. (Until 1.9.0 the second stayed on
  // its address until someone paid that address again. Here the node cannot take the first
  // sweep for a moment, as when its mempool is full, so that the order is always this one.)
  {
    const d = await X1.call('getnewaddress', 'twice');
    const send = x.sendSigned.bind(x);
    let held = 0;
    x.sendSigned = (tx) => {
      if (tx.from !== d) return send(tx);
      held++;
      throw new Error('mempool full, try again');
    };
    const first = await V1.call('sendtoaddress', d, '40');
    await waitFor(() => held >= 1, 30000, 'the first sweep to be signed');
    const second = await V1.call('sendtoaddress', d, '2.5');
    // (until the wallet has read its block, it is not a transaction it knows)
    await waitFor(
      () =>
        X1.call('gettransaction', second).then(
          (t) => t.confirmations >= 1,
          () => false,
        ),
      30000,
      'the second deposit in a block',
    );
    const waiting = await X1.call('getbalances');
    assert.strictEqual(waiting.on_deposit_addresses, 42.5, 'both still on the address: the sweep has not gone out');
    x.sendSigned = send;
    await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 0, 30000, 'both deposits swept');
    const mine = (await X1.call('listtransactions', '*', 200, 0, true)).filter(
      (t) => t.category === 'internal' && t.to === d,
    );
    assert.deepStrictEqual(
      mine.map((t) => Math.round((t.amount - (t.fee || 0)) * 1e6) / 1e6).sort((a, b) => a - b),
      [2.5, 40],
      'one sweep for each deposit, each for what the address held',
    );
    assert.ok((await X1.call('gettransaction', first)).confirmations >= 1);
    // and a start of the wallet service looks at every deposit address once: what was left
    // behind for any reason (here: put there while sweeping was held back) is swept then
    x.sendSigned = (tx) => {
      if (tx.from !== d) return send(tx);
      throw new Error('this node refuses it'); // (not a passing reason: the sweep is given up)
    };
    await V1.call('sendtoaddress', d, '7');
    await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 7, 30000, 'a third deposit');
    await sleep(1500);
    assert.strictEqual((await X1.call('getbalances')).on_deposit_addresses, 7, 'its sweep was refused');
    x.sendSigned = send;
    xr.sweepAll = true; // (as after a start)
    await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 0, 30000, 'swept after a start');
    ok(
      'a deposit that arrives while an earlier sweep of its address is on its way is swept too, once that sweep is in a block; after a start every deposit address is looked at once',
    );
  }

  // withdrawals
  const payee = await V1.call('getnewaddress', 'withdrawals');
  {
    const before = (await X1.call('getbalances')).main;
    const id1 = await X1.call('sendtoaddress', payee, '12.345678', 'withdrawal 1', '', false, 'wd-1');
    const again = await X1.call('sendtoaddress', payee, '12.345678', 'withdrawal 1', '', false, 'wd-1');
    assert.strictEqual(again, id1, 'the same request_id gives the same transaction');
    const pend = await X1.call('gettransaction', id1);
    assert.ok(pend.status === 'pending' || pend.status === 'confirmed');
    const id2 = await X1.call('sendmany', '', { [payee]: 1, [N.address]: 2, [V.address]: 3 }, 1, 'batch', [], 'wd-2');
    await waitFor(
      async () =>
        (await X1.call('gettransaction', id2)).confirmations >= 1 &&
        (await X1.call('gettransaction', id1)).confirmations >= 1,
      30000,
      'withdrawals in blocks',
    );
    assert.strictEqual(await V1.call('getreceivedbyaddress', payee), 13.345678, 'paid once, not twice');
    const t1 = await X1.call('gettransaction', id1);
    assert.ok(
      t1.amount === -12.345678 &&
        t1.fee === -0.001 &&
        t1.details[0].comment === 'withdrawal 1' &&
        t1.details[0].request_id === 'wd-1',
    );
    const t2 = await X1.call('gettransaction', id2);
    assert.strictEqual(t2.details.length, 3);
    assert.strictEqual(t2.amount, -6);
    const after = (await X1.call('getbalances')).main;
    assert.strictEqual(
      Math.round((before - after) * 1e6),
      Math.round((12.345678 + 6 + t1.details[0].fee * -1 + -t2.fee) * 1e6),
    );
    await rejects(X1.call('sendtoaddress', payee, 1e9), -6, 'insufficient funds');
    await rejects(X1.call('sendtoaddress', payee, '0.0000001'), -3, 'too many decimals');
    await rejects(X1.call('sendtoaddress', 'umb1xyz', 1), -5, 'bad address');
    await rejects(X1.call('sendtoaddress', payee, -1), -3, 'negative');
    ok(
      'sendtoaddress and sendmany pay once per request_id, with comment, fee and confirmations; bad sends are refused',
    );
  }

  // listsinceblock: what an exchange polls
  {
    const h = x.chain.height;
    const hash = x.chain.getHeader(h).hash;
    const late = await V1.call('sendtoaddress', dep[1], 4);
    await waitFor(
      async () => (await X1.call('listsinceblock', hash)).transactions.some((t) => t.txid === late),
      30000,
      'a new deposit',
    );
    const r = await X1.call('listsinceblock', hash);
    assert.ok(r.transactions.every((t) => t.status !== 'confirmed' || t.blockheight > h));
    assert.ok(r.lastblock.length === 64 && r.lastheight <= x.chain.height);
    const byHeight = await X1.call('listsinceblock', String(h));
    assert.strictEqual(byHeight.transactions.length, r.transactions.length);
    ok('listsinceblock returns what came after a block (by hash or height) and the block to ask from next');
  }

  // restart: the ledger and the request IDs stay, nothing is listed twice
  {
    await waitFor(async () => (await X1.call('getbalances')).on_deposit_addresses === 0, 30000, 'last sweep');
    const count = (await X1.call('listtransactions', '*', 10_000, 0, true)).length;
    xr.stop();
    const xr2 = new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS });
    await xr2.start();
    const X2 = client(xr2.port);
    assert.strictEqual((await X2.call('listtransactions', '*', 10_000, 0, true)).length, count);
    const re = await X2.call('rescanblockchain', 0);
    assert.strictEqual(re.found, 0, 'a rescan finds nothing new');
    assert.strictEqual(
      (await X2.call('listtransactions', '*', 10_000, 0, true)).length,
      count,
      'and lists nothing twice',
    );
    assert.strictEqual(
      await X2.call('sendtoaddress', payee, '12.345678', '', '', false, 'wd-1'),
      (await X2.call('listtransactions', '*', 10_000)).find((t) => t.request_id === 'wd-1').txid,
    );
    assert.strictEqual((await X2.call('listaddresses')).length, 6); // (the main one, three customers', "private payer" and "twice")

    // a crash after signing, before sending: the same transaction goes out at the next start
    xr2.stop();
    const st = JSON.parse(fs.readFileSync(path.join(X.dir, 'walletd', 'state.json'), 'utf8'));
    const signed = x.signAs(x.wallet, { type: 'transfer', to: payee, amount: 2_000_000 });
    st.pending.push({ tx: signed, kind: 'send', requestId: 'crash-1', at: x.chain.height, created: Date.now() });
    fs.writeFileSync(path.join(X.dir, 'walletd', 'state.json'), JSON.stringify(st));
    fs.appendFileSync(
      path.join(X.dir, 'walletd', 'requests.jsonl'),
      JSON.stringify({ id: 'crash-1', txid: signed.id }) + '\n',
    );
    const xr3 = new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS });
    await xr3.start();
    const X3 = client(xr3.port);
    assert.strictEqual(
      await X3.call('sendtoaddress', payee, 2, '', '', false, 'crash-1'),
      signed.id,
      'the retry gets the same txid',
    );
    await waitFor(
      async () => (await X3.call('gettransaction', signed.id)).confirmations >= 1,
      30000,
      'the kept transaction in a block',
    );
    assert.strictEqual(await V1.call('getreceivedbyaddress', payee), 15.345678, 'and it paid once');

    // one that can never go in (its nonce was used meanwhile) is marked failed, not sent again
    xr3.stop();
    const stale = x.signAs(x.wallet, { type: 'transfer', to: payee, amount: 1_000_000 });
    const used = x.signAs(x.wallet, { type: 'transfer', to: payee, amount: 1_500_000 });
    assert.strictEqual(stale.nonce, used.nonce);
    x.sendSigned(used);
    await waitFor(() => x.chain.state.nonce(X.address) >= used.nonce, 30000, 'the other transaction in a block');
    const st2 = JSON.parse(fs.readFileSync(path.join(X.dir, 'walletd', 'state.json'), 'utf8'));
    st2.pending.push({ tx: stale, kind: 'send', at: x.chain.height, created: Date.now() });
    fs.writeFileSync(path.join(X.dir, 'walletd', 'state.json'), JSON.stringify(st2));
    const xr4 = new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS });
    await xr4.start();
    const X4 = client(xr4.port);
    const f = await X4.call('gettransaction', stale.id);
    assert.ok(f.status === 'failed' && /nonce/.test(f.reason) && f.confirmations === 0);
    assert.ok(
      !(await X4.call('listtransactions', '*', 10_000)).some((t) => t.txid === stale.id),
      'not listed as pending',
    );
    ok(
      'after a restart: same ledger and request IDs; a transaction signed before a crash goes out once; a stale one is marked failed',
    );

    // watch-only: the deposit addresses without keys
    const wf = path.join(root, 'watch.txt');
    fs.writeFileSync(wf, dep.join('\n') + '\n');
    const wr = new WalletRpc(x, {
      dir: path.join(root, 'watch'),
      port: 0,
      password: RPC_PASS,
      watch: fs.readFileSync(wf, 'utf8').trim().split('\n'),
    });
    await wr.start();
    const W = client(wr.port);
    const wl = (await W.call('listtransactions', '*', 100)).filter((t) => t.category === 'receive');
    assert.strictEqual(wl.length, 6, 'the same six deposits');
    assert.ok((await W.call('validateaddress', dep[0])).iswatchonly);
    await rejects(W.call('getnewaddress'), -13, 'watch-only: no new addresses');
    await rejects(W.call('sendtoaddress', payee, 1), -13, 'watch-only: no sending');
    assert.ok(!wr.sweepOn);
    await assert.rejects(
      new WalletRpc(x, { dir: path.join(root, 'watch'), port: 0, password: RPC_PASS }).start(),
      /watch-only/,
      'a watch-only folder is not reused with keys',
    );
    wr.stop();
    xr4.stop();
    ok('watch-only: the same deposits from the address list alone; it cannot send or make addresses');
  }

  // backupwallet: a backup of the wallet as one file, into the service's own folder
  {
    const B = require('../src/core/backup');
    const bdir = path.join(root, 'rpc-backups');
    const br = new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS, backupDir: bdir });
    await br.start();
    const K = client(br.port);
    assert.ok((await K.call('help')).includes('backupwallet'));
    const b1 = await K.call('backupwallet');
    const b2 = await K.call('backupwallet', 'nightly');
    const b3 = await K.call('backupwallet', 'nightly');
    assert.ok(b1.verified && b1.address === x.wallet.address && b1.files.includes('founder.keystore.json'));
    assert.ok(b1.files.includes('wallet-meta.json'), 'the deposit addresses handed out are in it');
    assert.ok(b1.files.includes('walletd/requests.jsonl'), 'and the requests already paid');
    assert.equal(new Set([b1.file, b2.file, b3.file]).size, 3, 'never over a file that is there');
    for (const b of [b1, b2, b3]) assert.equal(path.dirname(b.file), bdir, 'only into its own folder');
    assert.match(path.basename(b2.file), /^umbra-backup-umb1[0-9a-f]{8}-\d{8}-\d{6}-nightly\.umbrabackup$/);
    if (process.platform !== 'win32') assert.equal(fs.statSync(b1.file).mode & 0o777, 0o600);
    // what was saved restores: the same wallet, opened by its passphrase, with its deposit addresses
    const back = B.readBackup(b1.file, { passphrase: PASS });
    assert.ok(back.opens === true && back.address === x.wallet.address && back.chainId === x.chainId);
    const fresh = path.join(root, 'rpc-restored');
    B.restoreBackup(fresh, b1.file, { passphrase: PASS });
    assert.deepEqual(
      fs.readFileSync(path.join(fresh, 'wallet-meta.json')),
      fs.readFileSync(path.join(X.dir, 'wallet-meta.json')),
    );
    assert.deepEqual(
      fs.readFileSync(path.join(fresh, 'walletd', 'requests.jsonl')),
      fs.readFileSync(path.join(X.dir, 'walletd', 'requests.jsonl')),
    );
    // a caller chooses a label, never a path
    for (const bad of ['../x', '/tmp/x', 'a b', 'x'.repeat(41), '', 7])
      await rejects(K.call('backupwallet', bad), -32602, `label ${JSON.stringify(bad)}`);
    assert.equal(fs.readdirSync(bdir).length, 3);
    br.stop();
    // (without --rpc-backup-dir: <data>/backups; a watch-only service has no keys to back up)
    assert.equal(
      new WalletRpc(x, { dir: path.join(X.dir, 'walletd'), port: 0, password: RPC_PASS }).backupDir,
      path.join(X.dir, 'backups'),
    );
    const wo = new WalletRpc(x, { dir: path.join(root, 'watch'), port: 0, password: RPC_PASS, watch: [payee] });
    await wo.start();
    await rejects(client(wo.port).call('backupwallet'), -13, 'watch-only: no keys to back up');
    wo.stop();
    ok(
      'backupwallet saves the wallet as one file in its own folder (a label, never a path; never over another file), and that file restores the wallet with its deposit addresses and paid requests',
    );
  }

  // a node catching up does not send (its nonce and balance would be out of date)
  {
    const late = new WalletRpc(o, { dir: path.join(N.dir, 'walletd'), port: 0, password: RPC_PASS });
    await late.start();
    const saved = late._best;
    late._best = () => o.chain.height + 100;
    await rejects(client(late.port).call('sendtoaddress', payee, 1), -28, 'catching up');
    late._best = saved;
    late.stop();
    ok('a node that is catching up refuses to send (-28) until it has every block');
  }

  // hash locks: a payment that waits for a secret (core/htlc.js)
  {
    const or = new WalletRpc(o, { dir: path.join(N.dir, 'walletd'), port: 0, password: RPC_PASS, sweep: false });
    await or.start();
    const O1 = client(or.port);
    const info = await V1.call('getblockchaininfo');
    assert.strictEqual(info.hash_locks, true);
    assert.strictEqual(info.block_seconds, FAST.blockMs / 1000);
    const R = await O1.call('getnewaddress', 'swap'); // an address of the ordinary node's that nothing was ever on
    assert.strictEqual(o.chain.state.bal(R), 0);
    const secret = nodeCrypto.randomBytes(32).toString('hex');
    const hash = nodeCrypto.createHash('sha256').update(Buffer.from(secret, 'hex')).digest('hex');
    const tip = () => V1.call('getblockcount');
    o._explorer(); // this node's explorer index follows new blocks from here on (the validator's is built later, by reading back)

    // what is refused
    await rejects(V1.call('htlclock', N.address, 5, 'abc', (await tip()) + 50), -32602, 'bad hash');
    await rejects(V1.call('htlclock', N.address, 5, hash, await tip()), -32602, 'until in the past');
    await rejects(V1.call('htlclock', 'umb1nope', 5, hash, (await tip()) + 50), -5, 'bad address');
    await rejects(O1.call('htlclock', V.address, 5000, hash, (await tip()) + 50), -6, 'no funds');
    await rejects(V1.call('gethtlc', 'ff'.repeat(32)), -5, 'unknown lock');

    // 1. the validator locks 5 UMB for an empty address of the ordinary node, which claims with that address's key
    const until = (await tip()) + 60;
    const l = await V1.call('htlclock', R, '5', hash, until, 'swap-1');
    assert.ok(/^[0-9a-f]{64}$/.test(l.txid) && /^umb1[0-9a-f]{40}$/.test(l.id) && l.until === until);
    assert.deepStrictEqual(
      await V1.call('htlclock', R, '5', hash, until, 'swap-1'),
      l,
      'the same request_id: the same lock',
    );
    let h;
    await waitFor(
      async () => {
        try {
          h = await O1.call('gethtlc', l.txid); // (another node's view, by the transaction's id)
          return true;
        } catch (_) {
          return false;
        }
      },
      20000,
      'lock in a block',
    );
    assert.strictEqual(h.id, l.id);
    assert.strictEqual(h.state, 'open');
    assert.strictEqual(Number(h.amount), 5);
    assert.strictEqual(h.from, V.address);
    assert.strictEqual(h.to, R);
    assert.strictEqual(h.hash, hash);
    assert.strictEqual(h.until, until);
    assert.ok(h.confirmations >= 1 && h.blocks_left > 0 && h.mine === true && /^[0-9a-f]{64}$/.test(h.blockhash));
    assert.strictEqual((await O1.call('gethtlc', l.id)).txid, l.txid, 'by the lock id too');
    assert.strictEqual(v.chain.state.bal(l.id), 5_000_000, 'the coins sit on the lock');
    // (asked again once the lock is in a block, where it no longer waits at this node: the same answer still)
    assert.deepStrictEqual(
      await V1.call('htlclock', R, '5', hash, until, 'swap-1'),
      l,
      'the same request_id after its block: the same lock',
    );
    const sent = (await V1.call('gettransaction', l.txid)).details || [];
    assert.ok(
      sent.some((d) => d.category === 'send'),
      "the lock is in the sender's list as a payment out",
    );
    await rejects(O1.call('htlcclaim', l.id, 'ab'.repeat(32)), -26, 'wrong secret');
    await rejects(V1.call('htlcrefund', l.id), -26, 'too early to refund');
    const claim = await O1.call('htlcclaim', l.id, secret);
    await waitFor(async () => (await V1.call('gethtlc', l.id)).state === 'claimed', 20000, 'claim in a block');
    h = await V1.call('gethtlc', l.id); // the sender reads the secret from its own node
    assert.strictEqual(h.spend.txid, claim);
    assert.strictEqual((await O1.call('gethtlc', claim)).id, l.id, "found by the claim's id too");
    assert.deepStrictEqual(
      (await O1.call('findhtlcs', hash)).map((x) => x.id),
      [l.id],
      'and by the hash',
    );
    assert.strictEqual(h.spend.secret, secret);
    assert.ok(h.spend.confirmations >= 1 && h.blocks_left === 0);
    await waitFor(() => o.chain.state.bal(R) === 4_999_000, 20000, 'the claim paid, less its own fee');
    const got = await O1.call('listtransactions', '*', 100);
    assert.ok(
      got.some((t) => t.txid === claim && t.category === 'receive' && Number(t.amount) === 5 && t.address === R),
      'listed as received',
    );
    assert.strictEqual(v.chain.state.bal(l.id), 0);
    await rejects(O1.call('htlcclaim', l.id, secret), -26, 'already claimed');

    // 2. a lock nobody claims goes back to its sender once it has ended
    const before = v.chain.state.bal(V.address);
    const until2 = (await tip()) + 8;
    const l2 = await V1.call('htlclock', N.address, 3, hash, until2);
    await waitFor(async () => (await tip()) + 1 >= until2, 30000, 'the lock ends');
    assert.strictEqual((await V1.call('gethtlc', l2.id)).state, 'open');
    await rejects(O1.call('htlcclaim', l2.id, secret), -26, 'too late to claim');
    const back = await V1.call('htlcrefund', l2.txid);
    await waitFor(async () => (await O1.call('gethtlc', l2.id)).state === 'refunded', 20000, 'refund in a block');
    h = await O1.call('gethtlc', l2.id);
    assert.strictEqual(h.spend.txid, back);
    assert.strictEqual(h.spend.secret, undefined);
    assert.ok(v.chain.state.bal(V.address) >= before - 2 * 1000, 'the 3 UMB came back (fees and rewards aside)');
    assert.deepStrictEqual((await V1.call('listhtlcs')).map((x) => x.state).sort(), ['claimed', 'refunded']);
    // the explorer shows the same without the wallet RPC, on a node that followed the blocks and on one that reads back
    for (const [who, e] of [
      ['followed', o],
      ['read back', v],
    ]) {
      const page = e.publicAddress(l.id);
      assert.deepStrictEqual(
        [page.hashLock.state, page.hashLock.to, page.hashLock.amount, page.hashLock.secret, page.hashLock.closedBy],
        ['claimed', R, 5, secret, claim],
        who,
      );
      const c = e.publicTx(claim);
      assert.deepStrictEqual(
        [c.type, c.to, c.amount, c.data.lock, c.data.secret],
        ['htlc_claim', R, 5, l.id, secret],
        who,
      );
      assert.ok(
        e.publicAddress(V.address).txs.some((t) => t.id === claim && t.direction === 'none'),
        `${who}: the claim is on the sender's page too`,
      );
      assert.ok(
        e.publicAddress(R).txs.some((t) => t.id === claim && t.direction === 'in'),
        `${who}: and paid the recipient`,
      );
      const r = e.publicTx(back);
      assert.deepStrictEqual([r.type, r.to, r.amount, r.data.lock], ['htlc_refund', V.address, 3, l2.id], who);
      assert.strictEqual(e.publicAddress(l2.id).hashLock.state, 'refunded', who);
      assert.deepStrictEqual(e.publicAddress(V.address).hashLocks, [], who);
    }
    assert.deepStrictEqual(await V1.call('listhtlcs', true), []);

    // 3. the index is on disk: a restarted RPC still answers for closed locks
    or.stop();
    const or2 = new WalletRpc(o, { dir: path.join(N.dir, 'walletd'), port: 0, password: RPC_PASS, sweep: false });
    await or2.start();
    const again = await client(or2.port).call('gethtlc', l.txid);
    assert.strictEqual(again.spend.secret, secret);
    assert.strictEqual(again.state, 'claimed');
    or2.stop();
    ok(
      'hash locks: lock, claim with the secret from an empty wallet (the fee comes out of the claim), the sender reads the secret from its own node; a lock nobody claims is refunded after its end and not before; wrong secrets and late claims are refused; closed locks are still answered for after a restart',
    );
  }

  // the files are the owner's only
  if (process.platform !== 'win32') {
    for (const f of ['state.json', 'ledger.jsonl', 'addresses.jsonl', 'requests.jsonl'])
      assert.strictEqual(
        fs.statSync(path.join(N.dir, 'walletd', 'htlc.jsonl')).mode & 0o077,
        0,
        'htlc.jsonl owner-only',
      );
    for (const f of ['state.json', 'ledger.jsonl', 'addresses.jsonl', 'requests.jsonl'])
      assert.strictEqual(fs.statSync(path.join(X.dir, 'walletd', f)).mode & 0o077, 0, f + ' owner-only');
    ok("the RPC's files are readable by their owner only");
  }

  vr.stop();
  for (const e of [v, x, o]) e.stop();
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} wallet RPC checks passed.`);
  setTimeout(() => process.exit(0), 300);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
