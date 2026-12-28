'use strict';
/*
 * Multi-node network test: starts real Umbra nodes on localhost TCP ports and checks
 * BFT consensus, sync, fault tolerance, slashing, tunnels and the faucet.
 * Run: npm run test:network
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnHelper } = require('./vpn-helper');
const { VpnController } = require('../src/vpn/controller');
const { Chain, DECIMALS, PARAMS, signVote, signTx } = require('../src/core/chain');
const SH = require('../src/core/shielded');
const Z = require('../src/zk/transfer');
const { Keystore } = require('../src/core/wallet');

const PASS = 'network test passphrase';
const BASE = 27440 + Math.floor(Math.random() * 400);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-net-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for: ' + what);
}

const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };
const UNSTAKE_WAIT = 40; // blocks that unstaked coins wait on this test network (ten seconds)

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);

  // 1. "Ceremony": four operators make their own wallets; founder = operator 0.
  const ops = [];
  for (let i = 0; i < 4; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-nettest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i === 1 || i === 2 ? { endpoint: `127.0.0.1:${BASE + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: {
      serviceEpoch: 20,
      serviceGrace: 3,
      features: [
        'shared-accounts',
        'memos',
        'shielded',
        'proposer-rotation',
        'strict-blocks',
        'unstake-wait',
        'key-leaves',
        'pay-leaves',
        'faster-proofs',
      ],
      unbondingBlocks: UNSTAKE_WAIT, // (21 days' worth on a real network)
      stateTreeBits: 20, // a million buckets in the state tree, as a network made with make-genesis.js has
    },
  });

  const nodes = [];
  const serverCalls = [];
  const fakeServerExec = async (cmd, args, input) => {
    serverCalls.push({ cmd, args, input });
    return cmd === 'ip' ? 'default via 192.0.2.1 dev eth0 proto dhcp' : '';
  };
  async function startNode(i, extra = {}) {
    if (i === 3) extra = { dailyLimitGb: 5e-7, cover: 'low', ...extra }; // 500 bytes a day: over at once
    if (i === 1 || i === 2) extra = { vpnServer: { enabled: true, port: 51820 + i }, ...extra };
    if (i === 1)
      extra = {
        ws: { host: '127.0.0.1', port: BASE + 60, path: '/static/t3st' },
        publicUrl: `ws://127.0.0.1:${BASE + 60}/static/t3st`,
        ...extra,
      };
    if (i === 0) extra = { faucet: { amountUmb: 1000 }, api: { port: BASE + 50, host: '127.0.0.1' }, ...extra };
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      vpnServerExec: fakeServerExec,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
        ...extra,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes[i] = e;
    return e;
  }
  for (let i = 0; i < 4; i++) await startNode(i);
  const live = () => nodes.filter((x) => x && x.running);

  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 2), 40000, 'peers to connect');
  ok('4 validator nodes connected over TCP with ML-KEM + ML-DSA handshakes');

  await waitFor(() => nodes.every((e) => e.chain.height >= 5), 40000, 'height 5 on all nodes');
  const h5 = nodes.map((e) => e.chain.getBlock(5).hash);
  assert.ok(h5.every((x) => x === h5[0]));
  assert.ok([1, 2, 3, 4, 5].every((h) => nodes[0].chain.getBlock(h).commit.sigs.length >= 3));
  ok('BFT consensus: all nodes committed identical blocks, each with >2/3-stake precommit certificates');

  // 1b. a node over its daily bandwidth limit (network/bandwidth.js) stops its cover traffic
  // and refuses new tunnels, but goes on voting: blocks keep its signature
  {
    const lim = nodes[3];
    await waitFor(() => lim.budget && lim.budget.level === 'over', 30000, 'node 3 over its daily limit');
    assert.ok(lim.p2p.quiet && lim.mesh.refuseTunnels && !lim.cover.enabled, 'cover off, no new tunnels');
    const from = lim.chain.height;
    // (on the node the signatures are read from too: it can be a block behind the other)
    await waitFor(
      () => lim.chain.height >= from + 3 && nodes[0].chain.height >= from + 3,
      40000,
      'blocks after the limit',
    );
    const signed = [from + 1, from + 2, from + 3].filter((h) =>
      nodes[0].chain.getBlock(h).commit.sigs.some((x) => x.v === lim.wallet.address),
    ).length;
    assert.ok(signed >= 1, 'the node over its limit still signs blocks');
    assert.ok(fs.existsSync(path.join(lim.dir, 'bandwidth.json')) || lim.budget.used > 0);
    assert.match(String(lim.overview().network.bandwidth.level), /over/);
    // a webhost over its limit answers a tunnel request with "busy" at once
    const host = nodes[1];
    const sent = [];
    host.mesh.refuseTunnels = true;
    await host.mesh._direct('tun-open', { sid: 'ab'.repeat(16) }, { id: 'x', send: (t, d) => sent.push([t, d]) });
    host.mesh.refuseTunnels = false;
    assert.deepEqual(sent, [['tun-busy', { sid: 'ab'.repeat(16) }]]);
    ok(
      `daily bandwidth limit: a node over its limit turns cover traffic and chaff off and refuses new tunnels (answering "busy"), and still signs blocks (${signed} of the next 3)`,
    );
  }

  // 2. a transaction gossiped from one node lands everywhere
  const friend = 'umb1' + 'ab'.repeat(20);
  nodes[0].send({ to: friend, amount: 1234 });
  await waitFor(
    () => nodes.every((e) => e.chain.state.bal(friend) === 1234 * DECIMALS),
    20000,
    'transfer to propagate',
  );
  ok('transaction gossiped from node 0 was included and applied on every node');

  // 2a. A transaction's ID doesn't cover its signature. A peer that gets hold of a pending
  // payment can send copies with a broken signature ahead of it: the nodes that take such a
  // copy must not treat it as the payment (they would never fetch the real one, and would
  // refuse every block that includes it).
  {
    const { encodeTx, encodeBatch } = require('../src/core/txcodec');
    const w = nodes[0].wallet;
    const real = signTx(
      {
        type: 'transfer',
        to: friend,
        amount: 7 * DECIMALS,
        nonce: nodes[0].chain.nextNonce(w.address),
        fee: PARAMS.MIN_FEE,
      },
      w,
      genesis.chainId,
      { withPubKey: false },
    );
    const sigBytes = Buffer.from(real.sig, 'base64');
    sigBytes[40] ^= 1;
    const broken = { ...real, sig: sigBytes.toString('base64') };
    assert.equal(broken.id, real.id);
    // as a peer would send it: an unasked batch on the relay
    for (const e of nodes.slice(1)) {
      const peer = [...e.p2p.peers.values()][0];
      e.relay.onBatch(peer, encodeBatch([encodeTx(broken)]));
      assert.ok(e._findTx(real.id), 'held until its signature has been looked at');
    }
    await waitFor(() => nodes.slice(1).every((e) => !e._findTx(real.id)), 5000, 'the broken copies to be dropped');
    // (and one that is still unchecked when a block needs it is checked there and then)
    const again = { ...broken };
    nodes[1]._remember([again]);
    assert.ok(nodes[1]._findTx(real.id) === again && !nodes[1]._usable(again) && !nodes[1]._findTx(real.id));
    nodes[0].chain.submitTx(real);
    await waitFor(
      () => nodes.every((e) => e.chain.state.bal(friend) === (1234 + 7) * DECIMALS),
      20000,
      'the real payment to get in everywhere',
    );
    const top = Math.max(...nodes.map((e) => e.chain.height));
    assert.ok(
      nodes.every((e) => e.chain.height >= top - 1),
      'no node fell behind',
    );
    ok(
      'copies of a pending payment with a broken signature, sent to three validators ahead of it, were dropped; the real payment got into a block and every node followed',
    );
  }

  // 2b. private payments: proved on one node, checked by the others on worker threads,
  // found by the recipient's wallet on another node
  {
    const addr = (i) => nodes[i].shieldedOverview().address;
    const paid = await nodes[0].shield({ amount: 250, to: addr(1), memo: 'over the network' });
    await waitFor(
      () => nodes.every((e) => e.chain.state.zk.count === 2),
      30000,
      'the private payment in a block everywhere',
    );
    await waitFor(() => nodes[1].shieldedOverview().balance === 250, 10000, "the recipient's wallet to find its note");
    assert.equal(nodes[1].shieldedOverview().notes[0].memo, 'over the network');
    // a payment between notes, from a one-time sender, gossiped from node 1
    const h0 = nodes[0].chain.height;
    await nodes[1].sendShielded({ to: addr(2), amount: 100, memo: 'second hop' });
    await waitFor(() => nodes[2].shieldedOverview().balance === 100, 30000, 'the second private payment to arrive');
    await waitFor(() => nodes.every((e) => e.chain.state.zk.count === 4), 10000, 'every node to have both payments');
    // (its one note covered the payment: a one-note payment, fee 0.0625 UMB)
    assert.equal(Math.round(nodes[1].shieldedOverview().balance * 1e6), 149_937_500);
    assert.equal(nodes[3].chain.state.zk.pool, Math.round(249.9375 * DECIMALS));
    assert.equal(nodes[3].shieldedOverview().balance, 0, 'a node that was not paid sees nothing');
    const blk = (() => {
      for (let h = nodes[0].chain.height; h > h0; h--) {
        const b = nodes[0].chain.getBlock(h);
        if (b.txs.some((x) => x.type === 'shielded')) return b;
      }
    })();
    const tx = blk.txs.find((x) => x.type === 'shielded');
    assert.ok(tx.amount === undefined && tx.to === undefined && !nodes[0].chain.state.nonces.has(tx.from));
    assert.ok(nodes.every((e) => e.chain.getBlock(blk.height).hash === blk.hash));
    // what a node does with a private payment a peer sends it: the proof is checked on a
    // worker thread; a bad one gets the peer cut off, a good one goes to the mempool and on
    const byHand = (garbage) => {
      const ch = nodes[0].chain;
      const rnd = (k) => require('crypto').randomBytes(k);
      const ref = SH.ringsFor(ch.state.zk.sealed - 1, ch.state.zk.sealed)[0];
      const plan = Z.planTransfer({ outputs: [{ value: 5 * DECIMALS, owner: rnd(32) }] });
      const data = {
        nf: plan.nf.map((x) => x.toString('hex')),
        cm: plan.cm.map((x) => x.toString('hex')),
        rings: [ref, ref],
        enc: [rnd(SH.ENC_BYTES).toString('base64'), rnd(SH.ENC_BYTES).toString('base64')],
      };
      const w = nodes[0].wallet;
      const fields = {
        type: 'shielded',
        amount: 5 * DECIMALS + SH.MIN_FEE,
        fee: SH.MIN_FEE,
        nonce: ch.nextNonce(w.address),
        timestamp: Date.now(),
        data,
      };
      const ring = SH.ringOf(ch.state, ref[0], ref[1]);
      data.proof = garbage
        ? rnd(SH.PROOF_BYTES()).toString('base64')
        : Z.proveTransfer(SH.stmt(), {
            inputs: plan.ins,
            outputs: plan.outs,
            rings: [ring, ring],
            pin: fields.amount,
            pout: SH.MIN_FEE,
            message: SH.bindingOf({ ...fields, from: w.address }, genesis.chainId),
          }).proof.toString('base64');
      return signTx(fields, w, genesis.chainId, { withPubKey: false });
    };
    let cut = null;
    const stranger = { remoteHost: '203.0.113.9', close: (why) => (cut = why) };
    const junk = byHand(true);
    nodes[2]._admit(JSON.parse(JSON.stringify(junk)), stranger);
    await waitFor(() => cut !== null, 20000, 'the sender of a bad proof to be cut off');
    assert.match(cut, /invalid proof/);
    assert.ok(nodes[2].zkPool.started, 'the proof was checked on a worker thread');
    assert.ok(!nodes[2].chain.mempool.has(junk.id) && nodes[2].zkBanned.get('203.0.113.9') > Date.now());
    const good = byHand(false);
    nodes[2]._admit(JSON.parse(JSON.stringify(good)), stranger); // still shut out: not even looked at
    await sleep(1500);
    assert.ok(!nodes[2].chain.mempool.has(good.id) && SH.proofKnown(nodes[2].chain.state, good.id) === null);
    nodes[2]._admit(JSON.parse(JSON.stringify(good)), { remoteHost: '198.51.100.7', close() {} });
    await waitFor(
      () => nodes.every((e) => e.chain.state.zk.count === 6),
      30000,
      'a private payment that arrived from a peer to be included',
    );
    assert.equal(SH.proofKnown(nodes[2].chain.state, good.id), true);
    // Several in a row from one account. Each is made in a tenth of a second, faster than the
    // other nodes check the one before it, and each can only go in after the one before it:
    // every one of them still reaches a block (a node holds the later ones until their turn).
    {
      const k = require('../src/core/hd').shieldedKeys({ seed: require('crypto').randomBytes(32), alg: 'ml-dsa-65' });
      const nobody = require('../src/core/shielded-wallet').encodeAddress(
        Z.ownerOf(Buffer.from(k.spend)),
        k.kem.publicKey,
      );
      const count0 = nodes[0].chain.state.zk.count;
      const t0 = Date.now();
      for (let i = 0; i < 6; i++) await nodes[3].shield({ amount: 1, to: nobody });
      const made = Date.now() - t0;
      await waitFor(
        () => nodes.every((e) => e.chain.state.zk.count === count0 + 12),
        20000,
        'six payments in a row from one account to reach a block on every node',
      );
      assert.ok(made < 6000, `six proofs took ${made} ms`);
    }
    ok(
      `private payments over the network: a ${Math.round(JSON.stringify(tx).length / 1024)} KB transaction made on one node (proof in ${(paid.proveMs / 1000).toFixed(1)} s), included in a block and found by the recipient's wallet on another node; a second payment between notes shows no sender, recipient or amount; a payment arriving from a peer has its proof checked on a worker thread, and a peer that sends a bad proof is cut off; six payments made one right after another by one account all reach a block`,
    );
  }

  // 3. one validator (25% stake) goes offline: chain keeps going
  nodes[3].stop();
  nodes[3].running = false;
  let base = nodes[0].chain.height;
  await waitFor(() => live().every((e) => e.chain.height >= base + 4), 60000, 'progress with 3/4 online');
  ok(
    `one validator offline (25% of stake): chain kept finalizing (#${base} -> #${nodes[0].chain.height}), skipping its turns via round changes`,
  );

  // 4. two offline (50%): chain must halt rather than fork
  nodes[2].stop();
  nodes[2].running = false;
  await sleep(1500);
  base = nodes[0].chain.height;
  await sleep(6000);
  assert.ok(nodes[0].chain.height <= base + 1 && nodes[1].chain.height <= base + 1);
  ok('half the stake offline: no block finalized without a 2/3 quorum (safety over liveness)');

  // 5. they come back, sync and the chain resumes
  await startNode(2);
  await startNode(3);
  base = nodes[0].chain.height;
  await waitFor(() => nodes.every((e) => e.running && e.chain.height >= base + 3), 60000, 'recovery');
  const hh = Math.min(...nodes.map((e) => e.chain.height));
  assert.ok(nodes.every((e) => e.chain.getBlock(hh).hash === nodes[0].chain.getBlock(hh).hash));
  ok(`restarted validators re-verified their saved chain, synced and consensus resumed (#${nodes[0].chain.height})`);

  // 6. a customer LIGHT wallet (headers + proofs only, outbound only) joins late
  const cdir = path.join(root, 'customer');
  const helperCalls = [];
  const confDir = path.join(root, 'wgconf');
  const helper = new VpnHelper({
    confDir,
    exec: async (cmd, args, input) => {
      helperCalls.push({ cmd, args, input });
      return '';
    },
  });
  // the customer knows ONLY the disguised entrance of node 1 (as if Apache2 served it on 443)
  const cust = new LightEngine(cdir, {
    network: {
      genesis,
      seeds: [`ws://127.0.0.1:${BASE + 60}/static/t3st`],
      blockMs: FAST.blockMs,
      lightPollMs: 500,
      meshTickMs: 100000,
    },
    // (every node of this test is on this computer; the wallet's VPN treats that address as
    // any other, so that it has to route it around the tunnel as it would a real one)
    vpnController: new VpnController({ helper, local: () => false }),
    // coins wait ten seconds on this network, so a header would be trusted for under seven:
    // this wallet gets ten minutes (the wallet after it shows what happens without)
    trustWindowMs: 10 * 60_000,
  });
  await cust.init();
  cust.setup(PASS);
  await waitFor(
    () => cust.lc.height >= nodes[0].chain.height - 1 && cust.accountHeight > 0,
    30000,
    'light wallet sync',
  );
  assert.ok(cust.p2p.peerList().some((p) => p.disguised));
  // it was ~60 blocks behind when it joined: it asked for the newest block, checked that
  // against the validators it knew from genesis, and read only the few headers made since
  assert.equal(cust.lc.trusted.hash, nodes[0].chain.getBlock(cust.lc.height).hash);
  const caughtUp = cust.events.find((e) => /in one step/.test(e.text));
  assert.ok(caughtUp, 'caught up in one step');
  assert.ok(
    cust.lc.headers.length < cust.lc.height / 2,
    `${cust.lc.headers.length} headers read for #${cust.lc.height}`,
  );
  ok(
    `light wallet joined through the disguised WebSocket entrance, caught up to #${cust.lc.height} in one step (${cust.lc.headers.length - 1} headers read, each checked by its commit) and verified its account by Merkle proof`,
  );

  // 6a. a light wallet that comes later than its trust lasts: here, any new one, as this
  // network's genesis is older than the window (two thirds of the ten-second unstaking wait).
  // It follows nothing until it is given a checkpoint; a wrong one is not used.
  {
    const late = new LightEngine(path.join(root, 'customer-late'), {
      network: {
        genesis,
        seeds: [`127.0.0.1:${BASE + 2}`],
        blockMs: FAST.blockMs,
        lightPollMs: 500,
        meshTickMs: 100000,
      },
    });
    await late.init();
    late.setup(PASS);
    await waitFor(
      () => late.trustStatus().needsCheckpoint && late.p2p.peers.size > 0,
      15000,
      'the wallet to ask for a checkpoint',
    );
    await sleep(1500);
    assert.equal(late.lc.height, 0, 'it took no header');
    assert.ok(late.events.some((e) => /needs a checkpoint/.test(e.text)));
    const at = nodes[2].chain.height - 2;
    const wrong = `${at}:${nodes[2].chain.getHeader(at - 1).hash}`;
    late.useCheckpoint(wrong);
    await waitFor(() => late.trustStatus().problem, 15000, 'the wrong checkpoint to be refused');
    assert.match(late.trustStatus().problem, /No node connected has a block/);
    assert.ok(late.p2p.peers.size > 0, 'the node that sent the real block was not cut off');
    assert.equal(late.lc.height, 0);
    const good = `${at}:${nodes[2].chain.getHeader(at).hash}`;
    late.useCheckpoint(good);
    // (its account is proved once per poll, every two blocks here: "following" is the newest
    // header with the account proved no more than a poll behind it. Asking for the two to be
    // equal at the moment of looking depended on how the wallet's clock fell against the
    // blocks, and now and then never came true.)
    await waitFor(
      () =>
        late.lc.height >= nodes[0].chain.height - 1 &&
        late.accountHeight > at &&
        late.accountHeight >= late.lc.height - 2,
      30000,
      'the wallet to follow from the checkpoint',
    );
    assert.equal(late.lc.trusted.hash, nodes[0].chain.getHeader(late.lc.height).hash);
    assert.equal(late.trustStatus().needsCheckpoint, false);
    assert.ok(late.lc.headers[0].height === at, 'nothing older than the checkpoint is kept');
    late.stop();
    ok(
      `a new light wallet on a network older than its trust window took no header until it was given a checkpoint: a wrong one ("${wrong.slice(0, 10)}…") was refused without cutting off the node, the right one was fetched from a node, checked against its hash, and followed to #${late.lc.height}`,
    );
  }

  // 6b. a full node that catches up from the genesis, told which block to expect at a height
  // ("--trust height:hash"): with the right one it follows; with another one it stops there
  // and drops the node that sent it, and a node whose stored chain differs does not start
  {
    const at = 20;
    const real = nodes[0].chain.getHeader(at).hash;
    const fresh = async (name, hash) => {
      const dir = path.join(root, name);
      new Keystore(dir).create(PASS);
      const e = new UmbraEngine(dir, {
        mode: 'network',
        blockMs: FAST.blockMs,
        network: {
          genesis,
          port: BASE + 70 + (name === 'trusting' ? 0 : 1),
          host: '127.0.0.1',
          seeds: [`127.0.0.1:${BASE + 3}`],
          timeouts: FAST.timeouts,
          blockMs: FAST.blockMs,
          listen: false,
          trust: `${at}:${hash}`,
        },
      });
      await e.init();
      e.unlock(PASS);
      return e;
    };
    const good = await fresh('trusting', real);
    await waitFor(
      () => good.chain.height >= nodes[0].chain.height - 2,
      30000,
      'a node told the right block to catch up',
    );
    const other = await fresh('misled', 'ab'.repeat(32));
    await waitFor(
      () => other.events.some((e) => /another hash than the one this node was told/.test(e.text)),
      30000,
      'the other block to be refused',
    );
    await sleep(1000);
    assert.equal(other.chain.height, at - 1, 'it took nothing from that height on');
    await good.stop();
    await other.stop();
    const again = new UmbraEngine(path.join(root, 'trusting'), {
      mode: 'network',
      network: {
        genesis,
        port: BASE + 72,
        host: '127.0.0.1',
        seeds: [],
        listen: false,
        trust: `${at}:${'cd'.repeat(32)}`,
      },
    });
    await again.init();
    assert.throws(() => again.unlock(PASS), /has another block at #20 than the one this node was told to expect/);
    ok(
      `a full node catching up from the genesis with --trust ${at}:<hash> followed the chain when the hash was the block's, stopped at #${at - 1} and dropped the node when it was not, and a node whose stored chain differs from it would not start`,
    );
  }

  // link shaping on the disguised link: what an observer of the HTTPS stream gets to see
  {
    const link = [...cust.p2p.peers.values()].find((p) => p.shaped);
    assert.ok(link, 'the disguised link is shaped (both ends understand padding and chaff)');
    const sizes = [];
    const write = link.socket.write.bind(link.socket);
    link.socket.write = (buf) => {
      sizes.push(buf.length);
      return write(buf);
    }; // each write = one encrypted frame
    const chaffBefore = link.coverOut;
    link.send('getstatus', {}); // a tiny real message
    await new Promise((r) => {
      setTimeout(r, 3000);
    }); // the link sits idle apart from that
    link.socket.write = write;
    const classes = new Set([1024, 2048, 3072, 4096, 8192, 12288, 16384]);
    const odd = sizes.filter((n) => !classes.has(n - 4 - 16) && (n - 4 - 16) % 16384 !== 0); // length prefix + GCM tag around the padded frame
    assert.deepEqual(odd, [], `frames outside the size classes: ${odd.join(', ')}`);
    assert.ok(sizes.length >= 3, `only ${sizes.length} frames in 3 s: chaff should keep an idle link busy`);
    assert.ok(link.coverOut > chaffBefore);
    const plain = [...nodes[0].p2p.peers.values()].find((p) => !p.shaped);
    assert.ok(plain, 'ordinary TCP links between validators are not shaped (no cost there)');
    ok(
      `link shaping: on the disguised link every frame is padded to a size class (${[...new Set(sizes.map((n) => n - 20))].sort((a, b) => a - b).join(', ')} bytes) and an idle link still carries chaff (${sizes.length} frames in 3 s); validator TCP links are left alone`,
    );
  }

  // 7. testnet faucet, seen by the light wallet through proofs
  cust.requestFaucet();
  await waitFor(() => cust.account.b === 1000 * DECIMALS, 30000, 'faucet');
  cust.requestFaucet();
  await sleep(3000);
  assert.equal(nodes[0].chain.state.bal(cust.wallet.address), 1000 * DECIMALS);
  const friend2 = 'umb1' + 'cd'.repeat(20);
  cust.send({ to: friend2, amount: 10 });
  await waitFor(() => nodes[0].chain.state.bal(friend2) === 10 * DECIMALS, 30000, 'light wallet transfer');
  ok('faucet paid 1,000 test UMB once; the light wallet saw it by proof and sent a transaction the network accepted');

  // 0.6.0 wallet features in a light wallet: everything it shows is verified by proof
  {
    await waitFor(
      () => cust.upgrades().features.filter((f) => f.state === 'active').length === 9,
      30000,
      'upgrade status by proof',
    );
    const req = cust.newReceiveAddress({ label: 'from node 0' });
    nodes[0].payRequest({ request: req.uri, amount: 5, note: 'paid from a full node' });
    await waitFor(() => cust.receiveAddresses().addresses[1].balance === 5, 30000, 'receive address balance by proof');
    const outside = 'umb1' + 'ef'.repeat(20);
    cust.sendFrom({ fromIndex: 1, to: outside, amount: 2 });
    await waitFor(() => nodes[0].chain.state.bal(outside) === 2 * DECIMALS, 30000, 'payment signed by the receive key');
    const made = cust.sharedCreate({ members: [cust.wallet.address, nodes[0].wallet.address], need: 2, amount: 100 });
    await waitFor(
      () => {
        const x = cust.sharedAccounts().accounts[0];
        return x && x.exists && x.balance === 100;
      },
      30000,
      'shared account by proof',
    );
    cust.sharedPropose({ account: made.account, to: outside, amount: 40 });
    await waitFor(() => (cust.sharedAccounts().accounts[0].open || []).length === 1, 30000, 'open proposal by proof');
    nodes[0].sharedApprove({ account: made.account, id: 1 });
    await waitFor(() => cust.sharedAccounts().accounts[0].balance === 60, 30000, 'approved payment by proof');
    assert.equal(nodes[0].chain.state.bal(outside), 42 * DECIMALS);
    const notes = nodes[0].notes();
    assert.equal(notes.notes.length, 0, "the note was for the light wallet's address, not the node's");
    ok(
      'light wallet: upgrade status, a receive address paid with a private note, a payment signed by that address, and a 2-of-2 shared account (created, proposed, approved by a full node) all seen by Merkle proof',
    );
  }

  // private payments in a light wallet. It holds no blocks, so a node sends it the records of
  // private payments; everything it is sent is checked against the state tree
  {
    const micro = (x) => Math.round(x * 1e6);
    const pv = () => cust.shieldedOverview();
    await waitFor(() => pv().synced, 30000, 'the light wallet to read the private pool');
    const v = pv();
    assert.ok(v.on && v.available && v.light && v.address.startsWith('uz1'));
    assert.deepEqual([v.since, v.balance, v.pool.notes], [9, 0, 18], 'a new wallet begins at the pool as it found it');
    // coins from its public balance into a private note of its own
    const pub0 = cust.account.b;
    const r1 = await cust.shield({ amount: 50 });
    await waitFor(() => pv().balance === 50, 30000, 'the light wallet to find its own note');
    assert.equal(
      nodes[0].chain.state.bal(cust.wallet.address),
      pub0 - 50.025 * DECIMALS,
      'the amount and a fee of 0.025 UMB',
    );
    assert.deepEqual([r1.notes, r1.places, r1.fee], [0, 0, 0.025], 'coins moved in spend no note');
    // a full node pays the light wallet's private address
    await nodes[1].sendShielded({ to: v.address, amount: 30, memo: 'to a light wallet' });
    await waitFor(() => pv().balance === 80, 30000, 'a private payment from a full node to reach the light wallet');
    assert.ok(pv().notes.some((x) => x.memo === 'to a light wallet' && x.value === 30));
    // the ring it would use is, byte for byte, the one full nodes check proofs against
    {
      await waitFor(() => pv().synced, 10000, 'the light wallet to be up to date');
      const sealed = cust._shxView().notes;
      assert.ok(sealed >= 10 && sealed <= nodes[0].chain.state.zk.sealed);
      assert.ok((await cust._shxRing(0, sealed)).equals(SH.ringOf(nodes[0].chain.state, 0, sealed)));
    }
    // the light wallet pays a full node's private address, from a one-time sender
    const r2 = await cust.sendShielded({
      to: nodes[3].shieldedOverview().address,
      amount: 60,
      memo: 'from a light wallet',
    });
    assert.deepEqual([r2.notes, r2.places], [2, 2]);
    await waitFor(
      () => nodes[3].shieldedOverview().balance === 60,
      30000,
      'the full node to be paid by the light wallet',
    );
    assert.equal(nodes[3].shieldedOverview().notes[0].memo, 'from a light wallet');
    await waitFor(() => micro(pv().balance) === 19_900_000 && pv().pending === 0, 30000, "the light wallet's change");
    // and out to a public address
    const outAddr = 'umb1' + '9a'.repeat(20);
    await cust.unshield({ amount: 5, to: outAddr });
    await waitFor(() => nodes[0].chain.state.bal(outAddr) === 5 * DECIMALS, 30000, 'coins leaving to a public address');
    // (one note covered it: a one-note payment, fee 0.0625 UMB)
    await waitFor(() => micro(pv().balance) === 14_837_500, 30000, 'the light wallet after moving coins out');
    await waitFor(
      () => pv().history.every((h) => h.height > 0 && !h.waiting),
      10000,
      'every payment to show its block',
    );
    assert.deepEqual(
      pv().history.map((h) => h.kind),
      ['made public', 'sent privately', 'made private'],
    );
    {
      // its ledger view shows of each private payment what is public, and nothing else
      const hist = pv().history;
      const seen = async (h) => (await cust.block({ height: h.height })).txs.find((x) => x.id === h.tx);
      const moved = await seen(hist[2]);
      assert.deepEqual(
        [moved.type, moved.from, moved.amount, moved.data.publicIn, moved.data.places, moved.data.private],
        ['shielded', cust.wallet.address, 50.025, 50.025, 0, true],
      );
      const between = await seen(hist[1]);
      assert.deepEqual(
        [between.from, between.to, between.amount, between.data.publicIn, between.data.publicOut],
        [null, null, 0, 0, 0],
      );
      assert.equal(between.data.proofBytes, null); // (its size went with the proof)
      // (a wallet is sent blocks without the proofs: it checks each payment against the block's
      // transaction root, which covers a proof by its hash)
      assert.ok(between.data.proofRemoved && moved.data.proofRemoved);
    }
    ok(
      `private payments in a light wallet: it made 50 UMB private (proof in ${(r1.proveMs / 1000).toFixed(1)} s), was paid by a full node, paid a full node and moved coins out, with records and rings it checked against the state tree`,
    );

    // nodes that lie about the records: one changed bit and the wallet drops them, crediting nothing
    let lies = 0;
    const lying = function (t, d, p) {
      const honest = Object.getPrototypeOf(this)._shServe;
      if (t !== 'getnotes') return honest.call(this, t, d, p);
      const send = p.send;
      p.send = (type, body) => {
        if (body.recs) {
          const raw = Buffer.from(body.recs, 'base64');
          raw[raw.length - 20] ^= 1; // in the hash of the newest payment's second encrypted note
          body = { ...body, recs: raw.toString('base64') };
          lies++;
        }
        return send.call(p, type, body);
      };
      try {
        return honest.call(this, t, d, p);
      } finally {
        p.send = send;
      }
    };
    for (const e of nodes) e._shServe = lying;
    const before = pv().balance;
    await nodes[1].sendShielded({ to: v.address, amount: 1, memo: 'while the nodes lie' });
    await waitFor(
      () => cust.events.some((e) => /sent private-payment records that don't match the chain/.test(e.text)),
      60000,
      'the light wallet to notice the changed record',
    );
    await sleep(1500);
    assert.ok(lies >= 2 && pv().balance === before && !pv().synced);
    for (const e of nodes) delete e._shServe; // honest again
    await waitFor(
      () => micro(pv().balance) === micro(before + 1) && pv().synced,
      90000,
      'the light wallet to read the true records',
    );
    assert.ok(pv().notes.some((x) => x.memo === 'while the nodes lie'));

    // the same wallet restored from its 24 words on another device looks through the whole pool
    const phrase = cust.recoveryPhrase({ password: PASS });
    const words = phrase.words.join(' ');
    const twin = new LightEngine(path.join(root, 'customer-restored'), {
      network: { genesis, seeds: [`127.0.0.1:${BASE}`], blockMs: FAST.blockMs, lightPollMs: 500, meshTickMs: 100000 },
      trustWindowMs: 10 * 60_000, // (see the first light wallet)
    });
    await twin.init();
    twin.restore({ password: PASS, words, sig: phrase.sig }); // one phrase in 256 fits both kinds of wallet
    await waitFor(() => twin.shieldedOverview().synced, 90000, 'a restored light wallet to look through the pool');
    const tv = twin.shieldedOverview();
    assert.deepEqual(
      [tv.since, micro(tv.balance), tv.notes.length, tv.address],
      [0, micro(pv().balance), pv().notes.length, v.address],
    );
    twin.stop();
    ok(
      `nodes that changed one bit of a record were dropped by the light wallet (${lies} tampered answers, nothing credited); it read the true records once they were honest again; the wallet restored from its 24 words on another device found the same ${tv.notes.length} notes`,
    );

    // a full node that joins now catches up on blocks that hold private payments: their
    // proofs are checked on its worker threads, a block's worth at once, and the thread
    // that runs its chain checks none
    {
      const dir = path.join(root, 'late-node');
      new Keystore(dir).create(PASS);
      const realVerify = Z.verifyTransfer;
      let inline = 0;
      Z.verifyTransfer = (...a) => {
        inline++;
        return realVerify(...a);
      };
      const late = new UmbraEngine(dir, {
        mode: 'network',
        blockMs: FAST.blockMs,
        network: {
          genesis,
          port: BASE + 40,
          host: '127.0.0.1',
          seeds: [`127.0.0.1:${BASE}`],
          timeouts: FAST.timeouts,
          blockMs: FAST.blockMs,
        },
      });
      try {
        await late.init();
        late.unlock(PASS);
        await waitFor(() => late.chain.height >= nodes[0].chain.height - 1, 60000, 'a new full node to catch up');
        const payments = late.chain.state.zk.count / 2;
        assert.ok(payments >= 5, 'the chain it caught up on holds private payments');
        assert.equal(late.zkPool.checked, payments, 'every proof was checked by a worker, once');
        assert.equal(inline, 0, 'and none on the thread that runs the chain');
        ok(
          `a full node that joined late caught up to #${late.chain.height}: the ${payments} proofs in those blocks were checked on its worker threads, none on the thread that runs its chain`,
        );
      } finally {
        Z.verifyTransfer = realVerify;
        late.stop();
      }
    }

    // A node that has removed old proofs (and signatures) still serves a newcomer, which takes
    // those blocks on the strength of their commits and checks only the proofs that are left.
    {
      const full = (dir, port, extra, opts = {}) => {
        new Keystore(dir).create(PASS);
        return new UmbraEngine(dir, {
          mode: 'network',
          blockMs: FAST.blockMs,
          ...opts,
          network: { genesis, port, host: '127.0.0.1', timeouts: FAST.timeouts, blockMs: FAST.blockMs, ...extra },
        });
      };
      const count = (e, upTo) => {
        let removed = 0;
        let kept = 0;
        for (let h = 1; h <= upTo; h++)
          for (const x of e.chain.getBlock(h).txs) if (x.type === 'shielded') SH.proofRemoved(x) ? removed++ : kept++;
        return { removed, kept };
      };
      const pruner = full(
        path.join(root, 'pruning-node'),
        BASE + 41,
        { seeds: [`127.0.0.1:${BASE}`], keepSignatures: 30 },
        { segmentSize: 20 },
      );
      let newcomer = null;
      try {
        await pruner.init();
        pruner.unlock(PASS);
        await waitFor(() => pruner.chain.height >= nodes[0].chain.height - 1, 60000, 'the pruning node to catch up');
        while (pruner.chain.store.pruneStep(pruner.chain.height)) await sleep(20);
        const cut = pruner.chain.store.prunedBelow();
        const had = count(pruner, cut - 1);
        assert.ok(cut >= 40 && had.removed >= 5 && had.kept === 0, `${had.removed} proofs removed below #${cut}`);
        assert.equal(pruner.chain.getBlock(cut - 1).hash, nodes[0].chain.getBlock(cut - 1).hash);
        // the newcomer knows only the pruning node
        newcomer = full(path.join(root, 'newcomer'), BASE + 42, {
          seeds: [`127.0.0.1:${BASE + 41}`],
          listen: false,
          maxPeers: 1,
        });
        await newcomer.init();
        newcomer.unlock(PASS);
        await waitFor(() => newcomer.chain.height >= pruner.chain.height - 1, 60000, 'the newcomer to catch up');
        const at = newcomer.chain.height;
        await waitFor(() => nodes[0].chain.height >= at, 20000, 'the first node to have that block too');
        assert.equal(
          newcomer.chain.getBlock(at).hash,
          nodes[0].chain.getBlock(at).hash,
          'the same chain, state root included',
        );
        const got = count(newcomer, at);
        // it keeps those blocks as it was given them: at least the ones removed before it came,
        // at most what the pruning node has removed by now (it goes on pruning as blocks come)
        assert.ok(
          got.removed >= had.removed && got.removed <= count(pruner, at).removed,
          `it keeps those blocks as it was given them (${got.removed} removed; ${had.removed} before it came)`,
        );
        assert.equal(newcomer.zkPool.checked, got.kept, 'and checked every proof that was still there, no more');
        assert.deepEqual(newcomer.chain.state.zk, {
          ...nodes[0].chain.state.zk,
          sealed: newcomer.chain.state.zk.sealed,
        });
        ok(
          `a node that removed the proofs of ${had.removed} old private payments (blocks below #${cut}) served a newcomer: it caught up to #${at} on the same chain, checking the ${got.kept} proofs still there`,
        );
      } finally {
        pruner.stop();
        if (newcomer) newcomer.stop();
      }
    }

    // the command-line wallet (a light wallet too): its own keys, over the network
    const { execFile } = require('child_process');
    const cliDir = path.join(root, 'cli-wallet');
    const netFile = path.join(root, 'cli-network.json');
    fs.writeFileSync(path.join(root, 'cli-genesis.json'), JSON.stringify(genesis));
    fs.writeFileSync(
      netFile,
      JSON.stringify({
        mode: 'network',
        genesis: 'cli-genesis.json',
        seeds: [`127.0.0.1:${BASE}`, `127.0.0.1:${BASE + 3}`],
      }),
    );
    // a recent block for the command-line wallet to start from: on this network a header is
    // trusted for under seven seconds (see 6a), so every run is given one, as a user would be
    const lightCp = () => {
      const h = nodes[0].chain.height - 2;
      return `${h}:${nodes[0].chain.getHeader(h).hash}`;
    };
    const cli = (...args) =>
      new Promise((res, rej) => {
        execFile(
          process.execPath,
          [
            path.join(__dirname, 'wallet.js'),
            ...args,
            '--network',
            netFile,
            '--data',
            cliDir,
            '--json',
            '--checkpoint',
            lightCp(),
          ],
          { env: { ...process.env, UMBRA_PASSPHRASE: PASS }, timeout: 300000 },
          (err, stdout, stderr) => {
            if (err) return rej(new Error(`wallet.js ${args.join(' ')}: ${(stderr || err.message).trim()}`));
            res(JSON.parse(stdout.trim().split('\n').pop()));
          },
        );
      });
    const made = await cli('create');
    nodes[0].send({ to: made.address, amount: 100 });
    await waitFor(
      () => nodes[0].chain.state.bal(made.address) === 100 * DECIMALS,
      30000,
      'coins for the command-line wallet',
    );
    const p0 = await cli('private');
    assert.ok(p0.address.startsWith('uz1') && p0.address !== v.address && p0.balance === 0 && p0.light);
    const s1 = await cli('shield', '40');
    assert.deepEqual([s1.status, s1.privateBalance, s1.fee, s1.balance], ['included', 40, 0.025, 59.975]);
    const custBefore = pv().balance;
    const s2 = await cli('send-private', v.address, '15', '--note', 'from the command line');
    assert.deepEqual([s2.status, micro(s2.privateBalance), s2.notes, s2.fee], ['included', 24_937_500, 1, 0.0625]);
    await waitFor(
      () => micro(pv().balance) === micro(custBefore + 15),
      30000,
      'the payment from the command line to arrive',
    );
    assert.ok(pv().notes.some((x) => x.memo === 'from the command line'));
    const s3 = await cli('unshield', '4');
    assert.deepEqual([s3.status, micro(s3.privateBalance), micro(s3.balance)], ['included', 20_875_000, 63_975_000]);
    await cli('shield', '3');
    const s4 = await cli('combine');
    assert.deepEqual([s4.status, s4.notes, micro(s4.privateBalance)], ['included', 2, 23_775_000]);
    const p1 = await cli('private');
    assert.deepEqual([micro(p1.balance), p1.notes.length, p1.history.length], [23_775_000, 1, 5]);
    // a separate address for one payer: nothing in common with the main one, one balance
    const forAnn = await cli('private', '--new-address', 'Ann');
    assert.deepEqual([forAnn.index, forAnn.label], [1, 'Ann']);
    {
      const { decodeAddress } = require('../src/core/shielded-wallet');
      const [x, y] = [decodeAddress(p1.address), decodeAddress(forAnn.address)];
      assert.ok(!x.owner.equals(y.owner) && !Buffer.from(x.kemPub).equals(Buffer.from(y.kemPub)));
    }
    await cust.sendShielded({ to: forAnn.address, amount: 7, memo: 'from Ann' });
    let withAnn;
    for (let k = 0; k < 20; k++) {
      withAnn = await cli('private');
      if (withAnn.notes.some((x) => x.address === 1)) break;
      await sleep(500);
    }
    assert.equal(micro(withAnn.balance), micro(p1.balance + 7));
    assert.deepEqual(
      withAnn.addresses.map((x) => [x.index, x.label, x.notes]),
      [
        [0, '', withAnn.addresses[0].notes],
        [1, 'Ann', 1],
      ],
    );
    // (a payment that needs notes that came in on both addresses at once)
    const both = await cli('send-private', v.address, String(withAnn.balance - 1));
    assert.deepEqual([both.status, both.notes], ['included', 2]);
    await cli('shield', '25');
    // in standard parts: 20 and 3 left where it is, in; then out, each part to an address of its own
    const inBefore = await cli('private');
    const q1 = await cli('shield', '23', '--parts', '--over', '0.003');
    assert.deepEqual([q1.status, q1.parts, q1.amount], ['moved', 2, 20]);
    assert.equal(micro(q1.privateBalance), micro(inBefore.balance + 20));
    const q2 = await cli('unshield', '20', '--parts', '--over', '0.003', '--fresh');
    assert.deepEqual([q2.status, q2.parts, q2.amount], ['moved', 2, 20]);
    const book = nodes[0].chain;
    const outs = [];
    for (let h = book.height; h > 0 && outs.length < 2; h--)
      for (const x of (book.getBlock(h) || { txs: [] }).txs) if (x.type === 'shielded' && x.data.out) outs.push(x);
    assert.deepEqual(
      outs.map((x) => x.data.out / DECIMALS),
      [10, 10],
    );
    assert.ok(outs[0].to !== outs[1].to && outs.every((x) => x.to !== made.address));
    await assert.rejects(cli('shield', '5', '--parts'), /smallest standard amount/);
    await assert.rejects(cli('send-private', v.address, '500'), /not enough private balance/);
    {
      // a view key: another wallet (a full node here) sees all of it, with what was spent, and can't spend
      const { makeLine } = require('../src/core/shielded-view');
      const mineNow = await cli('private');
      const vk = await cli('view-key');
      assert.ok(vk.all && vk.key.startsWith('uv1') && vk.addresses === 2);
      const eye = nodes[2];
      // (one character changed inside the key: at the very end, base64url can leave bits that are not read)
      const pos = vk.key.length - 12;
      const typo = vk.key.slice(0, pos) + (vk.key[pos] === 'A' ? 'B' : 'A') + vk.key.slice(pos + 1);
      assert.throws(() => eye.watchWallet({ key: typo }), /mistake|incomplete/);
      const ownBefore = eye.shieldedOverview();
      const w0 = eye.watchWallet({ key: vk.key, label: 'the command line' });
      const look = () => eye.shieldedOverview().watched.find((x) => x.id === w0.id);
      await waitFor(
        () => micro(look().balance) === micro(mineNow.balance),
        30000,
        'the other wallet to see the same balance',
      );
      const kinds = look().payments.map((x) => x.kind);
      for (const k of ['received', 'sent privately', 'made public', 'combined notes', 'made private'])
        assert.ok(kinds.includes(k), k);
      // each payment as the wallet itself remembers it
      const own = new Map(mineNow.history.map((h) => [h.tx, h]));
      let same = 0;
      for (const e of look().payments) {
        const h = own.get(e.tx);
        if (!h) continue;
        same++;
        assert.deepEqual([e.kind, micro(e.amount), e.h], [h.kind, micro(h.amount), h.height]);
        if (e.kind === 'made public') assert.equal(e.to, h.to);
      }
      assert.equal(same, mineNow.history.length);
      assert.ok(look().payments.some((x) => x.memo === 'from Ann' && x.amount === 7));
      // its own balance is what it was, and nothing in it can pay with what it sees
      assert.equal(eye.shieldedOverview().balance, ownBefore.balance);
      assert.ok(!JSON.stringify(eye.meta.watch).includes('spend'));
      assert.ok(
        eye._watched().every((w) => w.keys.every((k) => !k.sk)),
        'no spending secret anywhere',
      );
      // one address: what came in on it, and no balance
      const one = await cli('view-key', '--address', '1');
      const w1 = eye.watchWallet({ key: one.key, label: 'Ann' });
      const at = () => eye.shieldedOverview().watched.find((x) => x.id === w1.id);
      await waitFor(() => at().received === 7, 30000, 'what came in on one address');
      assert.deepEqual([at().all, at().balance, at().payments.length], [false, null, 1]);
      // a line that someone else writes into a note they send is a message like any other
      const before = look().balance;
      await nodes[1].sendShielded({
        to: mineNow.address,
        amount: 2,
        memo: makeLine(new Uint8Array(64), Buffer.alloc(32), { kind: 'sent privately', spends: [1, 2, 3] }).slice(
          0,
          119,
        ),
      });
      await waitFor(() => micro(look().balance) === micro(before + 2), 30000, 'a payment with a false line');
      assert.equal(look().payments[0].kind, 'received');
      // and it goes on by itself: a payment made after the key was given
      await cli('send-private', v.address, '1');
      await waitFor(() => look().payments[0].kind === 'sent privately', 30000, 'a payment made later');
      assert.equal(look().payments[0].amount, 1);
      assert.equal(micro(look().balance), micro((await cli('private')).balance));
      eye.unwatchWallet({ id: w1.id });
      eye.unwatchWallet({ id: w0.id });
      assert.deepEqual(eye.shieldedOverview().watched, []);
      assert.throws(() => nodes[1].viewKey({ password: 'not the passphrase' }), /wrong passphrase/);
      // the command line can look as well
      const theirs = nodes[1].viewKey({ password: PASS });
      const seen = await cli('watch-wallet', theirs.key, '--name', 'node one');
      assert.equal(micro(seen.balance), micro(nodes[1].shieldedOverview().balance));
      await cli('unwatch-wallet', '1');
    }
    await assert.rejects(cli('send-private', 'uz1notanaddress', '1'), /incomplete|mistake|usage/);
    {
      // A recovery phrase that fits both kinds of wallet (one in 256 does): restore shows both
      // addresses and makes nothing until told which, then restores that one.
      const { toPhrase, fromPhrase } = require('../src/core/phrase');
      const HD = require('../src/core/hd');
      let seed;
      do seed = new Uint8Array(require('crypto').randomBytes(32));
      while (fromPhrase(toPhrase(seed, 'ml-dsa-65').join(' ')).algs.length !== 2);
      const bothDir = path.join(root, 'cli-both');
      const run = (...args) =>
        new Promise((res) => {
          execFile(
            process.execPath,
            [
              path.join(__dirname, 'wallet.js'),
              ...args,
              '--network',
              netFile,
              '--data',
              bothDir,
              '--json',
              '--checkpoint',
              lightCp(),
            ],
            {
              env: { ...process.env, UMBRA_PASSPHRASE: PASS, UMBRA_PHRASE: toPhrase(seed, 'ml-dsa-65').join(' ') },
              timeout: 60000,
            },
            (err, stdout, stderr) => res({ failed: !!err, stdout, stderr }),
          );
        });
      const mine = HD.mainKey(seed, 'ml-dsa-65').address;
      const asked = await run('restore');
      assert.ok(asked.failed && /fits two kinds of wallet/.test(asked.stderr) && asked.stderr.includes(mine));
      if (C.provider().quantumSafe) assert.ok(asked.stderr.includes(HD.mainKey(seed, 'ml-dsa-44').address));
      assert.ok(!fs.existsSync(path.join(bothDir, 'founder.keystore.json')), 'nothing is made until the kind is named');
      const done = await run('restore', '--sig', 'ml-dsa-65');
      assert.equal(JSON.parse(done.stdout.trim().split('\n').pop()).address, mine);
      const shown = JSON.parse((await run('phrase')).stdout.trim().split('\n').pop());
      assert.deepEqual([shown.address, shown.sig, shown.fitsBoth], [mine, 'ML-DSA-65', true]);
    }
    ok(
      'the command-line wallet: private, shield, send-private (with a note the recipient read), unshield and combine, each waiting for its block; a payment it cannot cover is refused with the reason; a view key shows another wallet all of it, with what was spent, and nothing to spend with; a recovery phrase that fits both kinds of wallet is restored once the kind is named, with both addresses shown first',
    );
  }

  // staking in a light wallet. What it has waiting after an unstake is a leaf of its own in
  // the state tree ("unstake-wait"), which it is shown by proof like its balance
  {
    const w = () => cust.overview().founder;
    assert.deepEqual([cust.overview().params.unbonding, w().unbonding, w().unbondingNext], [UNSTAKE_WAIT, 0, null]);
    cust.stake({ amount: 30 });
    await waitFor(() => w().staked === 30, 30000, 'the light wallet to see its stake');
    const bal0 = cust.account.b;
    cust.unstake({ amount: 12 });
    await waitFor(() => w().unbonding === 12, 30000, 'the light wallet to see its waiting coins by proof');
    const [entry] = nodes[0].chain.state.unbondsOf(cust.wallet.address);
    assert.deepEqual(entry, [12 * DECIMALS, entry[2] + UNSTAKE_WAIT, entry[2], 0]);
    const nx = w().unbondingNext;
    assert.deepEqual([nx.amount, nx.release, w().staked], [12, entry[1], 18]);
    assert.ok(nx.blocks > 0 && nx.blocks <= UNSTAKE_WAIT);
    assert.equal(cust.account.b, bal0 - PARAMS.MIN_FEE, 'nothing is back yet');
    await waitFor(() => w().unbonding === 0, 60000, 'the coins to return');
    assert.ok(nodes[0].chain.height >= entry[1]);
    assert.deepEqual([cust.account.b, w().unbondingNext], [bal0 - PARAMS.MIN_FEE + 12 * DECIMALS, null]);
    ok(
      `light wallet staking: 12 UMB taken out of its stake waited ${UNSTAKE_WAIT} blocks (the wait set for this test network) and came back, each step shown by Merkle proof of its own leaves`,
    );
  }

  // 8. system-wide VPN: light wallet meets a webhost; WireGuard keys agreed through the ML-KEM tunnel
  await cust.vpnEnable({ killSwitch: true });
  for (let i = 0; i < 300 && !(cust.mesh.tunnel && cust.mesh.tunnel.vpn); i++) {
    cust.mesh.tick();
    await sleep(40);
  }
  for (let i = 0; i < 10; i++) {
    cust.mesh.tick();
    await sleep(60);
  }
  const ms = cust.mesh.stats;
  assert.ok(ms.tunnelsOpened > 0 && ms.framesVerified > 0 && ms.frameFailures === 0, JSON.stringify(ms));
  const up = helperCalls.find((c) => c.cmd === 'wg-quick' && c.args[0] === 'up');
  assert.ok(up, 'client helper brought the interface up');
  const conf = fs.readFileSync(path.join(confDir, 'umbra0.conf'), 'utf8');
  const clientPsk = /PresharedKey = (\S+)/.exec(conf)[1];
  const add = serverCalls.find((c) => c.cmd === 'wg' && c.args[0] === 'set' && c.args.includes('preshared-key'));
  assert.ok(add && add.input.trim() === clientPsk, 'both ends derived the same pre-shared key');
  assert.ok(add.args.includes(cust.vpn.keys.publicKey));
  const allowed = /AllowedIPs = (.*)/
    .exec(conf)[1]
    .split(', ')
    .filter((c) => c !== '::/0');
  const toN = (ip) => ip.split('.').reduce((n, o) => ((n << 8) >>> 0) + +o, 0) >>> 0;
  const covers = (ip) =>
    allowed.filter((c) => {
      const [b, len] = c.split('/');
      return +len === 0 || toN(ip) >>> (32 - len) === toN(b) >>> (32 - len);
    }).length;
  assert.ok(
    /Endpoint = 127\.0\.0\.1:\d+/.test(conf) &&
      covers('127.0.0.1') === 0 &&
      covers('8.8.8.8') === 1 &&
      covers('203.0.113.9') === 1,
    conf,
  );
  assert.equal(cust.vpn.info().state, 'connected');
  // the wallet's own links are outside the tunnel, and a payment that shows its address goes
  // out on those: this one reaches a block with the VPN up
  assert.ok(cust.p2p.peers.size > 0 && [...cust.p2p.peers.values()].every((p) => !cust.outsideVpn.viaVpn(p)));
  {
    const to = 'umb1' + 'e7'.repeat(20); // (an address nothing else pays)
    cust.send({ to, amount: 0.25 });
    await waitFor(() => nodes[0].chain.state.bal(to) === 0.25 * DECIMALS, 30000, 'the payment sent with the VPN up');
  }
  ok(
    "system VPN: webhost added the light wallet as a WireGuard peer; both sides derived the same ML-KEM pre-shared key; all traffic except the wallet's own links routed into the tunnel, and a payment sent with the VPN up went out on those links",
  );

  // WireGuard packets really travel inside the link: fake WireGuard servers echo, a fake local WireGuard sends
  const dgram = require('dgram');
  const echoes = [51821, 51822].map((port) => {
    const s = dgram.createSocket('udp4');
    s.on('message', (m, r) => s.send(Buffer.concat([Buffer.from('echo:'), m]), r.port, r.address));
    s.bind(port, '127.0.0.1');
    return s;
  });
  const relayPort = +/Endpoint = 127\.0\.0\.1:(\d+)/.exec(conf)[1];
  const localWg = dgram.createSocket('udp4');
  const reply = new Promise((res) => {
    localWg.on('message', (m) => res(m.toString()));
  });
  await new Promise((r) => {
    localWg.bind(0, '127.0.0.1', r);
  });
  for (let k = 0; k < 3; k++) {
    localWg.send(Buffer.from('wireguard-handshake'), relayPort, '127.0.0.1');
    await sleep(150);
  }
  assert.equal(await Promise.race([reply, sleep(5000).then(() => 'timeout')]), 'echo:wireguard-handshake');
  localWg.close();
  echoes.forEach((e) => e.close());
  ok(
    'WireGuard UDP packets travelled client -> encrypted link -> webhost -> its WireGuard port and back (no UDP on the wire)',
  );
  // (The end of a tunnel reaches the helper through steps that take turns with everything else
  // this process is doing: four validators and all their signatures. On a slow machine that
  // took longer than the fifth of a second this step used to allow, so it now waits for the
  // result. "Blocked" is taken from the VPN's own reports, so that a tunnel which opens
  // right afterwards cannot hide it, and the peer's removal must come after the expiry.)
  {
    const callsBefore = helperCalls.length;
    let sawBlocked = false;
    const noteBlocked = (i) => {
      if (i.state === 'blocked') sawBlocked = true;
    };
    cust.vpn.on('status', noteBlocked);
    cust.mesh.tunnel.expires = 0;
    cust.mesh.tick();
    await waitFor(
      () => sawBlocked && helperCalls.slice(callsBefore).some((c) => c.cmd === 'wg' && c.args.includes('remove')),
      15000,
      'the peer removed and traffic blocked after the tunnel expired',
    );
    cust.vpn.off('status', noteBlocked);
  }
  ok('tunnel expiry with the kill switch on removed the peer and blocked traffic until the next tunnel');

  // webhost pool: the receipt the customer signed at tunnel close gets claimed and paid
  assert.ok(cust.mesh.stats.receiptsSigned > 0);
  await waitFor(() => nodes[1].earnings.total + nodes[2].earnings.total > 0, 90000, 'webhost payout');
  const paidHost = nodes[1].earnings.total > 0 ? nodes[1] : nodes[2];
  ok(
    `webhost pool: customer signed a receipt when its tunnel closed; the webhost claimed it and was paid ${paidHost.earnings.lastPayout.amount / DECIMALS} UMB at the end of the period`,
  );

  // public API for the website
  const api = async (p) =>
    JSON.parse(
      await new Promise((res, rej) => {
        require('http')
          .get(`http://127.0.0.1:${BASE + 50}${p}`, (r) => {
            let d = '';
            r.on('data', (c) => (d += c));
            r.on('end', () => res(d));
          })
          .on('error', rej);
      }),
    );
  const status = await api('/api/status');
  const blocks = await api('/api/blocks?limit=5');
  const b2 = await api('/api/block/2');
  assert.ok(
    status.height > 5 &&
      status.validators >= 3 &&
      blocks.length === 5 &&
      b2.signers.length >= 3 &&
      status.service.webhostPercent === 40,
  );
  // a client that takes gzip gets the same answer compressed (browsers do; this test's own
  // requests above don't ask, and get plain JSON)
  const gz = await new Promise((res, rej) => {
    require('http')
      .get(
        { host: '127.0.0.1', port: BASE + 50, path: '/api/status', headers: { 'Accept-Encoding': 'gzip, br' } },
        (r) => {
          const parts = [];
          r.on('data', (c) => parts.push(c));
          r.on('end', () =>
            res({ enc: r.headers['content-encoding'], vary: r.headers.vary, body: Buffer.concat(parts) }),
          );
        },
      )
      .on('error', rej);
  });
  assert.equal(gz.enc, 'gzip');
  assert.equal(gz.vary, 'Accept-Encoding');
  const unzipped = JSON.parse(require('zlib').gunzipSync(gz.body).toString());
  assert.equal(unzipped.height >= status.height && unzipped.validators, status.validators);
  ok(
    `public API: height #${status.height}, ${status.validators} validators, avg block ${status.avgBlockMs} ms, latest blocks and signers served read-only; gzipped for clients that take it (status ${gz.body.length} bytes)`,
  );

  // 9. double-signing gets slashed
  const v1 = nodes[1].wallet;
  const victimStake = nodes[0].chain.state.stake(v1.address);
  const H = nodes[0].consensus.h;
  const a = signVote(v1, genesis.chainId, H, 0, 'prevote', 'aa'.repeat(32));
  const b = signVote(v1, genesis.chainId, H, 0, 'prevote', 'bb'.repeat(32));
  for (const vote of [a, b]) {
    const m = { kind: 'vote', ...vote };
    nodes[0].p2p.gossip('cons', m);
    nodes[0].consensus.handle(m);
  }
  await waitFor(() => nodes[0].chain.state.stake(v1.address) === 0, 30000, 'slashing');
  // the rest waits like any coins taken out of a stake, marked as having paid the penalty
  const ub = nodes[0].chain.state.unbondsOf(v1.address);
  assert.equal(ub.length, 1);
  assert.deepEqual(
    [ub[0][0], ub[0][1] - ub[0][2], ub[0][3]],
    [victimStake - Math.floor(victimStake * 0.05), UNSTAKE_WAIT, 1],
  );
  assert.ok(ub[0][2] >= H);
  assert.equal(nodes[0].chain.state.unbonding.length, 0);
  assert.equal(nodes[0].chain.state.totalSupply(), 1e9 * DECIMALS);
  ok('double-signing validator detected, 5% of its stake slashed to the reserve and the rest ejected');
  base = nodes[0].chain.height;
  await waitFor(() => nodes[0].chain.height >= base + 3, 40000, 'progress after slashing');
  ok('network kept finalizing with the remaining validators');

  // 10. a node from a different genesis is refused
  const evilGen = Chain.buildGenesis({
    ...genesis,
    timestamp: genesis.timestamp + 1,
    bootstrap: genesis.bootstrap.map(({ address, pubKey }) => ({ address, pubKey })),
    sites: [],
  });
  const edir = path.join(root, 'evil');
  const evil = new UmbraEngine(edir, {
    mode: 'network',
    network: { genesis: evilGen, listen: false, seeds: [`127.0.0.1:${BASE}`] },
  });
  await evil.init();
  evil.setup(PASS);
  await sleep(3000);
  assert.equal(evil.p2p.peers.size, 0);
  ok('a node built on a different genesis is refused during the handshake');

  // 11. tampered commit is rejected on reload
  const lines = [0, 1, 2, 3].map((h) => JSON.parse(JSON.stringify(nodes[0].chain.getBlock(h))));
  lines[2].commit.sigs = lines[2].commit.sigs.slice(0, 1);
  assert.throws(() => Chain.fromBlocks(lines), /2\/3/);
  ok('a block whose commit lacks 2/3 of stake is rejected');

  for (const e of [...nodes, cust, evil]) e.stop();
  await sleep(300);
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} network checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
