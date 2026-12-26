'use strict';
/*
 * The constant bandwidth limit (--rate-limit, src/network/bandwidth.js).
 *
 *   1. the limiter by itself, on a clock the test moves: optional traffic gets what the chain
 *      leaves of the limit, the chain's traffic is never refused, a burst of it slows optional
 *      traffic for a while and is made up for, what is owed is bounded
 *   2. a webhost with a limit, on a real network of four validators: a customer who sends far
 *      more than the limit through its VPN gets what blocks and votes leave of it, and all the
 *      node sends keeps to the limit; chaff and decoy visits wait; after ten seconds new
 *      tunnels are refused, and taken again afterwards; all the while the webhost's validator
 *      signs every block
 *   3. a webhost without a limit passes everything on
 *
 * Run: npm run test:rate
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const dgram = require('dgram');
const nodeCrypto = require('crypto');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { Chain } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');
const { RateBudget } = require('../src/network/bandwidth');

const PASS = 'rate test passphrase';
const BASE = 29840 + Math.floor(Math.random() * 300);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-rate-'));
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
    await sleep(50);
  }
  throw new Error('timed out waiting for: ' + what);
}
const mbit = (bytes, seconds) => (bytes * 8) / seconds / 1e6;

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);

  // ---------------------------------------------------------------------------------------
  {
    const R = 1_000_000; // 8 Mbit/s in bytes a second
    // a customer's packet of 1,200 bytes on its way out to the internet, as the mesh passes it on
    const take = (b, now) => {
      if (!b.mayForward(now)) return false;
      b.used('out', 1200, now);
      return true;
    };
    /**
     * `ms` on the test's clock from t: every 100 ms the chain's own traffic sends chainAt(k)
     * bytes, and optional traffic wants 6 MB a second throughout. What passed, second by second.
     */
    const run = (b, t, ms, chainAt) => {
      const r = { passed: 0, chain: 0, perSecond: [] };
      let inSecond = 0;
      for (let k = 0; k < ms; k++) {
        if (k % 100 === 0) {
          const c = chainAt(k);
          if (c > 0) {
            b.spent('out', c, t + k);
            b.spent('in', c, t + k);
            r.chain += c;
          }
        }
        for (let j = 0; j < 5; j++)
          if (take(b, t + k)) {
            r.passed += 1200;
            inSecond += 1200;
          }
        if (k % 1000 === 999) {
          r.perSecond.push(inSecond);
          inSecond = 0;
        }
      }
      return r;
    };
    const sum = (xs) => xs.reduce((x, y) => x + y, 0);

    // (a) more optional traffic than fits: it gets the limit
    let t = 1_000_000;
    let b = new RateBudget(8, t);
    let r = run(b, t, 20_000, () => 0);
    assert.ok(
      r.passed >= 20 * R && r.passed <= 21.1 * R,
      `optional traffic alone gets the limit (${(r.passed / 20 / R).toFixed(3)} of it)`,
    );
    assert.ok(b.dropped > 0 && b.status(t + 20_000).dropped === b.dropped);
    assert.strictEqual(b.status(t + 20_000).leftMbit, 8, 'all of the limit is left to it');

    // (b) the chain takes 60% of the limit, steadily: once that is known (some minutes),
    // optional traffic gets the other 40% and the two add up to the limit
    t += 1_000_000;
    b = new RateBudget(8, t);
    run(b, t, 360_000, () => 0.06 * R);
    r = run(b, t + 360_000, 60_000, () => 0.06 * R);
    const total = (r.passed + r.chain) / 60 / R;
    assert.ok(
      Math.abs(total - 1) < 0.02,
      `chain and optional traffic together keep to the limit (${total.toFixed(3)} of it)`,
    );
    assert.ok(
      r.passed / 60 / R > 0.38 && r.passed / 60 / R < 0.42,
      `optional traffic gets what the chain leaves (${(r.passed / 60 / R).toFixed(3)})`,
    );
    assert.ok(Math.min(...r.perSecond) > 0.33 * R, 'every second, not in fits and starts');
    assert.ok(
      Math.abs(b.status(t + 420_000).leftMbit - 3.2) < 0.2,
      `and the node says so (${b.status(t + 420_000).leftMbit} Mbit/s left)`,
    );

    // (c) the chain alone is three times the limit: it is never refused (spent never says no),
    // nothing optional passes once the second it had saved is gone, what is owed is bounded
    t += 1_000_000;
    b = new RateBudget(8, t);
    r = run(b, t, 60_000, () => 0.3 * R);
    assert.strictEqual(sum(r.perSecond.slice(30)), 0, 'no optional traffic while the chain takes more than the limit');
    assert.ok(b.owed.out <= 90 * R && b.owed.in <= 90 * R, 'what is owed is bounded');
    assert.ok(!b.room('out', t + 60_000) && b.starved(t + 60_000), 'no room, and none for ten seconds');
    assert.strictEqual(b.status(t + 60_000).leftMbit, 0);
    assert.ok(
      Math.abs(b.status(t + 60_000).outMbit - 24) < 1.5,
      `the rate it reports is what went (${b.status(t + 60_000).outMbit} Mbit/s)`,
    );
    // ... and when the chain calms down, optional traffic is back in about half a minute
    assert.ok(!b.room('out', t + 60_000 + 29_000), 'nothing yet after 29 s');
    assert.ok(b.room('out', t + 60_000 + 32_000), 'room again after 32 s');
    // (a node looks at its level ten times a second, and room counts once it has lasted a second)
    assert.ok(b.starved(t + 60_000 + 32_000), 'tunnels are not taken the moment there is room');
    let takenAfter = 0;
    for (let ms = 32_100; ms <= 38_000 && !takenAfter; ms += 100) if (!b.starved(t + 60_000 + ms)) takenAfter = ms;
    assert.ok(
      takenAfter >= 33_000 && takenAfter <= 38_000,
      `and new tunnels are taken soon after (${takenAfter} ms after the chain calmed down)`,
    );

    // (d) a burst of the chain's own (a proposal to every peer): five seconds' worth at once.
    // Optional traffic slows down a little for a while and never stands still, and over five
    // minutes the burst is made up for: the limit holds.
    t += 1_000_000;
    b = new RateBudget(8, t);
    run(b, t, 30_000, () => 0);
    r = run(b, t + 30_000, 300_000, (k) => (k === 0 ? 5 * R : 0));
    assert.ok(
      Math.min(...r.perSecond) > 0.9 * R,
      `optional traffic never stood still (${(Math.min(...r.perSecond) / R).toFixed(2)} of the limit at the least)`,
    );
    assert.ok(
      r.perSecond[1] < 0.93 * R && r.perSecond[299] > 0.99 * R,
      'slower at first, back to the limit at the end',
    );
    assert.ok(
      Math.abs((r.passed + r.chain) / 300 / R - 1) < 0.002,
      `and the burst was made up for (${((r.passed + r.chain) / 300 / R).toFixed(4)} of the limit over five minutes)`,
    );
    const slowest = Math.min(...r.perSecond) / R;

    // (e) a burst of 70 seconds' worth: optional traffic stands still until what is owed is
    // down to a minute's worth, then comes back
    t += 1_000_000;
    b = new RateBudget(8, t);
    run(b, t, 5_000, () => 0);
    r = run(b, t + 5_000, 120_000, (k) => (k === 0 ? 70 * R : 0));
    assert.ok(
      sum(r.perSecond.slice(0, 9)) === 0 && sum(r.perSecond.slice(0, 13)) > 0,
      'it stood still for about ten seconds',
    );
    assert.ok(r.perSecond[119] > 0.6 * R, 'and came back');

    // (f) a quiet node saves up one second of the limit, no more
    b = new RateBudget(8, t);
    b.room('out', t + 3_600_000);
    assert.strictEqual(b.level.out, R);
    let passed = 0;
    for (let k = 0; k < 5000; k++) if (take(b, t + 3_600_000)) passed += 1200;
    assert.ok(
      passed >= R && passed <= R + 1200,
      `a burst after a quiet hour is one second of the limit (${passed} bytes)`,
    );

    // (g) each direction is counted by itself; a customer's packet is judged by the one for sending
    b = new RateBudget(8, t);
    b.used('in', 2 * R, t);
    assert.ok(b.room('out', t) && !b.room('in', t) && !b.room(undefined, t) && b.mayForward(t));
    b.used('out', 2 * R, t);
    assert.ok(!b.mayForward(t) && b.dropped === 1);

    // (h) optional bytes sent on a link are taken out at once, and the engine's count of the
    // links is told how many they were (so that they are not owed as well)
    b = new RateBudget(8, t);
    b.usedOnLink(300_000, t);
    assert.strictEqual(b.level.out, R - 300_000);
    assert.strictEqual(b.owed.out, 0);
    assert.strictEqual(b.takeOnLink(), 300_000);
    assert.strictEqual(b.takeOnLink(), 0);

    // (i) ten seconds without room are ten seconds without room on a slow machine too. A node
    // that is busy for a moment (a block's signatures to check) does not look at its level
    // meanwhile, finds it filled up afterwards, and sees it emptied at once by what waited.
    // That is not room, however long the moment was. (It counted as room once: a node that
    // was busy for a third of a second now and then never refused a tunnel.)
    // `busy` of every `every` ms nothing looks at the limiter; the rest of the time customers
    // want 6 MB a second, as in run().
    const flooded = (lim, from, ms, every, busy) => {
      for (let k = 0; k < ms; k++) {
        if (k % every >= every - busy) continue;
        for (let j = 0; j < 5; j++) take(lim, from + k);
      }
    };
    for (const [every, busy] of [
      [400, 300],
      [1000, 600],
      [3000, 2500],
    ]) {
      t += 1_000_000;
      b = new RateBudget(8, t);
      flooded(b, t, 9_900, every, busy);
      assert.ok(!b.starved(t + 9_900), 'not before the ten seconds are over');
      flooded(b, t + 9_900, 2_100, every, busy);
      assert.ok(
        b.starved(t + 12_000),
        `customers want six times the limit and the node is busy ${busy} of every ${every} ms: no room for ten seconds`,
      );
      // the customers stop: tunnels are taken again once room has lasted a second
      let back = 0;
      for (let ms = 100; ms <= 5_000 && !back; ms += 100) if (!b.starved(t + 12_000 + ms)) back = ms;
      assert.ok(back >= 1_000 && back <= 1_500, `room again a second after they stop (${back} ms)`);
    }
    // ... and a slow machine that has room is not taken for one without: busy six tenths of
    // the time, its customers use a quarter of the limit; or nobody uses anything and it
    // looks at its level only every 2.5 s
    t += 1_000_000;
    b = new RateBudget(8, t);
    let wrongly = 0;
    for (let k = 0; k < 60_000; k++) {
      if (k % 1000 >= 400) continue;
      if (k % 2 === 0) take(b, t + k);
      if (b.starved(t + k)) wrongly++;
    }
    assert.ok(b.dropped === 0 && wrongly === 0, 'a busy machine with room never refuses a tunnel');
    b = new RateBudget(8, t);
    for (let k = 2_500; k <= 60_000; k += 2_500) if (b.starved(t + k)) wrongly++;
    assert.strictEqual(wrongly, 0, 'nor one that looks at its level only now and then');
    ok(
      `the limiter: optional traffic alone gets the limit; beside a steady chain it gets what the chain leaves and both add up to the limit (${total.toFixed(3)}); the chain is never refused; a burst of the chain's own slows optional traffic (to ${slowest.toFixed(2)} of the limit at the least) and is made up for, without a standstill; what is owed is bounded; a saved-up burst is one second; ten seconds without room are counted the same on a machine that is busy for moments (a level that filled up meanwhile and is emptied at once is not room), and a busy machine with room refuses nobody`,
    );
  }

  // ---------------------------------------------------------------------------------------
  const ops = [];
  for (let i = 0; i < 4; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-ratetest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i === 1 || i === 2 ? { endpoint: `127.0.0.1:${BASE + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20 },
  });
  const LIMIT = 4; // Mbit/s: half a megabyte a second each way
  const WG = [0, BASE + 41, BASE + 42];
  const nodes = [];
  for (let i = 0; i < 4; i++) {
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: 400,
      vpnServerExec: async (cmd) => (cmd === 'ip' ? 'default via 192.0.2.1 dev eth0 proto dhcp' : ''),
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 400,
        cover: 'off',
        ...(i === 1 || i === 2 ? { vpnServer: { enabled: true, port: WG[i] } } : {}),
        ...(i === 1 ? { rateLimitMbit: LIMIT } : {}),
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  const startedAt = Date.now();
  await waitFor(
    () => nodes.every((e) => e.p2p.peers.size >= 3 && e.chain.height >= 3),
    60000,
    'four validators making blocks',
  );
  const host = nodes[1];
  assert.ok(
    host.rate && host.mesh.rate === host.rate && host.overview().network.rate.limitMbit === LIMIT,
    'the limit is set on the webhost',
  );
  // (a node learns what blocks and votes take over some minutes. Here over half a minute,
  // so that the test need not run that long: the same sums with another number.)
  assert.strictEqual(host.rate.paySeconds, 60);
  host.rate.paySeconds = 10;
  host.rate.owedMax = host.rate.rate * 15;
  assert.ok(!nodes[2].rate && nodes[2].overview().network.rate === null);
  await waitFor(() => host.vpnServer && host.vpnServer.up && nodes[2].vpnServer.up, 20000, 'the VPN servers');

  // a stand-in for WireGuard on each webhost: answers every packet with `times` of the same size
  // (two on the limited webhost: more comes back from the internet than goes out, as in a download)
  const echo = (port, times) => {
    const s = dgram.createSocket('udp4');
    const st = { sock: s, packets: 0, bytes: 0 };
    s.on('message', (m, r) => {
      st.packets++;
      st.bytes += m.length;
      for (let k = 0; k < times; k++) s.send(m, r.port, r.address);
    });
    s.bind(port, '127.0.0.1');
    return st;
  };
  const wg1 = echo(WG[1], 2);
  const wg2 = echo(WG[2], 1);
  // a customer's tunnel on a webhost, as tun-open leaves it; what the webhost sends back is counted
  const customer = (e) => {
    const sid = nodeCrypto.randomBytes(16);
    const peer = { id: 'umb1' + nodeCrypto.randomBytes(20).toString('hex'), back: 0, packets: 0 };
    // (its link is counted as a real one is: the frame's bytes, in and out)
    peer.sendBinary = (b) => {
      peer.packets++;
      peer.back += b.length - 17;
      e.p2p.netOut += b.length + 21;
    };
    e.mesh.hosting.set(sid.toString('hex'), { peerId: peer.id, expires: Date.now() + 600_000 });
    const head = Buffer.concat([Buffer.from([0x10]), sid]);
    return {
      peer,
      send: (pkt) => {
        e.p2p.netIn += pkt.length + 38;
        e.mesh._binary(peer, Buffer.concat([head, pkt]));
      },
    };
  };
  const pkt = nodeCrypto.randomBytes(1200);
  /** For `seconds`, hand the webhost 1,000 packets every 100 ms: 12 MB a second, 96 Mbit/s. */
  const blast = async (c, seconds) => {
    const end = Date.now() + seconds * 1000;
    let sentBytes = 0;
    while (Date.now() < end) {
      for (let k = 0; k < 100; k++) {
        c.send(pkt);
        sentBytes += pkt.length;
      }
      await sleep(10);
    }
    return sentBytes;
  };

  // ---------------------------------------------------------------------------------------
  {
    const c = customer(host);
    c.send(pkt);
    await waitFor(() => c.peer.packets >= 1, 5000, 'a packet through the limited webhost and back');
    // (the limiter learns what blocks and votes take)
    await sleep(Math.max(1500, 40_000 - (Date.now() - startedAt)));
    const leftBefore = host.overview().network.rate.leftMbit;
    // (with real signatures a vote is 6.9 KB and blocks and votes take a third of this limit;
    // with the small signatures of the test crypto they take next to nothing)
    const realSizes = C.provider().name !== 'test-classical';
    assert.ok(
      leftBefore > LIMIT * 0.2 && leftBefore < LIMIT * (realSizes ? 0.95 : 1),
      `it knows what blocks and votes take (${leftBefore} of ${LIMIT} Mbit/s left)`,
    );
    // (the second of the limit that a quiet node has saved up goes first: not counted)
    await blast(c, 2);
    const h0 = host.chain.height;
    const up0 = wg1.bytes;
    const back0 = c.peer.back;
    const drop0 = host.rate.dropped;
    const links0 = host.p2p.netOut;
    const t0 = Date.now();
    const quietSeen = { chaff: false, decoy: false, refused: false };
    // (a decoy visit that was under way comes back: 600 KB. The node counts it and visits no
    // other while so much is coming in.)
    const page = setTimeout(() => {
      host.cover.stats.bytes += 600_000;
    }, 500);
    const watch = setInterval(() => {
      if (!host.p2p.spare()) quietSeen.chaff = true;
      if (!host.cover.gate()) quietSeen.decoy = true;
      if (host.rateStarved && host.mesh.refuseTunnels && host.overview().network.rate.starved) quietSeen.refused = true;
    }, 50);
    const wanted = await blast(c, 13);
    clearInterval(watch);
    clearTimeout(page);
    const decoysWait = !host.cover.gate();
    const secs = (Date.now() - t0) / 1000;
    await sleep(300);
    const up = wg1.bytes - up0;
    const back = c.peer.back - back0;
    const h1 = host.chain.height;
    // all the node sent in that time: on its links (the chain's own traffic, and what went back
    // to the customer) and out to the internet
    const sentAll = host.p2p.netOut - links0 + up;
    assert.ok(
      mbit(sentAll, secs) <= LIMIT * 1.12,
      `everything the node sent keeps to the limit (${mbit(sentAll, secs).toFixed(2)} Mbit/s of ${LIMIT})`,
    );
    assert.ok(mbit(sentAll, secs) >= LIMIT * 0.85, `and uses it (${mbit(sentAll, secs).toFixed(2)} Mbit/s)`);
    assert.ok(
      mbit(up + back, secs) >= LIMIT * 0.3,
      `the customer gets what the chain leaves (${mbit(up + back, secs).toFixed(2)} Mbit/s)`,
    );
    assert.ok(up > 0 && back > 0, 'in both directions');
    assert.ok(host.rate.dropped - drop0 > 1000, 'the rest was dropped');
    assert.ok(quietSeen.chaff, 'chaff waited meanwhile');
    assert.ok(quietSeen.decoy && decoysWait, 'and decoy visits, to the end');
    // ten seconds without room: no new tunnels
    assert.ok(quietSeen.refused, 'new tunnels are refused after ten seconds without room');
    // the validator on that node signed all along
    const blocks = h1 - h0;
    await waitFor(() => nodes[0].chain.height >= h1, 20000, 'the first node to have those blocks too');
    let signed = 0;
    for (let h = h0 + 1; h <= h1; h++)
      if (nodes[0].chain.getBlock(h).commit.sigs.some((s) => s.v === host.wallet.address)) signed++;
    assert.ok(blocks >= secs / 0.4 / 2, `blocks kept coming (${blocks} in ${secs.toFixed(0)} s)`);
    assert.ok(signed >= blocks - 3, `with the limited node's signature (${signed} of ${blocks})`);
    assert.ok(!nodes[0].chain.state.jailedUntil || !nodes[0].chain.state.jailedUntil(host.wallet.address));
    // afterwards: room again, tunnels taken again
    await waitFor(
      () => !host.rateStarved && !host.mesh.refuseTunnels && host.p2p.spare(),
      15000,
      'room again after the customer stopped',
    );
    await waitFor(() => host.cover.gate(), 30000, 'decoy visits again after the customer stopped');
    ok(
      `a webhost limited to ${LIMIT} Mbit/s (blocks and votes left ${leftBefore} of it), a customer sending ${mbit(wanted, secs).toFixed(0)} Mbit/s through its VPN: over ${secs.toFixed(0)} s the node sent ${mbit(sentAll, secs).toFixed(2)} Mbit/s in all (${mbit(up, secs).toFixed(2)} out to the internet, ${mbit(back, secs).toFixed(2)} back to the customer, the rest its own blocks and votes), ` +
        `${(host.rate.dropped - drop0).toLocaleString('en-US')} packets dropped, chaff and decoys waited, new tunnels refused after 10 s and taken again afterwards; its validator signed ${signed} of the ${blocks} blocks meanwhile`,
    );
  }

  // ---------------------------------------------------------------------------------------
  {
    const free = nodes[2];
    const c = customer(free);
    const up0 = wg2.bytes;
    const t0 = Date.now();
    const wanted = await blast(c, 3);
    const secs = (Date.now() - t0) / 1000;
    await sleep(500);
    const up = wg2.bytes - up0;
    // (UDP between two sockets on one machine loses some packets at this rate by itself; and a slow
    // machine sends less to begin with: what counts is that far more than the other's limit gets through)
    assert.ok(
      mbit(up, secs) >= LIMIT * 2 && up >= wanted * 0.5,
      `a webhost without a limit passes on what it is sent (${mbit(up, secs).toFixed(0)} of ${mbit(wanted, secs).toFixed(0)} Mbit/s)`,
    );
    assert.ok(c.peer.back >= up * 0.5 && !free.mesh.refuseTunnels);
    ok(
      `a webhost without a limit: ${mbit(up, secs).toFixed(0)} of the ${mbit(wanted, secs).toFixed(0)} Mbit/s sent went out to the internet (the loss is the test machine's own), and came back`,
    );
  }

  wg1.sock.close();
  wg2.sock.close();
  for (const e of nodes) {
    try {
      await e.stop();
    } catch (_) {
      /* stopping */
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} rate limit checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e && e.stack ? e.stack : e);
  process.exit(1);
});
