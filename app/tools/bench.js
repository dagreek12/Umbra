// Throughput benchmark: node tools/bench.js . [accounts] [senders]   (UMBRA_TEST_CRYPTO=1 to skip the real signature cost)
const path = require('path');
const ROOT = path.resolve(process.argv[2]);
const ACCOUNTS = +process.argv[3] || 50_000,
  SENDERS = +process.argv[4] || 1500;
const C = require(ROOT + '/src/core/crypto');
const ch = require(ROOT + '/src/core/chain');
const { newKeypair } = require(ROOT + '/src/core/wallet');
const { Chain, signTx, signVote, PARAMS, DECIMALS } = ch;
const ms = (t) => Number(process.hrtime.bigint() - t) / 1e6;
(async () => {
  await C.init();
  const prov = C.provider();
  const realVerify = prov.dsa.verify;
  let verifies = 0;
  prov.dsa.verify = (...a) => {
    verifies++;
    return realVerify(...a);
  };
  const vals = [0, 1, 2, 3].map(() => newKeypair());
  const g = Chain.buildGenesis({
    chainId: 'bench',
    timestamp: Date.now() - 1e7,
    founder: vals[0].address,
    founderPubKey: C.toHex(vals[0].publicKey),
    bootstrap: vals.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
    sites: [],
  });
  const chain = new Chain(g);
  const s = chain.state;
  // a realistic state: many accounts, moved from the founder so supply stays exact
  for (let i = 0; i < ACCOUNTS; i++) {
    const a = 'umb1' + i.toString(16).padStart(40, '0');
    s.add(vals[0].address, -DECIMALS);
    s.add(a, DECIMALS);
    s.nonces.set(a, 1);
  }
  const senders = Array.from({ length: SENDERS }, () => newKeypair());
  for (const k of senders) {
    s.add(vals[0].address, -1000 * DECIMALS);
    s.add(k.address, 1000 * DECIMALS);
    s.nonces.set(k.address, 1);
    s.pubkeys.set(k.address, C.toHex(k.publicKey));
  }
  s.root(); // a running chain already has its tree (old code: computed and thrown away)
  const txs = [];
  for (const k of senders)
    for (let n = 2; n <= 3; n++)
      txs.push(
        signTx(
          {
            type: 'transfer',
            to: senders[(Math.random() * SENDERS) | 0].address,
            amount: DECIMALS,
            nonce: n,
            fee: PARAMS.MIN_FEE,
          },
          k,
          'bench',
          { withPubKey: false },
        ),
      );
  const out = { accounts: ACCOUNTS, txs: txs.length };
  verifies = 0;
  let t = process.hrtime.bigint();
  let accepted = 0;
  for (const tx of txs) {
    try {
      chain.submitTx(JSON.parse(JSON.stringify(tx)));
      accepted++;
    } catch (e) {
      if (!out.err) out.err = e.message;
    }
  }
  out.submitMsPerTx = ms(t) / txs.length;
  out.submitVerifiesPerTx = verifies / txs.length;
  out.accepted = accepted;
  // mempool can hold at most MAX_MEMPOOL; build blocks until empty
  let built = 0,
    buildMs = 0,
    valMs = 0,
    addMs = 0,
    vBuild = 0,
    vVal = 0,
    vAdd = 0,
    blocks = 0,
    bytes = 0;
  while (chain.mempool.size && blocks < 20) {
    const r = chain.expectedProposer(0);
    const signer = vals.find((v) => v.address === r);
    verifies = 0;
    t = process.hrtime.bigint();
    const b = chain.buildProposal(signer, 0);
    buildMs += ms(t);
    vBuild += verifies;
    if (!b.txs.length) break;
    const wire = JSON.parse(JSON.stringify(b));
    bytes += JSON.stringify(b.txs).length;
    verifies = 0;
    t = process.hrtime.bigint();
    chain.validateProposal(wire);
    valMs += ms(t);
    vVal += verifies;
    wire.commit = {
      round: 0,
      sigs: vals.map((v) => ({ v: v.address, s: signVote(v, 'bench', wire.height, 0, 'precommit', wire.hash).sig })),
    };
    verifies = 0;
    t = process.hrtime.bigint();
    chain.addBlock(wire);
    addMs += ms(t);
    vAdd += verifies;
    built += b.txs.length;
    blocks++;
  }
  Object.assign(out, {
    blocks,
    included: built,
    txsPerBlock: Math.round(built / blocks),
    buildMsPerTx: buildMs / built,
    validateMsPerTx: valMs / built,
    commitMsPerTx: addMs / built,
    verifiesPerTxInBlocks: (vBuild + vVal + vAdd - blocks * 6) / built,
    cpuMsPerTxNoSig: out.submitMsPerTx + (buildMs + valMs + addMs) / built,
  });
  for (const k of Object.keys(out))
    if (typeof out[k] === 'number' && !Number.isInteger(out[k])) out[k] = +out[k].toFixed(3);
  console.log(JSON.stringify(out));
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
