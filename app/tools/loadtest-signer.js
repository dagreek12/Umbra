'use strict';
/** Worker for tools/loadtest.js: signs a share of the load (real ML-DSA) on its own core. */
const { parentPort, workerData } = require('worker_threads');
const C = require('../src/core/crypto');
const { signTx, DECIMALS, PARAMS } = require('../src/core/chain');

(async () => {
  await C.init();
  const { senders, recipients, per, chainId, firstNonce, batch = 1 } = workerData;
  const kps = senders.map((s) => ({
    address: s.address,
    publicKey: new Uint8Array(s.publicKey),
    secretKey: new Uint8Array(s.secretKey),
  }));
  const out = [];
  for (let n = 0; n < per; n++) {
    const wave = [];
    for (let i = 0; i < kps.length; i++) {
      const to = recipients[(i * 7919 + n * 104729) % recipients.length];
      if (batch > 1) {
        // one batch payment to `batch` distinct recipients
        const start = (i * 7919 + n * 104729) % recipients.length;
        const outputs = Array.from({ length: batch }, (_, j) => [
          recipients[(start + j) % recipients.length],
          DECIMALS / 100,
        ]);
        const fee = PARAMS.MIN_FEE * Math.ceil(batch / PARAMS.BATCH_OUTPUTS_PER_FEE);
        wave.push(
          signTx({ type: 'multi_transfer', data: { outputs }, nonce: firstNonce + n, fee }, kps[i], chainId, {
            withPubKey: firstNonce + n === 1,
          }),
        );
        continue;
      }
      wave.push(
        signTx(
          { type: 'transfer', to, amount: DECIMALS / 100, nonce: firstNonce + n, fee: PARAMS.MIN_FEE },
          kps[i],
          chainId,
          { withPubKey: firstNonce + n === 1 },
        ),
      );
    }
    out.push(wave);
  }
  parentPort.postMessage(out); // out[n] = this worker's transactions with nonce firstNonce+n
})().catch((e) => {
  parentPort.postMessage({ error: e.message });
});
