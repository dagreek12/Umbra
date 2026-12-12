'use strict';
/** Worker thread: checks ML-DSA signatures so the main thread doesn't have to. */
const { parentPort } = require('worker_threads');
const C = require('./crypto');

(async () => {
  await C.init();
  parentPort.on('message', (batch) => {
    const out = batch.map(({ id, pub, msg, sig }) => {
      let ok = false;
      try { ok = C.provider().dsa.verify(pub, msg, sig); } catch (_) { ok = false; }
      return { id, ok };
    });
    parentPort.postMessage(out);
  });
  parentPort.postMessage('ready');
})().catch(() => process.exit(1));
