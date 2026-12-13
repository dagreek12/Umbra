'use strict';
/** Worker thread: checks ML-DSA signatures (and decodes their inputs) so the main thread doesn't have to. */
const { parentPort } = require('worker_threads');
const C = require('./crypto');
const { checkJob } = require('./sig-check');

(async () => {
  await C.init();
  parentPort.on('message', (batch) => {
    const out = batch.map((j) => {
      if (j.pub !== undefined) {
        // raw form: (public key, message, signature) bytes
        let ok = false;
        try {
          ok = C.provider().dsa.verify(j.pub, j.msg, j.sig);
        } catch (_) {
          ok = false;
        }
        return { id: j.id, ok };
      }
      const r = checkJob(j);
      return { id: j.id, ok: r.ok, pubHex: r.pubHex };
    });
    parentPort.postMessage(out);
  });
  parentPort.postMessage('ready');
})().catch(() => process.exit(1));
