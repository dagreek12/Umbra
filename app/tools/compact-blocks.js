'use strict';
/**
 * Makes blocks stored before 1.4.6 as small as new ones: rewrites a node's block database
 * in record format 2 (storage/blockcodec.js), signatures as bytes and each commit's stored
 * once. About two thirds smaller. Stop the node first; a stop half way is safe (each
 * segment is swapped in whole). tools/blocks-to-format1.js goes the other way.
 *
 *   node tools/compact-blocks.js <data folder>      (the folder given to --data)
 */
const fs = require('fs');
const path = require('path');
const { BlockStore } = require('../src/storage/blockstore');

const dir = process.argv[2];
if (!dir) {
  console.error('usage: node tools/compact-blocks.js <data folder>');
  process.exit(1);
}
const db = fs.existsSync(path.join(dir, 'db', 'blocks')) ? path.join(dir, 'db') : dir;
if (!fs.existsSync(path.join(db, 'blocks'))) {
  console.error(`no block database in ${dir}`);
  process.exit(1);
}
// segments as the folder has them (every node uses 1,000; tests use fewer)
const starts = [
  ...new Set(
    fs
      .readdirSync(path.join(db, 'blocks'))
      .map((f) => /^seg-(\d+)/.exec(f))
      .filter(Boolean)
      .map((m) => Number(m[1])),
  ),
].sort((a, b) => a - b);
const st = new BlockStore(db, { segmentSize: starts.length > 1 ? starts[1] - starts[0] : 1000 });
const t0 = Date.now();
const r = st.rewriteFormat(2);
st.close();
const mb = (n) => (n / 1e6).toFixed(1) + ' MB';
console.log(
  `${r.records.toLocaleString('en-US')} blocks in ${r.segments} segments compacted in ${((Date.now() - t0) / 1000).toFixed(1)} s: ${mb(r.before)} -> ${mb(r.after)}`,
);
