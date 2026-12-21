'use strict';
/**
 * Before going back to a release older than 1.4.6: rewrites a node's stored blocks in the
 * record format those releases read (storage/blockcodec.js). 1.4.6 and later read both.
 * Stop the node first.
 *
 *   node tools/blocks-to-format1.js <data folder>      (the folder given to --data)
 */
const fs = require('fs');
const path = require('path');
const { BlockStore } = require('../src/storage/blockstore');

const dir = process.argv[2];
if (!dir) {
  console.error('usage: node tools/blocks-to-format1.js <data folder>');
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
const segmentSize = starts.length > 1 ? starts[1] - starts[0] : 1000;
const st = new BlockStore(db, { segmentSize });
const t0 = Date.now();
const r = st.toFormat1();
st.close();
console.log(
  `${r.records.toLocaleString('en-US')} blocks in ${r.segments} segments rewritten in format 1 (${((Date.now() - t0) / 1000).toFixed(1)} s): releases before 1.4.6 can open ${db} again`,
);
