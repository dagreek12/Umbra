'use strict';
// Writes QR codes from core/qr.js as JSON lines (text + module rows) for tools/qr-check.py.
const crypto = require('crypto');
const qr = require('../src/core/qr');

const rows = (q) => {
  const out = [];
  for (let y = 0; y < q.size; y++) {
    let s = '';
    for (let x = 0; x < q.size; x++) s += q.dark(x, y) ? '1' : '0';
    out.push(s);
  }
  return out;
};
const ALPHA = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:/?&=._-';
for (const ecc of ['L', 'M', 'Q', 'H'])
  for (let ver = 1; ver <= 40; ver++) {
    const header = 4 + (ver <= 9 ? 8 : 16);
    const len = Math.floor((qr._capacity(ver, ecc) * 8 - header) / 8); // the most that fits this version
    const r = crypto.randomBytes(len);
    let text = '';
    for (const b of r) text += ALPHA[b % ALPHA.length];
    const q = qr.encode(text, { ecc });
    if (q.version !== ver) throw new Error(`expected version ${ver}, got ${q.version}`);
    process.stdout.write(JSON.stringify({ ecc, ver, mask: q.mask, text, rows: rows(q) }) + '\n');
  }
