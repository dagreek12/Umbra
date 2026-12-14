'use strict';
/**
 * A number in [0, 1) from the operating system's random source, like Math.random() but not
 * predictable. What it decides can be seen from outside: when a cover page loads, how long
 * a gap between chaff frames is, how large a padding frame is, which webhost a tunnel goes
 * to. Math.random() is a small generator whose next outputs can be worked out from a few
 * it has given, so an observer of the traffic could in principle tell cover from real use.
 * Bytes are drawn 4 KB at a time (512 numbers).
 */
const crypto = require('crypto');

let pool = Buffer.alloc(0);
let at = 0;

function random() {
  if (at + 8 > pool.length) {
    pool = crypto.randomBytes(4096);
    at = 0;
  }
  // 53 bits: 27 from one word and 26 from the next, as a double holds them exactly
  const hi = pool.readUInt32BE(at) >>> 5;
  const lo = pool.readUInt32BE(at + 4) >>> 6;
  at += 8;
  return (hi * 67108864 + lo) / 9007199254740992;
}

module.exports = { random };
