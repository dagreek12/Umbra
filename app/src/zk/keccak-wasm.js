// @ts-check
'use strict';
/**
 * Keccak-f[1600] in WebAssembly, for runtimes whose crypto library has no SHA-3 (Electron's
 * does not). About ten times the speed of the JavaScript version in keccak.js.
 *
 * There is no binary file: the module (about 1 KB of bytecode) is assembled below from the
 * same rotation and permutation rules, and is only used after it has matched the JavaScript
 * sponge on test inputs (see keccak.js). 64-bit lanes map directly to WebAssembly's i64.
 *
 * Memory: the 200-byte state at 0, the 24 round constants at 256, output from 1024.
 * Exports: f() permutes the state; squeeze(blocks, rate) does `blocks` times: permute, then
 * append the first `rate` bytes of the state to the output area.
 */
const OUT = 1024;
const PAGES = 4; // 256 KB: room for 1,500 output blocks
const OUT_MAX = PAGES * 65536 - OUT;

const uleb = (n) => {
  const out = [];
  do {
    let b = n & 127;
    n >>>= 7;
    if (n) b |= 128;
    out.push(b);
  } while (n);
  return out;
};
const sleb = (n) => {
  const out = [];
  for (;;) {
    const b = n & 127;
    n >>= 7;
    if ((n === 0 && !(b & 64)) || (n === -1 && b & 64)) {
      out.push(b);
      return out;
    }
    out.push(b | 128);
  }
};
const section = (id, body) => [id, ...uleb(body.length), ...body];
const name = (s) => [s.length, ...Buffer.from(s)];

function build(RHO, PI, rcBig) {
  const I32 = 0x7f,
    I64 = 0x7e;
  const get = (i) => [0x20, ...uleb(i)],
    set = (i) => [0x21, ...uleb(i)];
  const load64 = (off) => [0x29, 3, ...uleb(off)],
    store64 = (off) => [0x37, 3, ...uleb(off)];
  const i32c = (n) => [0x41, ...sleb(n)];
  const XOR = 0x85,
    AND = 0x83,
    ROTL = 0x89;

  /* f(): locals 0..24 = lanes a, 25..29 = c, 30 = d, 31..55 = b (all i64), 56 = round offset (i32) */
  const A = (i) => i,
    Cc = (x) => 25 + x,
    D = 30,
    B = (i) => 31 + i,
    R = 56;
  let f = [];
  for (let i = 0; i < 25; i++) f.push(...i32c(0), ...load64(8 * i), ...set(A(i)));
  f.push(...i32c(0), ...set(R), 0x03, 0x40); // loop
  for (let x = 0; x < 5; x++) {
    f.push(...get(A(x)));
    for (let y = 1; y < 5; y++) f.push(...get(A(x + 5 * y)), XOR);
    f.push(...set(Cc(x)));
  }
  for (let x = 0; x < 5; x++) {
    f.push(...get(Cc((x + 4) % 5)), ...get(Cc((x + 1) % 5)), 0x42, 1, ROTL, XOR, ...set(D));
    for (let y = 0; y < 5; y++) f.push(...get(A(x + 5 * y)), ...get(D), XOR, ...set(A(x + 5 * y)));
  }
  for (let i = 0; i < 25; i++) {
    f.push(...get(A(i)));
    if (RHO[i]) f.push(0x42, ...sleb(RHO[i]), ROTL);
    f.push(...set(B(PI[i])));
  }
  for (let y = 0; y < 25; y += 5)
    for (let x = 0; x < 5; x++)
      f.push(
        ...get(B(y + x)),
        ...get(B(y + ((x + 1) % 5))),
        0x42,
        0x7f,
        XOR,
        ...get(B(y + ((x + 2) % 5))),
        AND,
        XOR,
        ...set(A(y + x)),
      );
  f.push(...get(A(0)), ...get(R), ...load64(256), XOR, ...set(A(0)));
  f.push(...get(R), ...i32c(8), 0x6a, 0x22, ...uleb(R), ...i32c(192), 0x49, 0x0d, 0, 0x0b); // r += 8; again while r < 192
  for (let i = 0; i < 25; i++) f.push(...i32c(0), ...get(A(i)), ...store64(8 * i));
  f.push(0x0b);
  const fBody = [3, 31, I64, 25, I64, 1, I32, ...f]; // local groups: 31 i64 (a, c, d), 25 i64 (b), 1 i32

  /* squeeze(blocks, rate): params 0, 1; locals 2 = out position, 3 = i */
  const s = [];
  s.push(...i32c(OUT), ...set(2));
  s.push(0x02, 0x40, 0x03, 0x40); // block, loop
  s.push(...get(0), 0x45, 0x0d, 1); // done when no blocks are left
  s.push(0x10, 0); // f()
  s.push(...i32c(0), ...set(3), 0x03, 0x40); // copy `rate` bytes, 8 at a time
  s.push(...get(2), ...get(3), 0x6a, ...get(3), ...load64(0), ...store64(0));
  s.push(...get(3), ...i32c(8), 0x6a, 0x22, 3, ...get(1), 0x49, 0x0d, 0, 0x0b);
  s.push(...get(2), ...get(1), 0x6a, ...set(2));
  s.push(...get(0), ...i32c(1), 0x6b, ...set(0), 0x0c, 0, 0x0b, 0x0b, 0x0b);
  const sBody = [1, 2, I32, ...s];

  const rc = [];
  for (const c of rcBig) for (let i = 0n; i < 8n; i++) rc.push(Number((c >> (8n * i)) & 255n));
  const header = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]; // "\0asm", version 1
  const bytes = [
    ...header,
    ...section(1, [2, 0x60, 0, 0, 0x60, 2, I32, I32, 0]), // types: () -> (), (i32, i32) -> ()
    ...section(3, [2, 0, 1]),
    ...section(5, [1, 0, PAGES]),
    ...section(7, [3, ...name('mem'), 2, 0, ...name('f'), 0, 0, ...name('squeeze'), 0, 1]),
    ...section(10, [2, ...uleb(fBody.length), ...fBody, ...uleb(sBody.length), ...sBody]),
    ...section(11, [1, 0, ...i32c(256), 0x0b, ...uleb(rc.length), ...rc]),
  ];
  return Uint8Array.from(bytes);
}

/** A sponge on the WebAssembly permutation: (rate, suffix, parts, outLen) -> Buffer, or null if unavailable. */
function makeSponge(RHO, PI, rcBig) {
  if (typeof WebAssembly !== 'object') return null;
  const inst = new WebAssembly.Instance(new WebAssembly.Module(build(RHO, PI, rcBig)));
  const { mem, f, squeeze } =
    /** @type {{ mem: WebAssembly.Memory, f: () => void, squeeze: (blocks: number, rate: number) => void }} */ (
      /** @type {unknown} */ (inst.exports)
    );
  const m = new Uint8Array(mem.buffer); // the memory never grows, so this view stays valid
  return function sponge(rate, suffix, parts, outLen) {
    m.fill(0, 0, 200);
    let pos = 0;
    for (const p of parts)
      for (let i = 0; i < p.length; i++) {
        m[pos++] ^= p[i];
        if (pos === rate) {
          f();
          pos = 0;
        }
      }
    m[pos] ^= suffix;
    m[rate - 1] ^= 0x80;
    const out = Buffer.allocUnsafe(outLen);
    const perCall = Math.floor(OUT_MAX / rate);
    for (let o = 0; o < outLen; ) {
      const blocks = Math.min(perCall, Math.ceil((outLen - o) / rate));
      squeeze(blocks, rate);
      const n = Math.min(blocks * rate, outLen - o);
      out.set(m.subarray(OUT, OUT + n), o);
      o += n;
    }
    return out;
  };
}

module.exports = { makeSponge, uleb, sleb, section, name };
