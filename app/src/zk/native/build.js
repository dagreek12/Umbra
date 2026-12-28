#!/usr/bin/env node
// @ts-check
'use strict';
/**
 * Builds zkfast.node (the native steps of checking a private payment's proof) with the C compiler
 * of this computer, if it has one. Run by "npm install" (postinstall) and by hand:
 *
 *     node src/zk/native/build.js
 *
 * It never fails an install: without a compiler, Node's headers or an x86-64 processor there is no
 * native checker, and proofs are checked by the WebAssembly and JavaScript code as before
 * (src/zk/native.js says which is used). The flags pick no processor model: the fast code is
 * compiled for AES-NI, PCLMULQDQ and SSE4.1 only, and used only where the processor has them.
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const here = __dirname;
const out = path.join(here, 'build', 'Release', 'zkfast.node');
const say = (t) => process.stdout.write(`zkfast: ${t}\n`);

function headers() {
  // the official Node builds carry their headers next to the binary: <prefix>/include/node
  const tries = [
    process.env.UMBRA_NODE_HEADERS,
    path.join(path.dirname(process.execPath), '..', 'include', 'node'),
    path.join(path.dirname(process.execPath), 'include', 'node'),
  ];
  return tries.find((d) => d && fs.existsSync(path.join(d, 'node_api.h')));
}

function main() {
  if (process.env.UMBRA_ZK_NATIVE === '0') return say('not built (UMBRA_ZK_NATIVE=0)');
  if (process.platform !== 'linux') return say('built on Linux only for now (proofs are checked as before)');
  const inc = headers();
  if (!inc) return say("not built: Node's headers were not found (proofs are checked as before)");
  const cc = process.env.CC || 'cc';
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const tmp = `${out}.${process.pid}.tmp`;
  const args = ['-O3', '-std=c11', '-fPIC', '-shared', '-DNODE_GYP_MODULE_NAME=zkfast', `-I${inc}`];
  args.push(path.join(here, 'zkfast.c'), '-o', tmp);
  const r = spawnSync(cc, args, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 120_000 });
  if (r.error || r.status !== 0) {
    try {
      fs.unlinkSync(tmp);
    } catch (_) {
      /* nothing was written */
    }
    const err = r.error ? r.error.message : String(r.stderr).trim().split('\n').slice(-3).join(' ');
    return say(`not built (${err.slice(0, 300)}); proofs are checked as before`);
  }
  fs.renameSync(tmp, out); // (a half-written module is never left where native.js looks)
  // load it once here: it says itself whether this processor can use it
  try {
    const Z = require(out);
    say(
      Z.usable
        ? `built ${path.relative(process.cwd(), out)}`
        : 'built, but this processor cannot use it (proofs are checked as before)',
    );
  } catch (e) {
    say(`built, but it does not load (${e.message}); proofs are checked as before`);
  }
}

try {
  main();
} catch (e) {
  say(`not built (${e.message}); proofs are checked as before`);
}
process.exitCode = 0;
