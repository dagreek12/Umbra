#!/usr/bin/env node
'use strict';
/*
 * Headless Umbra node for servers (seed nodes, validators, webhosts, the faucet).
 *
 *   node scripts/node.js --data /var/lib/umbra --genesis genesis.json \
 *        --port 7447 --seeds seed1.example.org:7447,seed2.example.org:7447
 *
 * Options
 *   --data <dir>            data folder; put the wallet's founder.keystore.json here
 *   --genesis <file>        the network's genesis.json
 *   --port <n>              TCP port to listen on (default 7447)
 *   --seeds a:p,b:p         peers to dial at start
 *   --no-listen             outbound connections only
 *   --faucet <UMB>          give this many test UMB once per new wallet (testnets only)
 *   --api-port <n>          serve the read-only public API (for the website explorer)
 *   --verify-threads <n>    signature checks that run at once (default: CPU cores - 1, at least 2; 0 = none)
 *   --host <ip>             address to listen on for peers (default 0.0.0.0)
 *   --block-ms <n>          time between blocks (default 4000); every validator must use the same
 *   --cover <level>         cover traffic from this node: off (default), low, medium, high, or spam (for
 *                           webhosts: ~1,800 decoy site visits an hour, 4x the random contacts and chaff)
 *   --keep-signatures <n>   keep transaction signatures in the newest n blocks (default and minimum 1,000, about
 *                           1.1 hours; they go a segment of 1,000 blocks at a time, so up to 2,000 blocks have them)
 *   --archive               never remove signatures from old blocks (for explorers and audits)
 *   --region <CC>           this server's country (ISO code, e.g. DE) for the website's traffic map; optional
 *   --api-host <ip>         address for the API (default 0.0.0.0; use 127.0.0.1 behind Caddy)
 *   --vpn-server <udpPort>  webhosts: offer the system-wide VPN (needs root + wireguard-tools)
 *   --ws-listen <ip:port>   also accept disguised links over WebSocket (put Apache2 in front; default 127.0.0.1:7443)
 *   --ws-path </secret>     the secret URL path Apache forwards to this node
 *   --public-url <wss://…>  the disguised entrance other nodes and wallets should use
 *   --create-wallet         create a new wallet in --data if none exists
 *   --passphrase-file <f>   read the passphrase from a file (or set UMBRA_PASSPHRASE)
 */
// Signature checks run on libuv's thread pool (OpenSSL verifies there; file I/O shares it).
// Its size is fixed at first use, so set it now: one thread per check that runs at once,
// by default every core but one (at least two), as core/verify-pool.js does.
if (!process.env.UV_THREADPOOL_SIZE) {
  const i = process.argv.indexOf('--verify-threads');
  const os = require('os');
  const cores = os.availableParallelism ? os.availableParallelism() : os.cpus().length;
  const want = i > 0 && Number.isFinite(+process.argv[i + 1]) ? +process.argv[i + 1] : Math.max(2, cores - 1);
  process.env.UV_THREADPOOL_SIZE = String(Math.max(1, Math.min(64, want | 0)));
}
const path = require('path');
const { UmbraEngine } = require('../src/core/engine');
const { args, passphrase, die } = require('./lib/cli');
const COVER = ['off', 'low', 'medium', 'high', 'spam'];
const coverLevel = (v) => (COVER.includes(String(v)) ? String(v) : die(`--cover takes one of: ${COVER.join(', ')}`));

(async () => {
  const a = args();
  if (!a.data || !a.genesis)
    die('usage: node scripts/node.js --data <dir> --genesis <genesis.json> [--port 7447] [--seeds host:port,...]');
  if (a.region !== undefined && !/^[A-Za-z]{2}$/.test(String(a.region)))
    die('--region needs a two-letter country code, like DE or US');
  const engine = new UmbraEngine(path.resolve(a.data), {
    mode: 'network',
    network: {
      genesis: path.resolve(a.genesis),
      port: a.port ? +a.port : 7447,
      host: a.host ? String(a.host) : undefined,
      blockMs: a['block-ms'] ? Math.max(250, +a['block-ms']) : undefined,
      listen: !a['no-listen'],
      seeds: a.seeds
        ? String(a.seeds)
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [],
      faucet: a.faucet ? { amountUmb: +a.faucet } : undefined,
      api: a['api-port'] ? { port: +a['api-port'], host: a['api-host'] || '0.0.0.0' } : undefined,
      vpnServer: a['vpn-server'] ? { enabled: true, port: +a['vpn-server'] } : undefined,
      ws: a['ws-path']
        ? {
            host: String(a['ws-listen'] || '127.0.0.1:7443').split(':')[0],
            port: +String(a['ws-listen'] || '127.0.0.1:7443').split(':')[1],
            path: String(a['ws-path']),
          }
        : undefined,
      publicUrl: a['public-url'] || undefined,
      verifyThreads:
        a['verify-threads'] !== undefined ? Math.max(0, Math.min(64, +a['verify-threads'] | 0)) : undefined,
      region: a.region ? String(a.region).toUpperCase() : undefined,
      keepSignatures: a['keep-signatures'] !== undefined ? Math.max(1000, +a['keep-signatures'] | 0) : undefined,
      cover: a.cover !== undefined ? coverLevel(a.cover) : undefined,
      archive: !!a.archive,
    },
  });
  const st = await engine.init();
  console.log(`Umbra node | chain ${st.chainId} | ${st.crypto.sig} + ${st.crypto.kem}`);
  if (!st.crypto.quantumSafe && process.env.UMBRA_TEST_CRYPTO !== '1')
    die('post-quantum crypto not loaded; run npm install');

  if (st.phase === 'setup') {
    if (!a['create-wallet'])
      die(
        `no wallet in ${a.data}. Copy a founder.keystore.json there (from scripts/keygen.js) or pass --create-wallet`,
      );
    engine.setup(await passphrase(a, 'New wallet passphrase: ', true));
  } else {
    engine.unlock(await passphrase(a, 'Wallet passphrase: '));
  }
  const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
  engine.on('event', (e) => {
    if (e.kind !== 'cover') console.log(`${ts()}  ${e.kind.padEnd(12)} ${e.text}`);
  });
  const o = engine.overview();
  console.log(
    `wallet ${o.founder.address} | balance ${o.founder.balance} UMB | staked ${o.founder.staked} UMB${o.founder.isValidator ? ' | VALIDATOR' : ''}${o.founder.isWebhost ? ' | WEBHOST' : ''}`,
  );
  console.log(`genesis ${engine.genesis.hash}`);

  setInterval(() => {
    const x = engine.overview();
    console.log(
      `${ts()}  status       height #${x.height} | peers ${x.network.peers.length} | round ${x.network.consensus.round} ${x.network.consensus.step} | mempool ${x.mempool} | db ${(x.storage.bytes / 1048576).toFixed(1)} MB${x.founder.jailedUntil ? ' | JAILED until #' + x.founder.jailedUntil : ''}${x.network.vpnServer ? ' | vpn clients ' + x.network.vpnServer.clients : ''}`,
    );
  }, 60_000).unref();

  const shutdown = () => {
    console.log('shutting down');
    engine.stop();
    setTimeout(() => process.exit(0), 300);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
})().catch((e) => die(e.message));
