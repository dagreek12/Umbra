'use strict';
/**
 * UmbraEngine: a full node. Owns the chain (backed by the block database), the
 * wallet, consensus, networking, the privacy mesh, the system-wide VPN, live
 * cover traffic and the optional public API. Light wallets use LightEngine
 * (src/light/engine.js) instead, which exposes the same methods.
 *
 * Modes:
 *  - devnet  : everything on one machine; local validators sign every block. For
 *              demos and the customer "preview".
 *  - network : a real peer-to-peer network started from a shared genesis.json.
 */
const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');
const C = require('./crypto');
const {
  Chain,
  PARAMS,
  DECIMALS,
  RESERVE_ADDRESS,
  ADDR_RE,
  signTx,
  headerOf,
  epochOf,
  verifyReceipt,
  txId,
  markTxVerified,
  txSigJob,
  TX_VERSION,
  verifySig,
} = require('./chain');
const { createVerifier } = require('./verify-pool');
const { TxRelay } = require('../network/txrelay');
const { Reporter, checkReport, TrafficBook, REPORT_EVERY_MS } = require('../network/traffic');
const { hostOf } = require('../p2p/dns-cache');
const { Keystore, newKeypair, serializePlain, deserializePlain } = require('./wallet');
const { BlockStore } = require('../storage/blockstore');
const { decodeBlock } = require('../storage/blockcodec');
const { Mesh } = require('../network/mesh');
const { NetMesh } = require('../network/net-mesh');
const { CoverTraffic } = require('../network/cover-traffic');
const { ispView } = require('../network/isp-view');
const { Tendermint, proposalBytes } = require('../consensus/tendermint');
const { P2PNode } = require('../p2p/node');
const { VpnController } = require('../vpn/controller');
const { VpnServer } = require('../vpn/server');
const { startApi } = require('../api/server');

const BLOCK_MS = 4000;
const EXPLORER_SCAN_BLOCKS = 100_000; // how far back the explorer indexes on start-up
const EXPLORER_PER_ADDRESS = 200;
const EXPLORER_MAX_TX = 500_000;
const EXPLORER_MAX_BLOCKS = 200_000; // block hashes kept for search
const TXPOS = 1 << 20; // index entries pack (height, position) as height * TXPOS + position
const BLOCK_TX_VIEW = 1000; // transactions shown per block page
/** Signature size in bytes, whichever encoding the tx uses. */
const sigBytes = (t) =>
  !t || typeof t.sig !== 'string' ? 0 : t.v === 2 ? Buffer.byteLength(t.sig, 'base64') : t.sig.length / 2;
/** The signature parameter set, from a signature's length ('ML-DSA-65', 'ML-DSA-44'), or null. */
const sigAlgOf = (n) =>
  n === C.DSA_SIG['ml-dsa-65'] ? 'ML-DSA-65' : n === C.DSA_SIG['ml-dsa-44'] ? 'ML-DSA-44' : null;
const SNAPSHOT_EVERY = 200;
// --cover levels: decoy visits (core/cover-traffic), contacts per mesh tick, chaff gap on disguised links
const COVER_LEVELS = {
  off: { boost: 1, chaffMs: 400 },
  low: { boost: 1, chaffMs: 400 },
  medium: { boost: 1, chaffMs: 400 },
  high: { boost: 2, chaffMs: 200 },
  spam: { boost: 4, chaffMs: 100 },
};
// catch-up blocks travel as parts of at most this size (frames are capped at 32 MB)
const SYNC_PART = 8 * 1024 * 1024;
const SYNC_REPLY_BYTES = 32 * 1024 * 1024; // per getblocks reply (at least one block)
const SYNC_MAX_PARTS = 64;
const MAX_REPLY_JSON = 24 * 1024 * 1024; // JSON replies older peers and light wallets can take
const HEX64 = /^[0-9a-f]{64}$/;
const headerView = (b) => {
  if (!b || typeof b !== 'object') return b;
  const { txs, txIds, ...h } = b;
  return h;
}; // what light wallets get
const CHAIN_IDS = { founder: 'umbra-devnet-1', customer: 'umbra-preview-1' };
const CHAIN_ID = CHAIN_IDS.founder;
const FAUCET_UMB = 150_000;
const DEFAULT_SITES = [
  'https://www.wikipedia.org',
  'https://www.gnu.org',
  'https://www.mozilla.org',
  'https://www.python.org',
  'https://www.kernel.org',
  'https://www.debian.org',
  'https://archive.org',
  'https://www.openstreetmap.org',
  'https://www.gutenberg.org',
  'https://www.nasa.gov',
  'https://www.bbc.com',
  'https://www.reuters.com',
  'https://news.ycombinator.com',
  'https://www.weather.gov',
  'https://www.nationalgeographic.com',
  'https://developer.mozilla.org',
  'https://www.w3.org',
  'https://www.eff.org',
  'https://www.torproject.org',
  'https://www.apache.org',
];

const fmt = (micro) => micro / DECIMALS;
/**
 * A batch payment's data from [{ to, amount }] (or [[to, amount]]) in UMB: checked, in
 * micro-UMB, with its fee (MIN_FEE per 4 recipients) and total.
 */
function batchPayment(outputs) {
  if (!Array.isArray(outputs)) throw new Error('outputs must be a list of { to, amount }');
  const outs = outputs.map((o) =>
    Array.isArray(o)
      ? [String(o[0]).trim(), toMicro(o[1])]
      : [String((o && o.to) || '').trim(), toMicro(o && o.amount)],
  );
  if (outs.length < 2 || outs.length > PARAMS.MAX_BATCH_OUTPUTS)
    throw new Error(`a batch payment has 2 to ${PARAMS.MAX_BATCH_OUTPUTS} recipients`);
  const seen = new Set();
  for (const [to, a] of outs) {
    if (!ADDR_RE.test(to)) throw new Error(`not an Umbra address: ${to}`);
    if (!(a > 0)) throw new Error(`amount for ${to} must be more than 0`);
    if (seen.has(to)) throw new Error(`${to} appears twice`);
    seen.add(to);
  }
  const fee = PARAMS.MIN_FEE * Math.ceil(outs.length / PARAMS.BATCH_OUTPUTS_PER_FEE);
  return { data: { outputs: outs }, fee, total: outs.reduce((t, [, a]) => t + a, 0) };
}
/** Whether a transaction's own public key hashes to its sender's address (first-use transactions). */
function keyIsSenders(tx) {
  try {
    const enc = tx.v === TX_VERSION ? 'base64' : 'hex';
    const pub = Buffer.from(tx.pubKey, enc);
    if (pub.toString(enc) !== tx.pubKey) return false; // the canonical text only, as the checker requires
    return C.addressFromPub(new Uint8Array(pub.buffer, pub.byteOffset, pub.length)) === tx.from;
  } catch (_) {
    return false;
  }
}

const toMicro = (umb) => {
  const n = Number(umb);
  if (!Number.isFinite(n) || n <= 0) throw new Error('enter a positive amount');
  const m = Math.round(n * DECIMALS);
  if (m < 1) throw new Error('the smallest amount is 0.000001 UMB'); // would round to nothing
  if (!Number.isSafeInteger(m)) throw new Error('amount too large');
  return m;
};

class UmbraEngine extends EventEmitter {
  constructor(dataDir, opts = {}) {
    super();
    this.dir = dataDir;
    this.opts = { blockMs: BLOCK_MS, meshTickMs: 600, edition: 'founder', mode: 'devnet', network: null, ...opts };
    this.edition = this.opts.edition === 'customer' ? 'customer' : 'founder';
    this.mode = this.opts.mode === 'network' ? 'network' : 'devnet';
    this.keystore = new Keystore(dataDir);
    this.dbDir = path.join(dataDir, 'db');
    this.devnetFile = path.join(dataDir, 'devnet-validators.json');
    this.nodeKeyFile = path.join(dataDir, 'node-key.json');
    this.faucetFile = path.join(dataDir, 'faucet-log.json');
    this.receiptsFile = path.join(dataDir, 'service-receipts.json');
    this.receipts = new Map(); // sid -> receipt waiting to be claimed (webhosts)
    this.earnings = { lastPayout: null, total: 0 };
    this.wallet = null;
    this.faucet = null;
    this.validators = [];
    this.events = [];
    this.running = false;
    this.lastSyncAsk = 0;
    if (this.mode === 'network') {
      const n = this.opts.network || {};
      this.genesis = typeof n.genesis === 'object' ? n.genesis : JSON.parse(fs.readFileSync(n.genesis, 'utf8'));
      this.chainId = this.genesis.chainId;
    } else {
      this.chainId = CHAIN_IDS[this.edition];
    }
  }

  get founder() {
    return this.wallet;
  }
  get light() {
    return false;
  }

  async init() {
    await C.init();
    fs.mkdirSync(this.dir, { recursive: true });
    return this.status();
  }

  status() {
    const P = C.provider();
    return {
      phase: !this.keystore.exists() ? 'setup' : this.running ? 'running' : 'locked',
      edition: this.edition,
      mode: this.mode,
      light: false,
      chainId: this.chainId,
      dataDir: this.dir,
      founder: this.keystore.publicInfo(),
      crypto: {
        provider: P.name,
        quantumSafe: P.quantumSafe,
        sig: P.sigAlg,
        kem: P.kemAlg,
        hash: 'SHA3-256 (FIPS 202)',
        aead: 'AES-256-GCM',
        kdf: 'HKDF-SHA256 / scrypt',
      },
    };
  }

  /* ---------- first run ---------- */
  /** opts.sig: the wallet's signature parameter set ('ml-dsa-65' by default, or 'ml-dsa-44'). */
  setup(password, { sig } = {}) {
    // the app passes { password, sig } as one argument
    if (password && typeof password === 'object') ({ password, sig } = password);
    if (this.keystore.exists()) throw new Error('already set up');
    const owner = this.keystore.create(password, { sig });
    if (this.mode === 'devnet') this._makeDevnet(owner);
    const st = this.unlock(password);
    if (this.mode === 'devnet') this._previewFaucet();
    return st;
  }

  /** Devnet: fresh genesis around the wallet (founder) or a throwaway faucet key (customer preview). */
  _makeDevnet(owner) {
    const P = C.provider();
    const faucet = this.edition === 'customer' ? newKeypair() : null;
    const founder = faucet || owner;
    const bootstrap = [];
    const devnet = [];
    for (let i = 0; i < 4; i++) {
      const kp = newKeypair();
      const kem = P.kem.keygen();
      bootstrap.push({
        address: kp.address,
        pubKey: C.toHex(kp.publicKey),
        webhost: { endpoint: `bootstrap-${i + 1}.umbra.devnet:7447`, kemPub: C.toHex(kem.publicKey) },
      });
      devnet.push({ ...serializePlain(kp), kemSecretKey: C.toHex(kem.secretKey) });
    }
    const genesis = Chain.buildGenesis({
      chainId: this.chainId,
      timestamp: Date.now(),
      founder: founder.address,
      founderPubKey: C.toHex(founder.publicKey),
      bootstrap,
      sites: DEFAULT_SITES,
    });
    const record = { note: 'DEVNET ONLY - unencrypted local validator keys', version: 3, genesis, validators: devnet };
    if (faucet) record.faucet = serializePlain(faucet);
    fs.rmSync(this.dbDir, { recursive: true, force: true });
    fs.writeFileSync(this.devnetFile, JSON.stringify(record, null, 2), { mode: 0o600 });
    this.needsPreviewFaucet = !!faucet;
  }

  _previewFaucet() {
    if (!this.faucet || !this.needsPreviewFaucet) return;
    this.needsPreviewFaucet = false;
    const tx = signTx(
      {
        type: 'transfer',
        to: this.wallet.address,
        amount: FAUCET_UMB * DECIMALS,
        nonce: this.chain.nextNonce(this.faucet.address),
        fee: PARAMS.MIN_FEE,
      },
      this.faucet,
      this.chainId,
      { withPubKey: !this.chain.knowsKey(this.faucet.address) },
    );
    this.chain.submitTx(tx);
    this._log('tx', `Preview faucet is sending you ${FAUCET_UMB.toLocaleString('en-US')} test UMB in the next block`);
  }

  _openChain(genesis) {
    const n = this.opts.network || {};
    const store = new BlockStore(this.dbDir, {
      keepSignatures: n.keepSignatures ?? this.opts.keepSignatures ?? 1_000, // 1,000-2,000 blocks keep them (segments of 1,000)
      archive: !!(n.archive || this.opts.archive),
      syncWrites: this.mode === 'devnet',
    });
    const snap = store.count() ? store.latestSnapshot(store.count() - 1) : null;
    try {
      const chain = new Chain(genesis, { store, snapshot: snap });
      chain.replayStored();
      return chain;
    } catch (e) {
      if (!snap) {
        store.close();
        throw e;
      }
      this._log('chain', `Snapshot unusable (${e.message}); re-verifying from genesis`);
      const chain = new Chain(genesis, { store });
      chain.replayStored();
      return chain;
    }
  }

  _loadChain() {
    // the previous file format (chain.jsonl) can't be read by this version
    const legacy = path.join(this.dir, 'chain.jsonl');
    if (fs.existsSync(legacy)) fs.renameSync(legacy, legacy + '.old-format');
    if (this.mode === 'devnet') {
      let dv = null;
      try {
        dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
      } catch (_) {
        /* missing */
      }
      if (!dv || dv.version !== 3 || !dv.genesis) {
        this._makeDevnet(this.wallet);
        dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this._log(
          'chain',
          'Devnet reset: this version uses a new block format, so a fresh devnet was created around your wallet',
        );
      }
      this.devnetRecord = dv;
      this.genesis = dv.genesis;
      try {
        this.chain = this._openChain(dv.genesis);
      } catch (e) {
        this._makeDevnet(this.wallet);
        this.devnetRecord = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this.genesis = this.devnetRecord.genesis;
        this.chain = this._openChain(this.genesis);
        this._log('chain', `Devnet data was unreadable (${e.message}); started a fresh devnet`);
      }
    } else {
      this.chain = this._openChain(this.genesis);
    }
    this._log(
      'chain',
      `Chain verified: tip #${this.chain.height}, ${(this.chain.store.sizeBytes() / 1024).toFixed(0)} KB on disk`,
    );
  }

  /* ---------- unlock + start ---------- */
  unlock(password) {
    if (this.running) return this.status();
    this.wallet = this.keystore.unlock(password);
    this._loadChain();
    const sitesCache = { h: -1, list: [] };
    const getSites = () => {
      if (sitesCache.h !== this.chain.height) {
        sitesCache.list = [...this.chain.state.sites.keys()];
        sitesCache.h = this.chain.height;
      }
      return sitesCache.list;
    };
    this.cover = new CoverTraffic(getSites);
    this.cover.on('event', (e) => this._log(e.kind, e.text));

    if (this.mode === 'devnet') {
      const dv = this.devnetRecord;
      this.validators = dv.validators.map((v) => ({ ...deserializePlain(v), kemSecretKey: C.fromHex(v.kemSecretKey) }));
      this.faucet = dv.faucet ? deserializePlain(dv.faucet) : null;
      if (this.faucet && this.chain.height === 0) this.needsPreviewFaucet = true;
      this.mesh = new Mesh({
        getSites,
        getWebhosts: () => this.chain.state.webhosts,
        getKemSecret: (addr) =>
          addr === this.wallet.address
            ? this.wallet.kemSecretKey
            : (this.validators.find((v) => v.address === addr) || {}).kemSecretKey,
        tickMs: this.opts.meshTickMs,
      });
    } else {
      this._setupNetwork();
    }
    this.mesh.on('event', (e) => this._log(e.kind, e.text, e));
    this.mesh.on('tick', (t) => this.emit('mesh', t));
    this.running = true;
    // --cover / network.cover: this node's cover level (decoys, contacts, chaff); off unless asked
    const level = (this.opts.network || {}).cover ?? this.opts.cover;
    if (level && level !== 'off' && COVER_LEVELS[level]) this.cover.setEnabled(true, level);
    this._applyCoverLevel(level || 'off');
    if (this.mode === 'devnet') this._previewFaucet();
    if (this.opts.autostart !== false) this.start();
    return this.status();
  }

  _nodeKey() {
    if (fs.existsSync(this.nodeKeyFile)) return deserializePlain(JSON.parse(fs.readFileSync(this.nodeKeyFile, 'utf8')));
    const k = newKeypair();
    fs.writeFileSync(this.nodeKeyFile, JSON.stringify(serializePlain(k), null, 2), { mode: 0o600 });
    return k;
  }

  _setupNetwork() {
    const n = this.opts.network || {};
    // signature checks: on OpenSSL's thread pool with native crypto, else on worker threads
    this.verifyPool = createVerifier(n.verifyThreads);
    this.p2p = new P2PNode({
      chainId: this.chainId,
      genesisHash: this.genesis.hash,
      identity: this._nodeKey(),
      wallet: this.wallet,
      port: n.port ?? 7447,
      host: n.host || '0.0.0.0',
      listen: n.listen !== false,
      seeds: n.seeds || [],
      maxPeers: n.maxPeers || 24,
      ws: n.ws || null,
      publicUrl: n.publicUrl || null,
      region: n.region || null,
      getHeight: () => this.chain.height,
    });
    this.traffic = new TrafficBook();
    // transactions spread by announce-then-fetch, not floods (older peers still get floods)
    this.p2p.noFlood.add('tx');
    // light wallets follow headers only: no consensus votes, traffic reports or faucet
    // requests, and blocks without their transaction lists (600 KB per block at full load)
    for (const k of ['cons', 'netstat', 'faucet']) this.p2p.lightViews.set(k, null);
    this.p2p.lightViews.set('block', headerView);
    // a block with transactions but no list of them is a light wallet's copy: useless to
    // full nodes, so it isn't passed on (older light wallets still relay what they get)
    this.p2p.relayFilter = (kind, body) =>
      !(
        kind === 'block' &&
        body &&
        typeof body === 'object' &&
        body.txCount > 0 &&
        !Array.isArray(body.txIds) &&
        !Array.isArray(body.txs)
      );
    this.p2p.on('blockpart', (peer, buf) => this._onBlockPart(peer, buf));
    this.relay = new TxRelay({
      p2p: this.p2p,
      chainId: this.chainId,
      txId,
      find: (id) => this._findTx(id) || null,
      have: (id) => !!this._findTx(id),
      receive: (tx, peer) => {
        this._remember([tx]);
        this._admit(tx);
      },
      batchDone: () => this._fillWaiting(),
    });
    this.p2p.on('txbatch', (peer, buf) => this.relay.onBatch(peer, buf));
    this.chain.onAccept = (tx) => this.relay.announce(tx.id);
    this.consensus = new Tendermint({
      chain: this.chain,
      signer: this.wallet,
      send: (msg) => this.p2p.gossip('cons', this._compact(msg)),
      timeouts: n.timeouts,
      commitDelayMs: n.blockMs ?? this.opts.blockMs,
    });
    this.consensus.on('commit', (block, res) => this._onCommitted(block, 'consensus', res));
    this.consensus.on('log', (t) => this._log('chain', t));
    this.consensus.on('behind', () => this._askSync(false, true));
    this.consensus.on('evidence', (ev) => this._reportEvidence(ev));
    this.vpn = this.opts.vpnController || new VpnController({ helper: this.opts.vpnHelper });
    this.vpn.on('status', (s) => {
      this.emit('vpn', s);
      if (s.state === 'error') this._log('error', `VPN: ${s.error}`);
    });
    if (n.vpnServer && n.vpnServer.enabled) {
      this.vpnServer = new VpnServer({
        dataDir: this.dir,
        port: n.vpnServer.port || 51820,
        dns: n.vpnServer.dns || '1.1.1.1',
        egress: n.vpnServer.egress,
        exec: this.opts.vpnServerExec,
      });
    }
    this.mesh = new NetMesh({
      p2p: this.p2p,
      getWebhosts: () => this.chain.state.webhosts,
      wallet: this.wallet,
      coverStats: () => this.cover.stats,
      vpn: this.vpn,
      vpnServer: this.vpnServer,
      tickMs: n.meshTickMs || 2500,
      receiptInfo: () => ({ chainId: this.chainId, epoch: epochOf(this.chain.height + 1, this.chain.params) }),
      keepHosts: () => (n.seeds || []).map(hostOf).filter(Boolean),
    });
    try {
      for (const r of JSON.parse(fs.readFileSync(this.receiptsFile, 'utf8'))) this.receipts.set(r.sid, r); // as on disk: not dirty
    } catch (_) {
      /* none yet */
    }
    this.mesh.on('receipt', (r) => {
      this.receipts.set(r.sid, r);
      this._receiptsDirty = true;
      this._saveReceipts();
    });

    this.p2p.on('peer', (p) => {
      this._log('net', `Connected to peer ${p.id.slice(0, 14)}... at ${p.remoteHost} (post-quantum handshake ok)`);
      p.send('status', { height: this.chain.height });
    });
    this.p2p.on('peer-gone', (p, why) => this._log('net', `Peer ${p.id.slice(0, 14)}... disconnected (${why})`));
    this.p2p.on('gossip', (kind, body, from) => {
      if (kind === 'cons') {
        if (body && body.kind === 'proposal' && body.block && body.block.txIds) {
          // rebuilding a compact proposal costs a lookup per transaction (25,000 of them in a
          // full block) and may fetch what's missing: first check it is the expected proposer's
          if (this._worthExpanding(body))
            this._expand(body.block, from, (block) => this.consensus.handle({ ...body, block }));
        } else this.consensus.handle(body);
      } else if (kind === 'tx') this._admit(body);
      else if (kind === 'block') {
        if (body && body.txIds) {
          // the same for a compact committed block: its commit is checked before it is rebuilt
          if (body.height === this.chain.height + 1) {
            try {
              this.chain.verifyCommit(body);
            } catch (_) {
              return;
            }
            this._expand(body, from, (b) => this._onNetworkBlock(b, from));
          } else if (Number.isInteger(body.height) && body.height > this.chain.height + 1) {
            if (from) from.height = Math.max(from.height || 0, body.height);
            this._askSync();
          }
        } else if (body && Array.isArray(body.txs)) this._onNetworkBlock(body, from);
        else if (body && Number.isInteger(body.height) && body.height > this.chain.height + 1) {
          if (from) from.height = Math.max(from.height || 0, body.height);
          this._askSync();
        }
      } else if (kind === 'faucet') this._serveFaucet(body);
      else if (kind === 'netstat') {
        if (checkReport(body, { chainId: this.chainId, state: this.chain.state })) this.traffic.add(body);
      }
    });
    this.p2p.on('direct', (t, d, p) => this._direct(t, d, p));
  }

  start() {
    // remove transaction signatures from old blocks, a little at a time (see storage/blockstore)
    this.pruneTimer = setInterval(() => {
      try {
        if (this.chain.store.pruneStep && this.chain.store.pruneStep(this.chain.height)) this._prunedNote = true;
        else if (this._prunedNote) {
          this._prunedNote = false;
          this._log(
            'chain',
            `Removed signatures from blocks below #${this.chain.store.prunedBelow()} (${(this.chain.store.stats.bytesFreed / 1e6).toFixed(1)} MB freed so far)`,
          );
        }
      } catch (e) {
        this._log('error', `Pruning old signatures: ${e.message}`);
      }
    }, 2000);
    this.pruneTimer.unref?.();
    this.mesh.start();
    if (this.mode === 'devnet') {
      this.blockTimer = setInterval(() => this.tryProduce(), this.opts.blockMs);
      return;
    }
    const n = this.opts.network || {};
    this.p2p
      .start()
      .then(async () => {
        this._log(
          'net',
          this.p2p.listenEnabled
            ? `Listening on port ${this.p2p.port}; node ${this.p2p.id.slice(0, 14)}...`
            : `Connecting out only; node ${this.p2p.id.slice(0, 14)}...`,
        );
        if (this.p2p.ws)
          this._log(
            'net',
            `Disguised entrance: WebSocket on ${this.p2p.ws.host || '127.0.0.1'}:${this.p2p.ws.port}${this.p2p.ws.path}${this.p2p.publicUrl ? ' (public: ' + this.p2p.publicUrl + ')' : ''}`,
          );
        this.consensus.start();
        this.statusTimer = setInterval(() => {
          for (const p of this.p2p.peers.values()) p.send('status', { height: this.chain.height });
        }, 8000);
        this._startTrafficReports(n);
        if (this.vpnServer) {
          try {
            await this.vpnServer.start();
            this._log('net', `System VPN server up on UDP ${this.vpnServer.port}`);
          } catch (e) {
            this._log('error', `System VPN server could not start: ${e.message}`);
          }
        }
        if (n.api && n.api.port) {
          this.api = startApi(this, n.api);
          this.api.on('listening', () => this._log('net', `Public API on port ${this.api.address().port}`));
          this.api.on('error', (e) => this._log('error', `Public API: ${e.message}`));
        }
      })
      .catch((e) => this._log('error', `Could not start networking: ${e.message}`));
  }

  /**
   * Once a minute: report this node's traffic (validators and webhosts only; see
   * network/traffic.js) and add a point to the network's throughput history.
   */
  _startTrafficReports(n) {
    const every = n.trafficEveryMs || REPORT_EVERY_MS;
    const reporter = this.wallet
      ? new Reporter({
          chainId: this.chainId,
          p2p: this.p2p,
          wallet: this.wallet,
          region: n.region,
          tunnelsOpen: () => (this.mesh ? this.mesh.hosting.size : 0),
          coverBytes: () => (this.cover ? this.cover.stats.bytes : 0),
        })
      : null;
    this.trafficTimer = setInterval(() => {
      const s = this.chain.state;
      const staked =
        this.wallet &&
        (s.stake(this.wallet.address) >= PARAMS.MIN_VALIDATOR_STAKE || s.webhosts.has(this.wallet.address));
      if (reporter && staked) {
        const r = reporter.report();
        this.traffic.add(r);
        this.p2p.gossip('netstat', r);
      }
      this.traffic.tick();
    }, every);
  }

  publicTraffic() {
    return this.traffic ? this.traffic.snapshot() : null;
  }

  stop() {
    clearTimeout(this._exTimer);
    clearInterval(this.pruneTimer);
    clearInterval(this.trafficTimer);
    if (this.relay) this.relay.stop();
    if (this.verifyPool) {
      this.verifyPool.close();
      this.verifyPool = null;
    }
    clearInterval(this.blockTimer);
    clearInterval(this.statusTimer);
    if (this.mesh) this.mesh.stop();
    if (this.cover) this.cover.setEnabled(false);
    if (this.consensus) this.consensus.stop();
    if (this.p2p) this.p2p.stop();
    if (this.api) this.api.close();
    if (this.vpn && this.vpn.enabled) this.vpn.disable();
    if (this.vpnServer) this.vpnServer.stop();
    if (this.chain) this.chain.store.close && this.chain.store.close();
    this.running = false;
  }

  signers() {
    return [this.wallet, ...this.validators];
  }

  tryProduce() {
    const who = this.chain.expectedProposer();
    const signer = this.signers().find((s) => s && s.address === who);
    if (!signer) {
      this._log('chain', `Slot #${this.chain.height + 1}: proposer ${who.slice(0, 14)}... offline, waiting`);
      return null;
    }
    const { block, res } = this.chain.produceBlock(signer, this.signers());
    this._onCommitted(block, 'local', res);
    return block;
  }

  /** Write the receipts file, only when receipts were added or removed since the last write. */
  _saveReceipts() {
    if (!this._receiptsDirty) return;
    this._receiptsDirty = false;
    try {
      fs.writeFileSync(this.receiptsFile, JSON.stringify([...this.receipts.values()]));
    } catch (_) {
      /* best effort */
    }
  }

  /** Webhosts: submit collected customer receipts so this webhost is paid from the pool. */
  _maybeClaim() {
    if (!this.receipts.size || !this.chain.state.webhosts.has(this.wallet.address)) return;
    const P = this.chain.params;
    const h = this.chain.height + 1;
    const cur = epochOf(h, P);
    const inGrace = h % P.serviceEpoch < P.serviceGrace;
    const minBal = Math.round(P.receiptMinBalanceUmb * DECIMALS);
    const st = this.chain.state;
    const usable = [];
    for (const [sid, r] of this.receipts) {
      const open = r.epoch === cur || (r.epoch === cur - 1 && inGrace);
      const L = st.service[r.epoch];
      if (!open || (L && L.sids[sid]) || !verifyReceipt(r, this.chainId)) {
        this.receipts.delete(sid);
        this._receiptsDirty = true;
        continue;
      }
      if (st.bal(r.client) + st.stake(r.client) < minBal) continue; // may become eligible later in the epoch
      usable.push(r);
    }
    const pendingClaim = !!(this._claimId && this.chain.mempool.has(this._claimId)); // our last claim still waiting
    const closing = P.serviceEpoch - (h % P.serviceEpoch) <= 10 || (inGrace && usable.some((r) => r.epoch === cur - 1));
    if (pendingClaim || !usable.length || !(usable.length >= P.maxReceiptsPerClaim || closing || h % 25 === 0)) {
      this._saveReceipts();
      return;
    }
    const batch = usable.slice(0, P.maxReceiptsPerClaim);
    try {
      this._claimId = this._submit({ type: 'service_claim', data: { receipts: batch } }).id;
      for (const r of batch) this.receipts.delete(r.sid);
      this._receiptsDirty = true;
      this._log('tx', `Claimed ${batch.length} tunnel receipt(s) for the webhost pool`);
    } catch (e) {
      this._log('error', `Service claim failed: ${e.message}`);
    }
    this._saveReceipts();
  }

  _onCommitted(block, via, res) {
    if (block.height % SNAPSHOT_EVERY === 0) {
      try {
        this.chain.store.saveSnapshot(this.chain.snapshot());
      } catch (e) {
        this._log('error', `Snapshot failed: ${e.message}`);
      }
    }
    this.mesh.syncWebhosts();
    if (this.mode === 'network' && via === 'consensus') this.p2p.gossip('block', this._compactBlock(block));
    const mine = block.proposer === this.wallet.address;
    if (block.txs.length || mine)
      this._log(
        'block',
        `Block #${block.height} by ${mine ? 'YOUR validator' : block.proposer.slice(0, 14) + '...'} - ${block.txs.length} tx, ${block.commit.sigs.length} signatures`,
      );
    if (res && res.payouts)
      for (const p of res.payouts) {
        if (p.host === this.wallet.address) {
          this.earnings.total += p.amount;
          this.earnings.lastPayout = { epoch: p.epoch, amount: p.amount, customers: p.customers, height: block.height };
          this._log(
            'block',
            `Webhost payout: you earned ${fmt(p.amount)} UMB for serving ${p.customers} customer(s) in period ${p.epoch}`,
          );
        }
      }
    if (this.mode === 'network') this._maybeClaim();
    if (res && res.jailedNow)
      for (const j of res.jailedNow)
        this._log(
          'error',
          `Validator ${j.address === this.wallet.address ? 'YOU' : j.address.slice(0, 14) + '...'} jailed for downtime (missed ${j.missed} blocks), lost ${fmt(j.penalty)} UMB`,
        );
    if (this._ex) this._indexBlock(block);
    this.emit('block', this.blockSummary(block));
  }

  /** Gossiped tx: check its signature on a worker thread, then hand it to the chain. */
  _admit(tx) {
    const submit = () => {
      try {
        this.chain.submitTx(tx);
      } catch (_) {
        /* invalid, known or early */
      }
    };
    if (!tx || typeof tx.id !== 'string' || this.chain.mempool.has(tx.id)) return;
    if (!this.verifyPool) return submit();
    if (!this.checking) this.checking = new Map();
    if (this.checking.has(tx.id)) return;
    if (!this.checkingKeys) this.checkingKeys = new Map();
    // everything but the ID check happens on a worker: decoding, the key-to-address check
    // and the ML-DSA verification
    const job = txSigJob(
      tx,
      (a) => this.chain.pubKeyOf(a),
      (a) => this.checkingKeys.get(a),
    );
    if (!job) return submit(); // malformed or key unknown: the chain gives the exact reason
    const id = tx.id;
    this.checking.set(id, tx); // still counts as "have it" for compact blocks
    // a new sender's key, so its next transactions can be checked before this one is in a
    // block; only a key that is really the sender's (it hashes to the address), or anyone
    // could plant a wrong one first and get the sender's follow-ups dropped
    if (tx.pubKey !== undefined && !this.checkingKeys.has(tx.from) && keyIsSenders(tx)) {
      this.checkingKeys.set(tx.from, { key: tx.pubKey, v2: tx.v === TX_VERSION });
      if (this.checkingKeys.size > 50_000) this.checkingKeys.delete(this.checkingKeys.keys().next().value);
    }
    this.verifyPool.check(job).then((r) => {
      this.checking.delete(id);
      if (r && r.busy) {
        this.admitDropped = (this.admitDropped || 0) + 1;
        return;
      } // overloaded: the wallet resends
      if (r && r.ok === false) return; // bad signature or key: drop without spending main-thread time
      if (r && r.ok)
        markTxVerified(tx, id, job.own ? r.pubHex : job.key, tx.pubKey !== undefined ? tx.pubKey : undefined);
      submit(); // no answer (pool busy or gone): the chain checks it inline
    });
  }

  /* ---------- compact blocks ----------
   * Proposals and committed blocks travel as a list of tx IDs: peers already have
   * nearly all of those txs in their mempool from tx gossip. A peer missing some asks
   * the sender for just those ('gettxs'). The full block is rebuilt and checked exactly
   * as before (tx root, signatures, state root), so nothing is trusted on the way. */
  _remember(txs) {
    if (!this.knownTx) this.knownTx = new Map();
    const k = this.knownTx;
    for (const t of txs) if (t && typeof t.id === 'string' && !k.has(t.id)) k.set(t.id, t); // oldest first out, no reshuffling
    // room for two full blocks, so peers can still fetch any transaction of the last block from us
    const max = Math.max(30_000, 2 * this.chain.maxTxsPerBlock);
    while (k.size > max) k.delete(k.keys().next().value);
  }
  _findTx(id) {
    const e = this.chain.early && this.chain.early.get(id);
    return (
      this.chain.mempool.get(id) ||
      (this.checking && this.checking.get(id)) ||
      (e && e.tx) ||
      (this.knownTx && this.knownTx.get(id))
    );
  }
  _compactBlock(block) {
    if (!block.txs || !block.txs.length) return block;
    this._remember(block.txs);
    const { txs, ...rest } = block;
    return { ...rest, txIds: txs.map((t) => t.id) };
  }
  _compact(msg) {
    if (msg && msg.kind === 'proposal' && msg.block && msg.block.txs)
      return { ...msg, block: this._compactBlock(msg.block) };
    return msg;
  }
  /**
   * Whether a compact proposal is worth rebuilding: for the height being decided it must
   * carry the expected proposer's valid signature (the same check consensus makes next, so
   * it is cached); one or two heights ahead it can't be checked yet, and the cap on waiting
   * rebuilds bounds what those can cost.
   */
  _worthExpanding(m) {
    const h = this.chain.height + 1;
    if (!m || !Number.isInteger(m.height) || m.height < h || m.height > h + 2) return false;
    if (m.height > h) return true;
    if (!Number.isInteger(m.round) || m.round < 0 || m.round > 10_000) return false;
    if (m.proposer !== this.chain.expectedProposer(m.round)) return false;
    const pub = this.chain.validatorPub(m.proposer);
    if (!pub || typeof m.sig !== 'string' || typeof m.block.hash !== 'string') return false;
    try {
      return verifySig(
        C.fromHex(pub),
        proposalBytes(this.chainId, m.height, m.round, m.validRound, m.block.hash),
        C.fromHex(m.sig),
      );
    } catch (_) {
      return false;
    }
  }

  _expand(cblock, from, done) {
    const ids = cblock.txIds;
    if (
      !Array.isArray(ids) ||
      ids.length > this.chain.maxTxsPerBlock ||
      !ids.every((x) => typeof x === 'string' && x.length === 64 && HEX64.test(x))
    )
      return;
    const build = () => {
      const txs = [];
      for (const id of ids) {
        const t = this._findTx(id);
        if (!t) return null;
        txs.push(t);
      }
      const { txIds, ...rest } = cblock;
      return { ...rest, txs };
    };
    const full = build();
    if (full) return done(full);
    if (!this.waitingTx) this.waitingTx = new Map();
    const key = cblock.hash + ':' + (from ? from.id : '');
    if (this.waitingTx.has(key) || this.waitingTx.size >= 32) return; // bounded: each holds its ID list
    const missing = ids.filter((id) => !this._findTx(id));
    this.waitingTx.set(key, { build, done, until: Date.now() + 8000 });
    if (!(this.relay && this.relay.request(missing, from)))
      for (let i = 0; i < missing.length; i += 1000) if (from) from.send('gettxs', { ids: missing.slice(i, i + 1000) });
    setTimeout(() => this.waitingTx.delete(key), 8000).unref?.();
  }
  _gotTxs(list) {
    if (!Array.isArray(list)) return;
    const ok = list
      .slice(0, this.chain.maxTxsPerBlock)
      .filter((t) => t && typeof t === 'object' && typeof t.id === 'string' && txId(t) === t.id);
    this._remember(ok);
    for (const t of ok) this._admit(t);
    this._fillWaiting();
  }

  /** Retry blocks that were waiting for transactions. */
  _fillWaiting() {
    if (!this.waitingTx) return;
    for (const [key, w] of this.waitingTx) {
      const full = w.build();
      if (full) {
        this.waitingTx.delete(key);
        w.done(full);
      }
    }
  }

  /* ---------- network sync + serving light wallets ---------- */
  _onNetworkBlock(block, from) {
    if (!block || typeof block.height !== 'number') return;
    if (block.height === this.chain.height + 1) {
      try {
        const res = this.chain.addBlock(block);
        this._onCommitted(block, 'gossip', res);
        this.consensus.onExternalCommit();
      } catch (e) {
        this._log('chain', `Ignored block #${block.height} from network: ${e.message}`);
      }
    } else if (block.height > this.chain.height + 1) {
      if (from) from.height = Math.max(from.height || 0, block.height);
      this._askSync();
    }
  }

  _askSync(force, probe) {
    const now = Date.now();
    if (!force && now - this.lastSyncAsk < 1500) return;
    if (this.syncBusy) return; // still applying the last reply
    const best = [...this.p2p.peers.values()]
      .filter((p) => (p.height || 0) > this.chain.height)
      .sort((a, b) => b.height - a.height)[0];
    if (!best) {
      if (probe && now - (this.lastProbe || 0) > 2000) {
        this.lastProbe = now;
        for (const p of this.p2p.peers.values()) p.send('getstatus', {});
      }
      return;
    }
    this.lastSyncAsk = now;
    const from = this.chain.height + 1;
    const to = Math.min(best.height, this.chain.height + 40);
    this.syncReq = { peer: best, from, to }; // binary block parts are only taken for this
    this.syncAsm = null;
    best.send('getblocks', { from, to });
  }

  /**
   * Catch-up blocks from peers. Each is taken only if it is the next block, its commit is
   * checked first (a block more than 2/3 of stake didn't sign costs a few signature checks
   * and nothing more), its transactions' signatures are checked on all cores at once, and
   * then the chain runs every rule on it as usual. One reply at a time, in order.
   */
  _syncBlocks(blocks, peer, last) {
    this.syncQueue = (this.syncQueue || Promise.resolve())
      .then(async () => {
        let added = 0;
        this.syncBusy = true;
        try {
          for (const b of blocks) {
            if (!b || b.height !== this.chain.height + 1) continue;
            try {
              this.chain.verifyCommit(b);
            } catch (e) {
              this._log('chain', `Sync stopped at #${b.height}: ${e.message}`);
              return;
            }
            await this._preverify(b);
            if (b.height !== this.chain.height + 1) continue; // consensus got there first
            try {
              const res = this.chain.addBlock(b);
              this._onCommitted(b, 'sync', res);
              added++;
            } catch (e) {
              this._log('chain', `Sync stopped at #${b.height}: ${e.message}`);
              return;
            }
          }
        } finally {
          this.syncBusy = false;
        }
        if (added) {
          this._log('chain', `Synced ${added} block(s), now at #${this.chain.height}`);
          this.consensus.onExternalCommit();
        }
        if (last && added && peer && (peer.height || 0) > this.chain.height) this._askSync(true);
      })
      .catch((e) => this._log('error', `Sync: ${e.message}`));
  }

  /** Check a block's transaction signatures on the worker threads (results feed the chain's own check). */
  async _preverify(b) {
    if (!this.verifyPool || !this.verifyPool.usable || !Array.isArray(b.txs) || b.txs.length < 8) return;
    const keys = new Map(); // keys introduced earlier in this same block
    for (const t of b.txs)
      if (t && typeof t.pubKey === 'string' && !keys.has(t.from))
        keys.set(t.from, { key: t.pubKey, v2: t.v === TX_VERSION });
    const known = (a) => this.chain.state.pubkeys.get(a);
    const jobs = [];
    for (const t of b.txs) {
      if (!t || typeof t.sig !== 'string') continue; // signature removed: the commit covers it
      const job = txSigJob(t, known, (a) => keys.get(a));
      if (job)
        jobs.push(
          this.verifyPool.check(job).then((r) => {
            if (r && r.ok)
              markTxVerified(t, t.id, job.own ? r.pubHex : job.key, t.pubKey !== undefined ? t.pubKey : undefined);
          }),
        );
    }
    await Promise.all(jobs);
  }

  /** Send blocks [from, to] to a peer as binary parts (stored records, sent as they are). */
  _serveBlocks(p, from, to) {
    let total = 0;
    for (let h = from; h <= to; h++) {
      let raw = this.chain.getRaw(h);
      if (!raw) {
        const b = this.chain.getBlock(h);
        if (!b) break;
        raw = Buffer.from(JSON.stringify(b));
      }
      const parts = Math.max(1, Math.ceil(raw.length / SYNC_PART));
      if (parts > SYNC_MAX_PARTS) break;
      const last = h === to || total + raw.length >= SYNC_REPLY_BYTES;
      for (let i = 0; i < parts; i++) {
        const head = Buffer.allocUnsafe(9);
        head.writeUInt32BE(h, 0);
        head.writeUInt16BE(i, 4);
        head.writeUInt16BE(parts, 6);
        head[8] = last ? 1 : 0;
        p.sendBlockPart(head, raw.subarray(i * SYNC_PART, Math.min(raw.length, (i + 1) * SYNC_PART)));
      }
      total += raw.length;
      if (last) break;
    }
  }

  /** A part of a catch-up block: only for blocks we asked this peer for, in order, size-capped. */
  _onBlockPart(peer, buf) {
    const req = this.syncReq;
    if (!req || req.peer !== peer || buf.length < 9) return;
    const h = buf.readUInt32BE(0);
    const i = buf.readUInt16BE(4);
    const n = buf.readUInt16BE(6);
    const flags = buf[8];
    if (h < req.from || h > req.to || n === 0 || n > SYNC_MAX_PARTS || i >= n) return;
    let a = this.syncAsm;
    if (!a || a.h !== h) {
      if (i !== 0) return;
      a = this.syncAsm = { h, n, parts: [], bytes: 0 };
    }
    if (i !== a.parts.length || n !== a.n) {
      this.syncAsm = null;
      return;
    } // out of order: drop, ask again later
    a.bytes += buf.length - 9;
    if (a.bytes > this.chain.maxBlockTxBytes * 1.5 + 16 * 1024 * 1024) {
      this.syncAsm = null;
      return;
    }
    a.parts.push(buf.subarray(9));
    if (a.parts.length < n) return;
    this.syncAsm = null;
    let block;
    try {
      block = decodeBlock(a.parts.length === 1 ? a.parts[0] : Buffer.concat(a.parts, a.bytes), {
        txId,
        maxTxs: this.chain.maxTxsPerBlock,
      });
    } catch (e) {
      this._log('chain', `Bad catch-up block #${h} from peer: ${e.message}`);
      return;
    }
    if (!block || block.height !== h) return;
    if (flags & 1) this.syncReq = null;
    this._syncBlocks([block], peer, !!(flags & 1));
  }

  _direct(t, d, p) {
    if (this.relay && this.relay.onDirect(t, d, p)) return;
    d = d || {};
    if (t === 'getstatus') p.send('status', { height: this.chain.height });
    else if (t === 'gettxs') {
      const ids = Array.isArray(d.ids) ? d.ids.slice(0, 1000) : [];
      const out = [];
      for (const id of ids) {
        const tx = typeof id === 'string' && this._findTx(id);
        if (tx) out.push(tx);
      }
      if (out.length) p.send('txs', out);
    } else if (t === 'txs') this._gotTxs(d);
    else if (t === 'status') {
      if (Number.isInteger(d.height)) p.height = d.height;
      if (p.height > this.chain.height) this._askSync();
    } else if (t === 'getblocks') {
      const from = Math.max(1, d.from | 0),
        to = Math.min(this.chain.height, d.to | 0, from + 39);
      if (from > to) return;
      if (p.caps && p.caps.has('blocks2')) return this._serveBlocks(p, from, to);
      // older peers: JSON, as much as fits (a block too big for one message can't go to them)
      const out = [];
      let size = 0;
      for (let h = from; h <= to; h++) {
        // the stored record is never bigger than the block's JSON: skip the JSON work (seconds
        // for a full block) for a block that can't be sent anyway
        const raw = this.chain.getRaw(h);
        if (raw && (raw.length > MAX_REPLY_JSON || (size + raw.length > 8 * 1024 * 1024 && out.length))) break;
        const b = this.chain.getBlock(h);
        const n = JSON.stringify(b).length;
        if (n > MAX_REPLY_JSON || (size + n > 8 * 1024 * 1024 && out.length)) break;
        size += n;
        out.push(b);
      }
      if (out.length) p.send('blocks', out);
    } else if (t === 'blocks') {
      if (!Array.isArray(d)) return;
      this._syncBlocks(d.slice(0, 40), p, true);
    } else if (t === 'getheaders') {
      const from = Math.max(1, d.from | 0),
        to = Math.min(this.chain.height, d.to | 0, from + 199);
      const out = [];
      let size = 0;
      for (let h = from; h <= to; h++) {
        const b = this.chain.getHeader(h);
        const item = { header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals };
        size +=
          1024 +
          (b.commit && Array.isArray(b.commit.sigs) ? b.commit.sigs.length * 6700 : 0) +
          (b.vals ? JSON.stringify(b.vals).length : 0);
        if (size > 8 * 1024 * 1024 && out.length) break; // headers carry commits: ~6.7 KB per validator
        out.push(item);
      }
      p.send('headers', out);
    } else if (t === 'getproof') {
      // each key once (asking for one large leaf 64 times must not get it 64 times)
      const keys = Array.isArray(d.keys)
        ? [...new Set(d.keys.filter((k) => typeof k === 'string' && k.length < 300))].slice(0, 64)
        : [];
      const st = this.chain.state;
      p.send('proof', {
        id: d.id,
        height: st.height,
        items: st.proofs(keys).map((x, i) => x || { key: keys[i], absent: true }),
      });
    } else if (t === 'getsites') {
      p.send('sites', { id: d.id, sites: [...this.chain.state.sites.keys()].slice(0, 5000) });
    } else if (t === 'getblock') {
      // block details for a wallet: transactions without their signatures (the wallet checks
      // them against the header's tx root, which doesn't cover signatures), size-capped
      const b = this.chain.getBlock(d.height | 0);
      let out = null;
      if (b && b.height > 0) {
        out = {
          ...b,
          txs: b.txs.map((x) => {
            if (!x || x.sig === undefined) return x;
            const { sig, ...rest } = x;
            return rest;
          }),
        };
        if (JSON.stringify(out).length > MAX_REPLY_JSON) out = null;
      }
      p.send('block', { id: d.id, block: out });
    }
  }

  _reportEvidence(ev) {
    this._log(
      'error',
      `Validator ${ev.a.validator.slice(0, 14)}... signed two different ${ev.a.type}s at #${ev.a.height} - submitting evidence for slashing`,
    );
    try {
      this._submit({ type: 'evidence', data: ev });
    } catch (e) {
      this._log('error', `Could not submit evidence: ${e.message}`);
    }
  }

  _serveFaucet(d) {
    const cfg = (this.opts.network || {}).faucet;
    if (!cfg || !d || !ADDR_RE.test(d.address)) return;
    let log = {};
    try {
      log = JSON.parse(fs.readFileSync(this.faucetFile, 'utf8'));
    } catch (_) {
      /* first use */
    }
    const today = new Date().toISOString().slice(0, 10);
    const countToday = Object.values(log).filter((x) => x.startsWith(today)).length;
    if (log[d.address] || countToday >= (cfg.perDay || 500)) return;
    try {
      this._submit({ type: 'transfer', to: d.address, amount: toMicro(cfg.amountUmb || 1000) });
      log[d.address] = new Date().toISOString();
      fs.writeFileSync(this.faucetFile, JSON.stringify(log));
      this._log('tx', `Faucet sent ${cfg.amountUmb || 1000} test UMB to ${d.address.slice(0, 14)}...`);
    } catch (e) {
      this._log('error', `Faucet failed: ${e.message}`);
    }
  }

  requestFaucet() {
    if (this.mode !== 'network') throw new Error('the faucet is only for the public test network');
    if (!this.p2p.peers.size) throw new Error('not connected to any peers yet');
    this.p2p.gossip('faucet', { address: this.wallet.address, t: Date.now() });
    this._log('tx', 'Asked the network faucet for test UMB; it arrives in the next block or two if a faucet is online');
    return { asked: true };
  }

  /* ---------- wallet actions ---------- */
  _submit(fields) {
    if (!this.running) throw new Error('wallet locked');
    const tx = signTx(
      { ...fields, nonce: this.chain.nextNonce(this.wallet.address), fee: fields.fee ?? PARAMS.MIN_FEE },
      this.wallet,
      this.chainId,
      { withPubKey: !this.chain.knowsKey(this.wallet.address) },
    );
    this.chain.submitTx(tx);
    if (this.mode === 'network') this.p2p.gossip('tx', tx);
    this._log(
      'tx',
      `Submitted ${tx.type} ${tx.id.slice(0, 10)}... (${sigBytes(tx)}-byte ${sigAlgOf(sigBytes(tx)) || 'ML-DSA'} signature, ${JSON.stringify(tx).length} bytes in all)`,
    );
    return { id: tx.id };
  }

  send({ to, amount }) {
    return this._submit({ type: 'transfer', to: String(to).trim(), amount: toMicro(amount) });
  }
  /** Pay 2-500 recipients with one transaction (one signature): outputs [{ to, amount }]. */
  sendMany({ outputs }) {
    const b = batchPayment(outputs);
    if (b.total + b.fee > this.chain.state.bal(this.wallet.address)) throw new Error('insufficient balance');
    return this._submit({ type: 'multi_transfer', data: b.data, fee: b.fee });
  }
  stake({ amount }) {
    return this._submit({ type: 'stake', amount: toMicro(amount) });
  }
  unstake({ amount }) {
    return this._submit({ type: 'unstake', amount: toMicro(amount) });
  }
  unjail() {
    return this._submit({ type: 'unjail' });
  }
  registerWebhost({ endpoint }) {
    const data = { endpoint: String(endpoint || 'node.umbra:7447'), kemPub: C.toHex(this.wallet.kemPublicKey) };
    if (this.vpnServer) data.wg = { port: this.vpnServer.port };
    return this._submit({ type: 'register_webhost', data });
  }
  addSite({ url }) {
    return this._submit({ type: 'register_site', data: { url: String(url).trim() } });
  }
  setLiveCover({ enabled, intensity }) {
    this.cover.setEnabled(enabled, intensity);
    this._applyCoverLevel(enabled ? this.cover.intensity : 'off');
    return { enabled: this.cover.enabled, intensity: this.cover.intensity };
  }

  /**
   * One setting for all cover on this node: decoy site visits, random contacts with peers
   * (and the cover tunnels they open) and chaff on disguised links. "spam" is meant for
   * webhosts that want to add a lot of cover to the network.
   */
  _applyCoverLevel(level) {
    const L = COVER_LEVELS[level] || COVER_LEVELS.off;
    if (this.p2p) this.p2p.chaffMs = L.chaffMs;
    if (this.mesh) this.mesh.coverBoost = L.boost;
    this.coverLevel = level in COVER_LEVELS ? level : 'off';
  }

  /** The ISP-side model, fed with this device's measured decoy rate and VPN time. */
  ispView({ realPerHour = 30, target = 0.9 } = {}) {
    const r = this.cover.rate();
    const vpnShare = this.mesh && this.mesh.vpnShare ? this.mesh.vpnShare() : 0;
    const decoys = this.cover.enabled || r.visitsPerHour ? (r.visitsPerHour ?? r.target) : 0;
    return {
      ...ispView({ realPerHour: +realPerHour, decoysPerHour: decoys, vpnShare, target: +target }),
      measured: {
        decoysPerHour: r.visitsPerHour,
        coverOn: this.cover.enabled,
        intensity: this.cover.intensity,
        hoursOn: r.hours,
        bytesPerHour: r.bytesPerHour,
        vpnShare,
      },
    };
  }

  /* ---------- system-wide VPN ---------- */
  async vpnStatus() {
    if (!this.vpn)
      return {
        available: false,
        reason:
          'The system VPN routes your traffic through real webhost servers, so it works once the app is connected to a network.',
      };
    return { available: true, ...this.vpn.info(), probe: await this.vpn.probe() };
  }
  async vpnEnable({ killSwitch } = {}) {
    if (!this.vpn) throw new Error('the system VPN needs network mode');
    return this.vpn.enable({ killSwitch });
  }
  async vpnDisable() {
    if (!this.vpn) return { enabled: false };
    return this.vpn.disable();
  }

  /* ---------- read models ---------- */
  overview() {
    const s = this.chain.state;
    const f = this.wallet.address;
    const vals = s.validators();
    const totalStake = vals.reduce((t, [, v]) => t + v, 0);
    const recent = this.chain.recentHeaders(60).reverse();
    const g = this.chain.genesis;
    return {
      chainId: this.chainId,
      edition: this.edition,
      mode: this.mode,
      light: false,
      height: this.chain.height,
      blockMs: this.mode === 'network' ? ((this.opts.network || {}).blockMs ?? this.opts.blockMs) : this.opts.blockMs,
      supply: fmt(s.totalSupply()),
      reserve: fmt(s.bal(RESERVE_ADDRESS)),
      totalStaked: fmt(totalStake),
      founder: {
        address: f,
        balance: fmt(s.bal(f)),
        staked: fmt(s.stake(f)),
        unbonding: fmt(s.unbonding.filter((u) => u.address === f).reduce((t, u) => t + u.amount, 0)),
        isValidator: vals.some(([a]) => a === f),
        isWebhost: s.webhosts.has(f),
        blocksProposed: s.proposed.get(f) || 0,
        isFounder: g.founder === f,
        jailedUntil: s.jailed.has(f) ? s.jailed.get(f) : null,
        missed: s.missed.get(f) || 0,
        nonce: s.nonce(f),
        pending: this.chain.pendingCount(f),
      },
      allocation: [
        {
          label: this.mode === 'devnet' && this.edition === 'customer' ? 'Founder allocation' : 'Founder wallet',
          value: 100_000_000,
        },
        { label: 'Protocol reserve', value: 860_000_000 },
        { label: 'Bootstrap validators', value: 40_000_000 },
      ],
      validators: vals.map(([a, v]) => ({
        address: a,
        stake: fmt(v),
        share: v / totalStake,
        you: a === f,
        webhost: s.webhosts.has(a),
        proposed: s.proposed.get(a) || 0,
        missed: s.missed.get(a) || 0,
      })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, until })),
      liveness: this.chain.params,
      service: this._serviceView(),
      webhosts: [...s.webhosts.entries()].map(([a, w]) => ({
        address: a,
        endpoint: w.endpoint,
        since: w.since,
        you: a === f,
        vpn: !!w.wg,
      })),
      sites: [...s.sites.entries()].map(([url, m]) => ({ url, addedBy: m.addedBy, height: m.height })),
      mempool: this.chain.mempool.size,
      storage: {
        bytes: this.chain.store.sizeBytes ? this.chain.store.sizeBytes() : 0,
        signaturesRemovedBelow: this.chain.store.prunedBelow ? this.chain.store.prunedBelow() : 0,
        archive: !!this.chain.store.archive,
      },
      blockTimes: recent
        .slice(1)
        .map((b, i) => ({ h: b.height, ms: b.timestamp - recent[i].timestamp, txs: this.blockSummary(b).txCount })),
      liveCover: this.cover.enabled,
      coverStats: this.cover.stats,
      network:
        this.mode === 'network'
          ? {
              nodeId: this.p2p.id,
              port: this.p2p.port,
              listening: this.p2p.listenEnabled,
              peers: this.p2p.peerList(),
              bestPeerHeight: Math.max(this.chain.height, ...[...this.p2p.peers.values()].map((p) => p.height || 0)),
              consensus: this.consensus.info(),
              genesisHash: this.genesis.hash,
              vpn: this.vpn ? this.vpn.info() : null,
              vpnServer: this.vpnServer ? this.vpnServer.info() : null,
            }
          : null,
      params: {
        minValidatorStake: fmt(PARAMS.MIN_VALIDATOR_STAKE),
        minWebhostStake: fmt(PARAMS.MIN_WEBHOST_STAKE),
        blockReward: fmt(PARAMS.BLOCK_REWARD),
        minFee: fmt(PARAMS.MIN_FEE),
        unbonding: PARAMS.UNBONDING_BLOCKS,
      },
    };
  }

  _serviceView() {
    const P = this.chain.params;
    const st = this.chain.state;
    const h = this.chain.height;
    const cur = epochOf(h, P);
    const L = st.service[cur] || { pool: 0, clients: {} };
    const me = this.wallet ? this.wallet.address : null;
    const myCustomers = Object.values(L.clients).filter((hosts) => hosts.includes(me)).length;
    return {
      stakingPercent: P.stakingRewardPercent,
      webhostPercent: 100 - P.stakingRewardPercent,
      epoch: cur,
      epochBlocks: P.serviceEpoch,
      blocksLeft: P.serviceEpoch - (h % P.serviceEpoch),
      pool: fmt(L.pool),
      customers: Object.keys(L.clients).length,
      myCustomers,
      pendingReceipts: this.receipts.size,
      earnings: {
        total: fmt(this.earnings.total),
        last: this.earnings.lastPayout && { ...this.earnings.lastPayout, amount: fmt(this.earnings.lastPayout.amount) },
      },
      minBalance: P.receiptMinBalanceUmb,
    };
  }

  /** Summary of a block or of its header (headers carry _txn, the number of transactions). */
  blockSummary(b) {
    const txCount = Array.isArray(b.txs) ? b.txs.length : (b._txn ?? b.txCount ?? 0);
    return {
      height: b.height,
      hash: b.hash,
      prevHash: b.prevHash,
      proposer: b.proposer || 'genesis',
      timestamp: b.timestamp,
      txCount,
      stateRoot: b.stateRoot || '',
      sigBytes: b.sig ? b.sig.length / 2 : 0,
      commitSigs: b.commit ? b.commit.sigs.length : 0,
      round: b.round || 0,
    };
  }
  blocks({ limit = 40 } = {}) {
    return this.chain.recentHeaders(Math.min(500, limit)).map((b) => this.blockSummary(b));
  }
  block({ height }) {
    const b = this.chain.getBlock(height);
    if (!b) throw new Error('no such block');
    return {
      ...this.blockSummary(b),
      txs: b.txs.slice(0, BLOCK_TX_VIEW).map((t) => this._txView(t)),
      txsShown: Math.min(BLOCK_TX_VIEW, b.txs.length),
    };
  }
  _txView(t, viewer) {
    if (t.type === 'multi_transfer') {
      const outs = t.data && Array.isArray(t.data.outputs) ? t.data.outputs : [];
      const mine = viewer && viewer !== t.from ? outs.find((o) => o[0] === viewer) : null; // what this address received
      const total = mine ? mine[1] : outs.reduce((x, o) => x + (+o[1] || 0), 0);
      return {
        id: t.id,
        type: t.type,
        from: t.from,
        to: mine ? viewer : null,
        amount: fmt(total),
        fee: fmt(t.fee),
        nonce: t.nonce,
        data: { recipients: outs.length },
      };
    }
    return {
      id: t.id,
      type: t.type,
      from: t.from,
      to: t.to,
      amount: t.amount ? fmt(t.amount) : 0,
      fee: fmt(t.fee),
      nonce: t.nonce,
      data:
        t.type === 'evidence'
          ? { offender: t.data.a.validator }
          : t.type === 'service_claim'
            ? { receipts: t.data.receipts.length }
            : t.data && { url: t.data.url, endpoint: t.data.endpoint },
    };
  }

  /* ---------- public API (website explorer) ---------- */
  publicStatus() {
    const s = this.chain.state;
    const recent = this.chain.recentHeaders(51);
    const span =
      recent.length > 1 ? (recent[0].timestamp - recent[recent.length - 1].timestamp) / (recent.length - 1) : null;
    const vals = s.validators();
    return {
      chainId: this.chainId,
      genesisHash: this.chain.genesis.hash,
      height: this.chain.height,
      tipTime: this.chain.tip.timestamp,
      avgBlockMs: span && Math.round(span),
      validators: vals.length,
      jailed: s.jailed.size,
      totalStaked: fmt(vals.reduce((t, [, v]) => t + v, 0)),
      reserve: fmt(s.bal(RESERVE_ADDRESS)),
      supply: fmt(s.totalSupply()),
      webhosts: s.webhosts.size,
      vpnWebhosts: [...s.webhosts.values()].filter((w) => w.wg).length,
      sites: s.sites.size,
      peers: this.p2p ? this.p2p.peers.size : 0,
      node: this.p2p ? { ...this.p2p.byteTotals(), mempool: this.chain.mempool.size } : null,
      service: (() => {
        const v = this._serviceView();
        return {
          stakingPercent: v.stakingPercent,
          webhostPercent: v.webhostPercent,
          epoch: v.epoch,
          epochBlocks: v.epochBlocks,
          blocksLeft: v.blocksLeft,
          pool: v.pool,
          customers: v.customers,
        };
      })(),
      params: {
        blockReward: fmt(PARAMS.BLOCK_REWARD),
        minStake: fmt(PARAMS.MIN_VALIDATOR_STAKE),
        unbondingBlocks: PARAMS.UNBONDING_BLOCKS,
        minFee: fmt(PARAMS.MIN_FEE),
        ...this.chain.params,
      },
    };
  }
  publicBlocks(limit, before) {
    const top = before === null || before === undefined ? this.chain.height : Math.min(this.chain.height, before - 1);
    const out = [];
    for (let h = top; h >= 0 && out.length < limit; h--) out.push(this.blockSummary(this.chain.getHeader(h)));
    return out;
  }
  publicBlock(h) {
    const b = this.chain.getBlock(h);
    if (!b) return null;
    return {
      ...this.blockSummary(b),
      txRoot: b.txRoot,
      valHash: b.valHash,
      commitRound: b.commit ? b.commit.round : null,
      signers: b.commit ? b.commit.sigs.map((x) => x.v) : [],
      txs: b.txs.slice(0, BLOCK_TX_VIEW).map((t) => this._txView(t)),
      txsShown: Math.min(BLOCK_TX_VIEW, b.txs.length),
    };
  }
  /* ---------- explorer index ----------
   * Recent transactions by id and by address, for the public API. Built newest-first in
   * the background, a few milliseconds at a time (the API answers from what is indexed so
   * far), then kept up to date as blocks commit. Bounded: at most EXPLORER_MAX_TX
   * transactions. Entries point at (block, position) and a transaction is read on its own
   * when asked for, so no lookup reads whole blocks.
   */
  _explorer() {
    if (!this._ex) {
      this._ex = {
        tx: new Map(),
        hash: new Map(),
        addr: new Map(),
        counts: new Map(),
        low: this.chain.height + 1,
        building: true,
      };
      this._exScan();
    }
    return this._ex;
  }
  _exScan() {
    const ex = this._ex;
    if (!ex || !ex.building || !this.running) return;
    const t0 = Date.now();
    while (Date.now() - t0 < 15) {
      const h = ex.low - 1;
      if (h < 0 || this.chain.height - h >= EXPLORER_SCAN_BLOCKS || ex.tx.size >= EXPLORER_MAX_TX) {
        ex.building = false;
        return;
      }
      const hd = this.chain.getHeader(h);
      if (hd && this.blockSummary(hd).txCount) this._indexBlock(this.chain.getBlock(h), true);
      else if (hd) ex.hash.set(hd.hash, h);
      ex.low = h;
    }
    this._exTimer = setTimeout(() => this._exScan(), 1);
  }
  _indexBlock(b, older = false) {
    const ex = this._ex;
    ex.hash.set(b.hash, b.height);
    const touch = (a, ref) => {
      if (!a || !ADDR_RE.test(a)) return;
      let l = ex.addr.get(a);
      if (!l) {
        l = [];
        ex.addr.set(a, l);
      }
      // each list stays in block order: newer blocks are added at the end, older ones (the
      // background scan) at the front
      if (older) {
        if (l.length < EXPLORER_PER_ADDRESS) l.unshift(ref);
      } else {
        l.push(ref);
        if (l.length > EXPLORER_PER_ADDRESS) l.shift();
      }
    };
    const txs = b.txs || [];
    for (let k = 0; k < txs.length; k++) {
      const i = older ? txs.length - 1 - k : k; // the scan walks backwards
      const t = txs[i];
      ex.tx.set(t.id, b.height * TXPOS + i);
      const ref = b.height * TXPOS + i; // packed like ex.tx: no object per entry
      touch(t.from, ref);
      if (t.to !== t.from) touch(t.to, ref);
      if (t.type === 'evidence' && t.data && t.data.a) touch(t.data.a.validator, ref);
      if (t.type === 'multi_transfer' && t.data && Array.isArray(t.data.outputs))
        for (const o of t.data.outputs.slice(0, PARAMS.MAX_BATCH_OUTPUTS))
          if (Array.isArray(o) && o[0] !== t.from) touch(o[0], ref);
    }
    if (txs.length) ex.counts.set(b.height, txs.length);
    if (!older && (ex.tx.size > EXPLORER_MAX_TX * 1.1 || ex.hash.size > EXPLORER_MAX_BLOCKS * 1.1)) this._exTrim();
  }
  /** Drop the oldest blocks' entries (runs once per 10% of growth, so its cost is spread out). */
  _exTrim() {
    const ex = this._ex;
    let cutoff = Math.max(0, this.chain.height - EXPLORER_MAX_BLOCKS);
    let excess = ex.tx.size - EXPLORER_MAX_TX;
    for (const h of [...ex.counts.keys()].sort((a, b) => a - b)) {
      if (excess <= 0 && h >= cutoff) break;
      excess -= ex.counts.get(h);
      ex.counts.delete(h);
      cutoff = Math.max(cutoff, h + 1);
    }
    for (const [id, at] of ex.tx) if (Math.floor(at / TXPOS) < cutoff) ex.tx.delete(id);
    for (const [hash, h] of ex.hash) if (h < cutoff) ex.hash.delete(hash);
    for (const [a, l] of ex.addr) {
      const k = l.findIndex((r) => r >= cutoff * TXPOS);
      if (k < 0) ex.addr.delete(a);
      else if (k > 0) l.splice(0, k);
    }
    ex.low = Math.max(ex.low, cutoff);
    if (ex.building && ex.low >= cutoff) ex.building = false;
  }
  publicAddress(a) {
    if (!ADDR_RE.test(a)) return null;
    const s = this.chain.state;
    const h = this.chain.height;
    const bal = s.bal(a);
    const locked = s.locked(a, h);
    const unbonding = s.unbonding
      .filter((u) => u.address === a)
      .map((u) => ({ amount: fmt(u.amount), release: u.release }));
    const wh = s.webhosts.get(a);
    const ex = this._explorer();
    const refs = (ex.addr.get(a) || []).slice(-50).reverse();
    const txs = [];
    for (const r of refs) {
      const rh = Math.floor(r / TXPOS);
      const t = this.chain.getTx(rh, r % TXPOS); // one transaction, not its whole block
      const hd = t && this.chain.getHeader(rh);
      if (t && hd)
        txs.push({
          ...this._txView(t, a),
          height: rh,
          time: hd.timestamp,
          direction: t.from === a ? (t.to === a ? 'self' : 'out') : 'in',
        });
    }
    const vals = s.validators();
    const total = vals.reduce((t, [, v]) => t + v, 0);
    const mine = vals.find(([x]) => x === a);
    return {
      address: a,
      height: h,
      balance: fmt(bal),
      spendable: fmt(Math.max(0, bal - locked)),
      locked: fmt(locked),
      staked: fmt(s.stake(a)),
      unbonding,
      nonce: s.nonce(a),
      known: bal > 0 || s.stake(a) > 0 || s.nonce(a) > 0 || unbonding.length > 0,
      validator: mine
        ? { share: mine[1] / total, proposed: s.proposed.get(a) || 0, missedThisWindow: s.missed.get(a) || 0 }
        : null,
      jailedUntil: s.jailed.has(a) ? s.jailed.get(a) : null,
      webhost: wh ? { endpoint: wh.endpoint || null, vpn: !!wh.wg } : null,
      reserve: a === RESERVE_ADDRESS,
      txs,
      txsNote: `Recent activity this node has indexed, from block #${ex.low.toLocaleString('en-US')} on (newest first, up to 50)${ex.building ? '; still indexing older blocks' : ''}.`,
    };
  }
  publicTx(id) {
    if (!/^[0-9a-f]{64}$/.test(id)) return null;
    const at = this._explorer().tx.get(id);
    if (at === undefined) return null;
    const h = Math.floor(at / TXPOS);
    const t = this.chain.getTx(h, at % TXPOS);
    const hd = this.chain.getHeader(h);
    if (!t || t.id !== id || !hd) return null;
    return {
      ...this._txView(t),
      height: h,
      blockHash: hd.hash,
      time: hd.timestamp,
      confirmations: this.chain.height - h + 1,
      sigBytes: sigBytes(t),
      sigAlg: sigAlgOf(sigBytes(t)),
      bytes: JSON.stringify(t).length,
    };
  }
  /** One box for everything: a height, a block hash, a tx id or an address. */
  publicSearch(q) {
    q = String(q || '')
      .trim()
      .toLowerCase();
    if (/^\d{1,12}$/.test(q)) return +q <= this.chain.height ? { kind: 'block', height: +q } : { kind: 'none' };
    if (ADDR_RE.test(q)) return { kind: 'address', address: q };
    if (/^[0-9a-f]{64}$/.test(q)) {
      const ex = this._explorer();
      if (ex.hash.has(q)) return { kind: 'block', height: ex.hash.get(q) };
      if (ex.tx.has(q)) return { kind: 'tx', id: q };
    }
    return { kind: 'none' };
  }

  publicValidators() {
    const s = this.chain.state;
    const vals = s.validators();
    const total = vals.reduce((t, [, v]) => t + v, 0);
    return {
      validators: vals.map(([a, v]) => ({
        address: a,
        stake: fmt(v),
        share: v / total,
        proposed: s.proposed.get(a) || 0,
        missedThisWindow: s.missed.get(a) || 0,
        webhost: s.webhosts.has(a),
      })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, stake: fmt(s.stake(a)), until })),
    };
  }

  meshSnapshot() {
    return this.mesh.snapshot();
  }
  recentEvents() {
    return this.events.slice(-120);
  }

  _log(kind, text, extra = {}) {
    const e = { t: Date.now(), kind, text, local: !!extra.local };
    this.events.push(e);
    if (this.events.length > 500) this.events.splice(0, this.events.length - 500);
    this.emit('event', e);
  }
}

module.exports = {
  batchPayment,
  sigBytes,
  sigAlgOf,
  UmbraEngine,
  CHAIN_ID,
  CHAIN_IDS,
  FAUCET_UMB,
  DEFAULT_SITES,
  toMicro,
  fmt,
};
