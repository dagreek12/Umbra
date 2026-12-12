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
const { Chain, PARAMS, DECIMALS, RESERVE_ADDRESS, ADDR_RE, signTx, headerOf, epochOf, verifyReceipt, txId, markVerified, txSigInputs } = require('./chain');
const { VerifyPool } = require('./verify-pool');
const { TxRelay } = require('../network/txrelay');
const { Reporter, checkReport, TrafficBook, REPORT_EVERY_MS } = require('../network/traffic');
const { hostOf } = require('../p2p/dns-cache');
const { Keystore, newKeypair, serializePlain, deserializePlain } = require('./wallet');
const { BlockStore } = require('../storage/blockstore');
const { Mesh } = require('../network/mesh');
const { NetMesh } = require('../network/net-mesh');
const { CoverTraffic } = require('../network/cover-traffic');
const { ispView } = require('../network/isp-view');
const { Tendermint } = require('../consensus/tendermint');
const { P2PNode } = require('../p2p/node');
const { VpnController } = require('../vpn/controller');
const { VpnServer } = require('../vpn/server');
const { startApi } = require('../api/server');

const BLOCK_MS = 4000;
const EXPLORER_SCAN_BLOCKS = 100_000; // how far back the explorer indexes on start-up
const EXPLORER_PER_ADDRESS = 200;
const EXPLORER_MAX_TX = 500_000;
/** Signature size in bytes, whichever encoding the tx uses. */
const sigBytes = (t) => (!t || typeof t.sig !== 'string' ? 0 : t.v === 2 ? Buffer.from(t.sig, 'base64').length : t.sig.length / 2);
const SNAPSHOT_EVERY = 200;
const CHAIN_IDS = { founder: 'umbra-devnet-1', customer: 'umbra-preview-1' };
const CHAIN_ID = CHAIN_IDS.founder;
const FAUCET_UMB = 150_000;
const DEFAULT_SITES = [
  'https://www.wikipedia.org', 'https://www.gnu.org', 'https://www.mozilla.org', 'https://www.python.org',
  'https://www.kernel.org', 'https://www.debian.org', 'https://archive.org', 'https://www.openstreetmap.org',
  'https://www.gutenberg.org', 'https://www.nasa.gov', 'https://www.bbc.com', 'https://www.reuters.com',
  'https://news.ycombinator.com', 'https://www.weather.gov', 'https://www.nationalgeographic.com',
  'https://developer.mozilla.org', 'https://www.w3.org', 'https://www.eff.org', 'https://www.torproject.org',
  'https://www.apache.org',
];

const fmt = (micro) => micro / DECIMALS;
const toMicro = (umb) => {
  const n = Number(umb);
  if (!Number.isFinite(n) || n <= 0) throw new Error('enter a positive amount');
  return Math.round(n * DECIMALS);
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

  get founder() { return this.wallet; }
  get light() { return false; }

  async init() {
    await C.init();
    fs.mkdirSync(this.dir, { recursive: true });
    return this.status();
  }

  status() {
    const P = C.provider();
    return {
      phase: !this.keystore.exists() ? 'setup' : this.running ? 'running' : 'locked',
      edition: this.edition, mode: this.mode, light: false, chainId: this.chainId, dataDir: this.dir,
      founder: this.keystore.publicInfo(),
      crypto: { provider: P.name, quantumSafe: P.quantumSafe, sig: P.sigAlg, kem: P.kemAlg, hash: 'SHA3-256 (FIPS 202)', aead: 'AES-256-GCM', kdf: 'HKDF-SHA256 / scrypt' },
    };
  }

  /* ---------- first run ---------- */
  setup(password) {
    if (this.keystore.exists()) throw new Error('already set up');
    const owner = this.keystore.create(password);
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
      bootstrap.push({ address: kp.address, pubKey: C.toHex(kp.publicKey), webhost: { endpoint: `bootstrap-${i + 1}.umbra.devnet:7447`, kemPub: C.toHex(kem.publicKey) } });
      devnet.push({ ...serializePlain(kp), kemSecretKey: C.toHex(kem.secretKey) });
    }
    const genesis = Chain.buildGenesis({ chainId: this.chainId, timestamp: Date.now(), founder: founder.address, founderPubKey: C.toHex(founder.publicKey), bootstrap, sites: DEFAULT_SITES });
    const record = { note: 'DEVNET ONLY - unencrypted local validator keys', version: 3, genesis, validators: devnet };
    if (faucet) record.faucet = serializePlain(faucet);
    fs.rmSync(this.dbDir, { recursive: true, force: true });
    fs.writeFileSync(this.devnetFile, JSON.stringify(record, null, 2), { mode: 0o600 });
    this.needsPreviewFaucet = !!faucet;
  }

  _previewFaucet() {
    if (!this.faucet || !this.needsPreviewFaucet) return;
    this.needsPreviewFaucet = false;
    const tx = signTx({ type: 'transfer', to: this.wallet.address, amount: FAUCET_UMB * DECIMALS, nonce: this.chain.nextNonce(this.faucet.address), fee: PARAMS.MIN_FEE }, this.faucet, this.chainId, { withPubKey: !this.chain.knowsKey(this.faucet.address) });
    this.chain.submitTx(tx);
    this._log('tx', `Preview faucet is sending you ${FAUCET_UMB.toLocaleString('en-US')} test UMB in the next block`);
  }

  _openChain(genesis) {
    const n = this.opts.network || {};
    const store = new BlockStore(this.dbDir, { keepSignatures: n.keepSignatures ?? this.opts.keepSignatures ?? 10_000, archive: !!(n.archive || this.opts.archive) });
    const snap = store.count() ? store.latestSnapshot(store.count() - 1) : null;
    try {
      const chain = new Chain(genesis, { store, snapshot: snap });
      chain.replayStored();
      return chain;
    } catch (e) {
      if (!snap) { store.close(); throw e; }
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
      try { dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8')); } catch (_) { /* missing */ }
      if (!dv || dv.version !== 3 || !dv.genesis) {
        this._makeDevnet(this.wallet);
        dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this._log('chain', 'Devnet reset: this version uses a new block format, so a fresh devnet was created around your wallet');
      }
      this.devnetRecord = dv;
      this.genesis = dv.genesis;
      try { this.chain = this._openChain(dv.genesis); } catch (e) {
        this._makeDevnet(this.wallet);
        this.devnetRecord = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this.genesis = this.devnetRecord.genesis;
        this.chain = this._openChain(this.genesis);
        this._log('chain', `Devnet data was unreadable (${e.message}); started a fresh devnet`);
      }
    } else {
      this.chain = this._openChain(this.genesis);
    }
    this._log('chain', `Chain verified: tip #${this.chain.height}, ${(this.chain.store.sizeBytes() / 1024).toFixed(0)} KB on disk`);
  }

  /* ---------- unlock + start ---------- */
  unlock(password) {
    if (this.running) return this.status();
    this.wallet = this.keystore.unlock(password);
    this._loadChain();
    const sitesCache = { h: -1, list: [] };
    const getSites = () => {
      if (sitesCache.h !== this.chain.height) { sitesCache.list = [...this.chain.state.sites.keys()]; sitesCache.h = this.chain.height; }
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
        getKemSecret: (addr) => (addr === this.wallet.address ? this.wallet.kemSecretKey : (this.validators.find((v) => v.address === addr) || {}).kemSecretKey),
        tickMs: this.opts.meshTickMs,
      });
    } else {
      this._setupNetwork();
    }
    this.mesh.on('event', (e) => this._log(e.kind, e.text, e));
    this.mesh.on('tick', (t) => this.emit('mesh', t));
    this.running = true;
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
    const threads = n.verifyThreads ?? VerifyPool.defaultThreads();
    this.verifyPool = threads > 0 ? new VerifyPool(threads) : null;
    this.p2p = new P2PNode({
      chainId: this.chainId, genesisHash: this.genesis.hash, identity: this._nodeKey(), wallet: this.wallet,
      port: n.port ?? 7447, host: n.host || '0.0.0.0', listen: n.listen !== false, seeds: n.seeds || [], maxPeers: n.maxPeers || 24,
      ws: n.ws || null, publicUrl: n.publicUrl || null, region: n.region || null,
      getHeight: () => this.chain.height,
    });
    this.traffic = new TrafficBook();
    // transactions spread by announce-then-fetch, not floods (older peers still get floods)
    this.p2p.noFlood.add('tx');
    this.relay = new TxRelay({
      p2p: this.p2p, chainId: this.chainId, txId,
      find: (id) => this._findTx(id) || null,
      have: (id) => !!this._findTx(id),
      receive: (tx, peer) => { this._remember([tx]); this._admit(tx); },
      batchDone: () => this._fillWaiting(),
    });
    this.p2p.on('txbatch', (peer, buf) => this.relay.onBatch(peer, buf));
    this.chain.onAccept = (tx) => this.relay.announce(tx.id);
    this.consensus = new Tendermint({
      chain: this.chain, signer: this.wallet, send: (msg) => this.p2p.gossip('cons', this._compact(msg)),
      timeouts: n.timeouts, commitDelayMs: n.blockMs ?? this.opts.blockMs,
    });
    this.consensus.on('commit', (block, res) => this._onCommitted(block, 'consensus', res));
    this.consensus.on('log', (t) => this._log('chain', t));
    this.consensus.on('behind', () => this._askSync(false, true));
    this.consensus.on('evidence', (ev) => this._reportEvidence(ev));
    this.vpn = this.opts.vpnController || new VpnController({ helper: this.opts.vpnHelper });
    this.vpn.on('status', (s) => { this.emit('vpn', s); if (s.state === 'error') this._log('error', `VPN: ${s.error}`); });
    if (n.vpnServer && n.vpnServer.enabled) {
      this.vpnServer = new VpnServer({ dataDir: this.dir, port: n.vpnServer.port || 51820, dns: n.vpnServer.dns || '1.1.1.1', egress: n.vpnServer.egress, exec: this.opts.vpnServerExec });
    }
    this.mesh = new NetMesh({
      p2p: this.p2p, getWebhosts: () => this.chain.state.webhosts, wallet: this.wallet, coverStats: () => this.cover.stats, vpn: this.vpn, vpnServer: this.vpnServer, tickMs: n.meshTickMs || 2500,
      receiptInfo: () => ({ chainId: this.chainId, epoch: epochOf(this.chain.height + 1, this.chain.params) }),
      keepHosts: () => (n.seeds || []).map(hostOf).filter(Boolean),
    });
    try { for (const r of JSON.parse(fs.readFileSync(this.receiptsFile, 'utf8'))) this.receipts.set(r.sid, r); } catch (_) { /* none yet */ }
    this.mesh.on('receipt', (r) => { this.receipts.set(r.sid, r); this._saveReceipts(); });

    this.p2p.on('peer', (p) => { this._log('net', `Connected to peer ${p.id.slice(0, 14)}... at ${p.remoteHost} (post-quantum handshake ok)`); p.send('status', { height: this.chain.height }); });
    this.p2p.on('peer-gone', (p, why) => this._log('net', `Peer ${p.id.slice(0, 14)}... disconnected (${why})`));
    this.p2p.on('gossip', (kind, body, from) => {
      if (kind === 'cons') { if (body && body.kind === 'proposal' && body.block && body.block.txIds) this._expand(body.block, from, (block) => this.consensus.handle({ ...body, block })); else this.consensus.handle(body); }
      else if (kind === 'tx') this._admit(body);
      else if (kind === 'block') { if (body && body.txIds) this._expand(body, from, (b) => this._onNetworkBlock(b, from)); else this._onNetworkBlock(body, from); }
      else if (kind === 'faucet') this._serveFaucet(body);
      else if (kind === 'netstat') { if (checkReport(body, { chainId: this.chainId, state: this.chain.state })) this.traffic.add(body); }
    });
    this.p2p.on('direct', (t, d, p) => this._direct(t, d, p));
  }

  start() {
    // remove transaction signatures from old blocks, a little at a time (see storage/blockstore)
    this.pruneTimer = setInterval(() => {
      try { if (this.chain.store.pruneStep && this.chain.store.pruneStep(this.chain.height)) this._prunedNote = true; else if (this._prunedNote) { this._prunedNote = false; this._log('chain', `Removed signatures from blocks below #${this.chain.store.prunedBelow()} (${(this.chain.store.stats.bytesFreed / 1e6).toFixed(1)} MB freed so far)`); } } catch (e) { this._log('error', `Pruning old signatures: ${e.message}`); }
    }, 2000);
    this.pruneTimer.unref?.();
    this.mesh.start();
    if (this.mode === 'devnet') {
      this.blockTimer = setInterval(() => this.tryProduce(), this.opts.blockMs);
      return;
    }
    const n = this.opts.network || {};
    this.p2p.start().then(async () => {
      this._log('net', this.p2p.listenEnabled ? `Listening on port ${this.p2p.port}; node ${this.p2p.id.slice(0, 14)}...` : `Connecting out only; node ${this.p2p.id.slice(0, 14)}...`);
      if (this.p2p.ws) this._log('net', `Disguised entrance: WebSocket on ${this.p2p.ws.host || '127.0.0.1'}:${this.p2p.ws.port}${this.p2p.ws.path}${this.p2p.publicUrl ? ' (public: ' + this.p2p.publicUrl + ')' : ''}`);
      this.consensus.start();
      this.statusTimer = setInterval(() => { for (const p of this.p2p.peers.values()) p.send('status', { height: this.chain.height }); }, 8000);
      this._startTrafficReports(n);
      if (this.vpnServer) {
        try { await this.vpnServer.start(); this._log('net', `System VPN server up on UDP ${this.vpnServer.port}`); } catch (e) { this._log('error', `System VPN server could not start: ${e.message}`); }
      }
      if (n.api && n.api.port) {
        this.api = startApi(this, n.api);
        this.api.on('listening', () => this._log('net', `Public API on port ${this.api.address().port}`));
        this.api.on('error', (e) => this._log('error', `Public API: ${e.message}`));
      }
    }).catch((e) => this._log('error', `Could not start networking: ${e.message}`));
  }

  /**
   * Once a minute: report this node's traffic (validators and webhosts only; see
   * network/traffic.js) and add a point to the network's throughput history.
   */
  _startTrafficReports(n) {
    const every = n.trafficEveryMs || REPORT_EVERY_MS;
    const reporter = this.wallet ? new Reporter({ chainId: this.chainId, p2p: this.p2p, wallet: this.wallet, region: n.region, tunnelsOpen: () => (this.mesh ? this.mesh.hosting.size : 0) }) : null;
    this.trafficTimer = setInterval(() => {
      const s = this.chain.state;
      const staked = this.wallet && (s.stake(this.wallet.address) >= PARAMS.MIN_VALIDATOR_STAKE || s.webhosts.has(this.wallet.address));
      if (reporter && staked) {
        const r = reporter.report();
        this.traffic.add(r);
        this.p2p.gossip('netstat', r);
      }
      this.traffic.tick();
    }, every);
  }

  publicTraffic() { return this.traffic ? this.traffic.snapshot() : null; }

  stop() {
    clearInterval(this.pruneTimer);
    clearInterval(this.trafficTimer);
    if (this.relay) this.relay.stop();
    if (this.verifyPool) { this.verifyPool.close(); this.verifyPool = null; }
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

  signers() { return [this.wallet, ...this.validators]; }

  tryProduce() {
    const who = this.chain.expectedProposer();
    const signer = this.signers().find((s) => s && s.address === who);
    if (!signer) { this._log('chain', `Slot #${this.chain.height + 1}: proposer ${who.slice(0, 14)}... offline, waiting`); return null; }
    const { block, res } = this.chain.produceBlock(signer, this.signers());
    this._onCommitted(block, 'local', res);
    return block;
  }

  _saveReceipts() { try { fs.writeFileSync(this.receiptsFile, JSON.stringify([...this.receipts.values()])); } catch (_) { /* best effort */ } }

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
      if (!open || (L && L.sids[sid]) || !verifyReceipt(r, this.chainId)) { this.receipts.delete(sid); continue; }
      if (st.bal(r.client) + st.stake(r.client) < minBal) continue; // may become eligible later in the epoch
      usable.push(r);
    }
    const pendingClaim = [...this.chain.mempool.values()].some((t) => t.from === this.wallet.address && t.type === 'service_claim');
    const closing = P.serviceEpoch - (h % P.serviceEpoch) <= 10 || (inGrace && usable.some((r) => r.epoch === cur - 1));
    if (pendingClaim || !usable.length || !(usable.length >= P.maxReceiptsPerClaim || closing || h % 25 === 0)) { this._saveReceipts(); return; }
    const batch = usable.slice(0, P.maxReceiptsPerClaim);
    try {
      this._submit({ type: 'service_claim', data: { receipts: batch } });
      for (const r of batch) this.receipts.delete(r.sid);
      this._log('tx', `Claimed ${batch.length} tunnel receipt(s) for the webhost pool`);
    } catch (e) { this._log('error', `Service claim failed: ${e.message}`); }
    this._saveReceipts();
  }

  _onCommitted(block, via, res) {
    if (block.height % SNAPSHOT_EVERY === 0) { try { this.chain.store.saveSnapshot(this.chain.snapshot()); } catch (e) { this._log('error', `Snapshot failed: ${e.message}`); } }
    this.mesh.syncWebhosts();
    if (this.mode === 'network' && via === 'consensus') this.p2p.gossip('block', this._compactBlock(block));
    const mine = block.proposer === this.wallet.address;
    if (block.txs.length || mine) this._log('block', `Block #${block.height} by ${mine ? 'YOUR validator' : block.proposer.slice(0, 14) + '...'} - ${block.txs.length} tx, ${block.commit.sigs.length} signatures`);
    if (res && res.payouts) for (const p of res.payouts) {
      if (p.host === this.wallet.address) {
        this.earnings.total += p.amount; this.earnings.lastPayout = { epoch: p.epoch, amount: p.amount, customers: p.customers, height: block.height };
        this._log('block', `Webhost payout: you earned ${fmt(p.amount)} UMB for serving ${p.customers} customer(s) in period ${p.epoch}`);
      }
    }
    if (this.mode === 'network') this._maybeClaim();
    if (res && res.jailedNow) for (const j of res.jailedNow) this._log('error', `Validator ${j.address === this.wallet.address ? 'YOU' : j.address.slice(0, 14) + '...'} jailed for downtime (missed ${j.missed} blocks), lost ${fmt(j.penalty)} UMB`);
    if (this._ex) this._indexBlock(block);
    this.emit('block', this.blockSummary(block));
  }

  /** Gossiped tx: check its signature on a worker thread, then hand it to the chain. */
  _admit(tx) {
    const submit = () => { try { this.chain.submitTx(tx); } catch (_) { /* invalid, known or early */ } };
    if (!tx || typeof tx.id !== 'string' || this.chain.mempool.has(tx.id)) return;
    if (!this.verifyPool) return submit();
    if (!this.checking) this.checking = new Map();
    if (this.checking.has(tx.id)) return;
    if (!this.checkingKeys) this.checkingKeys = new Map();
    const inp = txSigInputs(tx, (a) => this.chain.pubKeyOf(a) || this.checkingKeys.get(a));
    if (!inp) return submit();
    this.checking.set(tx.id, tx); // still counts as "have it" for compact blocks
    if (tx.pubKey !== undefined && !this.checkingKeys.has(tx.from)) {
      this.checkingKeys.set(tx.from, C.toHex(inp.pub));
      if (this.checkingKeys.size > 50_000) this.checkingKeys.delete(this.checkingKeys.keys().next().value);
    }
    this.verifyPool.verify(inp.pub, inp.msg, inp.sig).then((ok) => {
      this.checking.delete(tx.id);
      if (ok === false) return; // bad signature: drop without spending main-thread time
      if (ok) markVerified(inp.pub, inp.msg, inp.sig);
      submit();
    });
  }

  /* ---------- compact blocks ----------
   * Proposals and committed blocks travel as a list of tx IDs: peers already have
   * nearly all of those txs in their mempool from tx gossip. A peer missing some asks
   * the sender for just those ('gettxs'). The full block is rebuilt and checked exactly
   * as before (tx root, signatures, state root), so nothing is trusted on the way. */
  _remember(txs) {
    if (!this.knownTx) this.knownTx = new Map();
    for (const t of txs) if (t && typeof t.id === 'string') { this.knownTx.delete(t.id); this.knownTx.set(t.id, t); }
    while (this.knownTx.size > 30_000) this.knownTx.delete(this.knownTx.keys().next().value);
  }
  _findTx(id) {
    const e = this.chain.early && this.chain.early.get(id);
    return this.chain.mempool.get(id) || (this.checking && this.checking.get(id)) || (e && e.tx) || (this.knownTx && this.knownTx.get(id));
  }
  _compactBlock(block) {
    if (!block.txs || !block.txs.length) return block;
    this._remember(block.txs);
    const { txs, ...rest } = block;
    return { ...rest, txIds: txs.map((t) => t.id) };
  }
  _compact(msg) {
    if (msg && msg.kind === 'proposal' && msg.block && msg.block.txs) return { ...msg, block: this._compactBlock(msg.block) };
    return msg;
  }
  _expand(cblock, from, done) {
    const ids = cblock.txIds;
    if (!Array.isArray(ids) || ids.length > PARAMS.MAX_TXS_PER_BLOCK || !ids.every((x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x))) return;
    const build = () => {
      const txs = [];
      for (const id of ids) { const t = this._findTx(id); if (!t) return null; txs.push(t); }
      const { txIds, ...rest } = cblock;
      return { ...rest, txs };
    };
    const full = build();
    if (full) return done(full);
    if (!this.waitingTx) this.waitingTx = new Map();
    const key = cblock.hash + ':' + (from ? from.id : '');
    if (this.waitingTx.has(key)) return;
    const missing = ids.filter((id) => !this._findTx(id));
    this.waitingTx.set(key, { build, done, until: Date.now() + 8000 });
    if (!(this.relay && this.relay.request(missing, from))) for (let i = 0; i < missing.length; i += 1000) if (from) from.send('gettxs', { ids: missing.slice(i, i + 1000) });
    setTimeout(() => this.waitingTx.delete(key), 8000).unref?.();
  }
  _gotTxs(list) {
    if (!Array.isArray(list)) return;
    const ok = list.slice(0, PARAMS.MAX_TXS_PER_BLOCK).filter((t) => t && typeof t === 'object' && typeof t.id === 'string' && txId(t) === t.id);
    this._remember(ok);
    for (const t of ok) this._admit(t);
    this._fillWaiting();
  }

  /** Retry blocks that were waiting for transactions. */
  _fillWaiting() {
    if (!this.waitingTx) return;
    for (const [key, w] of this.waitingTx) {
      const full = w.build();
      if (full) { this.waitingTx.delete(key); w.done(full); }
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
      } catch (e) { this._log('chain', `Ignored block #${block.height} from network: ${e.message}`); }
    } else if (block.height > this.chain.height + 1) {
      if (from) from.height = Math.max(from.height || 0, block.height);
      this._askSync();
    }
  }

  _askSync(force, probe) {
    const now = Date.now();
    if (!force && now - this.lastSyncAsk < 1500) return;
    const best = [...this.p2p.peers.values()].filter((p) => (p.height || 0) > this.chain.height).sort((a, b) => b.height - a.height)[0];
    if (!best) {
      if (probe && now - (this.lastProbe || 0) > 2000) { this.lastProbe = now; for (const p of this.p2p.peers.values()) p.send('getstatus', {}); }
      return;
    }
    this.lastSyncAsk = now;
    best.send('getblocks', { from: this.chain.height + 1, to: Math.min(best.height, this.chain.height + 40) });
  }

  _direct(t, d, p) {
    if (this.relay && this.relay.onDirect(t, d, p)) return;
    d = d || {};
    if (t === 'getstatus') p.send('status', { height: this.chain.height });
    else if (t === 'gettxs') {
      const ids = Array.isArray(d.ids) ? d.ids.slice(0, 1000) : [];
      const out = [];
      for (const id of ids) { const tx = typeof id === 'string' && this._findTx(id); if (tx) out.push(tx); }
      if (out.length) p.send('txs', out);
    } else if (t === 'txs') this._gotTxs(d);
    else if (t === 'status') {
      if (Number.isInteger(d.height)) p.height = d.height;
      if (p.height > this.chain.height) this._askSync();
    } else if (t === 'getblocks') {
      const from = Math.max(1, d.from | 0), to = Math.min(this.chain.height, d.to | 0, from + 39);
      const out = [];
      let size = 0;
      for (let h = from; h <= to; h++) {
        const b = this.chain.getBlock(h);
        size += JSON.stringify(b).length;
        if (size > 8 * 1024 * 1024 && out.length) break;
        out.push(b);
      }
      p.send('blocks', out);
    } else if (t === 'blocks') {
      if (!Array.isArray(d)) return;
      let added = 0;
      for (const b of d) {
        if (!b || b.height !== this.chain.height + 1) continue;
        try { const res = this.chain.addBlock(b); this._onCommitted(b, 'sync', res); added++; } catch (e) { this._log('chain', `Sync stopped at #${b.height}: ${e.message}`); break; }
      }
      if (added) { this._log('chain', `Synced ${added} block(s), now at #${this.chain.height}`); this.consensus.onExternalCommit(); }
      if (added && (p.height || 0) > this.chain.height) this._askSync(true);
    } else if (t === 'getheaders') {
      const from = Math.max(1, d.from | 0), to = Math.min(this.chain.height, d.to | 0, from + 199);
      const out = [];
      for (let h = from; h <= to; h++) {
        const b = this.chain.getBlock(h);
        out.push({ header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals });
      }
      p.send('headers', out);
    } else if (t === 'getproof') {
      const keys = Array.isArray(d.keys) ? d.keys.filter((k) => typeof k === 'string' && k.length < 300).slice(0, 64) : [];
      const st = this.chain.state;
      p.send('proof', { id: d.id, height: st.height, items: st.proofs(keys).map((x, i) => x || { key: keys[i], absent: true }) });
    } else if (t === 'getsites') {
      p.send('sites', { id: d.id, sites: [...this.chain.state.sites.keys()].slice(0, 5000) });
    } else if (t === 'getblock') {
      const b = this.chain.getBlock(d.height | 0);
      p.send('block', { id: d.id, block: b && b.height > 0 ? b : null });
    }
  }

  _reportEvidence(ev) {
    this._log('error', `Validator ${ev.a.validator.slice(0, 14)}... signed two different ${ev.a.type}s at #${ev.a.height} - submitting evidence for slashing`);
    try { this._submit({ type: 'evidence', data: ev }); } catch (e) { this._log('error', `Could not submit evidence: ${e.message}`); }
  }

  _serveFaucet(d) {
    const cfg = (this.opts.network || {}).faucet;
    if (!cfg || !d || !ADDR_RE.test(d.address)) return;
    let log = {};
    try { log = JSON.parse(fs.readFileSync(this.faucetFile, 'utf8')); } catch (_) { /* first use */ }
    const today = new Date().toISOString().slice(0, 10);
    const countToday = Object.values(log).filter((x) => x.startsWith(today)).length;
    if (log[d.address] || countToday >= (cfg.perDay || 500)) return;
    try {
      this._submit({ type: 'transfer', to: d.address, amount: toMicro(cfg.amountUmb || 1000) });
      log[d.address] = new Date().toISOString();
      fs.writeFileSync(this.faucetFile, JSON.stringify(log));
      this._log('tx', `Faucet sent ${cfg.amountUmb || 1000} test UMB to ${d.address.slice(0, 14)}...`);
    } catch (e) { this._log('error', `Faucet failed: ${e.message}`); }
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
    const tx = signTx({ ...fields, nonce: this.chain.nextNonce(this.wallet.address), fee: PARAMS.MIN_FEE }, this.wallet, this.chainId, { withPubKey: !this.chain.knowsKey(this.wallet.address) });
    this.chain.submitTx(tx);
    if (this.mode === 'network') this.p2p.gossip('tx', tx);
    this._log('tx', `Submitted ${tx.type} ${tx.id.slice(0, 10)}... (${sigBytes(tx)}-byte ML-DSA signature, ${JSON.stringify(tx).length} bytes in all)`);
    return { id: tx.id };
  }

  send({ to, amount }) { return this._submit({ type: 'transfer', to: String(to).trim(), amount: toMicro(amount) }); }
  stake({ amount }) { return this._submit({ type: 'stake', amount: toMicro(amount) }); }
  unstake({ amount }) { return this._submit({ type: 'unstake', amount: toMicro(amount) }); }
  unjail() { return this._submit({ type: 'unjail' }); }
  registerWebhost({ endpoint }) {
    const data = { endpoint: String(endpoint || 'node.umbra:7447'), kemPub: C.toHex(this.wallet.kemPublicKey) };
    if (this.vpnServer) data.wg = { port: this.vpnServer.port };
    return this._submit({ type: 'register_webhost', data });
  }
  addSite({ url }) { return this._submit({ type: 'register_site', data: { url: String(url).trim() } }); }
  setLiveCover({ enabled, intensity }) { this.cover.setEnabled(enabled, intensity); return { enabled: this.cover.enabled, intensity: this.cover.intensity }; }

  /** The ISP-side model, fed with this device's measured decoy rate and VPN time. */
  ispView({ realPerHour = 30, target = 0.9 } = {}) {
    const r = this.cover.rate();
    const vpnShare = this.mesh && this.mesh.vpnShare ? this.mesh.vpnShare() : 0;
    const decoys = this.cover.enabled || r.visitsPerHour ? (r.visitsPerHour ?? r.target) : 0;
    return { ...ispView({ realPerHour: +realPerHour, decoysPerHour: decoys, vpnShare, target: +target }), measured: { decoysPerHour: r.visitsPerHour, coverOn: this.cover.enabled, intensity: this.cover.intensity, hoursOn: r.hours, bytesPerHour: r.bytesPerHour, vpnShare } };
  }

  /* ---------- system-wide VPN ---------- */
  async vpnStatus() {
    if (!this.vpn) return { available: false, reason: 'The system VPN routes your traffic through real webhost servers, so it works once the app is connected to a network.' };
    return { available: true, ...this.vpn.info(), probe: await this.vpn.probe() };
  }
  async vpnEnable({ killSwitch } = {}) { if (!this.vpn) throw new Error('the system VPN needs network mode'); return this.vpn.enable({ killSwitch }); }
  async vpnDisable() { if (!this.vpn) return { enabled: false }; return this.vpn.disable(); }

  /* ---------- read models ---------- */
  overview() {
    const s = this.chain.state;
    const f = this.wallet.address;
    const vals = s.validators();
    const totalStake = vals.reduce((t, [, v]) => t + v, 0);
    const recent = this.chain.recent(60).reverse();
    const g = this.chain.genesis;
    return {
      chainId: this.chainId, edition: this.edition, mode: this.mode, light: false,
      height: this.chain.height,
      blockMs: this.mode === 'network' ? ((this.opts.network || {}).blockMs ?? this.opts.blockMs) : this.opts.blockMs,
      supply: fmt(s.totalSupply()),
      reserve: fmt(s.bal(RESERVE_ADDRESS)),
      totalStaked: fmt(totalStake),
      founder: {
        address: f, balance: fmt(s.bal(f)), staked: fmt(s.stake(f)),
        unbonding: fmt(s.unbonding.filter((u) => u.address === f).reduce((t, u) => t + u.amount, 0)),
        isValidator: vals.some(([a]) => a === f), isWebhost: s.webhosts.has(f), blocksProposed: s.proposed.get(f) || 0,
        isFounder: g.founder === f, jailedUntil: s.jailed.has(f) ? s.jailed.get(f) : null, missed: s.missed.get(f) || 0,
        nonce: s.nonce(f), pending: [...this.chain.mempool.values()].filter((t) => t.from === f).length,
      },
      allocation: [
        { label: this.mode === 'devnet' && this.edition === 'customer' ? 'Founder allocation' : 'Founder wallet', value: 100_000_000 },
        { label: 'Protocol reserve', value: 860_000_000 },
        { label: 'Bootstrap validators', value: 40_000_000 },
      ],
      validators: vals.map(([a, v]) => ({ address: a, stake: fmt(v), share: v / totalStake, you: a === f, webhost: s.webhosts.has(a), proposed: s.proposed.get(a) || 0, missed: s.missed.get(a) || 0 })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, until })),
      liveness: this.chain.params,
      service: this._serviceView(),
      webhosts: [...s.webhosts.entries()].map(([a, w]) => ({ address: a, endpoint: w.endpoint, since: w.since, you: a === f, vpn: !!w.wg })),
      sites: [...s.sites.entries()].map(([url, m]) => ({ url, addedBy: m.addedBy, height: m.height })),
      mempool: this.chain.mempool.size,
      storage: { bytes: this.chain.store.sizeBytes ? this.chain.store.sizeBytes() : 0, signaturesRemovedBelow: this.chain.store.prunedBelow ? this.chain.store.prunedBelow() : 0, archive: !!this.chain.store.archive },
      blockTimes: recent.slice(1).map((b, i) => ({ h: b.height, ms: b.timestamp - recent[i].timestamp, txs: b.txs.length })),
      liveCover: this.cover.enabled,
      coverStats: this.cover.stats,
      network: this.mode === 'network' ? {
        nodeId: this.p2p.id, port: this.p2p.port, listening: this.p2p.listenEnabled, peers: this.p2p.peerList(),
        bestPeerHeight: Math.max(this.chain.height, ...[...this.p2p.peers.values()].map((p) => p.height || 0)),
        consensus: this.consensus.info(), genesisHash: this.genesis.hash,
        vpn: this.vpn ? this.vpn.info() : null, vpnServer: this.vpnServer ? this.vpnServer.info() : null,
      } : null,
      params: { minValidatorStake: fmt(PARAMS.MIN_VALIDATOR_STAKE), minWebhostStake: fmt(PARAMS.MIN_WEBHOST_STAKE), blockReward: fmt(PARAMS.BLOCK_REWARD), minFee: fmt(PARAMS.MIN_FEE), unbonding: PARAMS.UNBONDING_BLOCKS },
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
      stakingPercent: P.stakingRewardPercent, webhostPercent: 100 - P.stakingRewardPercent, epoch: cur, epochBlocks: P.serviceEpoch,
      blocksLeft: P.serviceEpoch - (h % P.serviceEpoch), pool: fmt(L.pool), customers: Object.keys(L.clients).length,
      myCustomers, pendingReceipts: this.receipts.size, earnings: { total: fmt(this.earnings.total), last: this.earnings.lastPayout && { ...this.earnings.lastPayout, amount: fmt(this.earnings.lastPayout.amount) } },
      minBalance: P.receiptMinBalanceUmb,
    };
  }

  blockSummary(b) {
    return { height: b.height, hash: b.hash, prevHash: b.prevHash, proposer: b.proposer || 'genesis', timestamp: b.timestamp, txCount: b.txs.length, stateRoot: b.stateRoot || '', sigBytes: b.sig ? b.sig.length / 2 : 0, commitSigs: b.commit ? b.commit.sigs.length : 0, round: b.round || 0 };
  }
  blocks({ limit = 40 } = {}) { return this.chain.recent(limit).map((b) => this.blockSummary(b)); }
  block({ height }) {
    const b = this.chain.getBlock(height);
    if (!b) throw new Error('no such block');
    return { ...this.blockSummary(b), txs: b.txs.map((t) => this._txView(t)) };
  }
  _txView(t) {
    return { id: t.id, type: t.type, from: t.from, to: t.to, amount: t.amount ? fmt(t.amount) : 0, fee: fmt(t.fee), nonce: t.nonce, data: t.type === 'evidence' ? { offender: t.data.a.validator } : t.type === 'service_claim' ? { receipts: t.data.receipts.length } : t.data && { url: t.data.url, endpoint: t.data.endpoint } };
  }

  /* ---------- public API (website explorer) ---------- */
  publicStatus() {
    const s = this.chain.state;
    const recent = this.chain.recent(51);
    const span = recent.length > 1 ? (recent[0].timestamp - recent[recent.length - 1].timestamp) / (recent.length - 1) : null;
    const vals = s.validators();
    return {
      chainId: this.chainId, genesisHash: this.chain.genesis.hash, height: this.chain.height, tipTime: this.chain.tip.timestamp,
      avgBlockMs: span && Math.round(span), validators: vals.length, jailed: s.jailed.size,
      totalStaked: fmt(vals.reduce((t, [, v]) => t + v, 0)), reserve: fmt(s.bal(RESERVE_ADDRESS)), supply: fmt(s.totalSupply()),
      webhosts: s.webhosts.size, vpnWebhosts: [...s.webhosts.values()].filter((w) => w.wg).length, sites: s.sites.size,
      peers: this.p2p ? this.p2p.peers.size : 0,
      node: this.p2p ? { ...this.p2p.byteTotals(), mempool: this.chain.mempool.size } : null,
      service: (() => { const v = this._serviceView(); return { stakingPercent: v.stakingPercent, webhostPercent: v.webhostPercent, epoch: v.epoch, epochBlocks: v.epochBlocks, blocksLeft: v.blocksLeft, pool: v.pool, customers: v.customers }; })(),
      params: { blockReward: fmt(PARAMS.BLOCK_REWARD), minStake: fmt(PARAMS.MIN_VALIDATOR_STAKE), unbondingBlocks: PARAMS.UNBONDING_BLOCKS, minFee: fmt(PARAMS.MIN_FEE), ...this.chain.params },
    };
  }
  publicBlocks(limit, before) {
    const top = before === null || before === undefined ? this.chain.height : Math.min(this.chain.height, before - 1);
    const out = [];
    for (let h = top; h >= 0 && out.length < limit; h--) out.push(this.blockSummary(this.chain.getBlock(h)));
    return out;
  }
  publicBlock(h) {
    const b = this.chain.getBlock(h);
    if (!b) return null;
    return { ...this.blockSummary(b), txRoot: b.txRoot, valHash: b.valHash, commitRound: b.commit ? b.commit.round : null, signers: b.commit ? b.commit.sigs.map((x) => x.v) : [], txs: b.txs.map((t) => this._txView(t)) };
  }
  /* ---------- explorer index (built on first use, then kept up to date) ---------- */
  _explorer() {
    if (!this._ex) {
      this._ex = { tx: new Map(), hash: new Map(), addr: new Map() };
      const from = Math.max(0, this.chain.height - EXPLORER_SCAN_BLOCKS);
      for (let h = from; h <= this.chain.height; h++) { const b = this.chain.getBlock(h); if (b) this._indexBlock(b); }
    }
    return this._ex;
  }
  _indexBlock(b) {
    const ex = this._ex;
    ex.hash.set(b.hash, b.height);
    const touch = (a, ref) => {
      if (!a || !ADDR_RE.test(a)) return;
      let l = ex.addr.get(a);
      if (!l) { l = []; ex.addr.set(a, l); }
      l.push(ref);
      if (l.length > EXPLORER_PER_ADDRESS) l.splice(0, l.length - EXPLORER_PER_ADDRESS);
    };
    b.txs.forEach((t, i) => {
      ex.tx.set(t.id, b.height);
      const ref = { h: b.height, i };
      touch(t.from, ref);
      if (t.to !== t.from) touch(t.to, ref);
      if (t.type === 'evidence' && t.data && t.data.a) touch(t.data.a.validator, ref);
    });
    if (ex.tx.size > EXPLORER_MAX_TX) { const drop = ex.tx.size - EXPLORER_MAX_TX; let n = 0; for (const k of ex.tx.keys()) { ex.tx.delete(k); if (++n >= drop) break; } }
    if (ex.hash.size > EXPLORER_MAX_TX) { const drop = ex.hash.size - EXPLORER_MAX_TX; let n = 0; for (const k of ex.hash.keys()) { ex.hash.delete(k); if (++n >= drop) break; } }
  }
  publicAddress(a) {
    if (!ADDR_RE.test(a)) return null;
    const s = this.chain.state;
    const h = this.chain.height;
    const bal = s.bal(a);
    const locked = s.locked(a, h);
    const unbonding = s.unbonding.filter((u) => u.address === a).map((u) => ({ amount: fmt(u.amount), release: u.release }));
    const wh = s.webhosts.get(a);
    const refs = (this._explorer().addr.get(a) || []).slice(-50).reverse();
    const txs = [];
    for (const r of refs) {
      const b = this.chain.getBlock(r.h);
      const t = b && b.txs[r.i];
      if (t) txs.push({ ...this._txView(t), height: b.height, time: b.timestamp, direction: t.from === a ? (t.to === a ? 'self' : 'out') : 'in' });
    }
    const vals = s.validators();
    const total = vals.reduce((t, [, v]) => t + v, 0);
    const mine = vals.find(([x]) => x === a);
    return {
      address: a, height: h, balance: fmt(bal), spendable: fmt(Math.max(0, bal - locked)), locked: fmt(locked),
      staked: fmt(s.stake(a)), unbonding, nonce: s.nonce(a),
      known: bal > 0 || s.stake(a) > 0 || s.nonce(a) > 0 || unbonding.length > 0,
      validator: mine ? { share: mine[1] / total, proposed: s.proposed.get(a) || 0, missedThisWindow: s.missed.get(a) || 0 } : null,
      jailedUntil: s.jailed.has(a) ? s.jailed.get(a) : null,
      webhost: wh ? { endpoint: wh.endpoint || null, vpn: !!wh.wg } : null,
      reserve: a === RESERVE_ADDRESS,
      txs, txsNote: `Recent activity from the last ${EXPLORER_SCAN_BLOCKS.toLocaleString('en-US')} blocks this node indexed (newest first, up to 50).`,
    };
  }
  publicTx(id) {
    if (!/^[0-9a-f]{64}$/.test(id)) return null;
    const h = this._explorer().tx.get(id);
    if (h === undefined) return null;
    const b = this.chain.getBlock(h);
    const t = b && b.txs.find((x) => x.id === id);
    if (!t) return null;
    return { ...this._txView(t), height: b.height, blockHash: b.hash, time: b.timestamp, confirmations: this.chain.height - b.height + 1, sigBytes: sigBytes(t), bytes: JSON.stringify(t).length };
  }
  /** One box for everything: a height, a block hash, a tx id or an address. */
  publicSearch(q) {
    q = String(q || '').trim().toLowerCase();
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
      validators: vals.map(([a, v]) => ({ address: a, stake: fmt(v), share: v / total, proposed: s.proposed.get(a) || 0, missedThisWindow: s.missed.get(a) || 0, webhost: s.webhosts.has(a) })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, stake: fmt(s.stake(a)), until })),
    };
  }

  meshSnapshot() { return this.mesh.snapshot(); }
  recentEvents() { return this.events.slice(-120); }

  _log(kind, text, extra = {}) {
    const e = { t: Date.now(), kind, text, local: !!extra.local };
    this.events.push(e);
    if (this.events.length > 500) this.events.splice(0, this.events.length - 500);
    this.emit('event', e);
  }
}

module.exports = { sigBytes, UmbraEngine, CHAIN_ID, CHAIN_IDS, FAUCET_UMB, DEFAULT_SITES, toMicro, fmt };
