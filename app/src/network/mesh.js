'use strict';
/**
 * The Umbra privacy mesh: three cooperating roles.
 *
 *  1. Cover nodes ("base spam")  - load random sites from the on-chain site
 *     registry so real traffic hides inside constant decoy traffic. They also
 *     dial random overlay addresses from their peer book.
 *  2. Webhosts                   - staked operators that curate the site registry,
 *     keep peer logs, gossip those logs with other webhosts and dial random peers.
 *  3. VPN clients                - each paired with a cover node. A tunnel opens ONLY
 *     when that cover node and a webhost happen to meet by random chance. The
 *     tunnel key is agreed with ML-KEM-768, expanded with HKDF, and every frame is
 *     AES-256-GCM sealed and padded to a fixed size against traffic analysis.
 *
 * Safety scope: dialing happens only between overlay peers that joined the network
 * (opt-in). Nothing here scans or connects to arbitrary internet addresses. In this
 * devnet the peers are simulated in-process; the crypto on every tunnel is real.
 */
const { EventEmitter } = require('events');
const nodeCrypto = require('crypto');
const C = require('../core/crypto');

const FRAME_SIZE = 1024; // every tunnel frame padded to this many bytes
const rand = (a, b) => a + Math.random() * (b - a);
const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
const overlayIp = () =>
  `10.${(Math.random() * 255) | 0}.${(Math.random() * 255) | 0}.${1 + ((Math.random() * 253) | 0)}`;

class Mesh extends EventEmitter {
  constructor({ getSites, getWebhosts, getKemSecret, coverNodes = 18, clients = 10, tickMs = 600 }) {
    super();
    this.getSites = getSites;
    this.getWebhosts = getWebhosts;
    this.getKemSecret = getKemSecret;
    this.tickMs = tickMs;
    this.p = { coverLoad: 0.35, coverDial: 0.25, hostDial: 0.35, gossip: 0.2, handshake: 0.55 };
    this.cover = [];
    this.clients = [];
    this.hosts = new Map(); // address -> host
    this.byIp = new Map();
    this.stats = {
      coverLoads: 0,
      coverBytes: 0,
      dials: 0,
      encounters: 0,
      tunnelsOpened: 0,
      tunnelBytes: 0,
      framesVerified: 0,
      frameFailures: 0,
    };
    this.timer = null;

    for (let i = 0; i < coverNodes; i++) {
      const n = {
        id: `cover-${String(i).padStart(2, '0')}`,
        role: 'cover',
        ip: this._ip(),
        peers: new Set(),
        loads: 0,
        local: i === 0,
      };
      this.cover.push(n);
      this.byIp.set(n.ip, n);
    }
    for (let i = 0; i < clients; i++) {
      this.clients.push({
        id: `client-${String(i).padStart(2, '0')}`,
        role: 'client',
        coverId: this.cover[i].id,
        tunnel: null,
        bytes: 0,
        sessions: 0,
        local: i === 0,
      });
    }
    this.syncWebhosts();
    // seed peer books: every cover node knows a few random overlay peers
    const ips = [...this.byIp.keys()];
    for (const n of this.cover) for (let k = 0; k < 4; k++) n.peers.add(pick(ips));
  }

  _ip() {
    let ip;
    do ip = overlayIp();
    while (this.byIp.has(ip));
    return ip;
  }

  /** Pick up webhosts registered (or removed) on-chain. */
  syncWebhosts() {
    const onChain = this.getWebhosts();
    for (const [addr, w] of onChain) {
      if (this.hosts.has(addr)) continue;
      const h = {
        id: 'host-' + addr.slice(4, 10),
        role: 'webhost',
        address: addr,
        endpoint: w.endpoint,
        kemPub: C.fromHex(w.kemPub),
        ip: this._ip(),
        peers: new Set(),
        log: [],
        encounters: 0,
      };
      this.hosts.set(addr, h);
      this.byIp.set(h.ip, h);
      // a new host learns a handful of peers from existing hosts
      for (const other of this.hosts.values()) for (const ip of [...other.peers].slice(0, 6)) h.peers.add(ip);
      for (const n of this.cover.slice(0, 3)) h.peers.add(n.ip);
      this.emit('event', { kind: 'host-join', text: `Webhost ${h.id} joined at ${h.ip}` });
    }
    for (const [addr, h] of this.hosts) {
      if (!onChain.has(addr)) {
        this.hosts.delete(addr);
        this.byIp.delete(h.ip);
        this.emit('event', { kind: 'host-leave', text: `Webhost ${h.id} left (stake withdrawn)` });
      }
    }
  }

  start() {
    if (!this.timer) this.timer = setInterval(() => this.tick(), this.tickMs);
  }
  stop() {
    clearInterval(this.timer);
    this.timer = null;
  }

  tick() {
    const now = Date.now();
    const sites = this.getSites();
    const hosts = [...this.hosts.values()];
    const contacts = [];

    // 1) cover nodes: decoy page loads + random dials
    for (const n of this.cover) {
      if (sites.length && Math.random() < this.p.coverLoad) {
        const bytes = Math.round(rand(20e3, 900e3));
        n.loads++;
        this.stats.coverLoads++;
        this.stats.coverBytes += bytes;
        if (Math.random() < 0.15)
          this.emit('event', {
            kind: 'cover',
            text: `${n.id} loaded ${pick(sites).replace(/^https?:\/\//, '')} (${(bytes / 1024).toFixed(0)} KB decoy)`,
          });
      }
      if (n.peers.size && Math.random() < this.p.coverDial) {
        const target = this.byIp.get(pick([...n.peers]));
        if (!target || target === n) continue;
        this.stats.dials++;
        contacts.push([n.id, target.id]);
        if (target.role === 'webhost') {
          target.peers.add(n.ip); // webhost logs the caller
          target.log.push({ ip: n.ip, t: now });
          if (target.log.length > 200) target.log.shift();
          this._maybeEncounter(n, target);
        } else if (target.role === 'cover') {
          // peer exchange: cover nodes swap a couple of addresses
          for (const ip of [...target.peers].slice(0, 2)) n.peers.add(ip);
        }
      }
    }

    // 2) webhosts: dial random IPs from their logs + gossip logs to other hosts
    for (const h of hosts) {
      if (h.peers.size && Math.random() < this.p.hostDial) {
        const target = this.byIp.get(pick([...h.peers]));
        if (target && target !== h) {
          this.stats.dials++;
          contacts.push([h.id, target.id]);
          if (target.role === 'cover') {
            target.peers.add(h.ip);
            this._maybeEncounter(target, h);
          }
        }
      }
      if (hosts.length > 1 && Math.random() < this.p.gossip) {
        const other = pick(hosts.filter((x) => x !== h));
        const share = [...h.peers].sort(() => Math.random() - 0.5).slice(0, 5);
        share.forEach((ip) => other.peers.add(ip));
      }
      if (h.peers.size > 400) h.peers = new Set([...h.peers].slice(-300));
    }

    // 3) active tunnels: move real encrypted, fixed-size frames; expire old ones
    for (const c of this.clients) {
      const t = c.tunnel;
      if (!t) continue;
      if (now > t.expires || !this.hosts.has(t.hostAddress)) {
        c.tunnel = null;
        this.emit('event', {
          kind: 'tunnel-close',
          text: `${c.id} tunnel via ${t.hostId} closed after ${((now - t.opened) / 1000).toFixed(0)}s (${(t.bytes / 1024).toFixed(0)} KB)`,
        });
        continue;
      }
      const frames = 1 + ((Math.random() * 6) | 0);
      for (let i = 0; i < frames; i++) this._frame(t);
      c.bytes += frames * FRAME_SIZE;
    }

    this.emit('tick', { contacts, snapshot: this.snapshot() });
  }

  _maybeEncounter(coverNode, host) {
    if (Math.random() > this.p.handshake) return;
    this.stats.encounters++;
    host.encounters++;
    const client = this.clients.find((c) => c.coverId === coverNode.id);
    if (!client || client.tunnel) return;
    try {
      client.tunnel = this._openTunnel(client, host);
      client.sessions++;
      this.stats.tunnelsOpened++;
      this.emit('event', {
        kind: 'tunnel-open',
        local: client.local,
        text: `${coverNode.id} met ${host.id} - ${client.id} VPN tunnel opened (ML-KEM-768, session ${client.tunnel.sessionId.slice(0, 8)})`,
      });
    } catch (e) {
      this.emit('event', { kind: 'error', text: `Handshake with ${host.id} failed: ${e.message}` });
    }
  }

  /** Client side encapsulates to the webhost's ML-KEM key; host decapsulates. */
  _openTunnel(client, host) {
    const P = C.provider();
    const { cipherText, sharedSecret } = P.kem.encapsulate(host.kemPub);
    const hostSk = this.getKemSecret(host.address);
    if (!hostSk) throw new Error('host KEM key unavailable');
    const hostSecret = P.kem.decapsulate(cipherText, hostSk);
    const salt = nodeCrypto.randomBytes(32);
    const sessionId = nodeCrypto.randomBytes(16).toString('hex');
    const ck = P.hkdf(sharedSecret, salt, 'umbra/tunnel/c2s/' + sessionId, 32);
    const hk = P.hkdf(hostSecret, salt, 'umbra/tunnel/c2s/' + sessionId, 32);
    return {
      sessionId,
      hostId: host.id,
      hostAddress: host.address,
      hostIp: host.ip,
      clientKey: ck,
      hostKey: hk,
      opened: Date.now(),
      expires: Date.now() + rand(15e3, 45e3),
      bytes: 0,
      ctBytes: cipherText.length,
    };
  }

  /** One padded frame: client seals, host opens and checks. */
  _frame(t) {
    const payload = nodeCrypto.randomBytes((Math.random() * (FRAME_SIZE - 2)) | 0);
    const framed = Buffer.alloc(FRAME_SIZE); // 2-byte length + payload + random padding
    framed.writeUInt16BE(payload.length, 0);
    payload.copy(framed, 2);
    nodeCrypto.randomFillSync(framed, 2 + payload.length); // random padding
    const box = C.aeadSeal(t.clientKey, framed, t.sessionId);
    try {
      const opened = Buffer.from(C.aeadOpen(t.hostKey, box, t.sessionId));
      const len = opened.readUInt16BE(0);
      if (len !== payload.length || !opened.subarray(2, 2 + len).equals(payload)) throw new Error('payload mismatch');
      this.stats.framesVerified++;
    } catch (_) {
      this.stats.frameFailures++;
    }
    t.bytes += FRAME_SIZE;
    this.stats.tunnelBytes += FRAME_SIZE;
  }

  snapshot() {
    return {
      cover: this.cover.map((n) => ({ id: n.id, ip: n.ip, loads: n.loads, peers: n.peers.size, local: n.local })),
      hosts: [...this.hosts.values()].map((h) => ({
        id: h.id,
        ip: h.ip,
        address: h.address,
        endpoint: h.endpoint,
        peers: h.peers.size,
        encounters: h.encounters,
      })),
      clients: this.clients.map((c) => ({
        id: c.id,
        coverId: c.coverId,
        local: c.local,
        sessions: c.sessions,
        bytes: c.bytes,
        tunnel: c.tunnel
          ? {
              hostId: c.tunnel.hostId,
              sessionId: c.tunnel.sessionId.slice(0, 12),
              remaining: Math.max(0, c.tunnel.expires - Date.now()),
              bytes: c.tunnel.bytes,
            }
          : null,
      })),
      stats: { ...this.stats },
    };
  }
}

module.exports = { Mesh, FRAME_SIZE };
