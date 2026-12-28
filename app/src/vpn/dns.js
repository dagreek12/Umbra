'use strict';
/**
 * The app answers this computer's DNS itself while the VPN is on.
 *
 * Until 1.13.0 the questions went through the tunnel to a public DNS server: the webhost
 * that carried the tunnel could read every name, and the server got them all from the
 * webhost's address. Now they end at a small server on 127.0.0.1, which
 *
 *   1. refuses names of known trackers and ad servers, if the user switched that on
 *      (trackers.js): the answer is "no such name", and nothing leaves the computer;
 *   2. answers from memory what it was told a moment ago;
 *   3. asks through two webhosts (network/ask.js): the first knows who asks and not what, the
 *      second what is asked and not by whom. Never the webhost that carries the tunnel as the
 *      second: it sees which addresses are visited, and could put names and visits together;
 *   4. or, where there are no such two or they do not answer, asks a public server over HTTPS
 *      (RFC 8484) through the tunnel: the webhost sees that something was asked, that server
 *      sees the names and the webhost's address.
 *
 * What it does not hide: the webhost that carries the tunnel sees which addresses are visited,
 * and most sites still say their name in the clear when a connection opens (TLS "server
 * name"), unless site and browser both use Encrypted Client Hello. The records ECH needs go
 * through here unchanged.
 *
 * Every question is written anew before it leaves: no number, no letters in odd case, no
 * client cookie or subnet, nothing but the name, the kind, and whether signatures are wanted.
 * Names are kept in memory only, and forgotten when the VPN is turned off. None is logged.
 */
const dgram = require('dgram');
const net = require('net');
const https = require('https');
const { matcher } = require('./trackers');
const { random } = require('../core/rand');

const MODES = Object.freeze(['off', 'prefer', 'require']);
const MAX_MSG = 4096;
const SERVER = '1.1.1.1';
const SECOND = '9.9.9.9'; // asked when the first does not answer
const DOH_MS = 6000;
const SPLIT_MS = 3000;
const CACHE_MAX = 4000;
const TTL_MIN = 5;
const TTL_MAX = 3600;
const TTL_FAIL = 30;
const OPEN_MAX = 256; // questions answered at once
const REFUSED_TYPES = new Set([251, 252, 253, 254, 255]); // zone transfers and "any"

/* ------------------------------------------------------------------ messages (RFC 1035) */

/** The name at `at`: { name, end }. Follows pointers backwards only. */
function readName(b, at) {
  const labels = [];
  let end = -1;
  let len = 0;
  for (let o = at, limit = at; ; ) {
    if (o >= b.length) throw new Error('bad name');
    const n = b[o];
    if (n === 0) {
      if (end < 0) end = o + 1;
      break;
    }
    if ((n & 0xc0) === 0xc0) {
      if (o + 1 >= b.length) throw new Error('bad name');
      const to = ((n & 0x3f) << 8) | b[o + 1];
      if (to >= limit) throw new Error('bad name');
      if (end < 0) end = o + 2;
      o = limit = to;
      continue;
    }
    if (n > 63 || o + 1 + n > b.length || (len += n + 1) > 254) throw new Error('bad name');
    labels.push(b.toString('latin1', o + 1, o + 1 + n));
    o += 1 + n;
  }
  return { name: labels.join('.').toLowerCase(), end };
}

/** A question as a program asks it: { id, name, type, dnssec, cd, size, raw (its question part) }. Throws on anything else. */
function parseQuery(b) {
  if (!Buffer.isBuffer(b) || b.length < 17 || b.length > MAX_MSG) throw new Error('not a question');
  const flags = b.readUInt16BE(2);
  if (flags & 0xf800 || b.readUInt16BE(4) !== 1 || b.readUInt16BE(6)) throw new Error('not a question');
  const { name, end } = readName(b, 12);
  if (end + 4 > b.length || b.readUInt16BE(end + 2) !== 1) throw new Error('not a question');
  if (b.subarray(12, end).some((x) => (x & 0xc0) === 0xc0)) throw new Error('not a question');
  let size = 512;
  let dnssec = false;
  let o = end + 4;
  for (let i = b.readUInt16BE(8) + b.readUInt16BE(10); i > 0 && i < 8; i--) {
    const e = readName(b, o).end;
    if (e + 10 > b.length) break;
    if (b.readUInt16BE(e) === 41) {
      size = Math.min(MAX_MSG, Math.max(512, b.readUInt16BE(e + 2)));
      dnssec = !!(b.readUInt32BE(e + 4) & 0x8000);
    }
    o = e + 10 + b.readUInt16BE(e + 8);
  }
  return {
    id: b.readUInt16BE(0),
    name,
    type: b.readUInt16BE(end),
    dnssec,
    cd: !!(flags & 0x10),
    size,
    raw: Buffer.from(b.subarray(12, end + 4)),
  };
}

/** The same question with nothing of its asker in it. */
function cleanQuery({ raw, type, dnssec, cd }) {
  const head = Buffer.alloc(12);
  head.writeUInt16BE(cd ? 0x0110 : 0x0100, 2);
  head.writeUInt16BE(1, 4);
  head.writeUInt16BE(1, 10);
  const q = Buffer.from(raw);
  for (let o = 0; q[o]; ) {
    const n = q[o++];
    for (let i = 0; i < n; i++, o++) if (q[o] >= 65 && q[o] <= 90) q[o] += 32;
  }
  void type;
  // (padded so that the whole is a multiple of 128 bytes: RFC 8467)
  const bare = 12 + q.length + 11 + 4;
  const pad = (128 - (bare % 128)) % 128;
  const opt = Buffer.alloc(11 + 4 + pad);
  opt.writeUInt16BE(41, 1);
  opt.writeUInt16BE(1232, 3);
  if (dnssec) opt.writeUInt32BE(0x8000, 5);
  opt.writeUInt16BE(4 + pad, 9);
  opt.writeUInt16BE(12, 11);
  opt.writeUInt16BE(pad, 13);
  return Buffer.concat([head, q, opt]);
}

/** Go through an answer: { code, ttl: the least of its records' (seconds), ttls: where they stand }. Throws unless it answers `q`. */
function readAnswer(b, q) {
  if (!Buffer.isBuffer(b) || b.length < 12 || b.length > 65535) throw new Error('not an answer');
  const flags = b.readUInt16BE(2);
  if (!(flags & 0x8000) || b.readUInt16BE(4) !== 1) throw new Error('not an answer');
  const { name, end } = readName(b, 12);
  if (name !== q.name || end + 4 > b.length || b.readUInt16BE(end) !== q.type)
    throw new Error('an answer to another question');
  const ttls = [];
  let ttl = TTL_MAX;
  let o = end + 4;
  for (let i = b.readUInt16BE(6) + b.readUInt16BE(8) + b.readUInt16BE(10); i > 0; i--) {
    const e = readName(b, o).end;
    if (e + 10 > b.length) throw new Error('not an answer');
    if (b.readUInt16BE(e) !== 41) {
      ttls.push(e + 4);
      ttl = Math.min(ttl, b.readUInt32BE(e + 4) & 0x7fffffff);
    }
    o = e + 10 + b.readUInt16BE(e + 8);
    if (o > b.length) throw new Error('not an answer');
  }
  const code = flags & 15;
  return { code, truncated: !!(flags & 0x200), ttl: ttls.length && (code === 0 || code === 3) ? ttl : TTL_FAIL, ttls };
}

/** An answer without records: 2 = could not find out, 3 = no such name, 5 = refused. */
function emptyAnswer(q, code) {
  const h = Buffer.alloc(12);
  h.writeUInt16BE(q.id, 0);
  h.writeUInt16BE(0x8180 | code, 2);
  h.writeUInt16BE(1, 4);
  return Buffer.concat([h, q.raw]);
}

/* ------------------------------------------------------------------ asking a public server */

/** Ask `server` (an IPv4 address) over HTTPS. */
function doh(query, { server = SERVER, agent = undefined, timeoutMs = DOH_MS, request = https.request } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: server,
        servername: '',
        path: '/dns-query',
        method: 'POST',
        agent,
        headers: {
          accept: 'application/dns-message',
          'content-type': 'application/dns-message',
          'content-length': query.length,
        },
      },
      (res) => {
        const parts = [];
        let n = 0;
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`the DNS server answered ${res.statusCode}`));
        }
        res.on('data', (c) => {
          n += c.length;
          if (n > 65535) return void req.destroy(new Error('answer too long'));
          parts.push(c);
        });
        res.on('end', () => resolve(Buffer.concat(parts)));
        res.on('error', reject);
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error('the DNS server did not answer')));
    req.on('error', reject);
    req.end(query);
  });
}
const agentOf = () => new https.Agent({ keepAlive: true, maxSockets: 4, maxFreeSockets: 2, timeout: 30_000 });

/** A webhost's part: look a name up for another webhost's customer. Resolves to the answer. */
class Upstream {
  constructor({ server = SERVER, ask = doh } = {}) {
    if (!net.isIPv4(server)) throw new Error('"dnsServer" is the IPv4 address of a DNS server that answers over HTTPS');
    this.server = server;
    this.agent = agentOf();
    this.ask = ask;
    this.busy = 0;
  }
  async lookup(query) {
    const q = parseQuery(query);
    if (REFUSED_TYPES.has(q.type)) throw new Error('refused');
    if (this.busy >= OPEN_MAX) throw new Error('busy');
    this.busy++;
    try {
      const a = await this.ask(cleanQuery(q), { server: this.server, agent: this.agent });
      readAnswer(a, q);
      return a;
    } finally {
      this.busy--;
    }
  }
  close() {
    this.agent.destroy();
  }
}

/* ------------------------------------------------------------------ this computer's own server */

const CANARY = 'use-application-dns.net';

class LocalDns {
  /**
   * split(query, ms): ask through two webhosts, or null where that can't be done now
   * viaTunnel(ip): whether what is sent to this address goes into the tunnel
   * block: refuse trackers; own: more names to refuse; mode: see MODES
   */
  constructor({
    split = null,
    viaTunnel = () => false,
    server = SERVER,
    block = false,
    own = [],
    mode = 'prefer',
    port = process.platform === 'win32' ? 53 : 0,
    ask = doh,
  } = {}) {
    Object.assign(this, { split, viaTunnel, server, ask });
    this.wantPort = port;
    this.port = 0;
    this.cache = new Map();
    this.asking = new Map(); // the same question asked twice at once is asked once
    this.open = 0;
    this.stats = { asked: 0, blocked: 0, remembered: 0, split: 0, tunnel: 0, failed: 0 };
    this.setMode(mode);
    this.setBlock(block, own);
  }
  setMode(mode) {
    if (!MODES.includes(mode)) throw new Error('split DNS is "prefer", "require" or "off"');
    this.mode = mode;
  }
  setBlock(on, own = this.own) {
    this.block = !!on;
    this.own = own;
    this.blocked = matcher(own);
  }

  /** Listen on 127.0.0.1, UDP and TCP on one port. Rejects where the port is taken. */
  async start() {
    if (this.port) return this.port;
    for (let i = 0; ; i++)
      try {
        // (a free UDP port may be taken for TCP: another one, then. Windows sets aside whole blocks of the
        // ports it gives out, for TCP alone, and gives one of those after another: so from below them)
        await this._listen(this.wantPort || (i ? 20_000 + Math.floor(random() * 12_000) : 0));
        break;
      } catch (e) {
        this.stop();
        if (this.wantPort || i >= 9) throw e;
      }
    this.agent = agentOf();
    return this.port;
  }
  async _listen(want) {
    this.udp = dgram.createSocket('udp4');
    await new Promise((resolve, reject) => {
      this.udp.once('error', reject);
      this.udp.bind({ port: want, address: '127.0.0.1', exclusive: true }, () => resolve(undefined));
    });
    const port = this.udp.address().port;
    this.udp.removeAllListeners('error');
    this.udp.on('error', () => {});
    this.udp.on('message', (m, from) => {
      this._handle(m, true).then(
        (a) => a && this.udp && this.udp.send(a, from.port, from.address, () => {}),
        () => {},
      );
    });
    this.links = new Set();
    this.tcp = net.createServer((s) => this._link(s));
    this.tcp.maxConnections = 64;
    await new Promise((resolve, reject) => {
      this.tcp.once('error', reject);
      this.tcp.listen({ port, host: '127.0.0.1', exclusive: true }, () => resolve(undefined));
    });
    this.tcp.removeAllListeners('error');
    this.tcp.on('error', () => {});
    this.port = port;
  }
  _link(s) {
    this.links.add(s);
    s.setTimeout(10_000, () => s.destroy());
    s.on('error', () => {});
    s.on('close', () => this.links.delete(s));
    let buf = Buffer.alloc(0);
    s.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
        const n = buf.readUInt16BE(0);
        const m = Buffer.from(buf.subarray(2, 2 + n));
        buf = Buffer.from(buf.subarray(2 + n));
        this._handle(m, false).then(
          (a) => {
            if (!a || s.destroyed) return;
            const h = Buffer.alloc(2);
            h.writeUInt16BE(a.length, 0);
            s.write(Buffer.concat([h, a]));
          },
          () => {},
        );
      }
      if (buf.length > 2 + MAX_MSG) s.destroy();
    });
  }
  stop() {
    this.forget();
    if (this.udp)
      try {
        this.udp.close();
      } catch (_) {
        /* was not open */
      }
    if (this.tcp) this.tcp.close(() => {});
    for (const s of this.links || []) s.destroy();
    if (this.agent) this.agent.destroy();
    this.udp = this.tcp = this.agent = null;
    this.port = 0;
  }
  /** Names asked for so far are nobody's business any more. */
  forget() {
    this.cache.clear();
  }

  /** The answer to one message, or null for one that gets none. */
  async _handle(m, udp) {
    let q;
    try {
      q = parseQuery(m);
    } catch (_) {
      return null;
    }
    if (this.open >= OPEN_MAX) return emptyAnswer(q, 2);
    this.open++;
    try {
      const a = await this.answer(q);
      if (!udp || a.length <= q.size) return a;
      const cut = emptyAnswer(q, 0); // (too long for the program that asks: it comes again over TCP)
      cut[2] |= 2;
      return cut;
    } finally {
      this.open--;
    }
  }

  async answer(q) {
    this.stats.asked++;
    if (REFUSED_TYPES.has(q.type)) return emptyAnswer(q, 5);
    // (Firefox asks this name to learn whether the network minds its own DNS over HTTPS. That would
    // pass by the ad block and tell one server every name. Told no such name, it asks here; someone
    // who chose a server in Firefox's settings keeps it.)
    if (q.name.toLowerCase().replace(/\.$/, '') === CANARY) return emptyAnswer(q, 3);
    if (this.block && this.blocked(q.name)) {
      this.stats.blocked++;
      return emptyAnswer(q, 3);
    }
    const key = `${q.name}|${q.type}|${+q.dnssec}${+q.cd}`;
    const now = Date.now();
    const had = this.cache.get(key);
    if (had && had.until > now) {
      this.stats.remembered++;
      return this._as(q, had, Math.ceil((had.until - now) / 1000));
    }
    let p = this.asking.get(key);
    if (!p) {
      p = this._find(q).finally(() => this.asking.delete(key));
      this.asking.set(key, p);
    }
    let raw;
    try {
      raw = await p;
    } catch (_) {
      this.stats.failed++;
      return emptyAnswer(q, 2);
    }
    const x = readAnswer(raw, q);
    const ttl = Math.min(TTL_MAX, Math.max(TTL_MIN, x.ttl));
    const e = { raw, ttls: x.ttls, until: now + ttl * 1000 };
    if (x.code === 0 || x.code === 3) {
      this.cache.delete(key);
      this.cache.set(key, e);
      if (this.cache.size > CACHE_MAX) this.cache.delete(this.cache.keys().next().value);
    }
    return this._as(q, e, ttl);
  }
  /** A kept answer for this asker: its number, its spelling of the name, and the time that is left. */
  _as(q, e, left) {
    const a = Buffer.from(e.raw);
    a.writeUInt16BE(q.id, 0);
    q.raw.copy(a, 12);
    for (const o of e.ttls) a.writeUInt32BE(Math.min(left, a.readUInt32BE(o) & 0x7fffffff), o);
    return a;
  }

  async _find(q) {
    const query = cleanQuery(q);
    if (this.mode !== 'off' && this.split) {
      const p = this.split(query, this.mode === 'require' ? 2 * SPLIT_MS : SPLIT_MS);
      if (p)
        try {
          const a = await p;
          const x = readAnswer(a, q);
          if (!x.truncated && x.code !== 2) {
            this.stats.split++;
            return a;
          }
        } catch (_) {
          /* the other way, where that is allowed */
        }
      if (this.mode === 'require') throw new Error('no two webhosts to ask through');
    }
    // (into the tunnel or not at all: with the routes changed under it, nothing is asked)
    let err = new Error('no tunnel');
    for (const server of new Set([this.server, SECOND])) {
      if (!this.viaTunnel(server)) continue;
      try {
        const a = await this.ask(query, { server, agent: this.agent, timeoutMs: DOH_MS / 2 });
        readAnswer(a, q);
        this.stats.tunnel++;
        return a;
      } catch (e) {
        err = e;
      }
    }
    throw err;
  }
  info() {
    return { on: !!this.port, port: this.port, mode: this.mode, block: this.block, ...this.stats };
  }
}

module.exports = { LocalDns, Upstream, doh, parseQuery, cleanQuery, readAnswer, emptyAnswer, MODES, SERVER, MAX_MSG };
