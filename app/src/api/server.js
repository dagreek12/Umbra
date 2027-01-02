'use strict';
/**
 * Read-only public HTTP API for the website's live explorer.
 *
 *   GET /api/status          chain id, height, block time, stake, reserve, validators, webhosts
 *   GET /api/blocks?limit=20&before=<height>
 *   GET /api/block/<height>
 *   GET /api/validators
 *   GET /api/checkpoint          newest height:hash other nodes can start from (state sync)
 *   GET /api/traffic             bandwidth by country and between countries, from node reports (for the map)
 *   GET /api/address/<umb1...>   balance, stake, vesting, roles, recent transactions; for a hash
 *                                lock's id, the lock's terms and state; open hash locks of an address
 *   GET /api/tx/<id>             (a hash lock, its claim or refund: the lock's id, and whom it paid)
 *   GET /api/search?q=<height | block hash | tx id | address>
 *
 * No wallet data, no writes, no secrets. Put it behind HTTPS (deploy/Caddyfile)
 * because a website served over https can't read an http API.
 */
const http = require('http');
const zlib = require('zlib');

const LIMIT_PER_MIN = 240;
// Answers are reused for up to a second, and only while the chain height is the same, so a
// busy website (every viewer polls) costs the node one answer per second per question, not
// one per viewer: the validator's time goes to transactions.
const CACHE_MS = 1000;
const CACHE_MAX = 2000;
// Answers this long or longer go gzipped to clients that take it (JSON shrinks 5 to 10
// times): compressed once per cached answer, not once per visitor.
const GZIP_MIN = 1024;

/** [status code, body] for one GET request. */
function route(engine, url) {
  if (url.pathname === '/api/status') return [200, engine.publicStatus()];
  if (url.pathname === '/api/blocks') {
    const limit = Math.min(50, Math.max(1, +url.searchParams.get('limit') || 20));
    const before = url.searchParams.has('before') ? +url.searchParams.get('before') : null;
    return [200, engine.publicBlocks(limit, before)];
  }
  const m = /^\/api\/block\/(\d{1,12})$/.exec(url.pathname);
  if (m) {
    const b = engine.publicBlock(+m[1]);
    return b ? [200, b] : [404, { error: 'no such block' }];
  }
  if (url.pathname === '/api/validators') return [200, engine.publicValidators()];
  if (url.pathname === '/api/checkpoint') return [200, engine.checkpoint()];
  if (url.pathname === '/api/traffic') {
    const t = engine.publicTraffic();
    return t ? [200, t] : [404, { error: 'traffic reports need a network node' }];
  }
  let x = /^\/api\/address\/(umb1[0-9a-f]{40})$/.exec(url.pathname);
  if (x) return [200, engine.publicAddress(x[1])];
  x = /^\/api\/tx\/([0-9a-f]{64})$/.exec(url.pathname);
  if (x) {
    const t = engine.publicTx(x[1]);
    return t ? [200, t] : [404, { error: "transaction not found in this node's index" }];
  }
  if (url.pathname === '/api/search')
    return [200, engine.publicSearch((url.searchParams.get('q') || '').slice(0, 100))];
  return [404, { error: 'not found' }];
}

/** The /64 an IPv6 address is in, as "2001:db8:1:2::/64" (anything that does not parse: as it is). */
function sixFour(ip) {
  const [head, tail = ''] = ip.split('%')[0].split('::');
  const a = head ? head.split(':') : [];
  const b = tail ? tail.split(':') : [];
  if (a.length + b.length > 8 || [...a, ...b].some((x) => !/^[0-9a-f]{1,4}$/i.test(x))) return ip;
  const all = [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  return (
    all
      .slice(0, 4)
      .map((x) => x.toLowerCase().replace(/^0+(?=.)/, ''))
      .join(':') + '::/64'
  );
}

/**
 * unlimited (1.16.0, --api-unlimited): no limit on requests per visitor, for an API that only the
 * operator's own tools or website reach (on 127.0.0.1, or behind a proxy that limits by itself).
 */
function startApi(engine, { port = 8080, host = '0.0.0.0', unlimited = false } = {}) {
  const hits = new Map();
  const cache = new Map(); // path + query -> { at, code, body }, for the block at `cacheHeight`
  let cacheHeight = -1;
  setInterval(() => hits.clear(), 60_000).unref();
  const server = http.createServer((req, res) => {
    // Behind a proxy on this machine (Apache, Caddy) every request comes from 127.0.0.1, so
    // the limit below would be one for all visitors together: take the visitor's address
    // from the proxy's X-Forwarded-For, which only a local proxy is believed to have set
    // (the last address in it is the one that proxy saw).
    let ip = req.socket.remoteAddress || '';
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && /^(127\.|::1$|::ffff:127\.)/.test(ip)) {
      const last = fwd.split(',').pop().trim();
      if (last && last.length <= 64) ip = last;
    }
    // An IPv6 visitor is counted by its /64: one home or one server is given a whole /64, and
    // counted address by address, it could take a new one for each request (and with 100,000 of
    // them clear everyone's count).
    if (ip.includes(':') && !ip.startsWith('::ffff:')) ip = sixFour(ip);
    if (hits.size > 100_000 && !hits.has(ip)) hits.clear(); // (a flood from many addresses: start counting again)
    if (!unlimited) hits.set(ip, (hits.get(ip) || 0) + 1);
    const takesGzip = /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));
    // entry: a cached answer, which keeps its gzipped copy once one is made
    const sendText = (code, text, entry = null) => {
      const head = {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        Vary: 'Accept-Encoding',
      };
      if (takesGzip && text.length >= GZIP_MIN) {
        let gz = entry && entry.gz;
        if (!gz) {
          gz = zlib.gzipSync(text, { level: 6 });
          if (entry) entry.gz = gz;
        }
        head['Content-Encoding'] = 'gzip';
        res.writeHead(code, head);
        return res.end(gz);
      }
      res.writeHead(code, head);
      res.end(text);
    };
    const send = (code, body) => sendText(code, JSON.stringify(body));
    if (!unlimited && hits.get(ip) > LIMIT_PER_MIN) return send(429, { error: 'too many requests' });
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET' });
      return res.end();
    }
    if (req.method !== 'GET') return send(405, { error: 'read-only API' });
    let url;
    try {
      url = new URL(req.url, 'http://x');
    } catch (_) {
      return send(400, { error: 'bad url' });
    }
    const key = url.pathname + url.search;
    const height = engine.chain ? engine.chain.height : 0;
    const now = Date.now();
    // answers are for one block: with the next, none of them is used again, so they all go
    // (they used to stay until 2,000 had gathered, each up to a few hundred KB)
    if (height !== cacheHeight) {
      cache.clear();
      cacheHeight = height;
    }
    const c = cache.get(key);
    if (c && now - c.at < CACHE_MS) return sendText(c.code, c.body, c);
    let code;
    let text;
    try {
      const [k, body] = route(engine, url);
      code = k;
      text = JSON.stringify(body);
    } catch (e) {
      return send(500, { error: 'internal error' });
    }
    let entry = null;
    if (key.length <= 256) {
      if (cache.size >= CACHE_MAX) cache.clear();
      entry = { at: now, code, body: text, gz: null };
      cache.set(key, entry);
    }
    sendText(code, text, entry);
  });
  // A port already taken (another program, or a second node on this machine) must not stop
  // the node: say so, and run without the API.
  server.on('error', (e) => {
    const why =
      e && e.code === 'EADDRINUSE'
        ? `port ${port} is already in use (another program, or another node, has it): pick another --api-port`
        : e && e.code === 'EACCES'
          ? `port ${port} needs root: use a port above 1023 and put Apache or Caddy in front`
          : (e && (e.code || e.message)) || 'unknown error';
    if (engine && typeof engine._log === 'function')
      engine._log('error', `The public API could not start on ${host}:${port}: ${why}`);
  });
  server.on('listening', () => {
    if (engine && typeof engine._log === 'function')
      engine._log('network', `Public API on http://${host}:${port}/api/status`);
  });
  server.listen(port, host);
  return server;
}

module.exports = {
  sixFour,
  startApi,
};
