'use strict';
/**
 * Read-only public HTTP API for the website's live explorer.
 *
 *   GET /api/status          chain id, height, block time, stake, reserve, validators, webhosts
 *   GET /api/blocks?limit=20&before=<height>
 *   GET /api/block/<height>
 *   GET /api/validators
 *   GET /api/traffic             bandwidth by country and between countries, from node reports (for the map)
 *   GET /api/address/<umb1...>   balance, stake, vesting, roles, recent transactions
 *   GET /api/tx/<id>
 *   GET /api/search?q=<height | block hash | tx id | address>
 *
 * No wallet data, no writes, no secrets. Put it behind HTTPS (deploy/Caddyfile)
 * because a website served over https can't read an http API.
 */
const http = require('http');

const LIMIT_PER_MIN = 240;

function startApi(engine, { port = 8080, host = '0.0.0.0' } = {}) {
  const hits = new Map();
  setInterval(() => hits.clear(), 60_000).unref();
  const server = http.createServer((req, res) => {
    const ip = req.socket.remoteAddress;
    hits.set(ip, (hits.get(ip) || 0) + 1);
    const send = (code, body) => {
      res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify(body));
    };
    if (hits.get(ip) > LIMIT_PER_MIN) return send(429, { error: 'too many requests' });
    if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET' }); return res.end(); }
    if (req.method !== 'GET') return send(405, { error: 'read-only API' });
    let url;
    try { url = new URL(req.url, 'http://x'); } catch (_) { return send(400, { error: 'bad url' }); }
    try {
      if (url.pathname === '/api/status') return send(200, engine.publicStatus());
      if (url.pathname === '/api/blocks') {
        const limit = Math.min(50, Math.max(1, +url.searchParams.get('limit') || 20));
        const before = url.searchParams.has('before') ? +url.searchParams.get('before') : null;
        return send(200, engine.publicBlocks(limit, before));
      }
      const m = /^\/api\/block\/(\d{1,12})$/.exec(url.pathname);
      if (m) { const b = engine.publicBlock(+m[1]); return b ? send(200, b) : send(404, { error: 'no such block' }); }
      if (url.pathname === '/api/validators') return send(200, engine.publicValidators());
      if (url.pathname === '/api/traffic') { const t = engine.publicTraffic(); return t ? send(200, t) : send(404, { error: 'traffic reports need a network node' }); }
      let x = /^\/api\/address\/(umb1[0-9a-f]{40})$/.exec(url.pathname);
      if (x) return send(200, engine.publicAddress(x[1]));
      x = /^\/api\/tx\/([0-9a-f]{64})$/.exec(url.pathname);
      if (x) { const t = engine.publicTx(x[1]); return t ? send(200, t) : send(404, { error: 'transaction not found in this node\'s index' }); }
      if (url.pathname === '/api/search') return send(200, engine.publicSearch((url.searchParams.get('q') || '').slice(0, 100)));
      return send(404, { error: 'not found' });
    } catch (e) { return send(500, { error: 'internal error' }); }
  });
  server.listen(port, host);
  return server;
}

module.exports = { startApi };
