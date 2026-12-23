// @ts-check
'use strict';
/**
 * Operator metrics in the Prometheus text format, for watching real machines under load.
 *
 *   node scripts/node.js ... --metrics-port 9464     then   curl http://127.0.0.1:9464/metrics
 *
 * Listens on 127.0.0.1 only (it shows the node's peers and load, nothing public); scrape it
 * from the same machine or through an SSH tunnel. No wallet data, no keys.
 */
const http = require('http');

function line(out, name, help, type, value, labels) {
  if (!out.seen.has(name)) {
    out.seen.add(name);
    out.text.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
  }
  const l = labels
    ? '{' +
      Object.entries(labels)
        .map(([k, v]) => `${k}="${String(v).replace(/["\\\n]/g, '_')}"`)
        .join(',') +
      '}'
    : '';
  out.text.push(`${name}${l} ${Number.isFinite(value) ? value : 0}`);
}

/** The metrics text for an engine (core/engine.js). */
function metricsText(engine) {
  const out = { text: [], seen: new Set() };
  const ch = engine.chain;
  const m = engine.metricsCounters || {};
  line(out, 'umbra_height', 'Height of the newest committed block', 'gauge', ch.height);
  line(out, 'umbra_blocks_committed_total', 'Blocks committed since start', 'counter', m.blocks || 0);
  line(out, 'umbra_txs_committed_total', 'Transactions in blocks committed since start', 'counter', m.txs || 0);
  line(
    out,
    'umbra_payments_committed_total',
    'Payments committed since start (a batch payment counts each recipient)',
    'counter',
    m.payments || 0,
  );
  line(out, 'umbra_last_block_txs', 'Transactions in the newest block', 'gauge', ch.tip.txs ? ch.tip.txs.length : 0);
  line(
    out,
    'umbra_last_block_interval_seconds',
    'Time between the two newest blocks',
    'gauge',
    (m.lastInterval || 0) / 1000,
  );
  line(out, 'umbra_mempool_txs', 'Transactions waiting for a block', 'gauge', ch.mempool.size);
  if (engine.p2p && engine.p2p.peers) {
    const peers = [...engine.p2p.peers.values()];
    line(out, 'umbra_peers', 'Connected peers', 'gauge', peers.filter((p) => p.ready).length);
    let bi = 0,
      bo = 0,
      ci = 0,
      co = 0;
    for (const p of peers) {
      bi += p.bytesIn || 0;
      bo += p.bytesOut || 0;
      ci += p.coverIn || 0;
      co += p.coverOut || 0;
    }
    line(out, 'umbra_link_bytes', 'Bytes on the currently open links', 'gauge', bi, { dir: 'in' });
    line(out, 'umbra_link_bytes', 'Bytes on the currently open links', 'gauge', bo, { dir: 'out' });
    line(out, 'umbra_link_cover_bytes', 'Chaff and padding bytes on the currently open links', 'gauge', ci, {
      dir: 'in',
    });
    line(out, 'umbra_link_cover_bytes', 'Chaff and padding bytes on the currently open links', 'gauge', co, {
      dir: 'out',
    });
  }
  if (engine.mesh && engine.mesh.stats) {
    // a webhost's service (1.4.8): customers' chance tunnels it hosted, what went through them, and
    // the receipts customers signed for them (what webhost pay is counted from)
    const ms = engine.mesh.stats;
    line(
      out,
      'umbra_tunnels_hosted_total',
      'Customer tunnels this node hosted as a webhost',
      'counter',
      ms.hosted || 0,
    );
    line(
      out,
      'umbra_tunnel_hosted_bytes_total',
      'Bytes through the customer tunnels this node hosted, both ways',
      'counter',
      ms.hostedBytes || 0,
    );
    line(
      out,
      'umbra_receipts_received_total',
      'Service receipts customers signed for this node',
      'counter',
      ms.receiptsReceived || 0,
    );
    line(
      out,
      'umbra_vpn_sessions_total',
      'VPN sessions this node set up for customers',
      'counter',
      ms.vpnSessions || 0,
    );
    line(
      out,
      'umbra_tunnels_hosting',
      'Customer tunnels open through this node now',
      'gauge',
      engine.mesh.hosting ? engine.mesh.hosting.size : 0,
    );
  }
  if (engine.route && engine.route.stats) {
    // the private route (1.7.0): cells this node took as a webhost and what became of them.
    // Counts only: a cell says nothing here about where it came from or what it held.
    const rs = engine.route.stats;
    const refused = Object.values(rs.dropped || {}).reduce((x, y) => x + y, 0);
    const cells = { taken: rs.taken, passed_on: rs.forwarded, handed_to_node: rs.exited, cover: rs.coverSeen, refused };
    for (const [what, v] of Object.entries(cells))
      line(
        out,
        'umbra_route_cells_total',
        'Cells of the private route at this webhost since start',
        'counter',
        v || 0,
        { what },
      );
    line(
      out,
      'umbra_route_passing_on',
      '1 if this node passes cells of the private route on',
      'gauge',
      engine.route.relaying() ? 1 : 0,
    );
  }
  if (engine.consensus) {
    const c = engine.consensus.info();
    line(out, 'umbra_consensus_round', 'Consensus round at the current height', 'gauge', c.round);
    line(out, 'umbra_is_validator', '1 if this node is in the validator set', 'gauge', c.validator ? 1 : 0);
  }
  if (engine.relay && engine.relay.stats)
    for (const [k, v] of Object.entries(engine.relay.stats))
      line(out, 'umbra_tx_relay_total', 'Transaction relay events since start', 'counter', v, { event: k });
  const st = ch.store && ch.store.sizeBytes ? ch.store.sizeBytes() : 0;
  line(out, 'umbra_store_bytes', 'Size of the block store on disk', 'gauge', st);
  const mem = process.memoryUsage();
  line(out, 'umbra_process_rss_bytes', 'Resident memory of the node process', 'gauge', mem.rss);
  line(out, 'umbra_process_heap_used_bytes', 'JavaScript heap in use', 'gauge', mem.heapUsed);
  const cpu = process.cpuUsage();
  line(
    out,
    'umbra_process_cpu_seconds_total',
    'CPU time used by the node process',
    'counter',
    (cpu.user + cpu.system) / 1e6,
  );
  // private payments: what the pool holds, and how this node's proof checking is doing
  const zk = ch.state.zk;
  line(out, 'umbra_private_notes', 'Notes made by private payments so far', 'gauge', zk.count);
  line(out, 'umbra_private_pool_umb', 'Coins held in private notes', 'gauge', zk.pool / 1e6);
  if (engine.zkPool) {
    line(out, 'umbra_private_proofs_waiting', 'Proofs waiting for a worker thread', 'gauge', engine.zkPool.backlog);
    line(
      out,
      'umbra_private_proofs_checked_total',
      'Proofs checked on worker threads since start',
      'counter',
      engine.zkPool.checked,
    );
    line(out, 'umbra_private_proof_threads', 'Worker threads for proofs', 'gauge', engine.zkPool.size);
  }
  // (the chain keeps the count as transactions come and go: no walk through the mempool)
  line(out, 'umbra_private_payments_waiting', 'Private payments waiting for a block', 'gauge', ch._pending().shielded);
  line(
    out,
    'umbra_private_payments_per_block_max',
    'Room for private payments in a block, in the smallest of them',
    'gauge',
    ch.maxShieldedPerBlock,
  );
  const u = ch.upgradeStatus();
  for (const f of u.features)
    line(
      out,
      'umbra_upgrade_state',
      'Network upgrade: 0 signalling, 1 locked in, 2 active',
      'gauge',
      f.state === 'active' ? 2 : f.state === 'locked-in' ? 1 : 0,
      { feature: f.name },
    );
  line(
    out,
    'umbra_upgrade_unknown_locked_in',
    'Upgrades this release does not know that have locked in (update needed)',
    'gauge',
    u.unknownLockedIn.length,
  );
  return out.text.join('\n') + '\n';
}

function startMetrics(engine, { port, host = '127.0.0.1' }) {
  const srv = http.createServer((req, res) => {
    if (req.method !== 'GET' || (req.url !== '/metrics' && req.url !== '/')) {
      res.writeHead(404).end();
      return;
    }
    try {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' }).end(metricsText(engine));
    } catch (e) {
      res.writeHead(500).end(e.message);
    }
  });
  srv.listen(port, host);
  return srv;
}

module.exports = { startMetrics, metricsText };
