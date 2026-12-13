/*
 * Umbra cover meter: how much of what the network sends is cover, and whether the
 * private traffic is covered.
 *
 * Data comes from a node's /api/traffic (its `cover` block and per-minute `history`):
 *   cover   = decoy website visits + padding and chaff on disguised links
 *   private = traffic inside VPN tunnels
 *   chain   = everything else nodes send each other (blocks, transactions, votes)
 * Without a node it shows sample figures, labelled as such.
 *
 *   UmbraCoverMeter.start({ api: 'https://api.example.org' | null, el: { ... } })
 */
(function () {
  'use strict';
  const POLL_MS = 15000;
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const VERDICT = {
    covered: { word: 'Covered', tone: 'covered' },
    partly: { word: 'Partly covered', tone: 'partly' },
    uncovered: { word: 'Not covered', tone: 'uncovered' },
    idle: { word: 'Quiet right now', tone: 'idle' },
  };

  function rate(bps) {
    if (!(bps > 0)) return '0 B/s';
    const u = ['B/s', 'KB/s', 'MB/s', 'GB/s', 'TB/s'];
    let i = 0; let v = bps;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  function bytes(n) {
    if (!(n > 0)) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0; let v = n;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  const pct = (x) => (x * 100 >= 10 ? Math.round(x * 100) : (x * 100).toFixed(1)) + '%';
  const clock = (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  /** Sample figures: cover running about three times private traffic, drifting slowly. */
  function sampleData() {
    const now = Date.now();
    const t = now / 60000;
    const wob = (k, x) => 0.8 + 0.14 * Math.sin(x / 7 + k) + 0.06 * Math.sin(x * 1.9 + k * 2);
    const point = (x, at) => {
      const priv = 2.4e6 * wob(1, x) * (0.6 + 0.4 * Math.sin(x / 31));
      const chain = 1.1e6 * wob(4, x);
      const cover = 6.8e6 * wob(7, x);
      return { t: at, tunnelBps: priv, coverBps: cover, totalBps: priv + chain + cover, bps: priv + chain + cover * 0.2 };
    };
    const history = Array.from({ length: 120 }, (_, i) => point(t - (119 - i), now - (119 - i) * 60000));
    const last = history[history.length - 1];
    const chainBps = last.totalBps - last.coverBps - last.tunnelBps;
    return {
      sample: true, updated: now, history,
      cover: {
        coverBps: last.coverBps, decoyBps: last.coverBps * 0.7, chaffBps: last.coverBps * 0.3, privateBps: last.tunnelBps, chainBps, totalBps: last.totalBps,
        share: last.coverBps / last.totalBps, perPrivate: last.coverBps / last.tunnelBps, status: 'covered', reporting: 66,
        coverDay: last.coverBps * 86400 * 0.9, totalDay: last.totalBps * 86400 * 0.9,
      },
      totals: { nodes: 66 },
    };
  }

  function start({ api, el }) {
    let data = null;
    let source = 'loading';

    function verdict(c) {
      const v = VERDICT[c.status] || VERDICT.idle;
      el.root.dataset.tone = v.tone;
      el.word.textContent = v.word;
      let say;
      if (c.status === 'idle') say = 'No private or cover traffic was reported in the last minute.';
      else if (!(c.privateBps > 0)) say = `No private traffic right now; cover is still flowing at ${rate(c.coverBps)}, so the moment someone tunnels, they arrive in a crowd.`;
      else {
        const per = c.coverBps / c.privateBps;
        say = per >= 1
          ? `Each megabyte of private traffic travels with ${per >= 10 ? per.toFixed(0) : per.toFixed(1)} MB of cover.`
          : `Only ${(per * 1000 >= 100 ? (per * 1000).toFixed(0) : (per * 1000).toFixed(1))} KB of cover per megabyte of private traffic. More nodes running cover (webhosts can choose "spam") would close the gap.`;
      }
      el.say.textContent = say;
    }

    function strata(c) {
      const total = c.coverBps + c.chainBps + c.privateBps;
      const parts = [['cover', c.coverBps], ['chain', c.chainBps], ['private', c.privateBps]];
      for (const [k, v] of parts) {
        const share = total > 0 ? v / total : k === 'cover' ? 1 : 0;
        el.strata[k].style.flexGrow = String(Math.max(share, 0.0001));
        el.strata[k].querySelector('b').textContent = pct(share);
        el.strata[k].setAttribute('aria-label', `${k === 'private' ? 'Private (VPN tunnels)' : k === 'chain' ? 'Chain (blocks and transactions)' : 'Cover (decoys and chaff)'}: ${pct(share)}, ${rate(v)}`);
        el.strata[k].classList.toggle('thin', share < 0.09);
      }
    }

    function figures(c) {
      el.fCover.textContent = rate(c.coverBps);
      el.fPrivate.textContent = rate(c.privateBps);
      el.fTotal.textContent = rate(c.totalBps);
      el.fDay.textContent = c.totalDay > 0 ? pct(c.coverDay / c.totalDay) : '–';
      el.fDayLabel.textContent = c.totalDay > 0 ? `of the last 24 hours was cover (${bytes(c.coverDay)} of ${bytes(c.totalDay)})` : 'of the last 24 hours was cover';
    }

    /* Two hours, a point a minute: private at the bottom, chain over it, cover on top. */
    let W = 600; const H = 220; const PADB = 22; const PADL = 4;
    let pts = [];
    let lastHistory = null;
    function chart(history) {
      lastHistory = history;
      // drawing units = screen pixels, so labels stay readable at any width
      W = Math.max(300, Math.min(760, Math.round(el.chart.clientWidth || 600)));
      el.chart.setAttribute('viewBox', `0 0 ${W} ${H}`);
      pts = (history || []).slice(-120).map((h) => {
        const priv = Math.max(0, h.tunnelBps || 0);
        const cover = Math.max(0, h.coverBps || 0);
        const all = Math.max(h.totalBps || 0, h.bps || 0, priv + cover);
        return { t: h.t, priv, cover, chain: Math.max(0, all - priv - cover) };
      });
      const svg = el.chart;
      if (pts.length < 2) { svg.innerHTML = `<text x="${W / 2}" y="110" text-anchor="middle" class="cm-empty">History appears after a few minutes of reports</text>`; return; }
      const max = Math.max(...pts.map((p) => p.priv + p.chain + p.cover)) * 1.08 || 1;
      const x = (i) => PADL + (i / (pts.length - 1)) * (W - PADL * 2);
      const y = (v) => H - PADB - (v / max) * (H - PADB - 8);
      const band = (lo, hi) => {
        let d = 'M' + x(0) + ',' + y(hi(pts[0]));
        for (let i = 1; i < pts.length; i++) d += 'L' + x(i).toFixed(1) + ',' + y(hi(pts[i])).toFixed(1);
        for (let i = pts.length - 1; i >= 0; i--) d += 'L' + x(i).toFixed(1) + ',' + y(lo(pts[i])).toFixed(1);
        return d + 'Z';
      };
      const line = (f) => pts.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(f(p)).toFixed(1)).join('');
      const p1 = (p) => p.priv; const p2 = (p) => p.priv + p.chain; const p3 = (p) => p.priv + p.chain + p.cover;
      const grid = [0.25, 0.5, 0.75].map((g) => `<line x1="0" x2="${W}" y1="${y(max * g)}" y2="${y(max * g)}" class="cm-grid"/><text x="${W - 2}" y="${y(max * g) - 4}" text-anchor="end" class="cm-tick">${rate(max * g)}</text>`).join('');
      const tFirst = pts[0].t; const tLast = pts[pts.length - 1].t;
      const ticks = [0, 0.5, 1].map((f) => `<text x="${f === 0 ? 2 : f === 1 ? W - 2 : W / 2}" y="${H - 6}" text-anchor="${f === 0 ? 'start' : f === 1 ? 'end' : 'middle'}" class="cm-tick">${f === 1 ? 'now' : clock(tFirst + (tLast - tFirst) * f)}</text>`).join('');
      svg.innerHTML = grid +
        `<path d="${band(p2, p3)}" class="cm-a-cover"/>` +
        `<path d="${band(p1, p2)}" class="cm-a-chain"/>` +
        `<path d="${band(() => 0, p1)}" class="cm-a-private"/>` +
        `<path d="${line(p3)}" class="cm-l-cover"/>` +
        `<path d="${line(p1)}" class="cm-l-private"/>` +
        ticks + '<line class="cm-guide" x1="0" x2="0" y1="8" y2="' + (H - PADB) + '" visibility="hidden"/>';
      const avgShare = pts.reduce((t, p) => t + (p.priv + p.chain + p.cover ? p.cover / (p.priv + p.chain + p.cover) : 0), 0) / pts.length;
      svg.setAttribute('aria-label', `Traffic over the last ${pts.length} minutes: on average ${pct(avgShare)} of it was cover.`);
    }

    function readout(i) {
      const p = pts[i];
      if (!p) { el.read.textContent = ''; return; }
      const all = p.priv + p.chain + p.cover;
      el.read.textContent = `${clock(p.t)}: cover ${rate(p.cover)} (${all ? pct(p.cover / all) : '–'}), private ${rate(p.priv)}, chain ${rate(p.chain)}`;
    }
    el.chart.addEventListener('pointermove', (e) => {
      if (pts.length < 2) return;
      const r = el.chart.getBoundingClientRect();
      const i = Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - r.left) / r.width) * (pts.length - 1))));
      const g = el.chart.querySelector('.cm-guide');
      if (g) { const gx = PADL + (i / (pts.length - 1)) * (W - PADL * 2); g.setAttribute('x1', gx); g.setAttribute('x2', gx); g.setAttribute('visibility', 'visible'); }
      readout(i);
    });
    el.chart.addEventListener('pointerleave', () => { const g = el.chart.querySelector('.cm-guide'); if (g) g.setAttribute('visibility', 'hidden'); readout(pts.length - 1); });

    function render() {
      const c = data.cover || {};
      el.feed.dataset.state = source;
      el.feedText.textContent = source === 'live' ? 'Live from the network' : source === 'sample' ? 'Sample figures: connect a node to show the live network' : 'Connecting…';
      if (!data.cover) { el.word.textContent = 'Waiting for reports'; el.say.textContent = 'This node runs an older version that does not report cover traffic yet.'; chart(data.history); return; }
      verdict(c); strata(c); figures(c); chart(data.history); readout(pts.length - 1);
      const nodes = data.totals && data.totals.nodes;
      el.note.textContent = `Self-reported once a minute by staked validators and webhosts${nodes ? ` (${c.reporting ?? 0} of ${nodes} report their cover)` : ''}. Cover is decoy visits to ordinary websites plus padding and chaff on disguised links; wallets never report.`;
    }

    async function poll() {
      let next = null;
      if (api) {
        try { const r = await fetch(api + '/api/traffic', { cache: 'no-store' }); if (r.ok) { next = await r.json(); source = 'live'; } } catch (_) { /* offline */ }
      }
      if (!next) { next = sampleData(); source = 'sample'; }
      data = next;
      render();
    }
    if (reduce) el.root.classList.add('still');
    let rt = null;
    window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { if (lastHistory) { chart(lastHistory); readout(pts.length - 1); } }, 150); });
    poll();
    setInterval(() => { if (!document.hidden) poll(); }, POLL_MS);
  }

  window.UmbraCoverMeter = { start, sampleData };
})();
