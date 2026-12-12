/*
 * Umbra live traffic map.
 *
 * Draws the world as a field of dots, each reporting country as a small eclipse sized
 * by its bandwidth, and the traffic between countries as gold arcs with moving packets.
 * Data comes from a node's /api/traffic (see the README); without one it shows
 * clearly labelled sample traffic.
 *
 * Needs: assets/d3-geo.min.js (bundled). The coastline (Natural Earth 1:110m, public
 * domain) is read from assets/land-110m.json if present, otherwise from jsDelivr.
 */
(function () {
  'use strict';
  const LAND_SOURCES = ['assets/land-110m.json', 'https://cdn.jsdelivr.net/npm/world-atlas@2/land-110m.json'];
  const POLL_MS = 15000;
  const INK = '#15132b';
  const VIOLET = '#4b3ba6';
  const CORONA = '#e39b22';

  // Approximate centre of each country's population, [longitude, latitude].
  const PLACES = {
    US: [-97, 38], CA: [-79, 45], MX: [-100, 21], BR: [-47, -18], AR: [-61, -34], CL: [-71, -34], CO: [-74, 5], PE: [-76, -11], VE: [-67, 9], EC: [-79, -1.5], UY: [-56, -33], PY: [-57, -25], BO: [-66, -17], CR: [-84, 10], PA: [-80, 9], GT: [-90.5, 15], DO: [-70, 19], CU: [-79, 22], JM: [-77, 18], PR: [-66.5, 18.3],
    GB: [-1.5, 52.5], IE: [-7.5, 53.3], FR: [2.5, 47], DE: [10, 51], NL: [5.3, 52.2], BE: [4.5, 50.7], LU: [6.1, 49.7], CH: [8.2, 46.9], AT: [14.5, 47.7], IT: [12, 43], ES: [-3.7, 40.2], PT: [-8.4, 39.7], DK: [10, 56], NO: [9, 61], SE: [16, 60], FI: [25, 62], IS: [-21.9, 64.1], EE: [25.5, 58.8], LV: [24.5, 56.9], LT: [24, 55.3], PL: [19.5, 52], CZ: [15.3, 49.8], SK: [19.5, 48.7], HU: [19.3, 47.2], RO: [25, 45.5], BG: [25.3, 42.7], GR: [22.5, 39.3], RS: [20.8, 44.1], HR: [16, 45.3], SI: [14.8, 46.1], BA: [17.8, 44], AL: [20, 41.2], MK: [21.7, 41.6], MD: [28.6, 47.1], UA: [31, 49], BY: [27.8, 53.7], RU: [40, 56], TR: [32.5, 39.5], CY: [33.2, 35.1], MT: [14.4, 35.9],
    IL: [34.9, 31.7], JO: [36, 31.5], LB: [35.7, 33.9], SA: [45, 24], AE: [54.5, 24.4], QA: [51.3, 25.3], KW: [48, 29.3], BH: [50.6, 26.1], OM: [57, 22], IR: [52, 33], IQ: [44, 33.3], GE: [43.5, 42], AM: [44.7, 40.2], AZ: [48, 40.3], KZ: [70, 47], UZ: [66, 41], PK: [71, 30], AF: [67.7, 34.5], IN: [78, 22], BD: [90.3, 23.7], LK: [80.7, 7.5], NP: [84.1, 28], CN: [112, 32], HK: [114.2, 22.3], TW: [121, 23.7], MO: [113.5, 22.2], JP: [138, 36], KR: [127.7, 36.5], MN: [105, 47.5], VN: [106, 16], TH: [100.7, 14.5], MY: [102, 4], SG: [103.8, 1.35], ID: [110, -6.5], PH: [122, 12.5], KH: [104.9, 12], MM: [96, 19.5], LA: [102.6, 18], BN: [114.9, 4.9],
    AU: [146, -32], NZ: [174.5, -39], FJ: [178, -17.8], PG: [147, -6.5],
    EG: [31, 28], MA: [-6.5, 33], DZ: [3, 34.5], TN: [10, 35.5], LY: [15, 30], NG: [7.5, 8.5], GH: [-1.2, 7], CI: [-5.5, 7], SN: [-15, 14.5], KE: [37.5, -0.5], ET: [39, 9], TZ: [35, -6.5], UG: [32.5, 1.3], RW: [29.9, -2], ZA: [26, -28.5], NA: [17, -22], BW: [24.5, -22.5], ZW: [30, -19], ZM: [28, -14], MZ: [35, -17], AO: [16, -12], CM: [12, 5], CD: [23, -3], SD: [31, 15], MG: [47, -19], MU: [57.6, -20.3],
  };
  const name = (() => { try { const d = new Intl.DisplayNames(['en'], { type: 'region' }); return (cc) => d.of(cc) || cc; } catch (_) { return (cc) => cc; } })();
  const fmtRate = (bps) => { const u = ['B/s', 'KB/s', 'MB/s', 'GB/s', 'TB/s']; let i = 0; let v = bps; while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; } return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i]; };
  const fmtBytes = (b) => { const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0; let v = b; while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; } return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i]; };
  const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /* Minimal TopoJSON decoder for the world-atlas "land" object. */
  function topoLand(topo) {
    const tf = topo.transform; // quantized files store arcs as deltas
    const arcs = topo.arcs.map((arc) => {
      if (!tf) return arc.map((p) => [p[0], p[1]]);
      let x = 0; let y = 0;
      return arc.map(([dx, dy]) => { x += dx; y += dy; return [x * tf.scale[0] + tf.translate[0], y * tf.scale[1] + tf.translate[1]]; });
    });
    const ring = (ids) => { const out = []; ids.forEach((id, k) => { const a = id < 0 ? arcs[~id].slice().reverse() : arcs[id]; a.forEach((p, j) => { if (k > 0 && j === 0) return; out.push(p); }); }); return out; };
    const geoms = topo.objects.land.type === 'GeometryCollection' ? topo.objects.land.geometries : [topo.objects.land];
    const polys = [];
    for (const g of geoms) {
      if (g.type === 'Polygon') polys.push(g.arcs.map(ring));
      else if (g.type === 'MultiPolygon') for (const p of g.arcs) polys.push(p.map(ring));
    }
    // d3 reads ring direction on the sphere: a ring wound the other way means "everything
    // except this", which would paint the whole globe. Turn any such ring around.
    const d3 = window.d3geo;
    for (const poly of polys) {
      poly.forEach((r, i) => {
        if (d3.geoArea({ type: 'Polygon', coordinates: [r] }) > 2 * Math.PI) { if (i === 0) r.reverse(); }
        else if (i > 0) r.reverse(); // holes go the other way
      });
    }
    return { type: 'MultiPolygon', coordinates: polys };
  }

  async function loadLand() {
    for (const src of LAND_SOURCES) {
      try { const r = await fetch(src); if (r.ok) return topoLand(await r.json()); } catch (_) { /* try the next */ }
    }
    return null;
  }

  /* Sample traffic, for when no node API is connected. Drifts slowly so it looks alive. */
  function sampleData() {
    const hubs = { DE: [9, 2.6e6], US: [12, 3.1e6], NL: [6, 1.9e6], SG: [5, 1.4e6], JP: [4, 1.1e6], GB: [5, 1.5e6], FR: [4, 1.0e6], CA: [3, 0.8e6], BR: [2, 0.5e6], IN: [3, 0.7e6], AU: [2, 0.45e6], FI: [2, 0.6e6], ZA: [1, 0.2e6], KR: [2, 0.6e6], CH: [3, 0.9e6], PL: [2, 0.5e6], AR: [1, 0.15e6], AE: [1, 0.3e6] };
    const pairs = [['DE', 'US'], ['DE', 'NL'], ['US', 'NL'], ['GB', 'US'], ['DE', 'FR'], ['SG', 'JP'], ['SG', 'DE'], ['US', 'JP'], ['US', 'CA'], ['BR', 'US'], ['IN', 'SG'], ['AU', 'SG'], ['FI', 'DE'], ['ZA', 'GB'], ['KR', 'JP'], ['CH', 'DE'], ['PL', 'DE'], ['AR', 'BR'], ['AE', 'IN'], ['GB', 'NL'], ['US', 'SG'], ['FR', 'GB'], ['CH', 'NL'], ['AU', 'US'], ['KR', 'US']];
    const t = Date.now() / 60000;
    const wob = (k) => 0.75 + 0.25 * Math.sin(t / 3 + k * 1.7) + 0.08 * Math.sin(t * 2.3 + k);
    const regions = Object.entries(hubs).map(([cc, [nodes, bps]], k) => ({ cc, nodes, upBps: bps * wob(k), downBps: bps * 0.92 * wob(k + 3), tunnelBps: bps * 0.55 * wob(k + 7) }));
    const links = pairs.map(([a, b], k) => ({ a, b, bps: (hubs[a][1] + hubs[b][1]) * 0.18 * wob(k + 11) }));
    const bps = regions.reduce((s, r) => s + r.upBps, 0);
    const history = Array.from({ length: 120 }, (_, i) => { const x = t - (119 - i); return { t: Date.now() - (119 - i) * 60000, bps: bps * (0.82 + 0.12 * Math.sin(x / 9) + 0.06 * Math.sin(x / 2.2)) }; });
    return { sample: true, updated: Date.now(), totals: { bps, tunnelBps: regions.reduce((s, r) => s + r.tunnelBps, 0), bytes24h: bps * 86400 * 0.86, nodes: 66, placed: 66, unplaced: 0, tunnels: 412 }, regions, links, history };
  }

  function start(opts) {
    const d3 = window.d3geo;
    const box = document.getElementById(opts.mount);
    if (!box || !d3) return;
    const base = document.createElement('canvas');
    const live = document.createElement('canvas');
    base.className = 'map-base'; live.className = 'map-live';
    base.setAttribute('aria-hidden', 'true');
    live.setAttribute('role', 'img');
    live.setAttribute('aria-label', 'World map of traffic between Umbra nodes. The country list beside it has the same figures.');
    box.append(base, live);
    const tip = document.createElement('div'); tip.className = 'map-tip'; tip.hidden = true; box.append(tip);
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const ui = opts.ui;

    let land = null;
    let data = null;
    let W = 0; let H = 0; let dpr = 1;
    let proj = null;
    let hubs = []; // {cc, x, y, r, region}
    let arcs = []; // {a, b, x1..y2, cx, cy, w, bps, phase, speed}
    let focus = null;
    let hover = null;
    let paused = reduce;
    let source = 'loading';

    function size() {
      const rect = box.getBoundingClientRect();
      W = Math.max(300, Math.round(rect.width)); H = Math.round(W * 0.47);
      dpr = Math.min(2, window.devicePixelRatio || 1);
      for (const c of [base, live]) { c.width = W * dpr; c.height = H * dpr; c.style.width = W + 'px'; c.style.height = H + 'px'; }
      box.style.height = H + 'px';
      // fit the inhabited world (no Antarctica) edge to edge
      const frame = []; for (let lon = -180; lon <= 180; lon += 5) for (const lat of [-56, -20, 0, 20, 50, 78]) frame.push([lon, lat]);
      proj = d3.geoNaturalEarth1().fitExtent([[6, 6], [W - 6, H - 6]], { type: 'MultiPoint', coordinates: frame });
      drawBase();
      layout();
    }

    /* Land as dots: rasterise the coastline once, then sample it on a grid. */
    function drawBase() {
      const ctx = base.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      const step = W < 700 ? 5 : 6;
      if (land) {
        const off = document.createElement('canvas'); off.width = W; off.height = H;
        const oc = off.getContext('2d');
        oc.fillStyle = '#000'; oc.beginPath(); d3.geoPath(proj, oc)(land); oc.fill();
        const px = oc.getImageData(0, 0, W, H).data;
        ctx.fillStyle = '#cfcae6';
        for (let y = step / 2; y < H; y += step) {
          for (let x = step / 2; x < W; x += step) {
            if (px[(Math.floor(y) * W + Math.floor(x)) * 4 + 3] > 0) { ctx.beginPath(); ctx.arc(x, y, step * 0.21, 0, 7); ctx.fill(); }
          }
        }
      } else {
        ctx.strokeStyle = '#e4e1f0'; ctx.lineWidth = 1; ctx.beginPath(); d3.geoPath(proj, ctx)(d3.geoGraticule10()); ctx.stroke();
      }
    }

    function layout() {
      if (!data || !proj) return;
      const maxBps = Math.max(1, ...data.regions.map((r) => r.upBps + r.downBps));
      hubs = data.regions.filter((r) => PLACES[r.cc]).map((r) => {
        const [x, y] = proj(PLACES[r.cc]);
        const k = Math.max(0.5, Math.min(1, W / 900)); // smaller on phones
        return { cc: r.cc, x, y, r: (3 + 9 * Math.sqrt((r.upBps + r.downBps) / maxBps)) * k, region: r };
      });
      const at = Object.fromEntries(hubs.map((h) => [h.cc, h]));
      const maxL = Math.max(1, ...data.links.map((l) => l.bps));
      arcs = data.links.filter((l) => at[l.a] && at[l.b]).map((l, k) => {
        const A = at[l.a]; const B = at[l.b];
        const dx = B.x - A.x; const dy = B.y - A.y; const dist = Math.hypot(dx, dy);
        const lift = Math.min(120, dist * 0.28);
        const nx = -dy / (dist || 1); const ny = dx / (dist || 1);
        const s = ny > 0 ? -1 : 1; // always bow upwards
        const share = l.bps / maxL;
        const old = arcs.find((o) => o.a === l.a && o.b === l.b);
        return { a: l.a, b: l.b, bps: l.bps, x1: A.x, y1: A.y, x2: B.x, y2: B.y, cx: (A.x + B.x) / 2 + nx * lift * s, cy: (A.y + B.y) / 2 + ny * lift * s, w: (0.6 + 2.6 * Math.sqrt(share)) * Math.max(0.6, Math.min(1, W / 900)), packets: Math.max(1, Math.round(1 + 5 * Math.sqrt(share))), speed: 0.00006 + 0.00012 * Math.sqrt(share), phase: old ? old.phase : (k * 0.137) % 1 };
      });
    }

    const pt = (a, t) => { const u = 1 - t; return [u * u * a.x1 + 2 * u * t * a.cx + t * t * a.x2, u * u * a.y1 + 2 * u * t * a.cy + t * t * a.y2]; };

    let lastT = performance.now();
    function frame(now) {
      const dt = Math.min(64, now - lastT); lastT = now;
      const ctx = live.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      const on = (a) => !focus || a.a === focus || a.b === focus;
      // arcs
      for (const a of arcs) {
        ctx.beginPath(); ctx.moveTo(a.x1, a.y1); ctx.quadraticCurveTo(a.cx, a.cy, a.x2, a.y2);
        ctx.strokeStyle = on(a) ? 'rgba(227,155,34,.55)' : 'rgba(207,202,230,.45)';
        ctx.lineWidth = on(a) ? a.w : 0.6; ctx.stroke();
      }
      // packets travel both ways along each arc
      for (const a of arcs) {
        if (!on(a)) continue;
        if (!paused) a.phase = (a.phase + a.speed * dt) % 1;
        ctx.fillStyle = CORONA;
        for (let i = 0; i < a.packets; i++) {
          const t = (a.phase + i / a.packets) % 1;
          const [x, y] = pt(a, i % 2 ? 1 - t : t);
          ctx.beginPath(); ctx.arc(x, y, Math.max(1.4, a.w * 0.9), 0, 7); ctx.fill();
        }
      }
      // hubs: small eclipses, corona ring = share of tunnel traffic
      for (const h of hubs) {
        const dim = focus && focus !== h.cc && !arcs.some((a) => (a.a === focus && a.b === h.cc) || (a.b === focus && a.a === h.cc));
        ctx.globalAlpha = dim ? 0.25 : 1;
        const share = Math.min(1, (h.region.tunnelBps || 0) / Math.max(1, (h.region.upBps + h.region.downBps) / 2));
        ctx.beginPath(); ctx.arc(h.x, h.y, h.r + 3, 0, 7); ctx.fillStyle = '#fff'; ctx.fill();
        ctx.beginPath(); ctx.arc(h.x, h.y, h.r + 2.2, -Math.PI / 2, -Math.PI / 2 + share * Math.PI * 2); ctx.strokeStyle = CORONA; ctx.lineWidth = 2; ctx.stroke();
        ctx.beginPath(); ctx.arc(h.x, h.y, h.r, 0, 7); ctx.fillStyle = INK; ctx.fill();
        if (h.cc === hover || h.cc === focus) { ctx.beginPath(); ctx.arc(h.x, h.y, h.r + 6, 0, 7); ctx.strokeStyle = VIOLET; ctx.lineWidth = 1.5; ctx.stroke(); }
        ctx.globalAlpha = 1;
      }
      if (!paused) requestAnimationFrame(frame);
    }
    const redraw = () => { if (paused) frame(performance.now()); };

    function hit(e) {
      const r = live.getBoundingClientRect();
      const x = e.clientX - r.left; const y = e.clientY - r.top;
      let best = null; let bd = 22;
      for (const h of hubs) { const d = Math.hypot(h.x - x, h.y - y) - h.r; if (d < bd) { bd = d; best = h; } }
      return { best, x, y };
    }
    live.addEventListener('mousemove', (e) => {
      const { best, x, y } = hit(e);
      hover = best ? best.cc : null;
      live.style.cursor = best ? 'pointer' : 'default';
      if (best) {
        const g = best.region;
        tip.innerHTML = `<b>${esc(name(g.cc))}</b><span>${g.nodes} node${g.nodes === 1 ? '' : 's'}</span><span>Sending ${fmtRate(g.upBps)}</span><span>Receiving ${fmtRate(g.downBps)}</span><span>Tunnels ${fmtRate(g.tunnelBps)}</span>`;
        tip.hidden = false;
        tip.style.left = Math.min(W - 190, x + 16) + 'px'; tip.style.top = Math.max(8, y - 20) + 'px';
      } else tip.hidden = true;
      redraw();
    });
    live.addEventListener('mouseleave', () => { hover = null; tip.hidden = true; redraw(); });
    live.addEventListener('click', (e) => { const { best } = hit(e); setFocus(best && best.cc !== focus ? best.cc : null); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && focus) setFocus(null); });

    function setFocus(cc) {
      focus = cc;
      renderRail();
      redraw();
    }

    function renderRail() {
      if (!data || !ui) return;
      const t = data.totals;
      const g = focus && data.regions.find((r) => r.cc === focus);
      ui.status.textContent = source === 'live' ? 'Live from the network' : source === 'sample' ? 'Sample traffic: connect a node to show the live network' : 'Connecting…';
      ui.statusBox.dataset.state = source;
      if (g) {
        ui.scope.textContent = name(g.cc);
        ui.now.textContent = fmtRate(g.upBps + g.downBps);
        ui.nowLabel.textContent = 'moving through its nodes now';
        ui.f1.textContent = fmtRate(g.tunnelBps); ui.f1Label.textContent = 'in VPN tunnels';
        ui.f2.textContent = String(g.nodes); ui.f2Label.textContent = g.nodes === 1 ? 'node' : 'nodes';
        const partners = data.links.filter((l) => l.a === g.cc || l.b === g.cc).length;
        ui.f3.textContent = String(partners); ui.f3Label.textContent = partners === 1 ? 'country connected' : 'countries connected';
        ui.clear.hidden = false;
      } else {
        ui.scope.textContent = 'Whole network';
        ui.now.textContent = fmtRate(t.bps);
        ui.nowLabel.textContent = 'moving between nodes now';
        ui.f1.textContent = fmtBytes(t.bytes24h); ui.f1Label.textContent = 'in the last 24 hours';
        ui.f2.textContent = t.tunnels.toLocaleString('en-US'); ui.f2Label.textContent = 'VPN tunnels open';
        ui.f3.textContent = String(t.nodes); ui.f3Label.textContent = t.unplaced ? `nodes reporting (${t.unplaced} without a country)` : 'nodes reporting';
        ui.clear.hidden = true;
      }
      // sparkline of the last two hours
      const hs = data.history || [];
      if (hs.length > 1) {
        const max = Math.max(...hs.map((h) => h.bps)) || 1;
        const pts = hs.map((h, i) => `${(i / (hs.length - 1) * 100).toFixed(2)},${(28 - h.bps / max * 26).toFixed(2)}`).join(' ');
        ui.spark.innerHTML = `<polyline points="${pts}" fill="none" stroke="${VIOLET}" stroke-width="1.5" vector-effect="non-scaling-stroke"/>`;
        ui.sparkLabel.textContent = `last ${Math.round(hs.length)} minutes, whole network`;
      } else { ui.spark.innerHTML = ''; ui.sparkLabel.textContent = 'history appears after a few minutes'; }
      // top countries: the accessible way to explore the map
      const top = data.regions.slice().sort((a, b) => (b.upBps + b.downBps) - (a.upBps + a.downBps)).slice(0, 8);
      const max = Math.max(1, ...top.map((r) => r.upBps + r.downBps));
      ui.list.innerHTML = top.map((r) => `<li><button type="button" data-cc="${esc(r.cc)}" aria-pressed="${r.cc === focus}"><span>${esc(name(r.cc))}</span><span class="v">${fmtRate(r.upBps + r.downBps)}</span><i style="width:${((r.upBps + r.downBps) / max * 100).toFixed(1)}%"></i></button></li>`).join('') || '<li class="none">No country has reported yet.</li>';
    }
    if (ui) {
      ui.list.addEventListener('click', (e) => { const b = e.target.closest('button[data-cc]'); if (b) setFocus(b.dataset.cc === focus ? null : b.dataset.cc); });
      ui.clear.addEventListener('click', () => setFocus(null));
      ui.pause.addEventListener('click', () => { paused = !paused; ui.pause.textContent = paused ? 'Play' : 'Pause'; ui.pause.setAttribute('aria-pressed', String(paused)); if (!paused) { lastT = performance.now(); requestAnimationFrame(frame); } });
      if (reduce) { ui.pause.textContent = 'Play'; ui.pause.setAttribute('aria-pressed', 'true'); }
    }

    async function poll() {
      let next = null;
      if (opts.api) {
        try {
          const r = await fetch(opts.api + '/api/traffic', { cache: 'no-store' });
          if (r.ok) { next = await r.json(); source = 'live'; }
        } catch (_) { /* offline */ }
      }
      if (!next) { next = sampleData(); source = 'sample'; }
      data = next;
      layout(); renderRail(); redraw();
    }

    loadLand().then((l) => { land = l; drawBase(); if (!l && ui) ui.note.textContent = 'The coastline could not be loaded, so only the grid is drawn.'; });
    size();
    let rt = null;
    window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(size, 150); });
    poll();
    setInterval(poll, POLL_MS);
    requestAnimationFrame(frame);
  }

  window.UmbraTrafficMap = { start, sampleData };
})();
