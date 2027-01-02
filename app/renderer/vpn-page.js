'use strict';
/* global $, $$, api, nf0, S, short */
/*
 * The VPN page: where this computer's traffic leaves from, and the tunnel's own counters.
 *
 * Everything shown comes from two calls: "vpnStatus" (the state of the VPN, as on every
 * release before) and "vpnStats" (src/vpn/meter.js: counts read from the tunnel interface
 * and the helper's firewall). The page asks once a second while it is open and not at all
 * while another page is; text from the network (a webhost's label, name or address) is put
 * into the page as text, never as markup.
 */
const vpnPage = (() => {
  let timer = null;
  let busy = false;
  let last = null; // the last figures
  let status = null; // the last vpnStatus
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const set = (sel, text) => {
    const e = $(sel);
    if (e.textContent !== text) e.textContent = text;
  };

  /* ---------- figures in words ---------- */
  const regions = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;
  /** "DE" -> "Germany"; a code nobody knows stays a code. */
  const country = (cc) => {
    if (!cc || !/^[A-Z]{2}$/.test(cc)) return null;
    try {
      const n = regions && regions.of(cc);
      return n && n !== cc ? n : cc;
    } catch (_) {
      return cc;
    }
  };
  const bytes = (n) => {
    if (!(n >= 0)) return '–';
    if (n < 1000) return `${nf0.format(n)} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1000;
    let i = 0;
    while (v >= 1000 && i < units.length - 1) {
      v /= 1000;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
  };
  /** Bytes a second, as megabits a second: "4.21", "11.7", "0.04". */
  const mbit = (bps) => {
    const v = (Math.max(0, bps) * 8) / 1e6;
    return v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  };
  /** A length of time for a figure: "2:41", "1:02:07". */
  const clock = (ms) => {
    const s = Math.max(0, Math.round(ms / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const pad = (x) => String(x).padStart(2, '0');
    return h ? `${h}:${pad(m)}:${pad(s % 60)}` : `${m}:${pad(s % 60)}`;
  };
  /** The same for a sentence: "2 min 41 s", "38 s". */
  const span = (ms) => {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return `${s} s`;
    const m = Math.floor(s / 60);
    if (m < 60) return s % 60 ? `${m} min ${s % 60} s` : `${m} min`;
    return `${Math.floor(m / 60)} h ${m % 60} min`;
  };
  const ago = (t, now) => (t ? `${span(now - t)} ago` : 'never');
  const time = (t) =>
    new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  /** A scale for the graph: the next of 1, 2, 5 times a power of ten above the largest value. */
  const niceTop = (bps) => {
    const v = Math.max((bps * 8) / 1e6, 0.1); // megabits a second, a tenth at least
    const p = 10 ** Math.floor(Math.log10(v));
    const m = v / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
  };

  /* ---------- the last half hour ---------- */
  function trail(s) {
    const box = $('#vp-trail');
    const now = s.at;
    const segs = s.trail.map((x) => ({ ...x, ms: Math.max(0, (x.to === null ? now : x.to) - x.from) }));
    const total = segs.reduce((a, x) => a + x.ms, 0) || 1;
    const words = [];
    const nodes = segs.map((x, i) => {
      const current = i === segs.length - 1;
      const d = el('div', 'vp-seg');
      d.style.flexGrow = String(Math.max(1, Math.round((x.ms / total) * 1000)));
      const name = country(x.country);
      let label;
      if (x.leaves === 'tunnel') {
        label = x.country || (x.via ? String(x.via).replace(/^peer-/, '') : 'webhost');
        if (current) d.classList.add('now');
        words.push(`${name || 'a webhost that states no country'} for ${span(x.ms)}`);
      } else if (x.leaves === 'nowhere') {
        d.classList.add('nowhere');
        label = '';
        words.push(`nothing left for ${span(x.ms)}`);
      } else if (x.state === 'off') {
        d.classList.add('off');
        label = 'VPN off';
        words.push(`VPN off for ${span(x.ms)}`);
      } else {
        d.classList.add('direct');
        label = 'direct';
        words.push(`direct, from your own address, for ${span(x.ms)}`);
      }
      if (label) d.append(el('b', '', label), el('span', '', clock(x.ms)));
      // (a stretch too short for its words is a bare bar: the words are in the description and the title)
      if (x.ms / total < 0.045 && label) d.classList.add('tight');
      d.title =
        x.leaves === 'tunnel'
          ? `${name ? name + ', ' : ''}${x.via || 'a webhost'}: ${span(x.ms)}${current ? ' so far' : ''}`
          : x.leaves === 'nowhere'
            ? `Nothing left this computer for ${span(x.ms)} (kill switch)`
            : x.state === 'off'
              ? `VPN off for ${span(x.ms)}: traffic left directly`
              : `No tunnel for ${span(x.ms)}: traffic left directly, from your own address`;
      return d;
    });
    box.replaceChildren(...nodes);
    box.setAttribute('aria-label', `The last ${span(total)}, oldest first: ${words.join('; ')}.`);
    const tunnels = segs.filter((x) => x.leaves === 'tunnel');
    const hosts = new Set(tunnels.map((x) => x.via)).size;
    const lands = new Set(tunnels.map((x) => x.country).filter(Boolean)).size;
    const n = (k, one, many) => `${k} ${k === 1 ? one : many}`;
    set(
      '#vp-trail-sum',
      tunnels.length
        ? `${n(tunnels.length, 'tunnel', 'tunnels')} through ${n(hosts, 'webhost', 'webhosts')}${lands ? ` in ${n(lands, 'country', 'countries')}` : ''}`
        : 'No tunnel in this time',
    );
  }

  /* ---------- connected to ---------- */
  /** Circuits (1.17.0): the first one's country is shown; this says how many there are. */
  function circuitsNote(s) {
    if (s) return ''; // (the circuits have a panel of their own below the path)
    const n = s.circuits || 1;
    if (n <= 1) return '';
    const up = Math.min(s.circuitsUp || 0, n);
    return up >= n
      ? ` One of ${n} circuits: each site goes through one of them, at other webhosts.`
      : ` One of ${n} circuits, ${up} up: what belongs to the others waits until they are.`;
  }
  /** The circuits, one line each: on or waiting, and the country codes of its webhosts in order. */
  function circuits(s) {
    const list = s.circuitList || [];
    const want = s.circuitsWanted || 1;
    const box = $('#vp-circuits');
    box.hidden = !s.enabled || (want <= 1 && list.length <= 1);
    if (box.hidden) return;
    const up = list.filter((c) => c.up).length;
    set('#vp-circ-count', `${up} of ${list.length} up`);
    const ol = $('#vp-circ-list');
    ol.replaceChildren(
      ...list.map((c, i) => {
        const li = document.createElement('li');
        li.className = c.up ? 'up' : '';
        const n = document.createElement('span');
        n.className = 'n';
        n.textContent = String(i + 1);
        const dot = document.createElement('i');
        const cc = document.createElement('span');
        cc.className = 'cc';
        cc.textContent = c.up ? c.path.map((x) => x || '··').join(' → ') : '–';
        const st = document.createElement('span');
        st.className = 'st';
        st.textContent = c.up ? (c.path.length === 3 ? 'three hops' : c.path.length === 2 ? 'two hops' : 'one hop') : 'waiting: its sites are held';
        li.append(n, dot, cc, st);
        return li;
      }),
    );
    set(
      '#vp-circ-note',
      s.circuitsWhy ||
        (list.length > 1
          ? 'Each site always goes through the same circuit, so it sees one address; no exit sees more than its share.'
          : ''),
    );
  }
  function connection(s) {
    const t = s.tunnel;
    const two = t && t.entry;
    const mid = t && t.middle; // (three hops: the webhost between)
    const place = $('#vp-place');
    const name = t ? country(t.country) : null;
    place.className = 'vp-place' + (t && name ? '' : s.leaves === 'direct' && s.enabled ? ' bad' : ' none');
    const look = $('.vp-power').dataset.look; // (what the switch shows: it runs ahead of the status)
    set(
      '#vp-place',
      t
        ? name || 'No country stated'
        : look === 'connecting'
          ? 'Looking for a webhost'
          : !s.enabled
            ? 'Nothing: the VPN is off'
            : s.leaves === 'nowhere'
              ? 'Nothing: all is held'
              : 'Nothing: it leaves directly',
    );
    set(
      '#vp-place-note',
      t
        ? name
          ? (two
              ? mid
              ? 'As the exit declares. The entry sees you, the middle neither you nor this traffic.'
              : 'As the second webhost declares. The first one sees you, not this traffic.'
              : 'The country its operator declares. Umbra does not look it up.') + circuitsNote(s)
          : 'Its operator declares none, and Umbra does not look one up.' + circuitsNote(s)
        : look === 'connecting'
          ? $('#vpn-kill').checked
            ? "Until a tunnel opens only Umbra's own links leave this computer."
            : 'The kill switch is off: until a tunnel opens, websites see your own address.'
          : !s.enabled
            ? 'Everything this computer sends leaves from your own address.'
            : s.leaves === 'nowhere'
              ? "Until the next tunnel opens only Umbra's own links leave this computer."
              : 'The kill switch is off: until the next tunnel, websites see your own address.',
    );
    const ifn = (s.iface && s.iface.name) || 'umbra0';
    set('#vp-hop-if', ifn);
    set('#vp-if-name', ifn);
    // one box for each webhost on the way, with the country code it states (1.17.0)
    const cc = (c) => c || '··';
    set('#vp-hop-host-l', two ? 'Entry' : 'Webhost');
    set('#vp-hop-cc', t ? cc(two ? two.country : t.country) : '–');
    set('#vp-hop-mid-cc', mid ? cc(mid.country) : '–');
    set('#vp-hop-exit-cc', two ? cc(t.country) : '–');
    for (const id of ['#vp-hop-mid', '#vp-wire-m']) $(id).hidden = !mid;
    for (const id of ['#vp-hop-exit', '#vp-wire-x']) $(id).hidden = !two;
    for (const id of ['#vp-hop-mid', '#vp-hop-exit']) $(id).classList.toggle('live', !!t);
    for (const id of ['#vp-wire-m', '#vp-wire-x']) $(id).className = 'vp-wire' + (t ? ' live' : '');
    $('#vp-path').classList.toggle('three', !!mid);
    set(
      '#vp-hop-as',
      two
        ? two.exitIp
          ? `as ${two.exitIp}`
          : "as the exit's address"
        : t
          ? t.ip
            ? `as ${t.ip}`
            : "as the webhost's address"
          : s.leaves === 'nowhere'
            ? 'held'
            : 'directly',
    );
    $('#vp-hop-host').classList.toggle('live', !!t);
    $('#vp-wire-1').className = 'vp-wire' + (t ? ' live' : s.enabled && s.leaves === 'nowhere' ? ' cut' : '');
    $('#vp-wire-2').className = 'vp-wire' + (s.enabled && !t && s.leaves === 'nowhere' ? ' cut' : '');
    const where = t ? t.host || t.ip || '' : '';
    set(
      '#vp-host',
      two
        ? `${short(two.address, 12)}${where ? ' at ' + where : ''}${mid ? ', then ' + short(mid.address, 12) : ''}, then ${short(t.hostAddr, 12)}`
        : t
          ? `${t.hostAddr ? short(t.hostAddr, 12) + ' ' : ''}${where ? 'at ' + where : t.via || ''}`.trim() || '–'
          : '–',
    );
    set(
      '#vp-isp',
      t ? 'HTTPS to the webhost, in set sizes' : s.enabled ? "Umbra's own links, as HTTPS" : 'Everything, as it is',
    );
    set(
      '#vp-sites',
      t
        ? two
          ? "The exit's address, not yours"
          : "The webhost's address, not yours"
        : s.leaves === 'nowhere'
          ? 'Nothing'
          : 'Your own address',
    );
    set(
      '#vp-tunnel',
      t
        ? two
          ? mid
            ? 'WireGuard to the exit, through the entry and the middle'
            : 'WireGuard to the exit, through the entry'
          : 'WireGuard, inside the link to the webhost'
        : '–',
    );
    set('#vp-key', t ? 'ML-KEM-768, agreed for this tunnel only' : '–');
    set('#vp-opened', t && t.since ? time(t.since) : '–');
    set(
      '#vp-handshake',
      !t
        ? '–'
        : s.helper === 'old'
          ? 'needs the updated helper'
          : s.helper !== 'ok'
            ? '–'
            : t.handshake
              ? ago(t.handshake, s.at)
              : 'none yet',
    );
    const leftMs = t && t.expires ? Math.max(0, t.expires - s.at) : null;
    set('#vp-left', leftMs === null ? '' : clock(leftMs));
    set('#vp-left-label', leftMs === null ? 'No tunnel is open' : 'This tunnel closes in');
    const whole = t && t.expires && t.since ? Math.max(1, t.expires - t.since) : 0;
    const share = leftMs !== null && whole ? Math.max(0, Math.min(1, leftMs / whole)) : 0;
    const bar = $('#vp-left-bar');
    bar.firstElementChild.style.width = (share * 100).toFixed(1) + '%';
    bar.setAttribute(
      'aria-label',
      leftMs === null ? 'No tunnel is open' : `${Math.round(share * 100)}% of this tunnel's time is left`,
    );
    set(
      '#vp-next',
      look === 'leaving'
        ? 'The tunnel closes now, and no other opens.'
        : t && leftMs !== null
          ? leftMs > 0
            ? `This tunnel closes in ${span(leftMs)}, and the next webhost you meet takes over.`
            : 'This tunnel is closing; the next webhost you meet takes over.'
          : status && status.enabled && status.why
            ? `No tunnel right now: ${status.why}.`
            : 'A tunnel lasts 2 to 6 minutes, and the next one opens before it ends.',
    );
    // the ring round the switch: what is left of this tunnel
    $('#vp-dial-left').style.strokeDashoffset = String(100 - share * 100);
    set(
      '#vp-dial-sub',
      leftMs !== null && $('.vp-power').dataset.look === 'on'
        ? `next in ${clock(leftMs)}`
        : $('.vp-power').dataset.sub || '',
    );
  }

  /* ---------- tunnel traffic ---------- */
  function traffic(s) {
    set('#vp-down', mbit(s.rate.down));
    set('#vp-up', mbit(s.rate.up));
    set('#vp-peak', mbit(Math.max(s.rate.peakDown || 0, s.rate.peakUp || 0)));
    // the minute of speed: 60 readings across 640 units, the newest at the right edge
    const h = s.history.slice(-60);
    const top = niceTop(Math.max(1, ...h.map((x) => Math.max(x.down, x.up))));
    const y = (bps) => (149 - Math.min(1, (bps * 8) / 1e6 / top) * 148).toFixed(1);
    const x = (i) => (640 - (h.length - 1 - i) * (640 / 59)).toFixed(1);
    const down = h.map((p, i) => `${x(i)},${y(p.down)}`).join(' ');
    const up = h.map((p, i) => `${x(i)},${y(p.up)}`).join(' ');
    $('#vp-g-down').setAttribute('points', down);
    $('#vp-g-up').setAttribute('points', up);
    $('#vp-g-fill').setAttribute('points', h.length > 1 ? `${x(0)},150 ${down} 640,150` : '');
    set('#vp-scale', `${top >= 1 ? top : top.toFixed(1)} Mbit/s at the top line`);
    const peak = Math.max(0, ...h.map((p) => p.down));
    $('#vp-graph').setAttribute(
      'aria-label',
      h.length
        ? `Speed over the last ${h.length} seconds: down ${mbit(s.rate.down)} megabits a second now and ${mbit(peak)} at most, up ${mbit(s.rate.up)} now`
        : 'Speed over the last 60 seconds: nothing read yet',
    );
    const t = s.tunnel;
    const all = s.session;
    const two = (a, b) => `${a}\n${b}`;
    set('#vp-t-bytes', t ? two(`${bytes(t.down)} down`, `${bytes(t.up)} up`) : '–');
    set('#vp-s-bytes', all ? two(`${bytes(all.down)} down`, `${bytes(all.up)} up`) : '–');
    set('#vp-s-packets', all ? two(`${nf0.format(all.packetsIn)} in`, `${nf0.format(all.packetsOut)} out`) : '–');
    set(
      '#vp-s-lost',
      all
        ? two(
            `${nf0.format(all.droppedIn + all.droppedOut)} dropped`,
            `${nf0.format(all.errorsIn + all.errorsOut)} errors`,
          )
        : '–',
    );
    // by kind
    const kinds = s.kinds;
    const rows = $$('#vp-kinds .vp-kind');
    const sum = kinds ? Object.values(kinds).reduce((a, k) => a + k.down.bytes + k.up.bytes, 0) : 0;
    ['tcp', 'udp', 'dns', 'other'].forEach((k, i) => {
      const row = rows[i];
      const v = kinds ? kinds[k] : null;
      const b = v ? v.down.bytes + v.up.bytes : 0;
      row.querySelector('.vp-bar div').style.width = sum ? ((b / sum) * 100).toFixed(1) + '%' : '0%';
      const text = v
        ? `${sum ? Math.round((b / sum) * 100) : 0}% · ${bytes(b)} · ${nf0.format(v.down.packets + v.up.packets)} packets`
        : '–';
      const f = row.querySelector('.fig');
      if (f.textContent !== text) f.textContent = text;
    });
    set('#vp-kinds-total', kinds ? `${bytes(sum)} counted by the firewall` : '');
    const note = $('#vp-kinds-note');
    const why = !s.enabled
      ? ''
      : kinds
        ? ''
        : s.helper === 'old'
          ? 'The VPN helper on this computer is from before these counts. Update it (the button above) to see traffic by kind and what was stopped outside the tunnel.'
          : s.helper === 'missing'
            ? 'The VPN helper did not answer, so there are no counts by kind right now.'
            : s.helper === 'ok'
              ? 'No counts by kind here: only the firewall on Linux (nftables) keeps them.'
              : '';
    note.hidden = !why;
    set('#vp-kinds-note', why);
  }

  /* ---------- kept in, and the interface ---------- */
  function kept(s) {
    const k = s.kept;
    set('#vp-kept', k ? nf0.format(k.packets) : '–');
    set(
      '#vp-kept-last',
      !s.enabled
        ? 'The VPN is off.'
        : !k
          ? s.helper === 'old'
            ? 'Update the VPN helper to count them.'
            : 'Not counted here: only the firewall on Linux counts what it stops.'
          : k.packets
            ? `${bytes(k.bytes)} in all since the VPN was turned on${k.last ? `, the last one ${ago(k.last, s.at)}` : ''}.`
            : 'Nothing has tried to leave around the tunnel since the VPN was turned on.',
    );
    const f = s.iface;
    set('#vp-if-rx', f ? `${bytes(f.rxBytes)}\n${nf0.format(f.rxPackets)} packets` : '–');
    set('#vp-if-tx', f ? `${bytes(f.txBytes)}\n${nf0.format(f.txPackets)} packets` : '–');
    set('#vp-if-drop', f ? `${nf0.format(f.rxDropped)} in\n${nf0.format(f.txDropped)} out` : '–');
    set('#vp-if-err', f ? `${nf0.format(f.rxErrors)} in\n${nf0.format(f.txErrors)} out` : '–');
    set('#vp-if-mtu', f && f.mtu ? `${nf0.format(f.mtu)} bytes` : '–');
    set('#vp-if-keep', f ? 'every 25 s' : '–');
    set(
      '#vp-if-note',
      f
        ? `The same figures the system's own tools print for ${f.name} (on Linux: ip -s link show ${f.name}).`
        : s.enabled
          ? 'There is no tunnel interface at this moment: it comes up with the first tunnel.'
          : 'The tunnel interface exists only while the VPN is on.',
    );
  }

  /* ---------- around the tunnel: the firewall, DNS, Umbra's own links ---------- */
  function around(v) {
    const list = $('#vp-around');
    if (!v || v.available === false || v.supported === false) {
      list.replaceChildren();
      return;
    }
    const fw = v.firewall || {};
    const lines = [];
    const add = (cls, text) => lines.push([cls, text]);
    if (!v.enabled) add('', 'The VPN is off: nothing is routed or held.');
    else {
      add(
        fw.on ? 'ok' : '',
        fw.on
          ? "Firewall on: only the tunnel, your local network and Umbra's own links may leave."
          : 'No firewall next to the tunnel: it works on routes alone.',
      );
      const open = v.state === 'connected';
      add(
        !open ? (fw.on ? 'ok' : '') : v.dnsBy ? 'ok' : 'bad',
        !open
          ? fw.on
            ? 'DNS: refused like everything else until a tunnel is open.'
            : 'DNS: goes where it always does until a tunnel is open.'
          : v.dnsBy === 'firewall'
            ? "DNS: every lookup is sent into the tunnel, to the webhost's DNS server."
            : v.dnsBy
              ? `DNS: pointed into the tunnel by ${v.dnsBy}.`
              : 'DNS: not pointed into the tunnel. Lookups may go to your router.',
      );
      add(
        v.killSwitch ? 'ok' : '',
        v.killSwitch
          ? fw.on
            ? 'Kill switch: holds from the moment it is on, also before the first tunnel.'
            : 'Kill switch: holds between two tunnels, not before the first one.'
          : 'Kill switch off: between two tunnels, traffic leaves directly.',
      );
      if (v.state === 'connected' && Number.isFinite(v.outside))
        add(
          '',
          `${v.outside} of Umbra's own nodes are routed around the tunnel, so your wallet is never tied to what leaves it.`,
        );
    }
    list.replaceChildren(
      ...lines.map(([cls, text]) => {
        const li = el('li', cls);
        li.append(el('i'), el('span', '', text));
        li.firstChild.setAttribute('aria-hidden', 'true');
        return li;
      }),
    );
  }

  function render(s) {
    last = s;
    // (an older helper: the button that installs it again is offered, see renderVpn in app.js)
    const old = s.enabled && s.helper === 'old';
    if (S.vpnHelperOld !== old) {
      S.vpnHelperOld = old;
      if (status) window.renderVpn(status);
    }
    trail(s);
    connection(s);
    circuits(s);
    traffic(s);
    kept(s);
  }

  async function poll() {
    if (busy) return;
    busy = true;
    try {
      render(await api('vpnStats'));
    } catch (_) {
      /* a preview without a network, or a call that came as the app closed: the page keeps what it shows */
    } finally {
      busy = false;
    }
  }

  return {
    /** The page is on screen: ask now, and then once a second. */
    show() {
      poll();
      if (!timer) timer = setInterval(poll, 1000);
    },
    hide() {
      clearInterval(timer);
      timer = null;
    },
    /** The VPN's state changed (or was asked for): the lines that follow from it. */
    status(v) {
      status = v;
      around(v);
      if (timer) poll();
    },
    get last() {
      return last;
    },
  };
})();
window.vpnPage = vpnPage;
