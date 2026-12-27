'use strict';
/**
 * The console at the foot of the window: everything Umbra does, line by line, as it happens.
 * It shows what the app says of itself (the same events as the list on Overview, and with them
 * each step of a connection). Kept in memory, never written to a file, empty again after a restart.
 */
/* global $, nf0, copyText */
(() => {
  const MAX = 1500;
  const log = $('#dock-log');
  const dock = $('#dock');
  const lines = []; // { t, tag, text, group }
  let waiting = [];
  let timer = 0;

  const TAGS = {
    vpn: ['VPN', 'vpn'],
    'tunnel-open': ['VPN', 'vpn'],
    'tunnel-close': ['VPN', 'vpn'],
    cover: ['Cover', 'net'],
    contact: ['Net', 'net'],
    encounter: ['Net', 'net'],
    net: ['Net', 'net'],
    chain: ['Chain', 'chain'],
    block: ['Block', 'chain'],
    tx: ['Payment', 'chain'],
    error: ['Problem', 'error'],
  };
  const two = (n) => String(n).padStart(2, '0');
  const time = (t) => {
    const d = new Date(t);
    return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
  };
  const show = () => $('#dock-show').value;
  const fits = (l) => show() === 'all' || l.group === show();
  const atEnd = () => log.scrollHeight - log.scrollTop - log.clientHeight < 24;

  function row(l) {
    const li = document.createElement('li');
    li.className = 'g-' + l.group;
    const t = document.createElement('time');
    const tag = document.createElement('b');
    const text = document.createElement('span');
    t.textContent = time(l.t);
    tag.textContent = l.tag;
    text.textContent = l.text;
    li.append(t, tag, text);
    return li;
  }
  /** What has come in since the last time, in one go; the view follows unless somebody scrolled up to read. */
  function draw() {
    timer = 0;
    const follow = atEnd();
    const add = waiting.filter(fits);
    waiting = [];
    if (add.length) log.append(...add.map(row));
    while (log.children.length > MAX) log.firstChild.remove();
    const last = lines[lines.length - 1];
    $('#dock-last').textContent = last ? `${time(last.t)}  ${last.text}` : 'Nothing yet';
    if (follow) log.scrollTop = log.scrollHeight;
  }
  function add(e) {
    if (!e || !e.text) return;
    const [tag, group] = TAGS[e.kind] || ['Umbra', 'net'];
    const l = { t: e.t || Date.now(), tag, group, text: String(e.text) };
    lines.push(l);
    if (lines.length > MAX) lines.splice(0, lines.length - MAX);
    waiting.push(l);
    if (waiting.length > MAX) waiting.shift(); // (nothing is drawn while the window is out of sight for long)
    // (a timer: a window that is not shown may get no animation frames at all)
    if (!timer) timer = setTimeout(draw, 40);
  }
  function redraw() {
    waiting = [];
    log.replaceChildren(...lines.filter(fits).map(row));
    log.scrollTop = log.scrollHeight;
  }

  function open(yes, keep = true) {
    dock.classList.toggle('shut', !yes);
    $('#dock-toggle').setAttribute('aria-expanded', String(yes));
    if (yes) log.scrollTop = log.scrollHeight;
    if (!keep) return;
    try {
      localStorage.setItem('console', yes ? 'open' : 'shut');
    } catch (_) {
      /* (only a convenience) */
    }
  }
  $('#dock-toggle').addEventListener('click', () => open(dock.classList.contains('shut')));
  $('#dock-show').addEventListener('change', redraw);
  $('#dock-clear').addEventListener('click', () => {
    lines.length = 0;
    redraw();
    draw();
  });
  $('#dock-copy').addEventListener('click', async (ev) => {
    const b = ev.currentTarget;
    const text = lines
      .filter(fits)
      .map((l) => `${time(l.t)} ${l.tag}: ${l.text}`)
      .join('\n');
    let said = 'Copied';
    try {
      await copyText(text);
    } catch (_) {
      said = 'Not copied';
    }
    b.textContent = said;
    setTimeout(() => (b.textContent = 'Copy'), 1500);
  });
  let kept = null;
  try {
    kept = localStorage.getItem('console');
  } catch (_) {
    /* (only a convenience) */
  }
  open(kept !== 'shut', false);
  draw();

  window.umbra.on('event', add);
  window.umbra.on('block', (b) => {
    if (b && b.height)
      add({
        kind: 'block',
        text: `Block ${nf0.format(b.height)}${b.txs || b.txCount ? `, ${nf0.format(b.txs || b.txCount)} transactions` : ''}`,
      });
  });
  window.umbraConsole = { add, lines };
})();
