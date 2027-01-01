'use strict';
/* global $, api */
/*
 * The Browser page: Firefox profiles (src/app/firefox.js). Names come from the user and are
 * put into the page as text.
 */
const browserPage = (() => {
  let view = null;
  let editing = null; // the profile whose settings are open, or null for a new one
  let sure = null; // the profile whose "Delete" was pressed once
  let sureForget = null; // the profile whose Save, with "Keep sign-ins" switched off, was pressed once
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const say = (text, bad) => {
    $('#br-msg').className = 'form-msg' + (bad ? ' err' : '');
    $('#br-msg').textContent = text;
  };
  const run = async (method, args) => {
    say('');
    try {
      view = await api(method, args);
      draw();
      return true;
    } catch (e) {
      say(e.message, true);
      return false;
    }
  };
  const button = (text, cls, on) => {
    const b = el('button', 'btn ' + cls, text);
    b.type = 'button';
    b.addEventListener('click', on);
    return b;
  };
  function card(p) {
    const li = el('li', 'br-card');
    li.style.setProperty('--mark', view.colors[p.color]);
    const text = el('div', 'br-text');
    text.append(el('h3', '', p.name));
    const about = [
      p.keep ? 'Keeps sign-ins and tabs' : 'Deletes everything on closing',
      { vpn: 'only through the VPN', own: 'on its own route', direct: 'goes online directly' }[p.way],
      ...(p.strict ? ['strict'] : []),
      ...(p.sandbox && view.box === 'full' ? ['sandboxed'] : []),
    ].join(', ');
    text.append(el('p', '', p.open ? `Open now${p.region ? `, seen in ${p.region}` : ''}. ${about}.` : `${about}.`));
    const row = el('div', 'btn-row');
    const open = button(p.open ? 'Is open' : 'Open', 'btn-gold', async () => {
      open.disabled = true;
      open.textContent = 'Opening…';
      if (!(await run('browserOpen', { id: p.id }))) draw();
    });
    open.disabled = p.open || !view.found;
    const change = button('Settings', 'btn-quiet', () => form(p));
    change.disabled = p.open;
    const del = button(sure === p.id ? 'Delete for good?' : 'Delete', 'btn-quiet', () => {
      if (sure !== p.id) {
        sure = p.id;
        say(`Deleting "${p.name}" removes its sign-ins, history and tabs from this computer.`);
        return draw();
      }
      sure = null;
      return run('browserDelete', { id: p.id });
    });
    del.disabled = p.open;
    row.append(open, change, del);
    li.append(text, row);
    return li;
  }
  function draw() {
    $('#br-none').hidden = view.found;
    $('#br-list').replaceChildren(...view.profiles.map(card));
    $('#br-note').hidden = !view.profiles.length;
    if (!view.profiles.length && $('#br-form').hidden) form(null);
  }
  // what the sandbox is on this system, as it is
  const BOX = {
    full: (d) =>
      `Even a page that breaks out of Firefox finds only this profile: not your files, your wallet or other programs. Downloads go to ${d}; put a file there to upload it. There is no camera.`,
    missing: () =>
      'This needs the program "bubblewrap" (Ubuntu and Debian: sudo apt install bubblewrap). Until it is there, a profile with a sandbox does not open.',
    snap: () =>
      "Ubuntu keeps this Firefox in a sandbox already: it can't read hidden folders like your wallet's, but it can read your documents.",
    own: (d) =>
      `This system allows no second sandbox around Firefox, so Firefox's own does the work. Umbra also stops pages from starting other programs, and downloads go to ${d}.`,
  };
  const note = () => {
    $('#br-way-note').textContent = {
      vpn: 'With the VPN off, or Umbra closed, pages don\'t load. To stay signed in, turn on "Keep the same address" on the VPN page.',
      own: "Through webhosts of its own: each website goes out through one of up to six, so no exit sees all the sites you open (unless it keeps one address to stay signed in). It doesn't need the VPN helper. With Umbra closed, pages don't load.",
      direct: 'Websites and your internet provider see it as they see your usual browser, unless the VPN is on.',
    }[$('#br-way').value];
    $('#br-stay-wrap').hidden = $('#br-way').value !== 'own';
  };
  $('#br-way').addEventListener('change', note);
  function form(p) {
    editing = p;
    sure = null;
    sureForget = null;
    $('#br-form').hidden = false;
    $('#br-form-title').textContent = p ? `Settings of ${p.name}` : 'New profile';
    $('#br-save').textContent = p ? 'Save' : 'Create profile';
    $('#br-cancel').hidden = !p && !(view && view.profiles.length);
    $('#br-name').value = p ? p.name : '';
    $('#br-keep').checked = p ? p.keep : true;
    $('#br-way').value = p ? p.way : 'vpn';
    note();
    $('#br-strict').checked = p ? p.strict : false;
    $('#br-stay').checked = p ? p.stay : true;
    $('#br-box').checked = p ? p.sandbox : true;
    $('#br-box-note').textContent = (BOX[view.box] || BOX.own)(p ? p.downloads : 'Umbra, in your downloads');
    const names = Object.keys(view.colors);
    const mine = p ? p.color : names[view.profiles.length % names.length];
    const legend = $('#br-colors legend');
    $('#br-colors').replaceChildren(
      legend,
      ...names.map((c) => {
        const l = el('label', 'br-color');
        const i = el('input');
        i.type = 'radio';
        i.name = 'br-color';
        i.value = c;
        i.checked = c === mine;
        i.setAttribute('aria-label', c);
        const dot = el('i');
        dot.style.background = view.colors[c];
        l.title = c;
        l.append(i, dot);
        return l;
      }),
    );
    if (p) $('#br-name').focus();
  }
  $('#br-new').addEventListener('click', () => {
    say('');
    form(null);
    $('#br-name').focus();
  });
  $('#br-cancel').addEventListener('click', () => {
    $('#br-form').hidden = true;
    say('');
  });
  $('#br-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const o = {
      name: $('#br-name').value,
      color: $('#br-colors input:checked').value,
      keep: $('#br-keep').checked,
      way: $('#br-way').value,
      strict: $('#br-strict').checked,
      stay: $('#br-stay').checked,
      sandbox: $('#br-box').checked,
    };
    const p = editing;
    if (p && p.keep && !o.keep && sureForget !== p.id) {
      sureForget = p.id;
      return say('This deletes what the profile has saved so far. Press Save again to do it.');
    }
    sureForget = null;
    $('#br-form').hidden = true;
    if (!(await run(p ? 'browserChange' : 'browserCreate', p ? { ...o, id: p.id } : o))) $('#br-form').hidden = false;
    return undefined;
  });
  $('#br-choose').addEventListener('click', () => run('browserChoose'));
  $('#br-again').addEventListener('click', () => run('browsers'));
  const refresh = () => $('#view-browser').classList.contains('on') && run('browsers');
  window.umbra.on('browsers', refresh);
  return { show: refresh };
})();
window.browserPage = browserPage;
