'use strict';
/* global FormData */
/* Umbra renderer. Talks to the main process only through window.umbra (preload). */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const nf = new Intl.NumberFormat('en-US', { maximumFractionDigits: 3 });
const nf2 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const nf0 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
/** A wait in words, from hours: "about 5 hours", "about 21 days". */
const aboutHours = (h) => (h >= 48 ? `about ${Math.round(h / 24)} days` : `about ${h} hour${h === 1 ? '' : 's'}`);
/** How long unstaked UMB waits, from the overview's params: "about 21 days (453,600 blocks)", or blocks alone on a quick test network. */
const unstakeWaitText = (p) =>
  p.unbondingHours >= 1
    ? `${aboutHours(p.unbondingHours)} (${nf0.format(p.unbonding)} blocks)`
    : `${nf0.format(p.unbonding)} blocks`;
const short = (a, n = 10) => (a && a.length > n + 6 ? a.slice(0, n) + '…' + a.slice(-4) : a || '');
const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;

/** Hops (1.17.0): the 1 · 2 · 3 control at the top stands for the two boxes the VPN is turned on with. */
function hopsShow() {
  const n = !$('#vpn-two').checked ? 1 : $('#vpn-three').checked ? 3 : 2;
  for (const r of document.querySelectorAll('input[name=vpn-hops]')) {
    r.checked = +r.value === n;
    r.disabled = $('#vpn-two').disabled;
  }
}
document.addEventListener('change', (e) => {
  if (!e.target || e.target.name !== 'vpn-hops') return;
  const n = +e.target.value;
  $('#vpn-two').checked = n >= 2;
  $('#vpn-three').checked = n === 3;
  S.vpnHops = true;
});

async function api(method, args) {
  const r = await window.umbra.invoke(method, args);
  if (!r.ok) throw new Error(r.error);
  return r.data;
}
/** Copy an address or a request; the main process takes it off the clipboard again (src/app/privacy-lock.js). */
// eslint-disable-next-line no-unused-vars -- used by wallet-extra.js
const copyText = (text) => api('copyText', { text });

const S = { status: null, overview: null, mesh: null, view: 'overview', selectedBlock: null, feed: [] };
// (for refresh(), below)
let lastRefresh = 0;
let refreshing = false;
let refreshAgain = false;

/**
 * Runs fn with the form's buttons disabled, so that a second press (a double click, Enter held
 * down) can't send a payment twice. A press while it runs does nothing.
 */
async function whileBusy(form, fn) {
  if (form.dataset.busy) return undefined;
  form.dataset.busy = '1';
  const buttons = [...form.querySelectorAll('button')];
  const was = buttons.map((b) => b.disabled);
  buttons.forEach((b) => (b.disabled = true));
  try {
    return await fn();
  } finally {
    delete form.dataset.busy;
    buttons.forEach((b, i) => (b.disabled = was[i]));
  }
}

/* ================= gate ================= */
async function boot() {
  let st;
  try {
    st = await api('status');
  } catch (e) {
    return showFatal(e.message);
  }
  S.status = st;
  if (st.phase === 'running') return enterApp();
  const gate = $('#gate');
  gate.hidden = false;
  const customer = st.edition === 'customer';
  // the signature choice is offered for personal wallets, not for the founder wallet
  $('#sig-wrap').hidden = !(st.phase === 'setup' && (st.mode === 'network' || customer));
  if (st.phase === 'setup' && st.mode === 'network') {
    $('#gate-lede').textContent = 'Create your wallet';
    $('#pass-label').textContent = 'Choose a passphrase (10+ characters)';
    $('#confirm-wrap').hidden = false;
    $('#pass2').required = true;
    $('#gate-btn').textContent = 'Create wallet and connect';
    $('#gate-note').textContent =
      `This creates a new wallet and connects to the ${st.chainId} network. To use a key you made with keygen instead, choose "Use a wallet file". Your passphrase can't be recovered if you lose it.`;
  } else if (st.phase === 'setup' && customer) {
    $('#gate-lede').textContent = 'Create your wallet';
    $('#pass-label').textContent = 'Choose a passphrase (10+ characters)';
    $('#confirm-wrap').hidden = false;
    $('#pass2').required = true;
    $('#gate-btn').textContent = 'Create wallet';
    $('#gate-note').textContent =
      "Umbra is in preview. This sets up a preview network on this computer and gives you 150,000 test UMB to try staking and running a webhost. Test UMB has no value. Your passphrase encrypts your key on this device, and it can't be recovered if you lose it.";
  } else if (st.phase === 'setup') {
    $('#gate-lede').textContent = 'Create the founder wallet';
    $('#pass-label').textContent = 'Choose a passphrase (10+ characters)';
    $('#confirm-wrap').hidden = false;
    $('#pass2').required = true;
    $('#gate-btn').textContent = 'Create wallet and genesis block';
    $('#gate-note').textContent =
      'This creates the 1,000,000,000 UMB genesis and puts 100,000,000 UMB in your wallet. The passphrase encrypts your key on this device. There is no recovery if you lose it.';
  } else {
    $('#gate-note').textContent = st.founder ? 'Wallet ' + short(st.founder.address, 14) : '';
  }
  // a personal wallet can be restored from its 24 words instead of made new
  $('#restore-toggle').hidden = !(st.phase === 'setup' && (st.mode === 'network' || customer));
  $('#pass').focus();
}

S.restoring = false;
// another wallet's keystore file: Umbra checks it, keeps the wallet it has now, and restarts
$('#gate-file').addEventListener('click', async () => {
  const err = $('#gate-error');
  err.textContent = '';
  try {
    const r = await api('chooseWalletFile');
    if (r.cancelled) return;
    $('#gate-note').textContent = `Switching to wallet ${short(r.address, 14)}. Umbra is restarting…`;
  } catch (e) {
    err.textContent = e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.';
  }
});
// a wallet backup (one file): Umbra checks it and tries the passphrase typed above on it,
// keeps the wallet it has now, and restarts
$('#gate-backup').addEventListener('click', async () => {
  const err = $('#gate-error');
  err.textContent = '';
  const password = $('#pass').value;
  if (!password) {
    err.textContent = 'Type the passphrase of the wallet in the backup in the box above, then choose the file.';
    $('#pass').focus();
    return;
  }
  try {
    const r = await api('restoreBackup', { password });
    if (r.cancelled) return;
    $('#gate-note').textContent = `Restored wallet ${short(r.address, 14)} from ${r.name}. Umbra is restarting…`;
  } catch (e) {
    err.textContent = e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.';
  }
});
$('#restore-toggle').addEventListener('click', () => {
  S.restoring = !S.restoring;
  $('#phrase-wrap').hidden = !S.restoring;
  $('#sig-wrap').hidden = S.restoring;
  $('#gate-lede').textContent = S.restoring ? 'Restore your wallet' : 'Create your wallet';
  $('#pass-label').textContent = S.restoring
    ? 'Choose a new passphrase (10+ characters)'
    : 'Choose a passphrase (10+ characters)';
  $('#gate-btn').textContent = S.restoring ? 'Restore wallet' : 'Create wallet';
  $('#restore-toggle').textContent = S.restoring
    ? 'Make a new wallet instead'
    : 'Restore a wallet from its recovery phrase';
  hidePhraseKinds();
  (S.restoring ? $('#phrase-in') : $('#pass')).focus();
});

/*
 * One recovery phrase in 256 fits both kinds of wallet (see core/phrase.js). The words alone
 * then don't say which wallet to restore, so the screen shows both addresses and the owner
 * picks theirs.
 */
function showPhraseKinds(wallets) {
  const kinds = {
    'ML-DSA-65': 'standard signatures (ML-DSA-65)',
    'ML-DSA-44': 'smaller, faster signatures (ML-DSA-44)',
  };
  $('#phrase-kind-list').replaceChildren(
    ...wallets.map((w) => {
      const label = document.createElement('label');
      label.className = 'gate-check';
      const input = document.createElement('input');
      input.type = 'radio';
      input.name = 'phrase-kind';
      input.value = w.sig;
      const text = document.createElement('span');
      const addr = document.createElement('b');
      addr.textContent = w.address || 'address not available in this build';
      text.append(addr, kinds[w.sig] || w.sig);
      label.append(input, text);
      return label;
    }),
  );
  $('#phrase-kind').hidden = false;
}
function hidePhraseKinds() {
  $('#phrase-kind').hidden = true;
  $('#phrase-kind-list').replaceChildren();
}
// other words: another wallet, so the choice starts over
$('#phrase-in').addEventListener('input', hidePhraseKinds);

/** Restore from the words on the first screen; asks which wallet when the words fit two. */
async function restoreFromGate(password) {
  const words = $('#phrase-in').value;
  let sig;
  if (!$('#phrase-kind').hidden) {
    const picked = $('#phrase-kind input:checked');
    if (!picked) throw new Error('Choose which of the two addresses is yours, then press Restore wallet.');
    sig = picked.value;
  } else {
    const { wallets } = await api('restoreChoices', { words });
    if (wallets.length > 1) {
      showPhraseKinds(wallets);
      throw new Error(
        'These words fit two wallets. Choose the address that is yours, then press Restore wallet again.',
      );
    }
    sig = wallets[0].sig;
  }
  await api('restore', { password, words, sig });
  $('#phrase-in').value = '';
  hidePhraseKinds();
}

function showFatal(msg) {
  $('#gate').hidden = false;
  $('#gate-form').hidden = true;
  $('#gate-lede').textContent = 'Umbra could not start';
  $('#gate-note').textContent = msg;
}

$('#gate-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const p = $('#pass').value;
  const err = $('#gate-error');
  err.textContent = '';
  const btn = $('#gate-btn');
  try {
    if (S.status.phase === 'setup') {
      if (p !== $('#pass2').value) throw new Error("The passphrases don't match.");
      btn.disabled = true;
      if (S.restoring) {
        btn.textContent = 'Restoring…';
        await restoreFromGate(p);
      } else {
        btn.textContent = 'Generating ML-DSA keys…';
        const fast = !$('#sig-wrap').hidden && $('#sig44').checked;
        await api('setup', fast ? { password: p, sig: 'ml-dsa-44' } : p);
      }
    } else {
      btn.disabled = true;
      btn.textContent = 'Unlocking…';
      await api('unlock', p);
    }
    $('#pass').value = '';
    $('#pass2').value = '';
    $('#gate').hidden = true;
    enterApp();
  } catch (e) {
    err.textContent = e.message === 'wrong passphrase' ? "That passphrase doesn't unlock this wallet." : e.message;
    btn.disabled = false;
    btn.textContent =
      S.status.phase !== 'setup'
        ? 'Unlock'
        : S.restoring
          ? 'Restore wallet'
          : S.status.edition === 'customer' || S.status.mode === 'network'
            ? 'Create wallet'
            : 'Create wallet and genesis block';
  }
});

/* ================= app ================= */
async function enterApp() {
  if ((await api('privacy')).locked) return showLock(true); // (the page was loaded again while locked)
  S.entered = true;
  S.status = await api('status');
  $('#app').hidden = false;
  if (S.status.edition === 'customer' || S.status.mode === 'network') {
    $('#ov-kicker').textContent = 'Your wallet';
    $('#rail-preview').hidden = false;
  }
  if (S.status.mode === 'network') {
    $('#peers-wrap').hidden = false;
    $('#live-hint').textContent =
      'Off: this device sends no decoy traffic. On: it visits well-known sites a few pages at a time, as a person would, and discards the pages, so your own browsing blends in.';
  }
  renderSecurity();
  (await api('recentEvents')).forEach(addFeed);
  await refresh();
  window.umbra.on('event', addFeed);
  window.umbra.on('block', onBlock);
  window.umbra.on('mesh', onMesh);
  window.umbra.on('vpn', onVpn);
  refreshVpn();
  // (a block refreshes the screen as it arrives; the timer only fills in when none has for a while)
  setInterval(() => {
    if (performance.now() - lastRefresh >= 2400) refresh();
  }, 2500);
  startOrbit();
}

/* ================= locked screen ================= */
function showLock(locked) {
  S.locked = locked;
  $('#screenlock').hidden = !locked;
  $('#app').hidden = locked;
  $('#screenlock-pass').value = '';
  $('#screenlock-error').textContent = '';
  if (locked) {
    if (window.vpnPage) window.vpnPage.hide();
    $('#phrase-hide').click(); // nothing secret stays in the page
    $('#view-hide').click();
    $$('input[type=password]').forEach((x) => (x.value = ''));
    $('#screenlock-pass').focus();
  }
}
window.umbra.on('lock', ({ locked }) => locked && showLock(true));
$('#screenlock-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#screenlock-btn');
  btn.disabled = true;
  btn.textContent = 'Unlocking…';
  try {
    await api('unlockScreen', { password: $('#screenlock-pass').value });
    showLock(false);
    if (!S.entered) await enterApp();
    else {
      go(S.view);
      await refresh();
    }
  } catch (e) {
    $('#screenlock-error').textContent =
      e.message === 'wrong passphrase'
        ? "That passphrase doesn't unlock this wallet."
        : e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.';
    $('#screenlock-pass').select();
  } finally {
    btn.disabled = false;
    btn.textContent = 'Unlock';
  }
});

$$('.nav').forEach((b) => b.addEventListener('click', () => go(b.dataset.view)));
function go(view) {
  S.view = view;
  $$('.nav').forEach((b) => b.classList.toggle('on', b.dataset.view === view));
  $$('.view').forEach((v) => v.classList.toggle('on', v.id === 'view-' + view));
  if (view === 'ledger') renderLedger();
  if (view === 'browser' && window.browserPage) window.browserPage.show();
  if (view === 'mesh') {
    renderMesh();
    renderIsp();
  }
  // (the VPN page reads the tunnel's counters once a second, and only while it is open)
  if (window.vpnPage) {
    if (view === 'vpn') {
      loadStartup();
      loadProxy();
      refreshVpn();
      window.vpnPage.show();
    } else window.vpnPage.hide();
  }
}

// One request for the overview at a time. A block and the timer often ask within a moment of
// each other: the second asker waits for the answer already on its way, and one more request
// follows it only if something asked while it was out.
async function refresh() {
  if (refreshing) {
    refreshAgain = true;
    return;
  }
  if (S.locked) return;
  refreshing = true;
  lastRefresh = performance.now();
  try {
    S.overview = await api('overview');
  } catch (_) {
    return;
  } finally {
    refreshing = false;
    if (refreshAgain) {
      refreshAgain = false;
      setTimeout(refresh, 0);
    }
  }
  const o = S.overview;
  $('#rail-height').textContent = 'Block ' + nf0.format(o.height);
  $('#rail-chain').textContent = o.chainId;
  if (o.network) {
    const n = o.network;
    $('#rail-preview').textContent =
      n.bestPeerHeight > o.height + 1
        ? `Syncing: block ${nf0.format(o.height)} of ${nf0.format(n.bestPeerHeight)}`
        : o.light
          ? `Light wallet · ${n.peers.length} peer${n.peers.length === 1 ? '' : 's'}`
          : `${n.peers.length} peer${n.peers.length === 1 ? '' : 's'} · ${n.consensus.notVoting ? 'not voting' : 'round ' + Math.max(0, n.consensus.round)}`;
    // (a validator that signs nothing at the moment, and why: src/consensus/tendermint.js, _notVoting)
    $('#rail-preview').title = (!o.light && n.consensus && n.consensus.notVoting) || '';
    $('#faucet-panel').hidden = o.founder.isFounder || !/test|dev|preview/i.test(o.chainId || '');
    if (o.founder.isFounder) $('#ov-kicker').textContent = 'Founder wallet';
  }
  renderTrust(o.trust);
  $('#ov-balance').textContent = nf2.format(o.founder.balance);
  $('#ov-staked').textContent = o.founder.staked
    ? `${nf.format(o.founder.staked)} UMB staked · ${o.founder.isValidator ? 'validating' : 'below validator minimum'}`
    : 'Nothing staked yet';
  renderWallet();
  if (S.view === 'mesh') {
    renderMesh();
    renderIsp();
  }
}

/* A light wallet that was away too long needs a checkpoint from a source its user trusts. */
function renderTrust(t) {
  const box = $('#trust');
  box.hidden = !(t && (t.needsCheckpoint || t.pending));
  if (box.hidden) return;
  const last = new Date(t.until - t.windowMs).toLocaleDateString();
  $('#trust-text').textContent = t.pending
    ? t.problem
      ? `${t.problem}. You can enter another checkpoint.`
      : `Fetching block ${t.pending.split(':')[0]} from the network to start from…`
    : `${t.problem ? t.problem + '. ' : ''}This wallet last checked the chain on ${last}, longer ago than validators can be held to what they sign. To go on safely, enter a recent checkpoint from someone you trust who runs a node, or from the project's website.`;
}
$('#trust').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    renderTrust(await api('useCheckpoint', { checkpoint: $('#trust-cp').value }));
    $('#trust-cp').value = '';
  } catch (err) {
    toast(err.message);
  }
});

function onBlock(b) {
  const p = $('.pulse');
  p.classList.remove('beat');
  void p.offsetWidth;
  p.classList.add('beat');
  orbit.flare = performance.now();
  orbit.height = b.height;
  if (S.view === 'ledger') renderLedger(b.height);
  refresh();
}

function onMesh(t) {
  S.mesh = t.snapshot;
  const now = performance.now();
  for (const [a, b] of t.contacts) orbit.contacts.push({ a, b, born: now });
  if (orbit.contacts.length > 160) orbit.contacts.splice(0, orbit.contacts.length - 160);
  const st = S.mesh.stats;
  $('#st-loads').textContent = nf0.format(st.coverLoads);
  $('#st-enc').textContent = nf0.format(st.encounters);
  $('#st-tun').textContent = nf0.format(st.tunnelsOpened);
  $('#st-frames').textContent = nf0.format(st.framesVerified);
  renderTunnel();
}

function renderTunnel() {
  const me = S.mesh.clients.find((c) => c.local);
  const box = $('#ov-tunnel');
  if (me && me.tunnel) {
    box.classList.add('open');
    $('#ov-tunnel-text').textContent = me.tunnel.vpn
      ? `All your traffic is going through ${me.tunnel.hostId}, ${Math.ceil(me.tunnel.remaining / 1000)} s left.`
      : `Open through ${me.tunnel.hostId}, ${Math.ceil(me.tunnel.remaining / 1000)} s left. ${nf0.format(me.tunnel.bytes / 1024)} KB sent in padded frames.`;
    if (!box.dataset.total || box.dataset.session !== me.tunnel.sessionId) {
      box.dataset.total = me.tunnel.remaining;
      box.dataset.session = me.tunnel.sessionId;
    }
    $('#ov-tunnel-meter').style.width = ((100 * me.tunnel.remaining) / box.dataset.total).toFixed(1) + '%';
  } else {
    box.classList.remove('open');
    delete box.dataset.session;
    $('#ov-tunnel-text').textContent =
      me && me.sessions
        ? `Closed. Waiting for your cover node to meet a webhost again (${me.sessions} session${me.sessions > 1 ? 's' : ''} so far).`
        : 'Waiting for your cover node to meet a webhost.';
    $('#ov-tunnel-meter').style.width = '0%';
  }
}

/* ================= feed ================= */
function addFeed(e) {
  if (e.fine) return; // (each single step: in the console)
  if (e.kind === 'cover' && Math.random() < 0.6) return; // keep the feed readable
  const li = document.createElement('li');
  const t = new Date(e.t || Date.now());
  li.className = 'k-' + e.kind + (e.local ? ' mine' : '');
  li.innerHTML = `<time>${t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).slice(0, 8)}</time><span>${esc(e.text)}</span>`;
  const feed = $('#feed');
  feed.prepend(li);
  while (feed.children.length > 80) feed.lastChild.remove();
}

/* ================= wallet ================= */
const ALLOC_COLORS = ['#f4c04f', '#5a5480', '#b3a4ff'];
function renderWallet() {
  const o = S.overview;
  $('#w-address').textContent = o.founder.address;
  $('#w-balance').innerHTML = `${nf.format(o.founder.balance)} <span class="unit">UMB</span>`;
  $('#w-staked').innerHTML = `${nf.format(o.founder.staked)} <span class="unit">UMB</span>`;
  $('#w-unbonding').innerHTML = `${nf.format(o.founder.unbonding)} <span class="unit">UMB</span>`;
  // when the first of it comes back (unstaked coins wait: 21 days on a real network)
  const nx = o.founder.unbondingNext;
  $('#w-unbonding-when').hidden = !nx;
  if (nx)
    $('#w-unbonding-when').textContent =
      `${nf.format(nx.amount)} UMB returns ${nx.hours >= 1 ? `in ${aboutHours(nx.hours)}` : `in ${nf0.format(nx.blocks)} block${nx.blocks === 1 ? '' : 's'}`} (block ${nf0.format(nx.release)})`;
  $('#w-proposed').textContent = nf0.format(o.founder.blocksProposed);
  if (!$('#alloc-bar').children.length) {
    const total = o.allocation.reduce((t, a) => t + a.value, 0);
    $('#alloc-bar').innerHTML = o.allocation
      .map(
        (a, i) => `<span style="width:${((100 * a.value) / total).toFixed(2)}%;background:${ALLOC_COLORS[i]}"></span>`,
      )
      .join('');
    $('#alloc-key').innerHTML = o.allocation
      .map(
        (a, i) => `<li><i style="background:${ALLOC_COLORS[i]}"></i>${esc(a.label)} <b>${nf0.format(a.value)}</b></li>`,
      )
      .join('');
  }
  // (said before anyone stakes, not only after: what is staked takes this long to get back)
  const wait = `Unstaked UMB returns after ${unstakeWaitText(o.params)}.`;
  $('#stake-hint').textContent = o.founder.isValidator
    ? `You're a validator with ${(100 * (o.validators.find((v) => v.you) || { share: 0 }).share).toFixed(1)}% of stake. ${wait}`
    : `Stake at least ${nf0.format(o.params.minValidatorStake)} UMB${o.params.maxValidators ? ` (and be among the ${nf0.format(o.params.maxValidators)} largest stakes)` : ''} to become a validator and earn ${o.service ? +((o.params.blockReward * o.service.stakingPercent) / 100).toFixed(3) : o.params.blockReward} UMB per block you propose, plus fees. ${wait}`;
  {
    const wm = $('#webhost-min');
    if (wm && o.params.minWebhostStake) wm.textContent = nf0.format(o.params.minWebhostStake);
  }
  renderEarn(o);
  $('#wh-btn').textContent = o.founder.isWebhost ? 'Update endpoint' : 'Register webhost';
  const jail = o.founder.jailedUntil;
  $('#jail-box').hidden = jail === null || jail === undefined;
  if (jail !== null && jail !== undefined) {
    const left = jail - o.height;
    $('#jail-text').textContent =
      left > 0
        ? `Your validator is jailed for missing too many blocks, and lost 0.1% of its stake. You can unjail it in ${nf0.format(left)} blocks (block ${nf0.format(jail)}). Keep your node online to avoid this.`
        : 'Your validator is jailed for missing too many blocks. You can unjail it now; make sure your node stays online first.';
    $('#unjail-btn').disabled = left > 0;
  }
  if (o.founder.isValidator && o.founder.missed)
    $('#stake-hint').textContent +=
      ` You've missed ${o.founder.missed} block${o.founder.missed === 1 ? '' : 's'} in this ${o.liveness ? o.liveness.livenessWindow : 100}-block window.`;
  $('#live-cover').checked = o.liveCover;
  const pr = o.publicRoute;
  $('#pub-route').hidden = $('#pub-route-pick').hidden = !pr;
  if (pr) {
    $('#pub-route').textContent = publicRouteLine(pr);
    if (document.activeElement !== $('#pub-route-mode')) $('#pub-route-mode').value = pr.mode;
  }
}
/** What the private route does for payments that show this wallet's address, and what it is doing now. */
function publicRouteLine(pr) {
  if (pr.direct)
    return 'This node shows its peers which wallet runs it, as validators and webhosts do, so its payments leave the usual way.';
  if (pr.mode === 'off')
    return 'The nodes this wallet is linked to see which internet address a payment comes from. The private route hides that from them. The ledger shows sender, recipient and amount either way.';
  const n = [
    pr.waiting && `${pr.waiting} waiting to leave: keep the app open`,
    pr.onTheWay && `${pr.onTheWay} on the way`,
    pr.late && `${pr.late} not arrived, and not sent another way`,
  ].filter(Boolean);
  const now = n.length ? ` Now: ${n.join('; ')}.` : '';
  if (!pr.ready)
    return `No private route right now (${pr.why}). ${pr.mode === 'prefer' ? 'Payments go the usual way until there is one.' : 'Payments are not sent until there is one.'}${now}`;
  return `Payments go through a chance tunnel and webhosts, so the nodes this wallet is linked to do not see them leave. That takes about half a minute, and sometimes several minutes. The ledger still shows sender, recipient and amount.${now}`;
}
$('#pub-route-mode').addEventListener('change', async (ev) => {
  const box = ev.target;
  const mode = box.value;
  box.disabled = true;
  try {
    await api('setPublicRoute', { mode });
    toast(
      mode === 'off'
        ? 'Payments and stakes leave the usual way.'
        : mode === 'require'
          ? 'Payments and stakes leave by the private route only.'
          : 'Payments and stakes leave by the private route when there is one.',
    );
  } catch (e) {
    if (S.overview && S.overview.publicRoute) box.value = S.overview.publicRoute.mode;
    toast(e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.');
  } finally {
    box.disabled = false;
    box.blur();
  }
});

$$('form.panel').forEach((form) => {
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const action = ev.submitter && ev.submitter.value ? ev.submitter.value : form.dataset.action;
    const msg = $('.form-msg', form);
    const args = Object.fromEntries(new FormData(form));
    // a private address in Send: paid from the private balance (wallet-extra.js)
    if (action === 'send' && /^uz1/i.test(String(args.to || '').replace(/\s+/g, '')) && window.umbraSendPrivate)
      return whileBusy(form, () => window.umbraSendPrivate(form, args));
    if (form.dataset.busy) return undefined;
    return whileBusy(form, async () => {
      msg.className = 'form-msg';
      msg.textContent = 'Signing with ML-DSA…';
      try {
        const r = await api(action, args);
        const done = {
          send: 'Sent',
          stake: 'Staked',
          unstake: 'Unstaking',
          registerWebhost: 'Registered',
          addSite: 'Site added',
          requestFaucet: 'Requested',
        }[action];
        msg.className = 'form-msg ok';
        msg.textContent = r.routed
          ? `${done}. Transaction ${r.id.slice(0, 10)}… goes by the private route and is in a block within a minute or so. Keep the app open until it has left.`
          : r.id
            ? `${done}. Transaction ${r.id.slice(0, 10)}… will be in the next block.${action === 'unstake' && S.overview ? ` The UMB returns to your balance after ${unstakeWaitText(S.overview.params)}.` : ''}`
            : `${done}. If a faucet is online, test UMB arrives within a few blocks.`;
        form.reset();
      } catch (e) {
        msg.className = 'form-msg err';
        msg.textContent = e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.';
      }
    });
  });
});

$('#cover-intensity').addEventListener('change', async (e) => {
  try {
    await api('setLiveCover', { enabled: $('#live-cover').checked, intensity: e.target.value });
    if ($('#live-cover').checked) toast(`Decoy intensity set to ${e.target.value}.`);
  } catch (err) {
    toast(err.message.charAt(0).toUpperCase() + err.message.slice(1) + '.');
  }
  renderIsp();
});
['#isp-real', '#isp-target'].forEach((id) => $(id).addEventListener('input', () => renderIsp()));

async function renderIsp() {
  let v;
  try {
    v = await api('ispView', { realPerHour: +$('#isp-real').value || 0, target: +$('#isp-target').value });
  } catch (_) {
    return;
  }
  const pct = (x) => (x * 100).toFixed(x > 0.99 && x < 1 ? 1 : 0) + '%';
  $('#isp-hiding').textContent = v.exposedRealPerHour === 0 ? '100%' : pct(v.hiding);
  $('#isp-crowd').textContent = v.crowd === null ? 'not visible' : `${v.crowd.toFixed(1)} visits`;
  $('#isp-vpn').textContent = pct(v.measured.vpnShare);
  $('#isp-used').textContent = v.measured.hoursOn
    ? `${((v.measured.bytesPerHour || 0) / 1e6).toFixed(0)} MB an hour`
    : 'cover traffic off';
  const st = $('#isp-need');
  st.className = 'vpn-state' + (v.hiding >= v.target ? ' on' : '');
  if (v.exposedRealPerHour === 0)
    st.textContent =
      'Your real visits are all inside the system VPN, so the ISP sees none of them as site visits. The only cost is about ' +
      v.vpnOverheadPercent.toFixed(0) +
      '% tunnel overhead.';
  else
    st.textContent = `To keep ${pct(v.target)} of what your ISP sees as decoys you need about ${Math.ceil(v.decoysNeededPerHour)} decoy visits an hour: roughly ${(v.mbPerHourNeeded / 1000).toFixed(2)} GB an hour, ${v.gbPerDayNeeded.toFixed(0)} GB a day if left on all day (at a median page of ${v.pageMB.toFixed(1)} MB). ${v.hiding >= v.target ? 'You are there now.' : `Right now you're at ${pct(v.hiding)}.`} Turning on the system VPN lowers what's needed.`;
}

$('#live-cover').addEventListener('change', async (e) => {
  const on = e.target.checked;
  try {
    await api('setLiveCover', { enabled: on, intensity: $('#cover-intensity').value });
    toast(
      on
        ? 'Live cover traffic is on. This device now loads a listed site every 15–45 seconds.'
        : 'Live cover traffic is off.',
    );
  } catch (err) {
    e.target.checked = !on; // (it did not change)
    toast(err.message.charAt(0).toUpperCase() + err.message.slice(1) + '.');
  }
  renderIsp();
});

function toast(text) {
  const t = $('#toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.h);
  toast.h = setTimeout(() => {
    t.hidden = true;
  }, 4200);
}

/* ================= reward split ================= */
function renderEarn(o) {
  const v = o.service;
  if (!v) return;
  $('#split-stake').style.width = v.stakingPercent + '%';
  $('#split-host').style.width = v.webhostPercent + '%';
  const r = o.params.blockReward;
  $('#split-text').textContent =
    `Every block pays ${r} UMB from the reserve: ${+((r * v.stakingPercent) / 100).toFixed(3)} UMB (${v.stakingPercent}%) to the validator who made it, and ${+((r * v.webhostPercent) / 100).toFixed(3)} UMB (${v.webhostPercent}%) into the webhost pool. Each period of ${nf0.format(v.epochBlocks)} blocks, the pool is shared between webhosts by the customers they served: every customer whose wallet holds at least ${nf0.format(v.minBalance)} UMB counts once, split across the webhosts it used. Customers sign a receipt automatically when a tunnel closes. ${nf0.format(v.blocksLeft)} blocks left in this period.`;
  $('#e-pool').textContent = v.pool === null ? 'full nodes only' : nf.format(v.pool) + ' UMB';
  $('#e-cust').textContent = v.customers === null ? '–' : nf0.format(v.customers);
  $('#e-mine').textContent = o.founder.isWebhost
    ? `${nf0.format(v.myCustomers)}${v.pendingReceipts ? ` (+${v.pendingReceipts} to claim)` : ''}`
    : 'not a webhost';
  $('#e-last').textContent = v.earnings && v.earnings.last ? `${nf.format(v.earnings.last.amount)} UMB` : '–';
}

/* ================= system-wide VPN ================= */
const regionNames = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;
/** Where the tunnel comes out, in words: the country its webhost states, or the webhost's label. */
function vpnPlace(v) {
  let name = null;
  if (regionNames && typeof v.country === 'string' && /^[A-Z]{2}$/.test(v.country)) {
    try {
      name = regionNames.of(v.country);
    } catch (_) {
      name = null;
    }
  }
  if (v.entry) return `two webhosts${name ? `, the second in ${name}` : ''}`;
  return name ? `a webhost in ${name}` : `webhost ${v.via || ''}`.trim();
}

/* Only the newest answer is drawn: one that was asked for before the switch was pressed, or before
   the VPN changed by itself, would put the switch back to what it was. */
S.vpnAsked = 0;
async function refreshVpn() {
  const n = ++S.vpnAsked;
  let v;
  try {
    v = await api('vpnStatus');
  } catch (e) {
    v = { available: false, reason: e.message };
  }
  if (n === S.vpnAsked) renderVpn(v);
}
/* (what the VPN says when it changes has the tunnel in it, and not the choices around it) */
function onVpn(v) {
  if (S.vpnLast && S.vpnLast.available) renderVpn({ ...S.vpnLast, ...v });
  refreshVpn();
}

function renderVpn(v) {
  if (!v) return;
  S.vpnLast = v;
  const turning = S.vpnTurning; // 'on' or 'off' from the press of the switch until it is done
  if (window.vpnPage) window.vpnPage.status(v);
  const st = $('#vpn-state'),
    on = $('#vpn-on'),
    hint = $('#vpn-hint'),
    inst = $('#vpn-install');
  st.className = 'vpn-state';
  // (the leak check is about the system VPN: offered where there is one)
  $('#vpn-check').hidden = v.available === false || v.supported === false;
  if (v.available === false || v.supported === false) $('#vpn-fw').hidden = true;
  if (v.available === false) {
    on.disabled = true;
    $('#vpn-kill').disabled = $('#vpn-two').disabled = true;
    hopsShow();
    inst.hidden = true;
    hint.hidden = false;
    st.textContent = 'Available on a live network';
    hint.textContent =
      v.reason || 'The system VPN routes your traffic through real webhost servers, so it needs network mode.';
    return;
  }
  if (v.supported === false) {
    on.disabled = true;
    $('#vpn-kill').disabled = $('#vpn-two').disabled = $('#vpn-pad').disabled = true;
    hopsShow();
    hint.hidden = false;
    st.textContent = 'Not available on this operating system yet';
    hint.textContent = 'The system-wide VPN works on Windows, macOS and Linux. Chance tunnels still run.';
    return;
  }
  on.disabled = false;
  $('#vpn-kill').disabled = $('#vpn-two').disabled = $('#vpn-pad').disabled = !!v.enabled || !!turning;
  if (v.enabled) $('#vpn-two').checked = !!v.twoHop;
  else if (!S.vpnHops && v.oneHop !== undefined) $('#vpn-two').checked = !v.oneHop; // (as it was last time)
  if (v.oneHop !== undefined) S.vpnHops = true;
  if (v.enabled) $('#vpn-pad').checked = !!v.pad;
  if (v.enabled) $('#vpn-three').checked = !!v.threeHop;
  $('#vpn-three').disabled = !!v.enabled || !!turning;
  hopsShow();
  renderVpnMore(v);
  on.checked = turning ? turning === 'on' : !!v.enabled;
  // from the press until the first tunnel stands: "Connecting…", which another press ends
  const there = v.state === 'connected' || v.state === 'switching';
  const connecting = turning === 'on' || (!turning && !!v.enabled && !there && v.state !== 'error');
  on.setAttribute('aria-busy', String(connecting || turning === 'off'));
  const look = connecting ? 'connecting' : turning === 'off' ? 'leaving' : !v.enabled ? 'off' : there ? 'on' : 'bad';
  const dial = $('.vp-power');
  dial.dataset.look = look;
  dial.dataset.sub = {
    off: 'press to start',
    connecting: 'press to cancel',
    on: 'press to stop',
    bad: 'press to stop',
    leaving: '',
  }[look];
  $('.nav[data-view=vpn]').dataset.look = look;
  // (connected: vpn-page.js counts the tunnel's time there)
  if (look !== 'on' || !/^next in/.test($('#vp-dial-sub').textContent))
    $('#vp-dial-sub').textContent = dial.dataset.sub;
  $('#vpn-is-on').textContent = connecting ? 'Connecting' : there ? 'Connected' : 'Problem';
  $('#vpn-is-off').textContent = turning ? 'Stopping' : 'Connect';
  $('#vpn-title').textContent = {
    off: 'VPN is off',
    connecting: 'Connecting',
    on: v.state === 'switching' ? 'Changing webhost' : 'VPN is on',
    bad: 'VPN has a problem',
    leaving: 'Turning off',
  }[look];
  if (v.enabled) $('#vpn-kill').checked = !!v.killSwitch; // (off: as it was chosen for the next time)
  const missing = v.probe && v.probe.helper === false;
  // the firewall next to the tunnel (Linux): on, or what is missing for it
  const fw = v.firewall || {};
  const fwLine = $('#vpn-fw');
  const why = String(fw.reason || '');
  const old = !missing && !fw.available && why === 'old-helper';
  let fwText = missing
    ? ''
    : fw.on
      ? '' // (said on the page itself, under "Around the tunnel")
      : fw.available
        ? ''
        : old
          ? 'The VPN helper on this computer is from before the firewall. Install it again to block the internet from the moment the kill switch is on, keep DNS inside the tunnel, and stop a network from routing traffic around it.'
          : /nft/.test(why)
            ? 'No firewall next to the tunnel: nftables is not installed (Ubuntu: sudo apt install nftables). Without it the kill switch blocks between tunnels only, and DNS can go to your router.'
            : /Linux/.test(why)
              ? 'On this operating system the VPN works on routes alone: the kill switch blocks between tunnels, not before the first one.'
              : why
                ? `No firewall next to the tunnel: ${why}.`
                : '';
  const tooOld = !missing && !old && v.helperVersion && v.helperVersion < 4;
  const gap = !missing && !tooOld && v.helperVersion && v.helperVersion < 8;
  if (tooOld)
    fwText =
      'The VPN helper on this computer is from before 1.11.0. With the kill switch on, only the first tunnel after turning the VPN on may carry traffic. Update it below.';
  if (gap)
    fwText =
      v.platform === 'win32' && v.helperVersion < 6
        ? 'A newer VPN helper is available: its firewall also checks every packet as it leaves, and it runs three circuits at once. Update it below.'
        : 'A newer VPN helper is available: it runs three circuits at once, so no exit sees every website you open. Update it below.';
  fwLine.textContent = fwText;
  fwLine.hidden = !fwText;
  // (S.vpnHelperOld: the helper cannot count yet what the VPN page shows, see vpn-page.js)
  // (helperVersion under 4: it cannot change webhosts with the kill switch on)
  // (under 5: it cannot send DNS to this app's own server; Windows needs no help with that)
  // (6: Windows, its firewall looks at every packet; Linux, an older one cannot take the next webhost's key)
  // (8: three circuits on every system; an older one still works, with one circuit)
  const needs = 8;
  const stale = old || !!S.vpnHelperOld || (!missing && v.helperVersion && v.helperVersion < needs);
  inst.hidden = !missing && !stale;
  // (repairs: a missing helper has its button above; WireGuard's own is for Windows, where it can be missing too)
  const win = v.platform === 'win32';
  $('#vpn-fix-opt').hidden = false;
  $('#vpn-fix-helper').hidden = missing;
  $('#vpn-fix-wg').hidden = !win;
  for (const b of ['#vpn-fix-helper', '#vpn-fix-wg']) $(b).disabled = !!v.enabled || !!S.vpnFixing;
  $('#vpn-fix-note').textContent = v.enabled
    ? 'Turn the VPN off to use this.'
    : win
      ? 'Windows asks for an administrator. WireGuard is repaired in place, so tunnels of your own stay; if a new copy is needed, it comes from wireguard.com, from your own address.'
      : 'Asks for your administrator password once.';
  inst.textContent = stale && !missing ? 'Update VPN helper' : 'Install VPN helper';
  if (missing)
    hint.textContent =
      v.platform === 'win32'
        ? 'The VPN helper is not installed yet. First press "Reinstall WireGuard" below if WireGuard for Windows is not on this computer (or get it from wireguard.com/install), then press "Install VPN helper". Windows asks for an administrator once.'
        : 'The VPN helper is not installed yet. It needs WireGuard tools (Ubuntu: sudo apt install wireguard-tools · macOS: brew install wireguard-tools), then your administrator password once.';
  else if (v.probe && v.probe.wireguard === false)
    hint.textContent =
      'WireGuard for Windows is missing. Press "Reinstall WireGuard" below, or get it from wireguard.com/install. Then turn the VPN on.';
  // (how it all works is at the foot of the page: here only what is in the way)
  hint.hidden = !missing && !(v.probe && v.probe.wireguard === false);
  const text =
    {
      off: 'Your traffic goes out directly, from your own address.',
      waiting:
        fw.on && fw.armed
          ? "The kill switch blocks the internet until the first tunnel opens. Umbra's own links stay open to find a webhost."
          : v.killSwitch
            ? 'Looking for a webhost.'
            : 'Looking for a webhost. Until one is found everything leaves directly, from your own address: the kill switch is off.',
      connected: `Everything this computer sends leaves through ${vpnPlace(v)}. Umbra's own links and payments that show your address stay outside it.`,
      switching: `Nothing leaves this computer until the next tunnel opens, for a minute at most. After that traffic would go out directly, because the kill switch is off.`,
      blocked:
        "The kill switch blocks the internet until the next tunnel opens. Umbra's own links stay open to find it.",
      error: `${(v.error || 'Something went wrong').replace(/^./, (c) => c.toUpperCase())}.`.replace('..', '.'),
    }[v.state] || 'Off.';
  if (turning) {
    st.textContent =
      turning === 'on'
        ? 'Putting the kill switch up and looking for a webhost. This can take a minute.'
        : 'Closing the tunnel and opening the direct way out again.';
    return;
  }
  st.textContent = text;
  if (v.state === 'connected' && v.decoy) st.textContent += ' A decoy tunnel runs beside it.';
  if (v.state === 'connected') st.classList.add('on');
  if (v.state === 'error') st.classList.add('bad');
}

/* ---------- the start of the session (src/app/always-on.js) ---------- */
function renderStartup(v) {
  $('#vpn-start-opt').hidden = !v;
  $('#gate-hold').hidden = !(v && v.holding);
  if (!v) return;
  $('#start-login').checked = v.login;
  $('#start-hold').checked = v.hold;
  $('#start-note').textContent = !v.hold
    ? 'With "always on", Umbra holds everything back as soon as it opens, and turns the VPN on by itself once you unlock it.'
    : v.why
      ? `Not working now: ${v.why}.`
      : v.login
        ? 'Not covered: the seconds until Umbra has opened, and the time after you close it.'
        : 'This starts when Umbra opens. Tick "Open Umbra when you sign in" too, so that you don\'t have to think of it.';
}
function renderProxy(v) {
  $('#prog-on').checked = v.on;
  $('#prog-note').textContent = v.on
    ? v.port
      ? `In a program's settings choose a SOCKS5 proxy at 127.0.0.1, port ${v.port}, and "proxy DNS" if it has that. It then goes through two webhosts${v.region ? ` (seen in ${v.region})` : ''}; everything else goes as before.`
      : 'Not running.'
    : 'For when one program should go through webhosts and the rest of the computer should not.';
}
const loadProxy = () => api('programProxy').then(renderProxy, () => {});
$('#prog-on').addEventListener('change', async (e) => {
  try {
    renderProxy(await api('setProgramProxy', { on: e.target.checked }));
  } catch (err) {
    $('#vpn-more-msg').className = 'form-msg err';
    $('#vpn-more-msg').textContent = err.message;
    loadProxy();
  }
});
const loadStartup = () => api('startup').then(renderStartup, () => renderStartup(null));
for (const [id, key] of [
  ['#start-login', 'login'],
  ['#start-hold', 'hold'],
])
  $(id).addEventListener('change', async (e) => {
    const msg = $('#vpn-more-msg');
    msg.className = 'form-msg';
    msg.textContent = '';
    try {
      renderStartup(await api('setStartup', { [key]: e.target.checked }));
    } catch (err) {
      msg.className = 'form-msg err';
      msg.textContent = err.message;
      loadStartup();
    }
  });
$('#gate-online').addEventListener('click', async () => {
  try {
    renderStartup(await api('letOnline'));
  } catch (e) {
    $('#gate-error').textContent = e.message;
  }
});
$('#vpn-stay').addEventListener('change', async (e) => {
  try {
    await api('setVpnStay', { on: e.target.checked });
  } catch (err) {
    $('#vpn-more-msg').className = 'form-msg err';
    $('#vpn-more-msg').textContent = err.message;
  }
  e.target.blur();
  refreshVpn();
});
window.umbra.on('startup', renderStartup);
loadStartup();

/** The switches below the VPN: who learns which names are looked up, trackers, and who pays. */
function renderVpnMore(v) {
  const set = (id, value) => {
    const el = $(id);
    if (document.activeElement !== el && value !== undefined) el.value = value;
  };
  const n = v.names;
  $('#vpn-dns').disabled = $('#vpn-block').disabled = !n;
  if (n) {
    set('#vpn-dns', n.mode);
    set('#vpn-block', n.block ? 'yes' : 'no');
  }
  const here = v.enabled && v.ownDns;
  $('#vpn-dns-note').textContent = !n
    ? "This app's own DNS is switched off in network.json."
    : v.enabled && !here && v.dnsWhy
      ? `Not in use: ${v.dnsWhy}. Names are looked up through the tunnel instead, and your webhost can read them.`
      : n.mode === 'off'
        ? 'Your webhost sees no names; the DNS server sees them all, from your webhost’s address.'
        : `The first webhost knows who asks and not what, the second what and not who.${here && n.asked ? ` ${nf0.format(n.split)} asked that way, ${nf0.format(n.tunnel)} over HTTPS, ${nf0.format(n.remembered)} remembered.` : ''}`;
  $('#vpn-block-note').textContent =
    n && n.block && v.enabled && !here
      ? `Not in use${v.dnsWhy ? `: ${v.dnsWhy}` : ' yet'}. Ads and trackers load as usual.`
      : n && n.block
        ? `Known ad servers and trackers get no answer while the VPN is on, in every program.${here && n.blocked ? ` ${nf0.format(n.blocked)} refused so far.` : ''} If a page breaks, switch this off. Ads a site serves itself, as YouTube does, still show.`
        : 'Ads and trackers load as usual.';
  const c = v.countries;
  $('#vpn-cc-opt').hidden = !c;
  if (c) {
    const names = new Intl.DisplayNames(['en'], { type: 'region' });
    const name = (cc) => {
      try {
        return names.of(cc) || cc;
      } catch (_) {
        return cc;
      }
    };
    const sel = $('#vpn-cc');
    if (document.activeElement !== sel) {
      const list = c.want && !c.list.some((x) => x.cc === c.want) ? [...c.list, { cc: c.want, n: 0 }] : c.list;
      sel.replaceChildren(
        ...[{ cc: '', text: 'Any country' }, ...list.map((x) => ({ cc: x.cc, text: `${name(x.cc)} (${x.n})` }))].map(
          (x) => {
            const o = document.createElement('option');
            o.value = x.cc;
            o.textContent = x.text;
            return o;
          },
        ),
      );
      sel.value = c.want || '';
    }
    $('#vpn-cc-note').textContent = !c.want
      ? 'In brackets: how many webhosts say they are there.'
      : c.seen === c.want
        ? `Checked: websites see you in ${name(c.want)}.`
        : v.enabled && v.why
          ? `${v.why[0].toUpperCase()}${v.why.slice(1)}. The VPN waits rather than use another country.`
          : 'Umbra checks this once a tunnel is up, by asking Cloudflare from inside it, and leaves a webhost that is somewhere else.';
  }
  $('#vpn-stay-opt').hidden = v.stay === undefined;
  if (document.activeElement !== $('#vpn-stay')) $('#vpn-stay').checked = !!v.stay;
  $('#vpn-stay-note').textContent = v.stay
    ? 'Tunnels still change every few minutes, but end at the same webhost while it can be reached. It sees more of what you open, and websites can tell your visits belong together.'
    : 'Websites see another address every few minutes. That says less about you, but some sign you out for it.';
  $('#vpn-steady-opt').hidden = v.steady === undefined;
  if (v.steady !== undefined) {
    set('#vpn-steady', String(v.steady));
    const gb = Math.round(v.steady * 10.8);
    $('#vpn-steady-note').textContent = v.steady
      ? `Your provider sees the same amount all the time while the VPN is on, whatever you do. It uses about ${gb} GB a day each way, and the VPN is no faster than ${v.steady} Mbit/s. It needs webhosts on 1.15.0 or later.`
      : 'Send the same amount all the time while the VPN is on, so that nobody watching your line can tell when you are active. It is slow and uses a lot of data: about 11 GB a day each way for each Mbit/s.';
  }
  const d = v.data;
  $('#vpn-data-opt').hidden = !d;
  if (d) {
    const sel = $('#vpn-data');
    if (![...sel.options].some((o) => +o.value === d.limitGb)) {
      const o = document.createElement('option');
      o.value = d.limitGb;
      o.textContent = `${d.limitGb} GB`;
      sel.append(o);
    }
    set('#vpn-data', String(d.limitGb));
    $('#vpn-data-note').textContent =
      'This wallet keeps up fake sessions that look like the VPN: two while it is off, and one as a decoy beside it while it is on, so there are always two. That makes it harder to tell from outside when you use the VPN, and through whom. If the wallet is open all day they use about 2.8 GB a day with the VPN off, and 1.4 GB with it on.' +
      (!d.limitGb
        ? ''
        : d.held
          ? ` Near today's limit (${d.usedGb.toFixed(1)} GB used): they are paused until midnight UTC.`
          : ` They pause near the limit; Umbra has used ${d.usedGb.toFixed(1)} GB today.`);
  }
  const p = v.pay;
  if (!p) return;
  set('#vpn-pay', p.mode);
  for (const o of $('#vpn-pay').options) if (o.value === 'separate') o.disabled = !p.possible && p.mode !== 'separate';
  $('#vpn-pay-note').textContent =
    p.mode === 'none'
      ? 'Nothing about your tunnels goes on the chain, and webhosts earn nothing for carrying them.'
      : p.mode === 'separate'
        ? p.ready
          ? `Receipts are signed by ${p.address.slice(0, 14)}…, which nothing on the chain ties to this wallet. Another one takes over about once a month.`
          : `Not signing yet: ${p.why}.`
        : `The chain shows which webhosts this wallet used, by the hour.${p.possible ? ` A separate account hides that: it keeps ${nf0.format(p.amount)} of your UMB.` : ' A separate account needs private payments, which this network has not voted in yet.'}`;
}
for (const [id, call] of [
  ['#vpn-dns', (x) => api('setVpnDns', { mode: x })],
  ['#vpn-block', (x) => api('setVpnDns', { block: x === 'yes' })],
  ['#vpn-pay', (x) => api('setVpnPay', { mode: x })],
  ['#vpn-cc', (x) => api('setVpnCountry', { cc: x || null })],
  ['#vpn-data', (x) => api('setDataLimit', { gb: +x })],
  ['#vpn-steady', (x) => api('setVpnSteady', { mbit: +x })],
])
  $(id).addEventListener('change', async (e) => {
    const msg = $('#vpn-more-msg');
    msg.className = 'form-msg';
    msg.textContent = '';
    try {
      await call(e.target.value);
    } catch (err) {
      msg.className = 'form-msg err';
      msg.textContent = err.message;
    }
    e.target.blur();
    refreshVpn();
  });

$('#vpn-on').addEventListener('change', async (e) => {
  const msg = $('#vpn-msg');
  msg.className = 'form-msg';
  msg.textContent = '';
  const want = e.target.checked;
  const mine = (S.vpnPress = (S.vpnPress || 0) + 1);
  S.vpnTurning = want ? 'on' : 'off';
  S.vpnAsked++;
  if (S.vpnLast) renderVpn(S.vpnLast);
  try {
    const v = await (want
      ? api('vpnEnable', {
          killSwitch: $('#vpn-kill').checked,
          twoHop: $('#vpn-two').checked,
          threeHop: $('#vpn-two').checked && $('#vpn-three').checked,
          pad: $('#vpn-pad').checked,
        })
      : api('vpnDisable'));
    if (mine !== S.vpnPress) return; // (cancelled meanwhile: the later press says how it ends)
    S.vpnTurning = null;
    renderVpn({ ...S.vpnLast, ...v });
  } catch (err) {
    if (mine !== S.vpnPress) return;
    S.vpnTurning = null;
    if (S.vpnLast) renderVpn(S.vpnLast);
    msg.className = 'form-msg err';
    msg.textContent = err.message === 'helper-missing' ? 'Install the VPN helper first.' : err.message;
    window.umbraConsole.add({ kind: 'error', text: `The VPN was not turned on: ${msg.textContent}` });
  }
  refreshVpn();
});
// (while it is being turned off there is nothing to cancel)
$('#vpn-on').addEventListener('click', (e) => {
  if (S.vpnTurning === 'off') e.preventDefault();
});

$('#vpn-install').addEventListener('click', async () => {
  const msg = $('#vpn-msg');
  msg.className = 'form-msg';
  msg.textContent = 'Waiting for your administrator password…';
  try {
    await api('vpnInstallHelper');
    msg.className = 'form-msg ok';
    msg.textContent = 'VPN helper installed. Turn the system VPN off and on again to use it.';
  } catch (err) {
    msg.className = 'form-msg err';
    msg.textContent = err.message;
  }
  refreshVpn();
});

for (const [id, what, name] of [
  ['#vpn-fix-helper', 'helper', 'the VPN helper'],
  ['#vpn-fix-wg', 'wireguard', 'WireGuard'],
])
  $(id).addEventListener('click', async () => {
    const msg = $('#vpn-fix-msg');
    S.vpnFixing = true;
    for (const b of ['#vpn-fix-helper', '#vpn-fix-wg']) $(b).disabled = true;
    msg.className = 'form-msg';
    msg.textContent = `Reinstalling ${name}. Say yes when you are asked for an administrator; it can take a few minutes…`;
    try {
      const { said } = await api('vpnRepair', { what });
      msg.className = 'form-msg ok';
      msg.textContent = /Restart/.test(said) ? said : `${said} You can turn the VPN on now.`;
    } catch (err) {
      msg.className = 'form-msg err';
      msg.textContent = err.message;
    }
    S.vpnFixing = false;
    refreshVpn();
  });

/* "Find the problem": what is wrong, and a button for each thing that Umbra can set right */
async function findProblems(after = '') {
  const btn = $('#vpn-find');
  const msg = $('#vpn-find-msg');
  btn.disabled = true;
  msg.className = 'form-msg';
  msg.textContent = after || 'Looking…';
  try {
    const list = await api('vpnProblems');
    $('#vpn-found').replaceChildren(
      ...list.map((x) => {
        const li = document.createElement('li');
        const h = document.createElement('b');
        const p = document.createElement('p');
        h.textContent = x.title;
        p.textContent = x.text;
        li.append(h, p);
        if (x.fix) {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn btn-quiet';
          b.textContent = x.fix.label;
          b.addEventListener('click', () => fixProblem(x.fix, b));
          li.append(b);
        }
        return li;
      }),
    );
    if (!after)
      msg.textContent = list.length
        ? ''
        : 'Nothing is wrong that Umbra can see. If a website still does not load, use "Check for leaks" above.';
  } catch (err) {
    msg.className = 'form-msg err';
    msg.textContent = err.message;
  }
  btn.disabled = false;
}
async function fixProblem(fix, b) {
  const msg = $('#vpn-find-msg');
  if (fix.id === 'on') {
    // the switch above, with the choices made there
    $('#vpn-found').replaceChildren();
    msg.textContent = '';
    if (!$('#vpn-on').checked) $('#vpn-on').click();
    return;
  }
  for (const x of $$('#vpn-found button')) x.disabled = true;
  $('#vpn-find').disabled = S.vpnFixing = true;
  msg.className = 'form-msg';
  msg.textContent = `${fix.label}: working on it. Say yes if you are asked for an administrator…`;
  b.textContent = 'Working…';
  try {
    const { said } = await api('vpnFix', { id: fix.id });
    msg.className = 'form-msg ok';
    msg.textContent = said;
    S.vpnFixing = false;
    refreshVpn();
    await findProblems(said);
  } catch (err) {
    S.vpnFixing = false;
    refreshVpn();
    await findProblems(' ');
    msg.className = 'form-msg err';
    msg.textContent = err.message;
  }
}
$('#vpn-find').addEventListener('click', () => findProblems());
$('#vpn-help').addEventListener('click', () => {
  $('#vpn-fix-opt').scrollIntoView({
    block: 'start',
    behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
  });
  $('#vpn-find').focus({ preventScroll: true });
  findProblems();
});

/* "Is anything getting out around the VPN?" (src/vpn/leakcheck.js): one finding a row */
const LEAK_WORD = { ok: 'Clear', warn: 'Weak spot', bad: 'Leak', info: 'Note' };
function renderLeaks(r) {
  const box = $('#vpn-leaks'),
    list = $('#vpn-leak-list'),
    sum = $('#vpn-leak-sum');
  const bad = r.checks.filter((c) => c.status === 'bad').length;
  const warn = r.checks.filter((c) => c.status === 'warn').length;
  sum.className = 'vpn-state' + (bad ? ' bad' : r.worst === 'ok' ? ' on' : '');
  sum.textContent = bad
    ? `${bad} thing${bad === 1 ? ' is' : 's are'} getting out around the VPN.`
    : !r.connected && !r.blocked
      ? 'No tunnel is up, so there is nothing to compare against yet. This is what goes out now.'
      : warn
        ? `Nothing is leaking. ${warn} thing${warn === 1 ? '' : 's'} could be tighter.`
        : r.blocked
          ? 'Nothing is getting out: the kill switch is holding.'
          : 'Nothing is getting out around the tunnel.';
  list.replaceChildren(
    ...r.checks.map((c) => {
      const li = document.createElement('li');
      li.className = `leak leak-${c.status}`;
      const mark = document.createElement('span');
      mark.className = 'leak-mark';
      mark.textContent = LEAK_WORD[c.status] || '';
      const body = document.createElement('div');
      for (const [cls, text] of [
        ['leak-title', c.title],
        ['leak-detail', c.detail],
        ['leak-fix', c.fix ? `What to do: ${c.fix}` : ''],
      ]) {
        if (!text) continue;
        const p = document.createElement('p');
        p.className = cls;
        p.textContent = text;
        body.append(p);
      }
      li.append(mark, body);
      return li;
    }),
  );
  box.hidden = false;
}

$('#vpn-check').addEventListener('click', async (e) => {
  const msg = $('#vpn-check-msg');
  const btn = e.currentTarget;
  btn.disabled = true;
  msg.className = 'form-msg';
  msg.textContent = 'Checking: DNS, IPv6, and the address websites see…';
  try {
    renderLeaks(await api('vpnCheck'));
    msg.textContent = '';
  } catch (err) {
    msg.className = 'form-msg err';
    msg.textContent = err.message;
  }
  btn.disabled = false;
});

$('#unjail-btn').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const r = await api('unjail');
    toast(`Unjail sent. Transaction ${r.id.slice(0, 10)}… will be in the next block.`);
  } catch (e) {
    toast(e.message);
    btn.disabled = false; // (sent: the next reading of the wallet says when it may be pressed again)
  }
});

/* ================= mesh tables ================= */
function renderMesh() {
  const m = S.mesh,
    o = S.overview;
  if (!o) return;
  if (o.network) {
    const vals = new Set(o.validators.map((v) => v.address)),
      hosts = new Set(o.webhosts.map((w) => w.address));
    $('#peer-count').textContent =
      `${o.network.peers.length} connected · your node ${short(o.network.nodeId, 12)} ${o.network.listening ? 'listening on port ' + o.network.port : 'connects out only'}`;
    $('#t-peers').innerHTML = o.network.peers.length
      ? o.network.peers
          .map((p) => {
            const role =
              [vals.has(p.wallet) && 'validator', hosts.has(p.wallet) && 'webhost'].filter(Boolean).join(', ') ||
              (p.wallet ? 'wallet' : 'node');
            return `<tr><td class="code">${esc(short(p.id, 12))}</td><td>${esc(p.host)}${p.port ? ':' + esc(p.port) : ''}</td><td class="num">${nf0.format(p.height || 0)}</td><td>${esc(role)}</td><td>${p.inbound ? 'inbound' : 'outbound'}</td></tr>`;
          })
          .join('')
      : '<tr><td colspan="5" class="muted">No peers yet. Check the seeds in network.json and your internet connection.</td></tr>';
  }
  if (!m) return;
  $('#t-hosts').innerHTML = m.hosts
    .map((h) => {
      const you = h.address === o.founder.address;
      return `<tr class="${you ? 'me' : ''}"><td>${esc(h.id)}${you ? '<span class="tag">you</span>' : ''}</td><td class="code">${esc(h.endpoint)}</td><td class="num">${+h.peers || 0}</td><td class="num">${+h.encounters || 0}</td></tr>`;
    })
    .join('');
  $('#t-clients').innerHTML = m.clients
    .map(
      (
        c,
      ) => `<tr class="${c.local ? 'me' : ''}"><td>${esc(c.id)}${c.local ? '<span class="tag">you</span>' : ''}</td><td>${esc(c.coverId)}</td>
    <td>${c.tunnel ? `<span class="tun-open">via ${esc(c.tunnel.hostId)}, ${Math.ceil(c.tunnel.remaining / 1000)} s</span>` : '<span class="tun-idle">waiting</span>'}</td><td class="num">${+c.sessions || 0}</td></tr>`,
    )
    .join('');
  const sites = o.sites;
  $('#site-count').textContent = `${sites.length} sites`;
  if ($('#sites').dataset.n !== String(sites.length)) {
    $('#sites').dataset.n = sites.length;
    $('#sites').innerHTML = sites
      .map(
        (s) =>
          `<li>${esc(s.url.replace(/^https?:\/\//, ''))}${s.addedBy !== 'genesis' ? `<small>block ${esc(s.height)}</small>` : ''}</li>`,
      )
      .join('');
  }
}

/* ================= ledger ================= */
/** How long ago, in the largest unit that fits: "12 s", "5 min", "3 h", "11 d". */
function ageText(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 120) return `${s} s`;
  if (s < 7200) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 3600)} h`;
  return `${nf0.format(Math.round(s / 86400))} d`;
}
// (blocks come every few seconds and each redraws the list: only the newest answer is drawn)
let ledgerAsked = 0;
let blockAsked = 0;
async function renderLedger(freshHeight) {
  const n = ++ledgerAsked;
  let blocks;
  try {
    blocks = await api('blocks', { limit: 40 });
  } catch (_) {
    return; // (locked, or closing: the next block draws it)
  }
  if (n !== ledgerAsked) return;
  const now = Date.now();
  $('#l-meta').textContent =
    S.overview && S.overview.light
      ? `Light wallet: ${nf0.format(S.overview.height)} headers verified · ${(S.overview.storage.bytes / 1024).toFixed(0)} KB stored`
      : `${S.overview ? nf0.format(S.overview.height + 1) : ''} blocks · one every ${S.overview ? S.overview.blockMs / 1000 : 4} s · ${S.overview ? S.overview.mempool : 0} waiting · ${S.overview ? (S.overview.storage.bytes / 1048576).toFixed(1) : 0} MB database${S.overview && S.overview.storage.signaturesRemovedBelow ? ` · signatures removed below #${nf0.format(S.overview.storage.signaturesRemovedBelow)}` : ''}`;
  $('#t-blocks').innerHTML = blocks
    .map((b) => {
      const you = S.overview && b.proposer === S.overview.founder.address;
      return `<tr data-h="${+b.height}" class="${b.height === S.selectedBlock ? 'sel' : ''} ${b.height === freshHeight ? 'fresh' : ''} ${you ? 'me' : ''}">
      <td class="num">${nf0.format(b.height)}</td><td class="code">${esc(String(b.hash).slice(0, 16))}…</td>
      <td class="code">${b.proposer === 'genesis' ? 'genesis' : esc(short(b.proposer, 12))}${you ? '<span class="tag">you</span>' : ''}</td>
      <td class="num">${+b.txCount || 0}</td><td class="num">${ageText(now - b.timestamp)}</td></tr>`;
    })
    .join('');
  $$('#t-blocks tr').forEach((tr) => tr.addEventListener('click', () => showBlock(+tr.dataset.h)));
  if (S.selectedBlock == null && blocks.length) showBlock(blocks[0].height);
}

/**
 * A hash lock, its claim or its refund (core/htlc.js). A claim or refund names only the lock;
 * whom it pays is shown when this wallet knows the lock (t.to and t.amount are then set).
 */
function hashLockRow(t) {
  const d = t.data || {};
  const lock = d.lock ? `lock ${esc(short(d.lock, 14))}` : 'lock unknown';
  const tail = `fee ${esc(t.fee)} · nonce ${esc(t.nonce)}`;
  if (t.type === 'htlc_lock')
    return `<div class="tx"><b>hash lock</b>
      <span class="muted">${nf.format(t.amount)} UMB set aside by ${esc(short(t.from, 14))} for ${esc(short(t.to, 14))}</span>
      <span>waits for its secret until block ${nf0.format(d.until)}, then goes back to the sender · ${lock} · hash ${esc(String(d.hash).slice(0, 16))}… · ${tail}</span></div>`;
  const paid = t.to
    ? `${nf.format(t.amount)} UMB ${t.type === 'htlc_claim' ? 'paid to' : 'back to'} ${esc(short(t.to, 14))}`
    : `${lock}, made in an earlier block`;
  return `<div class="tx"><b>${t.type === 'htlc_claim' ? 'hash lock claimed' : 'hash lock refunded'}</b>
      <span class="muted">${paid}</span>
      <span>${t.to ? `${lock} · ` : ''}${d.secret ? `secret ${esc(d.secret)} · ` : ''}sent by ${esc(short(t.from, 14))} · ${tail}</span></div>`;
}

async function showBlock(h) {
  S.selectedBlock = h;
  $$('#t-blocks tr').forEach((tr) => tr.classList.toggle('sel', +tr.dataset.h === h));
  const n = ++blockAsked;
  let b;
  try {
    b = await api('block', { height: h });
  } catch (e) {
    if (n === blockAsked) $('#block-detail').textContent = `Block ${nf0.format(h)} could not be read: ${e.message}.`;
    return;
  }
  if (n !== blockAsked) return; // (another block was chosen meanwhile)
  const txs = b.txs.length
    ? b.txs
        .map((t) =>
          t.type === 'shielded'
            ? `<div class="tx"><b>private payment</b>
      <span class="muted">${
        t.data.publicIn
          ? `${nf.format(t.data.publicIn)} UMB made private by ${esc(short(t.from, 14))} (the fee included)`
          : t.data.publicOut
            ? `${nf.format(t.data.publicOut)} UMB made public to ${esc(short(t.to, 14))}`
            : 'between private notes: sender, recipient and amount are hidden'
      }</span>
      <span>fee ${t.fee} · ${t.data.proofRemoved || t.data.proofBytes == null ? 'proof checked by the validators and not kept here' : `proof of ${nf0.format(t.data.proofBytes)} bytes`}${t.data.places > 1 ? ` · could spend up to ${t.data.places} notes` : t.data.places === 1 ? ' · could spend one note' : ' · spends no note'}</span></div>`
            : t.type === 'htlc_lock' || t.type === 'htlc_claim' || t.type === 'htlc_refund'
              ? hashLockRow(t)
              : `<div class="tx"><b>${esc(t.type.replace('_', ' '))}</b>
      <span class="muted">from ${esc(short(t.from, 14))}${t.to ? ' to ' + esc(short(t.to, 14)) : ''}</span>
      <span>${t.amount ? nf.format(t.amount) + ' UMB · ' : ''}fee ${esc(t.fee)} · nonce ${esc(t.nonce)}${t.data && t.data.url ? ' · ' + esc(t.data.url) : ''}${t.data && t.data.endpoint ? ' · ' + esc(t.data.endpoint) : ''}</span></div>`,
        )
        .join('')
    : '<p class="muted">No transactions in this block.</p>';
  $('#block-detail').innerHTML = `<h3>Block ${nf0.format(b.height)}</h3>
    <dl><dt>Hash</dt><dd>${esc(b.hash)}</dd><dt>Previous</dt><dd>${b.prevHash ? esc(b.prevHash) : '—'}</dd><dt>Proposer</dt><dd>${esc(b.proposer)}</dd>
    <dt>State root</dt><dd>${esc(b.stateRoot || '—')}</dd><dt>Signature</dt><dd>${b.sigBytes ? nf0.format(b.sigBytes) + ' bytes' : b.height ? 'checked by your light wallet' : 'none (genesis)'}</dd>
    <dt>Finality</dt><dd>${b.commitSigs ? `${+b.commitSigs} validator signatures (round ${+b.round})` : 'genesis'}</dd>
    <dt>Time</dt><dd>${new Date(b.timestamp).toLocaleString()}</dd></dl>${txs}`;
}

/* ================= security ================= */
function renderSecurity() {
  const c = S.status.crypto;
  $('#suite').innerHTML = [
    ['Signatures', c.sig],
    ['Key exchange', c.kem],
    ['Hashing', c.hash],
    ['Encryption', c.aead],
    ['Key derivation', c.kdf],
    ['Library', c.provider === 'noble' ? '@noble/post-quantum, @noble/hashes' : c.provider],
  ]
    .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
    .join('');
  if (!c.quantumSafe) {
    const w = $('#sec-warning');
    w.hidden = false;
    w.textContent = 'Running with TEST classical crypto. This build is not quantum safe. Run npm install and restart.';
  }
}

/* ================= orbit canvas ================= */
const orbit = { contacts: [], flare: 0, height: 0 };

function startOrbit() {
  const cv = $('#orbit');
  const ctx = cv.getContext('2d');
  let W = 0,
    H = 0,
    dpr = 1;
  const resize = () => {
    dpr = window.devicePixelRatio || 1;
    const r = cv.getBoundingClientRect();
    W = r.width;
    H = r.height;
    cv.width = Math.round(W * dpr);
    cv.height = Math.round(H * dpr);
  };
  new ResizeObserver(resize).observe(cv);
  resize();
  orbit.height = S.overview ? S.overview.height : 0;

  const GOLD = '244,192,79',
    FLARE = '255,227,161',
    LILAC = '179,164,255';
  const DISPLAY = '"Chakra Petch",system-ui,sans-serif',
    SANS = '"Instrument Sans",system-ui,sans-serif';
  /** A square stood on its corner, the mark of a webhost. */
  const diamond = (x, y, r) => {
    ctx.beginPath();
    ctx.moveTo(x, y - r);
    ctx.lineTo(x + r, y);
    ctx.lineTo(x, y + r);
    ctx.lineTo(x - r, y);
    ctx.closePath();
  };

  // The picture turns slowly: thirty frames a second show it as well as sixty do, for half the work.
  let drawn = 0;
  function frame(now) {
    requestAnimationFrame(frame);
    if (S.view !== 'overview' || !W) return;
    if (now - drawn < 30) return;
    drawn = now;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const cx = W / 2,
      cy = H / 2 - 10,
      size = Math.min(W, H);
    const R0 = size * 0.1,
      R1 = size * 0.25,
      R2 = size * 0.4;
    const spin = reduceMotion ? 0 : now;

    // orbits: two hairlines
    ctx.lineWidth = 1;
    for (const r of [R1, R2]) {
      ctx.strokeStyle = '#2b2840';
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.stroke();
    }

    // central eclipse: chain heartbeat
    const f = Math.max(0, 1 - (now - orbit.flare) / 900);
    const g = ctx.createRadialGradient(cx, cy, R0 * 0.85, cx, cy, R0 * (1.9 + f * 0.5));
    g.addColorStop(0, `rgba(${FLARE},${0.85 + f * 0.15})`);
    g.addColorStop(0.18, `rgba(${GOLD},${0.35 + f * 0.3})`);
    g.addColorStop(1, `rgba(${GOLD},0)`);
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(cx, cy, R0 * 2.4, 0, Math.PI * 2);
    ctx.fill();
    // (the moon in front of it: the ground's own black)
    ctx.fillStyle = '#08070e';
    ctx.beginPath();
    ctx.arc(cx + R0 * 0.06, cy - R0 * 0.06, R0 * 0.93, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#f1edfb';
    ctx.textAlign = 'center';
    ctx.font = `600 ${Math.round(R0 * 0.34)}px ${DISPLAY}`;
    ctx.fillText(nf0.format(orbit.height), cx + R0 * 0.06, cy + R0 * 0.06);
    ctx.font = `${Math.max(10, Math.round(R0 * 0.15))}px ${SANS}`;
    ctx.fillStyle = '#948dae';
    ctx.fillText('block height', cx + R0 * 0.06, cy + R0 * 0.34);

    const m = S.mesh;
    if (!m) return;
    const pos = new Map();
    m.hosts.forEach((h, i) => {
      const a = (i / m.hosts.length) * Math.PI * 2 - Math.PI / 2 + spin * 0.00002;
      pos.set(h.id, [cx + Math.cos(a) * R1, cy + Math.sin(a) * R1, a]);
    });
    m.cover.forEach((n, i) => {
      const a = (i / m.cover.length) * Math.PI * 2 - Math.PI / 2 - spin * 0.000035;
      pos.set(n.id, [cx + Math.cos(a) * R2, cy + Math.sin(a) * R2, a]);
    });
    m.clients.forEach((c) => {
      const p = pos.get(c.coverId);
      if (p) pos.set(c.id, [cx + Math.cos(p[2]) * (R2 + 22), cy + Math.sin(p[2]) * (R2 + 22), p[2]]);
    });

    // random contacts, fading
    orbit.contacts = orbit.contacts.filter((c) => now - c.born < 1100);
    ctx.lineWidth = 1;
    for (const c of orbit.contacts) {
      const a = pos.get(c.a),
        b = pos.get(c.b);
      if (!a || !b) continue;
      const k = 1 - (now - c.born) / 1100;
      ctx.strokeStyle = `rgba(${LILAC},${0.4 * k})`;
      ctx.beginPath();
      ctx.moveTo(a[0], a[1]);
      ctx.lineTo(b[0], b[1]);
      ctx.stroke();
    }

    // tunnels: curved gold paths client -> host with a travelling frame
    for (const c of m.clients) {
      if (!c.tunnel) continue;
      const a = pos.get(c.id),
        b = pos.get(c.tunnel.hostId);
      if (!a || !b) continue;
      const qx = ((a[0] + b[0]) / 2) * 0.6 + cx * 0.4,
        qy = ((a[1] + b[1]) / 2) * 0.6 + cy * 0.4;
      ctx.strokeStyle = `rgba(${FLARE},${c.local ? 0.95 : 0.55})`;
      ctx.lineWidth = c.local ? 2.2 : 1.4;
      ctx.beginPath();
      ctx.moveTo(a[0], a[1]);
      ctx.quadraticCurveTo(qx, qy, b[0], b[1]);
      ctx.stroke();
      if (!reduceMotion) {
        for (const off of [0, 0.5]) {
          const t = (now / 1400 + off + c.id.length * 0.13) % 1;
          const x = (1 - t) ** 2 * a[0] + 2 * (1 - t) * t * qx + t * t * b[0];
          const y = (1 - t) ** 2 * a[1] + 2 * (1 - t) * t * qy + t * t * b[1];
          ctx.fillStyle = `rgb(${FLARE})`;
          ctx.fillRect(x - 2.2, y - 2.2, 4.4, 4.4);
        }
      }
    }

    // cover nodes + their clients
    for (const n of m.cover) {
      const [x, y] = pos.get(n.id);
      ctx.fillStyle = `rgba(${LILAC},${n.local ? 1 : 0.75})`;
      ctx.beginPath();
      ctx.arc(x, y, n.local ? 4.5 : 3.2, 0, Math.PI * 2);
      ctx.fill();
    }
    for (const c of m.clients) {
      const p = pos.get(c.id);
      if (!p) continue;
      ctx.strokeStyle = c.tunnel ? `rgba(${FLARE},0.95)` : `rgba(${LILAC},0.45)`;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(p[0], p[1], 3, 0, Math.PI * 2);
      ctx.stroke();
    }

    // webhosts: gold diamonds, each in a hairline one
    ctx.font = `11.5px ${SANS}`;
    for (const h of m.hosts) {
      const [x, y] = pos.get(h.id);
      ctx.strokeStyle = `rgba(${GOLD},0.45)`;
      ctx.lineWidth = 1;
      diamond(x, y, 12);
      ctx.stroke();
      ctx.fillStyle = `rgb(${GOLD})`;
      diamond(x, y, 6.5);
      ctx.fill();
      ctx.fillStyle = '#948dae';
      ctx.fillText(h.id, x, y + 27);
    }

    // you
    const me = m.cover.find((n) => n.local);
    if (me) {
      const [x, y, a] = pos.get(me.id);
      ctx.strokeStyle = '#f1edfb';
      ctx.lineWidth = 1.2;
      ctx.strokeRect(x - 9, y - 9, 18, 18);
      ctx.fillStyle = '#f1edfb';
      ctx.font = `600 14px ${DISPLAY}`;
      // (beside the square, on the side away from the edge: below it the legend would cover it)
      const left = Math.cos(a) > 0.3;
      ctx.textAlign = left ? 'right' : 'left';
      ctx.fillText('you', x + (left ? -16 : 16), y + 5);
      ctx.textAlign = 'center';
    }
  }
  requestAnimationFrame(frame);
}

boot();
