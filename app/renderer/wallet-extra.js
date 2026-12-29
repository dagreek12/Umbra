'use strict';
/* global $, $$, api, copyText, nf, nf0, short, toast, S, FormData, whileBusy */
/*
 * Wallet screens added in 0.6.0: receiving privately (fresh addresses, payment requests,
 * QR codes, private notes), paying a request, contacts, shared accounts, the recovery
 * phrase, network upgrades and update checks. Uses $, $$, api, nf, toast and S from
 * app.js. Text from the engine is always set with textContent, never as HTML.
 */

const SVG = 'http://www.w3.org/2000/svg';
const el = (tag, props = {}, kids = []) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'text') n.textContent = v;
    else if (k === 'cls') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of kids) if (c) n.append(c);
  return n;
};
const say = (node, text, kind = '') => {
  node.className = 'form-msg' + (kind ? ' ' + kind : '');
  node.textContent = text;
};
const sentence = (m) => m.charAt(0).toUpperCase() + m.slice(1) + (/[.!?]$/.test(m) ? '' : '.');
const umb = (x) => (x === null || x === undefined ? '…' : nf.format(x) + ' UMB');

/* ---------- receive ---------- */
let lastRequest = null;
let showShort = false;

function drawQr(qr) {
  const svg = $('#request-qr');
  svg.replaceChildren();
  if (!qr) return;
  svg.setAttribute('viewBox', `0 0 ${qr.viewBox} ${qr.viewBox}`);
  const bg = document.createElementNS(SVG, 'rect');
  svg.append(bg);
  bg.setAttribute('width', qr.viewBox);
  bg.setAttribute('height', qr.viewBox);
  bg.setAttribute('fill', '#fff');
  const p = document.createElementNS(SVG, 'path');
  if (!/^[Mhvz0-9,.-]*$/.test(qr.path)) return; // only ever module rectangles
  p.setAttribute('d', qr.path);
  p.setAttribute('fill', '#000');
  svg.append(p);
}

function showRequest(r, label) {
  lastRequest = r;
  showShort = true; // the small code scans easily; the copied request always carries the note key
  $('#request-box').hidden = false;
  $('#request-for').textContent = r.index ? `Receive address #${r.index}${label ? ' · ' + label : ''}` : 'Main account';
  $('#request-address').textContent = r.address;
  renderRequestCode();
}
function renderRequestCode() {
  const r = lastRequest;
  const useShort = showShort || !r.qr;
  $('#request-uri').value = r.uri;
  drawQr(useShort ? r.shortQr : r.qr);
  $('#toggle-qr').textContent = useShort ? 'Code with note key (denser)' : 'Smaller code (no note key)';
  $('#toggle-qr').hidden = !r.qr;
}
$('#toggle-qr').addEventListener('click', () => {
  showShort = !showShort;
  renderRequestCode();
});
$('#copy-request').addEventListener('click', async () => {
  try {
    await copyText($('#request-uri').value);
    toast('Payment request copied.');
  } catch (_) {
    $('#request-uri').select();
    toast('Press Ctrl+C (⌘C) to copy the selected request.');
  }
});

$('#receive-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    const r = await api('newReceiveAddress', { label: f.get('label'), amount: f.get('amount') || undefined });
    showRequest(r, f.get('label'));
    ev.target.reset();
    say($('#receive-msg'), '');
    renderReceive();
  } catch (e) {
    say($('#receive-msg'), sentence(e.message), 'err');
  }
});

async function renderReceive() {
  let r;
  try {
    r = await api('receiveAddresses');
  } catch (_) {
    return;
  }
  const body = $('#receive-list tbody');
  body.replaceChildren(
    ...r.addresses.map((a) =>
      el('tr', {}, [
        el('td', { text: a.index ? String(a.index) : '' }),
        el('td', { cls: 'addr', text: a.address, title: a.address }),
        el('td', { text: a.label || '' }),
        el('td', { cls: 'num', text: umb(a.balance) }),
        el('td', {}, [
          el('button', {
            cls: 'btn-link',
            type: 'button',
            text: 'Request',
            onclick: async () => {
              try {
                showRequest(await api('paymentRequest', { index: a.index }), a.label);
              } catch (e) {
                say($('#receive-msg'), sentence(e.message), 'err');
              }
            },
          }),
          a.index && a.balance > 0
            ? el('button', {
                cls: 'btn-link',
                type: 'button',
                text: 'Move to main',
                title: 'Moves these coins to your main account. This links the two addresses in public.',
                onclick: async (ev) => {
                  if (!confirmLink()) return;
                  ev.currentTarget.disabled = true; // (one move: the list is drawn again with the new balance)
                  try {
                    const t = await api('sweep', { index: a.index });
                    say($('#receive-msg'), `Moving to your main account (${t.id.slice(0, 10)}…).`, 'ok');
                  } catch (e) {
                    say($('#receive-msg'), sentence(e.message), 'err');
                  }
                },
              })
            : null,
        ]),
      ]),
    ),
  );
  $('#receive-note').textContent = r.phrase
    ? ''
    : "This wallet's key is in an older format without a recovery phrase, so it can't make receive addresses.";
  $('#receive-form').hidden = !r.phrase;
  try {
    const n = await api('notes');
    $('#notes-box').hidden = !n.available || !n.notes.length;
    $('#notes-list').replaceChildren(
      ...n.notes.slice(0, 20).map((x) =>
        el('li', {}, [
          el('p', { cls: 'note-text', text: x.text }),
          el('p', {
            cls: 'muted',
            text: `${nf.format(x.amount)} UMB to #${x.index || 'main'} from ${short(x.from, 12)} · block ${nf0.format(x.height)}`,
          }),
        ]),
      ),
    );
  } catch (_) {
    /* light wallets can't list transactions */
  }
}
// the "link" warning is shown once per session
let linkOk = false;
function confirmLink() {
  if (linkOk) return true;
  linkOk = window.confirm(
    'Moving coins from a receive address to your main account shows everyone that both are yours. Keep them apart if that matters. Move anyway?',
  );
  return linkOk;
}

/* ---------- pay a request ---------- */
let payTimer = null;
$('#pay-form').request.addEventListener('input', () => {
  clearTimeout(payTimer);
  payTimer = setTimeout(checkRequest, 250);
});
let requestAsked = 0;
async function checkRequest() {
  const f = $('#pay-form');
  const text = f.request.value.trim();
  const n = ++requestAsked; // (only the answer for what is in the box now is shown)
  const info = $('#pay-info');
  if (!text) {
    info.textContent = '';
    $('#pay-note-wrap').hidden = true;
    return;
  }
  try {
    const r = await api('readRequest', { request: text });
    if (n !== requestAsked) return;
    info.textContent = `Pays ${r.contact ? r.contact + ' · ' : ''}${r.address}${r.label ? ' · "' + r.label + '"' : ''}${r.amount ? ' · ' + nf.format(r.amount) + ' UMB' : ''}`;
    if (r.amount && !f.amount.value) f.amount.value = r.amount;
    $('#pay-note-wrap').hidden = !r.canAttachNote;
  } catch (e) {
    if (n !== requestAsked) return;
    info.textContent = sentence(e.message);
    $('#pay-note-wrap').hidden = true;
  }
}
$('#pay-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  return whileBusy(f, () => payRequest(f));
});
async function payRequest(f) {
  const msg = $('.form-msg', f);
  say(msg, 'Signing with ML-DSA…');
  try {
    const r = await api('payRequest', {
      request: f.request.value.trim(),
      amount: f.amount.value || undefined,
      note: $('#pay-note-wrap').hidden ? '' : f.note.value,
    });
    say(msg, `Paid. Transaction ${r.id.slice(0, 10)}… will be in the next block.`, 'ok');
    f.reset();
    $('#pay-info').textContent = '';
    $('#pay-note-wrap').hidden = true;
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
}

/* ---------- contacts ---------- */
async function renderContacts() {
  let c;
  try {
    c = (await api('contacts')).contacts;
  } catch (_) {
    return;
  }
  const list = $('#contacts-list');
  list.replaceChildren(
    ...(c.length
      ? c.map((x) =>
          el('li', {}, [
            el(
              'button',
              {
                cls: 'contact',
                type: 'button',
                title: 'Use this contact',
                onclick: () => useContact(x),
              },
              [
                el('b', { text: x.name }),
                el('span', {
                  cls: 'addr',
                  text: x.address.startsWith('umbra:') ? 'payment request' : short(x.address, 14),
                }),
              ],
            ),
            el('button', {
              cls: 'btn-link',
              type: 'button',
              text: 'Remove',
              'aria-label': `Remove ${x.name}`,
              onclick: async () => {
                try {
                  await api('removeContact', { address: x.address });
                } catch (e) {
                  say($('#contact-msg'), sentence(e.message), 'err');
                }
                renderContacts();
              },
            }),
          ]),
        )
      : [el('li', { cls: 'muted', text: 'No contacts yet.' })]),
  );
}
function useContact(x) {
  if (x.address.startsWith('umbra:')) {
    const f = $('#pay-form');
    f.request.value = x.address;
    checkRequest();
    f.amount.focus();
  } else {
    const f = $('form[data-action="send"]');
    f.to.value = x.address;
    f.amount.focus();
  }
}
$('#contact-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    await api('saveContact', { name: f.get('name'), address: f.get('address').trim() });
    ev.target.reset();
    say($('#contact-msg'), '');
    renderContacts();
  } catch (e) {
    say($('#contact-msg'), sentence(e.message), 'err');
  }
});

/* ---------- shared accounts ---------- */
async function renderShared() {
  // (the list is drawn anew every few seconds: not while someone types a proposal in it)
  const box = $('#shared-list');
  if (box.contains(document.activeElement) || [...box.querySelectorAll('input')].some((i) => i.value)) return;
  let r;
  try {
    r = await api('sharedAccounts');
  } catch (_) {
    return;
  }
  $('#shared-forms').hidden = !r.on;
  if (!r.on) {
    $('#shared-hint').textContent =
      'Shared accounts switch on when the network upgrade "shared-accounts" activates (see Security > Network upgrades).';
  }
  const me = S.overview && S.overview.founder.address;
  $('#shared-list').replaceChildren(
    ...r.accounts.map((a) => {
      const head = el('div', { cls: 'shared-head' }, [
        el('p', { cls: 'addr', text: a.address }),
        el('p', { cls: 'big', text: umb(a.balance) }),
        el('p', {
          cls: 'muted',
          text: a.exists
            ? `${a.need} of ${a.members.length} approvals needed${a.youAreMember ? '' : ' · you are not a member'}`
            : a.loaded
              ? 'No shared account at this address'
              : 'Checking…',
        }),
      ]);
      if (!a.exists) return el('div', { cls: 'shared' }, [head]);
      const members = el(
        'ul',
        { cls: 'members' },
        a.members.map((m) => el('li', { cls: 'addr', text: m === me ? `${m} (you)` : m })),
      );
      const open = el(
        'ul',
        { cls: 'proposals' },
        a.open.map((p) =>
          el('li', {}, [
            el('p', {
              text:
                p.kind === 'payment'
                  ? `#${p.id}: pay ${nf.format(p.amount)} UMB to ${short(p.to, 14)}`
                  : `#${p.id}: new members (${p.members.length}), ${p.need} approvals needed`,
            }),
            el('p', {
              cls: 'muted',
              text: `${p.approvals.length} approved, ${p.missing} more needed · proposed by ${p.by === me ? 'you' : short(p.by, 12)}`,
            }),
            el('div', { cls: 'btn-row' }, [
              a.youAreMember && !p.approvals.includes(me)
                ? el('button', {
                    cls: 'btn btn-gold',
                    type: 'button',
                    text: 'Approve',
                    onclick: (ev) => {
                      ev.currentTarget.disabled = true;
                      sharedAct('sharedApprove', { account: a.address, id: p.id });
                    },
                  })
                : null,
              p.by === me
                ? el('button', {
                    cls: 'btn btn-quiet',
                    type: 'button',
                    text: 'Withdraw',
                    onclick: (ev) => {
                      ev.currentTarget.disabled = true;
                      sharedAct('sharedCancel', { account: a.address, id: p.id });
                    },
                  })
                : null,
            ]),
          ]),
        ),
      );
      const propose = a.youAreMember
        ? el(
            'form',
            {
              cls: 'inline-form',
              onsubmit: (ev) => {
                ev.preventDefault();
                const form = ev.target;
                const f = new FormData(form);
                whileBusy(form, () =>
                  sharedAct('sharedPropose', {
                    account: a.address,
                    to: f.get('to').trim(),
                    amount: f.get('amount'),
                  }),
                ).then((ok) => ok && form.reset());
              },
            },
            [
              el('label', {}, [
                'Propose a payment to',
                el('input', { name: 'to', placeholder: 'umb1…', required: '', spellcheck: 'false' }),
              ]),
              el('label', {}, [
                'Amount (UMB)',
                el('input', { name: 'amount', type: 'number', min: '0', step: 'any', required: '' }),
              ]),
              el('button', { cls: 'btn btn-quiet', text: 'Propose' }),
            ],
          )
        : null;
      return el('div', { cls: 'shared' }, [head, members, a.open.length ? open : null, propose]);
    }),
  );
}
async function sharedAct(method, args) {
  try {
    const r = await api(method, args);
    say($('#shared-msg'), `Sent. Transaction ${(r.id || '').slice(0, 10)}… will be in the next block.`, 'ok');
    setTimeout(renderShared, 1500);
    return true;
  } catch (e) {
    say($('#shared-msg'), sentence(e.message), 'err');
    return false;
  }
}
$('#shared-create').addEventListener('submit', (ev) => {
  ev.preventDefault();
  whileBusy(ev.target, () => sharedCreate(ev.target));
});
async function sharedCreate(form) {
  const f = new FormData(form);
  try {
    const r = await api('sharedCreate', {
      members: f.get('members'),
      need: f.get('need'),
      amount: f.get('amount') || undefined,
    });
    say($('#shared-msg'), `Creating ${r.account}. Send its address to the other members so they can follow it.`, 'ok');
    form.reset();
    setTimeout(renderShared, 1500);
  } catch (e) {
    say($('#shared-msg'), sentence(e.message), 'err');
  }
}
$('#shared-follow').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    await api('sharedFollow', { account: new FormData(ev.target).get('account').trim() });
    ev.target.reset();
    setTimeout(renderShared, 1500);
  } catch (e) {
    say($('#shared-msg'), sentence(e.message), 'err');
  }
});

/* ---------- security: recovery phrase, upgrades, updates ---------- */
$('#phrase-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = await api('recoveryPhrase', { password: f.password.value });
    f.reset();
    $('#phrase-words').replaceChildren(...r.words.map((w) => el('li', { text: w })));
    $('#phrase-words').hidden = false;
    $('#phrase-hide').hidden = false;
    say(
      $('#phrase-msg'),
      `${r.sig} wallet ${short(r.address, 14)}. Write the words down in order, then hide them.` +
        (r.fitsBoth
          ? ` These words are among the few (1 in 256) that fit both kinds of wallet, so write "${r.sig}" beside them too: when you restore, Umbra will show two addresses and you choose this one.`
          : ''),
    );
  } catch (e) {
    say(
      $('#phrase-msg'),
      e.message === 'wrong passphrase' ? "That passphrase doesn't unlock this wallet." : sentence(e.message),
      'err',
    );
  }
});
$('#phrase-hide').addEventListener('click', () => {
  $('#phrase-words').replaceChildren();
  $('#phrase-words').hidden = true;
  $('#phrase-hide').hidden = true;
  say($('#phrase-msg'), '');
  if (!S.locked) api('phraseHidden').catch(() => {});
});

/* ---------- view keys, and how balances are asked for (Security) ---------- */
function hideViewKey() {
  $('#view-key').value = '';
  $('#view-out').hidden = true;
}
$('#view-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = await api('viewKey', { password: f.password.value, address: f.address.value || undefined });
    f.password.value = '';
    $('#view-key').value = r.key;
    $('#view-out').hidden = false;
    say($('#view-msg'), 'Give it only to the person it is for.', 'ok');
  } catch (e) {
    hideViewKey();
    say(
      $('#view-msg'),
      e.message === 'wrong passphrase' ? "That passphrase doesn't unlock this wallet." : sentence(e.message),
      'err',
    );
  }
});
$('#view-hide').addEventListener('click', () => {
  hideViewKey();
  say($('#view-msg'), '');
});
$('#view-copy').addEventListener('click', async () => {
  try {
    await copyText($('#view-key').value);
    toast('View key copied.');
  } catch (_) {
    $('#view-key').select();
  }
});
async function renderViewChoices() {
  const list = $('#view-form').address;
  if (document.activeElement === list) return;
  try {
    const v = await api('shieldedOverview');
    const was = list.value;
    list.replaceChildren(
      el('option', { value: '', text: 'Everything: payments in and out, and the balance' }),
      ...(v.addresses || [])
        .filter((x) => x.index)
        .map((x) =>
          el('option', { value: x.index, text: `Only what comes in on the address for ${x.label || x.index}` }),
        ),
    );
    list.value = [...list.options].some((o) => o.value === was) ? was : '';
  } catch (_) {
    /* shown next time */
  }
}
function renderLookups() {
  const l = S.overview && S.overview.lookups;
  $('#lookups-block').hidden = !l;
  if (!l) return;
  if (document.activeElement !== $('#lookups-mode')) $('#lookups-mode').value = l.mode;
  $('#lookups-now').textContent =
    l.mode === 'off'
      ? 'The nodes this wallet is linked to see your internet address with your addresses, mixed with a few that are not yours.'
      : l.ready
        ? `Now: through webhosts (${nf0.format(l.answered)} questions answered since Umbra was opened).`
        : l.mode === 'require'
          ? 'No two webhosts that do this are within reach right now, so your balance is not being updated.'
          : 'No two webhosts that do this are within reach right now, so a node is asked directly.';
}
$('#lookups-mode').addEventListener('change', async (ev) => {
  const mode = ev.target.value;
  ev.target.blur();
  try {
    await api('setPrivateLookups', { mode });
    if (S.overview && S.overview.lookups) S.overview.lookups.mode = mode;
  } catch (e) {
    toast(sentence(e.message));
  }
  renderLookups();
});

/* ---------- privacy on this computer (Security) ---------- */
async function renderPrivacy() {
  try {
    const v = await api('privacy');
    if (document.activeElement !== $('#lock-minutes')) $('#lock-minutes').value = String(v.lockMinutes);
    $('#lock-clip').checked = v.clearClipboard;
    $('#lock-hide').checked = v.hideWindow;
  } catch (_) {
    /* shown next time */
  }
}
const setPrivacy = async (change) => {
  try {
    await api('setPrivacy', change);
    say($('#lock-msg'), 'Saved.', 'ok');
  } catch (e) {
    say($('#lock-msg'), sentence(e.message), 'err');
  }
  renderPrivacy();
};
$('#lock-minutes').addEventListener('change', (ev) => setPrivacy({ lockMinutes: +ev.target.value }));
$('#lock-clip').addEventListener('change', (ev) => setPrivacy({ clearClipboard: ev.target.checked }));
$('#lock-hide').addEventListener('change', (ev) => setPrivacy({ hideWindow: ev.target.checked }));
$('#lock-now').addEventListener('click', () =>
  api('lockScreen').catch((e) => say($('#lock-msg'), sentence(e.message), 'err')),
);

async function renderUpgrades() {
  let u;
  try {
    u = await api('upgrades');
  } catch (_) {
    return;
  }
  $('#upgrades-table tbody').replaceChildren(
    ...u.features.map((f) =>
      el('tr', {}, [
        el('td', {}, [el('b', { text: f.title }), el('p', { cls: 'muted', text: f.about })]),
        el('td', {
          text:
            f.state === 'active'
              ? `On since block ${nf0.format(f.since)}`
              : f.state === 'locked-in'
                ? `Agreed; switches on at block ${nf0.format(f.activatesAt)}`
                : f.window
                  ? `${f.waitsFor ? 'This node votes for it once the one it depends on is agreed: ' : f.experimental && !f.thisNodeSignals ? 'Experimental: this node does not vote for it (left out with --no-signal, or not voted by default). ' : 'Being voted on: '}${f.window.signaled} of ${f.window.seen} blocks so far (needs ${f.window.needed} of ${u.window})`
                  : 'Not on',
        }),
      ]),
    ),
  );
  const unknown = u.unknownLockedIn || [];
  $('#upgrades-warn').hidden = !unknown.length;
  if (unknown.length)
    $('#upgrades-warn').textContent =
      `The network agreed on an upgrade this version doesn't know. It switches on around block ${nf0.format(unknown[0].activatesAround)}; update Umbra before then or this node stops following the network.`;
}

$('#update-check').addEventListener('click', async () => {
  const msg = $('#update-msg');
  say(msg, 'Checking…');
  try {
    const r = await api('checkForUpdate');
    $('#update-verify').hidden = false;
    say(
      msg,
      r.newer
        ? `Umbra ${r.latest} is available (signed by the Umbra release key). You have ${r.current}. Download it from ${r.page}, then check the file here before installing it.`
        : `You have the latest version (${r.current}).`,
      'ok',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
});
$('#update-verify').addEventListener('click', async () => {
  const msg = $('#update-msg');
  try {
    const r = await api('verifyDownload');
    if (r.cancelled) return;
    say(
      msg,
      r.ok ? `${r.name} is the genuine Umbra ${r.version} installer.` : `Don't install ${r.name}: ${r.why}.`,
      r.ok ? 'ok' : 'err',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
});

/* ---------- wallet file (Security) ---------- */
async function switchTo(how, args) {
  const msg = $('#walletfile-msg');
  try {
    const r = await api(how, args);
    if (r.cancelled) return;
    say(
      msg,
      `Switching to wallet ${short(r.address, 14)}${r.restoredFiles ? ', with its addresses, contacts and notes' : ''}. Umbra is restarting and will ask for its passphrase…`,
      'ok',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
}
async function renderWalletFile() {
  let w;
  try {
    w = await api('walletShelf');
  } catch (_) {
    return;
  }
  $('#walletfile-current').textContent = w.current ? `In use: wallet ${w.current}` : 'No wallet in use.';
  const list = $('#walletfile-list');
  list.replaceChildren(
    ...w.wallets.map((a) =>
      el('li', {}, [
        el('code', { text: short(a, 18), title: a }),
        ' ',
        el('button', {
          cls: 'btn btn-quiet',
          type: 'button',
          text: 'Use this wallet',
          onclick: () => switchTo('switchWallet', { address: a }),
        }),
      ]),
    ),
  );
  $('#walletfile-others').hidden = !w.wallets.length;
}
$('#walletfile-choose').addEventListener('click', () => switchTo('chooseWalletFile'));

/* ---------- backup (Security): one file, saved where the person chooses ---------- */
const backupWhen = (iso) =>
  iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'an unknown time';
const backupParts = (files) => {
  const has = (n) => files.some((f) => f.name === n);
  return [
    'the sealed keys',
    has('wallet-meta.json') ? 'receive addresses, labels and contacts' : '',
    has('service-receipts.log') || has('service-receipts.json') ? 'unclaimed webhost receipts' : '',
  ]
    .filter(Boolean)
    .join(', ');
};
$('#backup-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  whileBusy(ev.currentTarget, () => backupNow(ev.currentTarget));
});
async function backupNow(form) {
  const msg = $('#backup-msg');
  say(msg, 'Checking your passphrase…');
  try {
    const r = await api('backupWallet', { password: new FormData(form).get('password') });
    if (r.cancelled) return say(msg, '');
    form.reset();
    say(
      msg,
      `Saved ${r.name} in ${r.folder} and read it back: it holds ${backupParts(r.files)}, and your passphrase opens it.${r.skipped && r.skipped.length ? ` Left out because of its size: ${r.skipped.map((f) => f.name).join(', ')}.` : ''} Copy it somewhere that is not this computer.`,
      'ok',
    );
  } catch (e) {
    say(msg, e.message === 'wrong passphrase' ? "That is not this wallet's passphrase." : sentence(e.message), 'err');
  }
}
$('#backup-check').addEventListener('click', async () => {
  const msg = $('#backup-msg');
  const password = new FormData($('#backup-form')).get('password');
  try {
    const r = await api('checkBackup', password ? { password } : {});
    if (r.cancelled) return;
    const opens =
      r.opens === true
        ? ' The passphrase you typed opens it.'
        : r.opens === false
          ? ' The passphrase you typed does NOT open it.'
          : ' Type a passphrase above and check again to see whether it opens.';
    say(
      msg,
      `${r.name} is a whole backup of wallet ${short(r.address, 14)}, made ${backupWhen(r.created)}${r.chainId ? ` on ${r.chainId}` : ''}: ${backupParts(r.files)}.${opens}`,
      r.opens === false ? 'err' : 'ok',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
});
$('#backup-restore').addEventListener('click', async () => {
  const msg = $('#backup-msg');
  const password = new FormData($('#backup-form')).get('password');
  if (!password) return say(msg, 'Type the passphrase of the wallet in the backup above, then choose the file.', 'err');
  try {
    const r = await api('restoreBackup', { password });
    if (r.cancelled) return;
    say(
      msg,
      `Restored wallet ${short(r.address, 14)} from ${r.name}. Umbra is restarting and will ask for its passphrase…`,
      'ok',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
});

/* ---------- private payments ---------- */
let privateBusy = false;
/** How payments between notes leave this wallet right now (the private route). */
function routeLine(rt) {
  const via = `${Math.min(rt.hops, rt.relays)} webhosts, none of which sees both this wallet and the payment (${rt.relays} webhosts pass payments on right now)`;
  if (rt.mode === 'off')
    return 'Private route: off. A payment between notes goes to the nodes this wallet is linked to, which see that it comes from this wallet (not what it pays or to whom).';
  if (!rt.ready)
    return `Private route: none right now (${rt.why}). ${rt.mode === 'prefer' ? 'A payment between notes would go the usual way: the nodes this wallet is linked to see that it comes from this wallet.' : 'Payments between notes are not sent until there is one.'}`;
  if (rt.mode === 'quiet') {
    const m = Math.max(1, Math.round(rt.coverMinutes));
    const hold = Math.max(1, Math.round(rt.holdSeconds / 60));
    return `Private route: quiet. A payment between notes leaves only in the place of one of this wallet's cover cells, so what this wallet sends is the same whether you pay or not. It is then passed on by ${via}, and held about ${hold} minute${hold === 1 ? '' : 's'} on the way. A payment waits about ${m} minute${m === 1 ? '' : 's'} on average before it leaves; keep the app open until it has.`;
  }
  return `Private route: ready. A payment between notes leaves through a chance tunnel and is passed on by ${via}. It reaches a block within a minute or so: it waits for a tunnel, and is held for a random time on the way.`;
}
async function renderPrivate() {
  let v;
  try {
    v = await api('shieldedOverview');
  } catch (_) {
    return;
  }
  // a light wallet first finds out from the network whether private payments are on, and where the pool stands
  const usable = v.on && v.available && !v.starting;
  $('#send-private-hint').hidden = !usable;
  $('#private-body').hidden = !usable;
  $('#private-off').hidden = usable;
  if (!usable) {
    $('#private-off').textContent = v.checking
      ? 'Asking the network whether private payments are switched on…'
      : !v.on
        ? 'Private payments are not switched on for this network yet. They switch on the way every upgrade does (see Security).'
        : v.starting
          ? sentence(v.waitingFor || 'reading the private pool from the network')
          : sentence(v.why || 'private payments are not available in this wallet');
    return;
  }
  $('#p-balance').textContent = umb(v.balance);
  $('#p-pending').textContent = v.busy
    ? sentence(v.busy)
    : v.catchingUp
      ? `Reading private payments for your notes: ${nf0.format(v.scanned / 2)} of ${nf0.format(v.pool.notes / 2)}${v.waitingFor ? '. ' + sentence(v.waitingFor) : ''}`
      : v.waitingFor
        ? sentence(v.waitingFor)
        : v.pending
          ? `${umb(v.pending)} more is in a payment waiting for its block`
          : '';
  const among = v.notes.length ? Math.min(...v.notes.map((x) => x.hiddenAmong)) : Math.min(v.ringSize, v.pool.notes);
  $('#p-hidden').textContent = nf0.format(among) + (among === 1 ? ' note' : ' notes');
  $('#p-hidden-note').textContent =
    among < 100
      ? 'Few notes exist yet, so a payment stands out. This grows as the network is used.'
      : `Each spend points at a set of up to ${nf0.format(v.ringSize)} notes without saying which.`;
  $('#p-pool').textContent = umb(v.pool.coins);
  $('#p-pool-notes').textContent =
    `${nf0.format(v.pool.notes)} notes made so far${v.pool.limit ? `; at most ${umb(v.pool.limit)} for now` : ''}`;
  renderAddresses(v);
  renderWatched(v);
  // how payments between notes leave this wallet (the private route; none in a preview network)
  const rt = v.route;
  $('#p-route').hidden = !rt;
  if (rt) $('#p-route').textContent = routeLine(rt);
  // the choice of how payments leave: shown as the wallet has it, unless it is being changed right now
  $('#p-route-pick').hidden = !rt;
  if (rt && document.activeElement !== $('#p-route-mode')) $('#p-route-mode').value = rt.mode;
  renderPlan(v);
  lastPrivate = v;
  const list = (xs) => (xs.length > 1 ? `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}` : xs.join(''));
  $('#p-fee').textContent =
    `Moving coins into private notes costs ${v.fees[0].fee} UMB. A private payment costs ${list(v.fees.slice(1).map((f, i) => (f.notes === 1 ? `${f.fee} UMB when one of your notes covers it` : `${f.fee} UMB${i > 1 ? '' : ' when it spends'} up to ${f.notes}`)))}. The proofs are ${list(v.fees.map((f) => nf0.format(Math.round(f.proofBytes / 1000))))} KB and take validators far longer to check than a signature, so a block has room for ${v.perBlock} two-note payments (more of the smaller ones), beside its ordinary payments. A payment that needs more than ${v.maxNotes} notes combines them first, by itself, a block at a time. Making a proof takes this computer about a second, often less. Moving coins in or out of private notes is visible on the ledger with its amount; what happens between notes is not, apart from how many notes a payment could spend.` +
    (v.light
      ? ' This wallet keeps no blocks: it reads each private payment from a node and checks it against the state the validators signed.'
      : '') +
    (v.gap ? ` Private payments before number ${nf0.format(v.gap)} could not be read here.` : '');
  $('#p-notes tbody').replaceChildren(
    ...v.notes.map((x) =>
      el('tr', {}, [
        el('td', { cls: 'num', text: umb(x.value) }),
        el('td', { text: `block ${nf0.format(x.height)}` }),
        el('td', { text: [x.address ? `for ${addressName(v, x.address)}` : '', x.memo].filter(Boolean).join(': ') }),
        el('td', { cls: 'num', text: nf0.format(x.hiddenAmong) }),
        el('td', { cls: 'muted', text: x.pending ? 'being spent' : '' }),
      ]),
    ),
  );
  const free = v.notes.filter((x) => !x.pending);
  $('#p-combine').hidden = free.length < 2;
  $('#p-combine').title =
    `Turns up to ${v.maxNotes} of your smallest notes into one, for the fee of a payment that size. Payments already take small notes along when they have room, so this is seldom needed.`;
  $('#p-history-box').hidden = !v.history.length;
  $('#p-history').replaceChildren(
    ...v.history.slice(0, 20).map((h) =>
      el('li', {}, [
        el('p', {
          text: `${sentence(h.kind).slice(0, -1)}: ${umb(h.amount)}${h.to ? ' to ' + short(h.to, 14) : ''}`,
        }),
        el('p', {
          cls: 'muted',
          text: `${new Date(h.t).toLocaleString()} · ${historyState(h)}${h.hops && !h.queued && !h.back ? ` · passed on by ${h.hops} webhosts` : ''}${h.memo ? ' · "' + h.memo + '"' : ''}`,
        }),
        // quiet sending: a payment that has not left this wallet can still be taken back
        h.takeable
          ? el('button', {
              cls: 'btn-link',
              type: 'button',
              text: 'Take it back',
              title: 'Nothing of this payment has left your wallet yet. Taking it back frees its notes at once.',
              onclick: () => takeBack(h.tx),
            })
          : null,
      ]),
    ),
  );
}
let lastPrivate = null;
/** Other wallets, by the view keys they gave (core/shielded-view.js). */
function renderWatched(v) {
  $('#p-watched').replaceChildren(
    ...v.watched.map((w) =>
      el('section', { cls: 'watched' }, [
        el('p', { cls: 'kicker', text: w.label }),
        el('p', {
          text: w.all
            ? `${umb(w.balance)} in private notes, by what its owner's wallet wrote down`
            : `${umb(w.received)} came in on this address. What was spent isn't shown.`,
        }),
        el(
          'ul',
          {},
          w.payments.slice(0, 20).map((e) =>
            el('li', {
              text: `${sentence(e.kind).slice(0, -1)}: ${e.amount === null ? 'amount not shown' : umb(e.amount)}${e.to ? ' to ' + short(e.to, 14) : ''}, block ${nf0.format(e.h)}${e.memo ? ` · "${e.memo}"` : ''}`,
            }),
          ),
        ),
        el('button', {
          cls: 'btn-link',
          type: 'button',
          text: 'Stop showing this wallet',
          onclick: async () => {
            await api('unwatchWallet', { id: w.id }).catch(() => {});
            renderPrivate();
          },
        }),
      ]),
    ),
  );
}
$('#p-watch').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    await api('watchWallet', { key: f.key.value, label: f.label.value });
    f.reset();
    say($('#p-msg'), 'Reading every private payment for theirs. The list fills in as they are found.', 'ok');
  } catch (e) {
    say($('#p-msg'), sentence(e.message), 'err');
  }
  renderPrivate();
});

let showAddress = 0; // which of the wallet's private addresses is on the screen
const addressName = (v, i) => (v.addresses.find((x) => x.index === i) || {}).label || `address ${i}`;
function renderAddresses(v) {
  const list = v.addresses;
  const shown = list.find((x) => x.index === showAddress) || list[0];
  if ($('#p-address').value !== shown.address) $('#p-address').value = shown.address;
  $('#p-which-wrap').hidden = list.length < 2;
  const pick = $('#p-which');
  if (document.activeElement === pick) return;
  pick.replaceChildren(
    ...list.map((x) =>
      el('option', { value: x.index, text: x.index ? x.label || `address ${x.index}` : 'anyone (main address)' }),
    ),
  );
  pick.value = String(shown.index);
}
$('#p-which').addEventListener('change', (ev) => {
  showAddress = +ev.target.value;
  ev.target.blur();
  renderPrivate();
});
$('#p-new-address').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = await api('newPrivateAddress', { label: f.label.value });
    showAddress = r.index;
    f.reset();
    say($('#p-msg'), `A new private address for ${r.label}. Copy it and give it only to them.`, 'ok');
  } catch (e) {
    say($('#p-msg'), sentence(e.message), 'err');
  }
  renderPrivate();
});
/** Coins on their way in or out in standard parts (core/shielded-parts.js). */
function renderPlan(v) {
  const p = v.plan;
  $('#p-plan').hidden = !p;
  for (const f of [$('#p-shield'), $('#p-unshield')])
    for (const o of f.how.options) o.disabled = !!p && o.value !== '0'; // one at a time
  if (!p) return;
  for (const f of [$('#p-shield'), $('#p-unshield')]) f.how.value = '0';
  const way =
    p.dir === 'in'
      ? 'into your private balance'
      : p.fresh
        ? 'to new receive addresses'
        : p.to
          ? `to ${short(p.to, 14)}`
          : 'to your public balance';
  $('#p-plan-title').textContent = `Moving ${umb(p.amount)} ${way}`;
  $('#p-plan-bar').value = p.parts ? p.done / p.parts : 0;
  $('#p-plan-text').textContent =
    `${p.done} of ${p.parts} parts have moved. The rest go at random times, the last by about ${new Date(p.last).toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' })}. Umbra has to be open for them.` +
    (p.why ? ` One waits for another moment: ${sentence(p.why)}` : '');
}
$('#p-plan-stop').addEventListener('click', async () => {
  try {
    const r = await api('stopParts');
    say(
      $('#p-msg'),
      `Stopped. ${r.left} part${r.left === 1 ? ' stays' : 's stay'} where ${r.left === 1 ? 'it is' : 'they are'}.`,
      'ok',
    );
  } catch (e) {
    say($('#p-msg'), sentence(e.message), 'err');
  }
  renderPrivate();
});
/** Under the forms: what the chosen way comes to for this amount. */
async function partsHint(form, dir) {
  const hint = $('.parts-hint', form);
  const amount = String(form.amount.value || '').trim();
  const parts = form.how.value !== '0';
  if (dir === 'out') $('#p-fresh-wrap').hidden = !parts || !!String(form.to.value || '').trim();
  if (!parts) {
    hint.textContent =
      dir === 'in'
        ? 'The ledger shows this exact amount. Taking the same amount out later ties the two together.'
        : amount && putIn(+amount)
          ? 'You put in this same amount before. Taking it out ties the two together on the ledger: standard amounts avoid that.'
          : '';
    return;
  }
  if (!amount) {
    hint.textContent =
      'Sizes everyone uses (10, 100, 1,000 UMB and so on), at random times, so the amount says nothing about you.';
    return;
  }
  try {
    const p = await api('partsPlan', { dir, amount });
    if (String(form.amount.value).trim() !== amount) return; // typed on meanwhile
    const count = new Map();
    for (const x of p.parts) count.set(x, (count.get(x) || 0) + 1);
    hint.textContent = `${[...count].map(([x, k]) => `${k} × ${nf0.format(x)}`).join(', ')} UMB${p.rest ? `; ${umb(p.rest)} stays where it is` : ''}. Fees about ${umb(p.fee)}.`;
  } catch (e) {
    hint.textContent = sentence(e.message);
  }
}
const putIn = (x) =>
  !!lastPrivate &&
  lastPrivate.history.some(
    (h) => h.kind === 'made private' && !h.lost && Math.abs(h.amount - x) < 0.001 * Math.max(1, x),
  );
for (const [id, dir] of [
  ['#p-shield', 'in'],
  ['#p-unshield', 'out'],
]) {
  $(id).addEventListener('input', () => partsHint($(id), dir));
  $(id).addEventListener('reset', () => setTimeout(() => partsHint($(id), dir), 0));
  partsHint($(id), dir);
}
/** Start moving in parts; true when it has begun. */
async function startParts(form, args) {
  const msg = $('#p-msg');
  try {
    const r = await api('startParts', { ...args, hours: +form.how.value });
    say(
      msg,
      `Started: ${r.parts.length} part${r.parts.length === 1 ? '' : 's'} will move at random times. Keep Umbra open; closed and opened again, it goes on.`,
      'ok',
    );
    form.reset();
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
  renderPrivate();
}

/** Where a private payment of this wallet stands, in a few words. */
function historyState(h) {
  if (h.height) return 'in block ' + nf0.format(h.height);
  if (h.back) return 'taken back before it left; nothing was spent';
  if (h.lost) return 'not included; nothing was spent';
  if (h.stuck)
    return 'has not arrived by the private route and was not sent another way; its notes are held for up to a quarter of an hour in case it still arrives';
  if (h.queued)
    return h.takeable
      ? "has not left yet: it waits to leave in the place of one of this wallet's cover cells (keep the app open)"
      : "not in a block yet: it goes again in the place of this wallet's next cover cell";
  return h.until ? `waiting for a block (it can arrive until block ${nf0.format(h.until)})` : 'waiting for a block';
}
async function takeBack(id) {
  const msg = $('#p-msg');
  try {
    await api('cancelShielded', { id });
    say(msg, 'Taken back: that payment never left your wallet, and its notes are free again.', 'ok');
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  }
  renderPrivate();
}
/** Run one private payment: the proof takes a moment, so say so and keep the buttons still. */
async function privatePay(method, args, done) {
  const msg = $('#p-msg');
  if (privateBusy) return;
  privateBusy = true;
  $$('#private-panel button').forEach((b) => (b.disabled = true));
  say(msg, 'Making the proof. This takes a moment…');
  // a payment that needs many notes combines some first, a block at a time: show where it is
  const watch = setInterval(async () => {
    try {
      const v = await api('shieldedOverview');
      if (!privateBusy) return;
      // the proof is made and the payment waits for a chance tunnel to leave through
      if (v.route && v.route.waiting)
        say(
          msg,
          'The proof is made. The payment leaves through the next chance tunnel with a webhost: usually within seconds, a minute at most…',
        );
      else if (v.busy) say(msg, `${sentence(v.busy)} Then the payment itself.`);
    } catch (_) {
      /* the next tick will do */
    }
  }, 1500);
  try {
    const r = await api(method, args);
    say(msg, done(r), 'ok');
    return true;
  } catch (e) {
    say(msg, sentence(e.message), 'err');
    return false;
  } finally {
    clearInterval(watch);
    privateBusy = false;
    $$('#private-panel button').forEach((b) => (b.disabled = false));
    renderPrivate();
  }
}
const proofTime = (r) => `proof made in ${(r.proveMs / 1000).toFixed(1)} s`;
/** How a payment between notes left this wallet. */
const leftBy = (r) =>
  r.quiet
    ? ` It leaves in the place of one of this wallet's cover cells, in about ${Math.max(1, Math.round(r.coverMinutes))} minutes on average, and is then passed on by webhosts. Keep the app open until then.`
    : r.via === 'route'
      ? ` It left through a chance tunnel and is passed on by ${r.hops} webhosts, which hold it for a random time on the way: expect it in a block within a minute or so.`
      : ' It was sent the usual way: the nodes this wallet is linked to saw it come from this wallet.';
$('#p-shield').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const amount = f.get('amount');
  if (f.get('how') !== '0') return startParts(ev.target, { dir: 'in', amount });
  if (
    await privatePay(
      'shield',
      { amount },
      (r) =>
        `${umb(+amount)} is on its way into your private balance (${proofTime(r)}). It shows once the next block is in.`,
    )
  )
    ev.target.reset();
});
$('#p-send').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const amount = f.get('amount');
  const sent = await privatePay(
    'sendShielded',
    { to: String(f.get('to')).replace(/\s+/g, ''), amount, memo: f.get('memo') || undefined },
    (r) =>
      `Sent ${umb(+amount)} privately (${proofTime(r)}). On the ledger it shows no sender, recipient or amount.${leftBy(r)}`,
  );
  if (sent) ev.target.reset();
});
// Send with a private address in it: the same as "Pay a private address", from the private balance
window.umbraSendPrivate = async (form, args) => {
  const msg = $('.form-msg', form);
  const amount = args.amount;
  if (privateBusy) return say(msg, 'Another private payment is being made. Try again when it is done.', 'err');
  say(msg, 'Making the proof. This takes a moment…');
  const sent = await privatePay(
    'sendShielded',
    { to: String(args.to).replace(/\s+/g, ''), amount },
    (r) =>
      `Sent ${umb(+amount)} privately (${proofTime(r)}). On the ledger it shows no sender, recipient or amount.${leftBy(r)}`,
  );
  say(msg, $('#p-msg').textContent, sent ? 'ok' : 'err');
  if (sent) form.reset();
};
$('#p-unshield').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const amount = f.get('amount');
  const to = String(f.get('to') || '').trim() || undefined;
  if (f.get('how') !== '0')
    return startParts(ev.target, { dir: 'out', amount, to, fresh: !to && f.get('fresh') === 'on' });
  if (
    await privatePay(
      'unshield',
      { amount, to },
      (r) =>
        `${umb(+amount)} is on its way to ${to ? short(to, 14) : 'your public balance'} (${proofTime(r)}).${leftBy(r)}`,
    )
  )
    ev.target.reset();
});
// How payments between notes leave: kept with the wallet. Refused while one is still on its way.
$('#p-route-mode').addEventListener('change', async (ev) => {
  const msg = $('#p-msg');
  const mode = ev.target.value;
  ev.target.disabled = true;
  try {
    await api('setPrivateRoute', { mode });
    say(
      msg,
      mode === 'quiet'
        ? "Quiet sending is on. A payment between notes now waits for one of this wallet's cover cells and leaves in its place: keep the app open until it has left."
        : mode === 'off'
          ? 'The private route is off: payments between notes go to the nodes this wallet is linked to, which see that they come from this wallet.'
          : mode === 'require'
            ? 'Payments between notes now leave by the private route only. When there is no route, a payment is not sent.'
            : 'Payments between notes leave by the private route when there is one, and the usual way when there is none.',
      'ok',
    );
  } catch (e) {
    say(msg, sentence(e.message), 'err');
  } finally {
    ev.target.disabled = false;
    ev.target.blur(); // (so that the next reading of the wallet shows what it has now)
    renderPrivate();
  }
});
$('#p-combine').addEventListener('click', () =>
  privatePay('combineShielded', {}, (r) => `${r.notes} of your notes are being combined into one (${proofTime(r)}).`),
);
$('#p-rescan').addEventListener('click', async () => {
  try {
    await api('rescanShielded');
    say($('#p-msg'), 'Reading every private payment again. Your balance fills in as notes are found.', 'ok');
  } catch (e) {
    say($('#p-msg'), sentence(e.message), 'err');
  }
  renderPrivate();
});
$('#p-copy').addEventListener('click', async () => {
  try {
    await copyText($('#p-address').value);
    toast('Private address copied.');
  } catch (_) {
    $('#p-address').select();
    toast('Press Ctrl+C (⌘C) to copy the selected address.');
  }
});

/* ---------- refresh while the screens are open ---------- */
let extraBusy = false;
async function refreshExtras(force) {
  if (extraBusy || $('#app').hidden) return;
  extraBusy = true;
  try {
    if (S.view === 'wallet' || force)
      await Promise.all([renderReceive(), renderShared(), renderContacts(), privateBusy ? null : renderPrivate()]);
    if (S.view === 'security' || force) renderLookups();
    if (S.view === 'security' || force)
      await Promise.all([renderViewChoices(), renderPrivacy(), renderUpgrades(), renderWalletFile()]);
  } finally {
    extraBusy = false;
  }
}
$$('.nav').forEach((b) => b.addEventListener('click', () => setTimeout(() => refreshExtras(), 0)));
setInterval(refreshExtras, 5000);

/* ---------- the hidden wallet (src/app/hidden-wallet.js) ---------- */
api('hidden')
  .then((v) => {
    $('#hide-block').hidden = !v.here;
  })
  .catch(() => {});
document.querySelector('.nav[data-view=security]').addEventListener('click', async () => {
  try {
    const v = await api('hidden');
    $('#hide-block').hidden = !v.here;
    $('#hide-form-wrap').hidden = v.open;
    $('#hide-open').hidden = !v.open;
  } catch (_) {
    /* locked */
  }
});
$('#hide-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const msg = $('#hide-msg');
  msg.className = 'form-msg err';
  msg.textContent = '';
  if (f.show.value !== f.again.value) {
    msg.textContent = 'The two new passphrases are not the same.';
    return;
  }
  if (f.dataset.busy) return;
  f.dataset.busy = '1';
  try {
    await api('hideWallet', { password: f.password.value, show: f.show.value });
    f.reset();
    msg.className = 'form-msg ok';
    msg.textContent = 'Umbra is restarting. The passphrase you type decides which wallet opens.';
  } catch (err) {
    msg.textContent = err.message.charAt(0).toUpperCase() + err.message.slice(1) + '.';
  } finally {
    delete f.dataset.busy;
  }
});
