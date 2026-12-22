'use strict';
/**
 * Wallet features shared by the full-node engine (core/engine.js) and the light wallet
 * (light/engine.js): receive addresses and payment requests, private notes, the recovery
 * phrase, contacts, shared accounts and the network-upgrade status.
 *
 * Each engine supplies a few hooks:
 *   _wtAccount(addr)          {b, s, n, k} (balance, stake, nonce, key known) or null if not known yet
 *   _wtSubmitAs(signer, f)    sign transaction fields with a key pair and send them: {id, nonce}
 *   _wtShared(addr)           a shared account's record (core/shared.js), undefined if none
 *   _wtFeature(name)          whether a network feature is on (core/upgrades.js)
 *   _wtHeight()               current block height
 *   _wtIncoming(addr)         recent transactions to an address, or null if this engine can't list them
 *   _wtWatch()                the engine should (re)check these addresses' state soon
 *   _wtCheck(addrs)           (async) the state of these addresses: Map address -> {b, s, n, k}
 *
 * The wallet's own records (labels, contacts, followed shared accounts) are kept in
 * wallet-meta.json, encrypted with a key derived from the wallet seed (core/hd.js), so
 * nothing on disk links its addresses without the passphrase.
 */
const fs = require('fs');
const path = require('path');
const C = require('./crypto');
const HD = require('./hd');
const { toPhrase, fromPhrase } = require('./phrase');
const { sealMemo, openMemo } = require('./memo');
const { makeRequest, parseRequest } = require('./payreq');
const QR = require('./qr');
const { sharedAddress, view: sharedView, LIMITS } = require('./shared');
const { toMicro, fmt } = require('./amount');
const { PARAMS, ADDR_RE } = require('./chain');

// (an exchange gives each customer their own deposit address: rpc/wallet-rpc.js)
const MAX_RECEIVE = 100_000;
const MAX_CONTACTS = 1_000;
const NAME_MAX = 60;

const clean = (s, max) =>
  String(s ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, max);

const methods = {
  /* ---------- keys ---------- */
  _wtInit() {
    this.hd = HD.masterOf(this.wallet.secretKey); // null for a key stored in the old expanded form
    this._receiveKeys = new Map(); // index -> key pair (derived on demand)
    this._metaFile = path.join(this.dir, 'wallet-meta.json');
    this.meta = this._wtLoadMeta();
  },
  _wtNeedHd() {
    if (!this.hd)
      throw new Error(
        "this wallet's key was made before keys were stored as seeds: it has no recovery phrase and can't make receive addresses. Back up its keystore file instead",
      );
    return this.hd;
  },
  _wtKey(index) {
    if (!index) return this.wallet;
    const hd = this._wtNeedHd();
    let k = this._receiveKeys.get(index);
    if (!k) {
      k = HD.receiveKey(hd, index);
      this._receiveKeys.set(index, k);
    }
    return k;
  },
  _wtMemoKey(index) {
    return HD.memoKey(this._wtNeedHd(), index);
  },

  /* ---------- the wallet's own records, encrypted ---------- */
  _wtLoadMeta() {
    const empty = { v: 1, receive: [], contacts: [], shared: [] };
    if (!this.hd || !fs.existsSync(this._metaFile)) return empty;
    try {
      const box = JSON.parse(fs.readFileSync(this._metaFile, 'utf8'));
      const plain = C.aeadOpen(HD.fileKey(this.hd), box, 'umbra-wallet-meta');
      return { ...empty, ...JSON.parse(Buffer.from(plain).toString('utf8')) };
    } catch (e) {
      this._log('error', `Could not read wallet-meta.json (${e.message}); starting a new one`);
      return empty;
    }
  },
  _wtSaveMeta() {
    const box = C.aeadSeal(HD.fileKey(this._wtNeedHd()), Buffer.from(JSON.stringify(this.meta)), 'umbra-wallet-meta');
    const tmp = this._metaFile + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(box), { mode: 0o600 });
    fs.renameSync(tmp, this._metaFile);
  },

  /* ---------- recovery phrase ---------- */
  /** The 24 words, after the passphrase is typed again (so an unlocked, unattended app can't show them). */
  recoveryPhrase({ password } = {}) {
    if (!this.running) throw new Error('wallet locked');
    let kp;
    try {
      kp = this.keystore.unlock(password);
    } catch (_) {
      throw new Error('wrong passphrase');
    }
    const m = HD.masterOf(kp.secretKey);
    if (!m) this._wtNeedHd();
    const words = toPhrase(m.seed, m.alg);
    return {
      words,
      sig: m.alg.toUpperCase(),
      address: kp.address,
      // one phrase in 256 fits both kinds of wallet: its owner should note the kind beside the words
      fitsBoth: fromPhrase(words.join(' ')).algs.length > 1,
    };
  },
  /**
   * Before restoring: the wallets these 24 words can stand for, each with its address.
   * Nearly always one. For the phrase in 256 whose checksum fits both kinds of wallet it is
   * two, and the owner picks theirs by its address (restore then takes its `sig`). Throws
   * what restore would throw for words that are not a recovery phrase.
   */
  restoreChoices({ words } = {}) {
    return { wallets: phraseWallets(words) };
  },

  /* ---------- receive addresses and payment requests ---------- */
  receiveAddresses() {
    const main = this._wtAccount(this.wallet.address);
    const list = [
      {
        index: 0,
        address: this.wallet.address,
        label: 'Main account',
        balance: main ? fmt(main.b) : null,
      },
    ];
    for (const r of this.meta.receive) {
      const k = this._wtKey(r.i);
      const a = this._wtAccount(k.address);
      list.push({
        index: r.i,
        address: k.address,
        label: r.label || '',
        created: r.created,
        balance: a ? fmt(a.b) : null,
      });
    }
    return { addresses: list, phrase: !!this.hd };
  },
  /** A new address for one payer or invoice. */
  newReceiveAddress({ label, amount } = {}) {
    this._wtNeedHd();
    if (this.meta.receive.length >= MAX_RECEIVE) throw new Error('this wallet already has 100,000 receive addresses');
    const i = this.meta.receive.reduce((m, r) => Math.max(m, r.i), 0) + 1;
    this.meta.receive.push({ i, label: clean(label, NAME_MAX), created: Date.now() });
    this._wtSaveMeta();
    this._wtWatch();
    return this.paymentRequest({ index: i, amount, label });
  },
  /**
   * After a restore: find receive addresses that were used (any balance, stake or sent
   * transaction), checking 20 at a time past the last one found, and list them again.
   */
  async findUsedAddresses({ gap = 20 } = {}) {
    this._wtNeedHd();
    const known = new Set(this.meta.receive.map((r) => r.i));
    let hi = this.meta.receive.reduce((m, r) => Math.max(m, r.i), 0);
    const added = [];
    for (let round = 0; round < 50; round++) {
      const idx = Array.from({ length: gap }, (_, k) => hi + 1 + k);
      const keys = idx.map((i) => this._wtKey(i));
      const st = await this._wtCheck(keys.map((k) => k.address));
      let last = 0;
      keys.forEach((k, j) => {
        const x = st.get(k.address);
        if (x && (x.b > 0 || x.s > 0 || x.n > 0)) {
          last = idx[j];
          if (!known.has(idx[j])) {
            this.meta.receive.push({ i: idx[j], label: 'found after restore', created: Date.now() });
            known.add(idx[j]);
            added.push({ index: idx[j], address: k.address });
          }
        }
      });
      if (!last) break;
      hi = last;
    }
    if (added.length) {
      this.meta.receive.sort((x, y) => x.i - y.i);
      this._wtSaveMeta();
      this._wtWatch();
    }
    return { found: added };
  },
  /** The request (link + QR code) for receive address `index` (0 = main account). */
  paymentRequest({ index = 0, amount, label } = {}) {
    index = Number(index) || 0;
    if (index && !this.meta.receive.some((r) => r.i === index)) throw new Error('no receive address with that number');
    const k = this._wtKey(index);
    const opt = { address: k.address, chainId: this.chainId, label: clean(label, 120) || undefined };
    if (amount !== undefined && amount !== null && amount !== '') opt.amount = amount;
    if (this.hd) opt.kemPub = this._wtMemoKey(index).publicKey;
    const uri = makeRequest(opt);
    let qr;
    try {
      const q = QR.encode(uri, { ecc: 'L' });
      qr = { ...QR.svgPath(q), version: q.version };
    } catch (_) {
      qr = null;
    }
    // without the note key the code stays small enough to print
    const short = makeRequest({ ...opt, kemPub: undefined });
    const qs = QR.encode(short, { ecc: 'M' });
    return {
      index,
      address: k.address,
      uri,
      qr,
      shortUri: short,
      shortQr: { ...QR.svgPath(qs), version: qs.version },
    };
  },
  /** What a request asks for, checked (the app shows it before paying). */
  readRequest({ request } = {}) {
    const r = parseRequest(request, this.chainId);
    return {
      address: r.address,
      amount: r.amount === undefined ? null : fmt(r.amount),
      label: r.label || null,
      canAttachNote: !!r.kemPub && this._wtFeature('memos'),
      notesOn: this._wtFeature('memos'),
      contact: (this.meta.contacts.find((c) => c.address === r.address) || {}).name || null,
    };
  },
  /** Pay a request; `note` is encrypted to the recipient when the request carries their note key. */
  payRequest({ request, amount, note, fromIndex = 0 } = {}) {
    const r = parseRequest(request, this.chainId);
    const micro = amount !== undefined && amount !== null && amount !== '' ? toMicro(amount) : r.amount;
    if (!micro) throw new Error('this request has no amount: enter one');
    const fields = { type: 'transfer', to: r.address, amount: micro };
    if (note && String(note).trim()) {
      if (!r.kemPub) throw new Error("this request has no note key, so a private note can't be attached");
      if (!this._wtFeature('memos')) throw new Error('private notes are not switched on for this network yet');
      fields.data = { memo: sealMemo(r.kemPub, r.address, String(note).trim()) };
    }
    return this._wtSendFrom(Number(fromIndex) || 0, fields);
  },
  /** Send from a receive address (index 0 = main account). */
  sendFrom({ fromIndex = 0, to, amount } = {}) {
    const dest = String(to || '').trim();
    if (!ADDR_RE.test(dest)) throw new Error('not an Umbra address');
    return this._wtSendFrom(Number(fromIndex) || 0, { type: 'transfer', to: dest, amount: toMicro(amount) });
  },
  /** Move everything on a receive address to the main account (this links the two addresses publicly). */
  sweep({ index } = {}) {
    index = Number(index);
    if (!index) throw new Error('choose a receive address (1 or more)');
    const k = this._wtKey(index);
    const a = this._wtAccount(k.address);
    if (!a) throw new Error('still checking that address with the network, try again in a moment');
    const amt = a.b - PARAMS.MIN_FEE;
    if (amt <= 0) throw new Error('nothing to move');
    return this._wtSubmitAs(k, { type: 'transfer', to: this.wallet.address, amount: amt });
  },
  _wtSendFrom(index, fields) {
    const k = this._wtKey(index);
    const a = this._wtAccount(k.address);
    if (!a) throw new Error('still checking that address with the network, try again in a moment');
    if (fields.amount + PARAMS.MIN_FEE > a.b) throw new Error('insufficient balance on that address');
    return this._wtSubmitAs(k, fields);
  },
  /** Private notes received on this wallet's addresses (needs a node that indexes blocks). */
  notes() {
    if (!this.hd) return { available: false, why: 'this wallet has no note keys (old key format)', notes: [] };
    const out = [];
    const idx = [0, ...this.meta.receive.map((r) => r.i)];
    for (const i of idx) {
      const k = this._wtKey(i);
      const list = this._wtIncoming(k.address);
      if (list === null) return { available: false, why: 'a light wallet sees balances, not transactions', notes: [] };
      let mk = null;
      for (const t of list) {
        if (t.to !== k.address || !t.data || typeof t.data.memo !== 'string') continue;
        mk = mk || this._wtMemoKey(i);
        const text = openMemo(mk.secretKey, k.address, t.data.memo);
        if (text !== null)
          out.push({
            to: k.address,
            index: i,
            from: t.from,
            amount: fmt(t.amount || 0),
            text,
            height: t.height,
            id: t.id,
          });
      }
    }
    return { available: true, notes: out.sort((x, y) => y.height - x.height) };
  },

  /* ---------- contacts ---------- */
  contacts() {
    return { contacts: [...this.meta.contacts].sort((a, b) => a.name.localeCompare(b.name)) };
  },
  saveContact({ name, address, note } = {}) {
    this._wtNeedHd();
    const n = clean(name, NAME_MAX);
    const a = String(address || '').trim();
    if (!n) throw new Error('give the contact a name');
    if (!ADDR_RE.test(a) && !/^umbra:umb1/.test(a))
      throw new Error('enter an umb1… address or an umbra: payment request');
    if (/^umbra:/.test(a)) parseRequest(a, this.chainId); // a saved request keeps their note key
    const rest = this.meta.contacts.filter((c) => c.address !== a);
    if (rest.length >= MAX_CONTACTS) throw new Error('the address book is full (1,000 contacts)');
    this.meta.contacts = [...rest, { name: n, address: a, note: clean(note, 200), added: Date.now() }];
    this._wtSaveMeta();
    return this.contacts();
  },
  removeContact({ address } = {}) {
    this._wtNeedHd();
    this.meta.contacts = this.meta.contacts.filter((c) => c.address !== address);
    this._wtSaveMeta();
    return this.contacts();
  },

  /* ---------- shared accounts (core/shared.js) ---------- */
  sharedAccounts() {
    const h = this._wtHeight();
    const list = [];
    for (const addr of this.meta.shared) {
      const rec = this._wtShared(addr);
      const acct = this._wtAccount(addr);
      const v = rec ? sharedView(rec, h) : null;
      list.push({
        address: addr,
        balance: acct ? fmt(acct.b) : null,
        loaded: rec !== null,
        exists: !!rec,
        ...(v
          ? {
              members: v.members,
              need: v.need,
              youAreMember: v.members.includes(this.wallet.address),
              open: v.open.map((p) => ({ ...p, amount: p.amount === undefined ? undefined : fmt(p.amount) })),
            }
          : {}),
      });
    }
    return { on: this._wtFeature('shared-accounts'), accounts: list, limits: LIMITS };
  },
  _wtSharedTx(fields) {
    if (!this._wtFeature('shared-accounts'))
      throw new Error('shared accounts are not switched on for this network yet');
    return this._wtSubmitAs(this.wallet, fields);
  },
  _wtMembers(members) {
    const list = (Array.isArray(members) ? members : String(members || '').split(/[\s,]+/))
      .map((m) => String(m).trim())
      .filter(Boolean);
    for (const m of list) if (!ADDR_RE.test(m)) throw new Error(`not an Umbra address: ${m}`);
    return list;
  },
  /** Make a shared account; this wallet follows it. amount (optional) moves in from this wallet. */
  sharedCreate({ members, need, amount } = {}) {
    const list = this._wtMembers(members);
    const n = Number(need);
    const fields = { type: 'shared_create', data: { members: list, need: n } };
    if (amount !== undefined && amount !== null && amount !== '' && Number(amount) > 0) fields.amount = toMicro(amount);
    const r = this._wtSharedTx(fields);
    const addr = sharedAddress(this.wallet.address, r.nonce); // the address comes from the creating transaction
    this.sharedFollow({ account: addr });
    return { id: r.id, account: addr };
  },
  sharedPropose({ account, to, amount } = {}) {
    const dest = String(to || '').trim();
    if (!ADDR_RE.test(dest)) throw new Error('not an Umbra address');
    return this._wtSharedTx({
      type: 'shared_propose',
      data: { account: String(account), to: dest, amount: toMicro(amount) },
    });
  },
  sharedProposeMembers({ account, members, need } = {}) {
    return this._wtSharedTx({
      type: 'shared_propose',
      data: { account: String(account), members: this._wtMembers(members), need: Number(need) },
    });
  },
  sharedApprove({ account, id } = {}) {
    return this._wtSharedTx({ type: 'shared_approve', data: { account: String(account), id: Number(id) } });
  },
  sharedCancel({ account, id } = {}) {
    return this._wtSharedTx({ type: 'shared_cancel', data: { account: String(account), id: Number(id) } });
  },
  sharedFollow({ account } = {}) {
    const a = String(account || '').trim();
    if (!ADDR_RE.test(a)) throw new Error('not an Umbra address');
    if (!this.meta.shared.includes(a)) {
      this.meta.shared.push(a);
      if (this.hd) this._wtSaveMeta();
    }
    this._wtWatch();
    return this.sharedAccounts();
  },
  sharedUnfollow({ account } = {}) {
    this.meta.shared = this.meta.shared.filter((a) => a !== account);
    if (this.hd) this._wtSaveMeta();
    return this.sharedAccounts();
  },

  /** Addresses whose state the wallet wants to see (receive addresses, shared accounts). */
  _wtAddresses() {
    const out = [];
    for (const r of this.meta.receive) out.push(this._wtKey(r.i).address);
    for (const a of this.meta.shared) out.push(a);
    return out;
  },
};

const addWalletTools = (Cls) => Object.assign(Cls.prototype, methods);

/**
 * The wallet without a network connection, for what needs only its keys and records:
 * the recovery phrase, receive addresses and payment requests, contacts.
 */
class OfflineWallet {
  constructor(dir, chainId, keystore) {
    this.dir = dir;
    this.chainId = chainId;
    this.keystore = keystore;
    this.running = false;
  }
  unlock(password) {
    this.wallet = this.keystore.unlock(password);
    this.running = true;
    this._wtInit();
    return this;
  }
  _log(kind, text) {
    if (kind === 'error') process.stderr.write(text + '\n');
  }
  _wtAccount() {
    return null;
  }
  _wtShared() {
    return null;
  }
  _wtFeature() {
    return false;
  }
  _wtHeight() {
    return 0;
  }
  _wtIncoming() {
    return null;
  }
  _wtWatch() {}
  _wtSubmitAs() {
    throw new Error('not connected to the network');
  }
}
addWalletTools(OfflineWallet);

/** The wallets a recovery phrase can stand for: [{ sig: 'ML-DSA-65', address }], one or two. */
function phraseWallets(words) {
  const { seed, algs } = fromPhrase(words);
  return algs.map((alg) => {
    let address = null;
    try {
      address = HD.mainKey(seed, alg).address;
    } catch (_) {
      /* this build's crypto has no keys of that kind */
    }
    return { sig: alg.toUpperCase(), address };
  });
}

module.exports = { addWalletTools, OfflineWallet, phraseWallets };
