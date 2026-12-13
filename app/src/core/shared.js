// @ts-check
'use strict';
/**
 * Shared accounts: funds that no single key controls (feature "shared-accounts").
 *
 * A shared account has members (2-16 wallet addresses) and a number of approvals it needs
 * (say 2 of 3). Its address is derived from the transaction that created it, not from a
 * key, so nothing can sign for it: its coins move only when enough members approve.
 *
 *   shared_create   data {members, need}; amount (optional) moves into the new account
 *   shared_propose  data {account, to, amount}          a payment out of the account, or
 *                   data {account, members, need}       new members / a new approval count
 *   shared_approve  data {account, id}                  the proposal runs when approvals reach `need`
 *   shared_cancel   data {account, id}                  only whoever proposed it
 *
 * Every step is an ordinary transaction signed by one member's own wallet, so shared
 * accounts use exactly the signature checks every other transaction uses: no new key
 * format, nothing new to verify. The proposer's transaction counts as the first approval.
 * Proposals expire after SHARED_TTL blocks; a change of members clears every open
 * proposal, so approvals from removed members can never count.
 *
 * Stored in the state tree as "m:<address>" -> {members, need, next, open}. Records are
 * replaced, never changed in place (state layers share them, see core/layer-map.js).
 */
const C = require('./crypto');

const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const SHARED_TYPES = new Set(['shared_create', 'shared_propose', 'shared_approve', 'shared_cancel']);
const LIMITS = Object.freeze({
  MIN_MEMBERS: 2,
  MAX_MEMBERS: 16,
  OPEN_PER_MEMBER: 4, // open proposals one member can have, so no member can crowd out the rest
  TTL: 151_200, // blocks a proposal stays open: 7 days at 4 s blocks
});

/** Address of the shared account a shared_create transaction makes (sender and nonce make it unique). */
const sharedAddress = (creator, nonce) =>
  'umb1' + C.hashHex(C.utf8(`umbra/shared-account/v1:${creator}:${nonce}`)).slice(0, 40);

function checkPolicy(members, need, self) {
  if (!Array.isArray(members) || members.length < LIMITS.MIN_MEMBERS || members.length > LIMITS.MAX_MEMBERS)
    throw new Error(`a shared account has ${LIMITS.MIN_MEMBERS} to ${LIMITS.MAX_MEMBERS} members`);
  const seen = new Set();
  for (const m of members) {
    if (typeof m !== 'string' || !ADDR_RE.test(m)) throw new Error('bad member address');
    if (seen.has(m)) throw new Error('the same member twice');
    if (m === self) throw new Error("a shared account can't be its own member");
    seen.add(m);
  }
  if (!Number.isInteger(need) || need < 1 || need > members.length)
    throw new Error(`approvals needed must be 1 to ${members.length}`);
  return [...members].sort();
}

const keysAre = (d, keys) => {
  const k = Object.keys(d).sort();
  return k.length === keys.length && k.every((x, i) => x === keys[i]);
};

/** The account's record without expired proposals (a new object if any were dropped). */
function live(rec, height) {
  let drop = false;
  for (const p of Object.values(rec.open)) if (p.until < height) drop = true;
  if (!drop) return rec;
  const open = {};
  for (const [id, p] of Object.entries(rec.open)) if (p.until >= height) open[id] = p;
  return { ...rec, open };
}

/**
 * Check and apply one shared-account transaction. Called from applyTx after the common
 * checks (signature, nonce, fee); like applyTx it changes nothing unless every check passes.
 * `spendable(addr)` is what the sender may move (balance minus vesting lock).
 */
function applyShared(state, tx, height, spendable) {
  const d = tx.data;
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error('missing shared-account details');
  const amt = tx.amount || 0;
  if (tx.type === 'shared_create') {
    if (!keysAre(d, ['members', 'need'])) throw new Error('shared_create takes data {members, need}');
    const addr = sharedAddress(tx.from, tx.nonce);
    const members = checkPolicy(d.members, d.need, addr);
    if (state.shared.has(addr) || state.pubkeys.has(addr)) throw new Error('shared account address already in use');
    if (amt > 0 && spendable(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
    state.shared.set(addr, { members, need: d.need, next: 1, open: {} });
    if (amt > 0) {
      state.add(tx.from, -amt);
      state.add(addr, amt);
    }
    return addr;
  }
  if (amt !== 0) throw new Error('amounts go in the proposal, not on the transaction');
  if (typeof d.account !== 'string' || !ADDR_RE.test(d.account)) throw new Error('bad shared account address');
  const stored = state.shared.get(d.account);
  if (!stored) throw new Error('no such shared account');
  let rec = live(stored, height);
  if (!rec.members.includes(tx.from)) throw new Error('only members can do this');

  if (tx.type === 'shared_propose') {
    /** @type {{by: string, to?: string, amount?: number, members?: string[], need?: number, ok?: string[], until?: number}} */
    let p;
    if (keysAre(d, ['account', 'amount', 'to'])) {
      if (!ADDR_RE.test(d.to)) throw new Error('bad recipient');
      if (!Number.isSafeInteger(d.amount) || d.amount <= 0) throw new Error('bad amount');
      p = { by: tx.from, to: d.to, amount: d.amount };
    } else if (keysAre(d, ['account', 'members', 'need'])) {
      p = { by: tx.from, members: checkPolicy(d.members, d.need, d.account), need: d.need };
    } else throw new Error('shared_propose takes data {account, to, amount} or {account, members, need}');
    const mine = Object.values(rec.open).filter((o) => o.by === tx.from).length;
    if (mine >= LIMITS.OPEN_PER_MEMBER)
      throw new Error(`you already have ${LIMITS.OPEN_PER_MEMBER} open proposals on this account`);
    const id = rec.next;
    p.ok = [tx.from];
    p.until = height + LIMITS.TTL;
    rec = { ...rec, next: id + 1, open: { ...rec.open, [id]: p } };
    return finish(state, d.account, rec, id);
  }

  if (!keysAre(d, ['account', 'id']) || !Number.isSafeInteger(d.id) || d.id < 1)
    throw new Error(`${tx.type} takes data {account, id}`);
  const p = rec.open[d.id];
  if (!p) throw new Error('no open proposal with that number (it may have run, expired or been cancelled)');
  if (tx.type === 'shared_approve') {
    if (p.ok.includes(tx.from)) throw new Error('you already approved this');
    rec = { ...rec, open: { ...rec.open, [d.id]: { ...p, ok: [...p.ok, tx.from] } } };
    return finish(state, d.account, rec, d.id);
  }
  if (tx.type === 'shared_cancel') {
    if (p.by !== tx.from) throw new Error('only the member who proposed it can cancel it');
    const open = { ...rec.open };
    delete open[d.id];
    state.shared.set(d.account, { ...rec, open });
    return d.account;
  }
  throw new Error('unknown tx type');
}

/** Store the record; run proposal `id` if it has enough approvals. */
function finish(state, account, rec, id) {
  const p = rec.open[id];
  if (p.ok.length < rec.need) {
    state.shared.set(account, rec);
    return account;
  }
  if (p.members) {
    // new members and count; every open proposal goes, this one included
    state.shared.set(account, { members: p.members, need: p.need, next: rec.next, open: {} });
    return account;
  }
  if (state.bal(account) < p.amount)
    throw new Error(
      `the shared account holds only ${state.bal(account) / 1e6} UMB; this payment needs ${p.amount / 1e6}`,
    );
  const open = { ...rec.open };
  delete open[id];
  state.shared.set(account, { ...rec, open });
  state.add(account, -p.amount);
  state.add(p.to, p.amount);
  return account;
}

/** A shared account for display: members, approvals needed and open proposals, with amounts in micro-UMB. */
function view(rec, height) {
  if (!rec) return null;
  const r = live(rec, height);
  return {
    members: r.members,
    need: r.need,
    open: Object.entries(r.open)
      .map(([id, p]) => ({
        id: Number(id),
        by: p.by,
        kind: p.members ? 'members' : 'payment',
        to: p.to,
        amount: p.amount,
        members: p.members,
        need: p.need,
        approvals: p.ok,
        missing: r.need - p.ok.length,
        expiresAt: p.until,
      }))
      .sort((a, b) => a.id - b.id),
  };
}

module.exports = { applyShared, sharedAddress, view, SHARED_TYPES, LIMITS };
