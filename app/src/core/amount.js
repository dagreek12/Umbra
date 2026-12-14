// @ts-check
'use strict';
/**
 * Amounts: the ledger counts micro-UMB (1 UMB = 1,000,000), people type UMB.
 */
const { PARAMS, ADDR_RE, DECIMALS } = require('./chain');

const fmt = (micro) => micro / DECIMALS;

/**
 * micro-UMB from an amount in UMB; refuses anything that isn't a positive amount the ledger
 * can hold exactly. Text must be plain digits with at most one point and six places ("12",
 * "0.5", "1000.000001"): "1,5", "1e3" or "0x10" are refused rather than read as something
 * the person may not have meant, and so is a seventh decimal place, which would otherwise
 * be rounded away from the amount they typed.
 * @param {number|string} umb
 */
const toMicro = (umb) => {
  let m;
  if (typeof umb === 'string') {
    const t = umb.trim();
    const x = /^(\d+)(?:\.(\d*))?$/.exec(t);
    if (!x)
      throw new Error(
        t && !t.startsWith('-')
          ? `not an amount: ${t.slice(0, 40)} (use digits and a point, as in 12.5)`
          : 'enter a positive amount',
      );
    const frac = (x[2] || '').replace(/0+$/, '');
    if (frac.length > 6) throw new Error('an amount has at most 6 decimal places (0.000001 UMB is the smallest)');
    if (x[1].replace(/^0+/, '').length > 10) throw new Error('amount too large');
    m = Number(x[1]) * DECIMALS + Number(frac.padEnd(6, '0'));
  } else {
    const n = Number(umb);
    if (!Number.isFinite(n)) throw new Error('enter a positive amount');
    m = Math.round(n * DECIMALS);
    if (n > 0 && Math.abs(n * DECIMALS - m) > 1e-6 * Math.max(1, m))
      throw new Error('an amount has at most 6 decimal places (0.000001 UMB is the smallest)');
  }
  if (!(m > 0)) throw new Error('enter a positive amount');
  if (!Number.isSafeInteger(m)) throw new Error('amount too large');
  return m;
};

/**
 * A batch payment's data from [{ to, amount }] (or [[to, amount]]) in UMB: checked, in
 * micro-UMB, with its fee (MIN_FEE per 4 recipients) and total.
 */
/** @param {Array<{to: string, amount: number|string} | [string, number|string]>} outputs */
function batchPayment(outputs) {
  if (!Array.isArray(outputs)) throw new Error('outputs must be a list of { to, amount }');
  /** @type {[string, number][]} */
  const outs = outputs.map((o) =>
    Array.isArray(o)
      ? [String(o[0]).trim(), toMicro(o[1])]
      : [String((o && o.to) || '').trim(), toMicro(o && o.amount)],
  );
  if (outs.length < 2 || outs.length > PARAMS.MAX_BATCH_OUTPUTS)
    throw new Error(`a batch payment has 2 to ${PARAMS.MAX_BATCH_OUTPUTS} recipients`);
  const seen = new Set();
  for (const [to, a] of outs) {
    if (!ADDR_RE.test(to)) throw new Error(`not an Umbra address: ${to}`);
    if (!(a > 0)) throw new Error(`amount for ${to} must be more than 0`);
    if (seen.has(to)) throw new Error(`${to} appears twice`);
    seen.add(to);
  }
  const fee = PARAMS.MIN_FEE * Math.ceil(outs.length / PARAMS.BATCH_OUTPUTS_PER_FEE);
  return { data: { outputs: outs }, fee, total: outs.reduce((t, [, a]) => t + a, 0) };
}

/** Hours that many blocks take at one block every blockMs, to one decimal. */
const hoursOf = (blocks, blockMs) => Math.round((blocks * blockMs) / 360_000) / 10;
/** A wait in words, from hours: "about 5 hours", "about 21 days" (2 days and longer in days). */
const aboutHours = (h) => (h >= 48 ? `about ${Math.round(h / 24)} days` : `about ${h} hour${h === 1 ? '' : 's'}`);

/**
 * What a wallet shows of the coins it has waiting after an unstake.
 *   old:  [{ amount, release }]          unstaked before the "unstake-wait" rule
 *   list: [[amount, release, ...]]       unstaked with it (core/state.js)
 * Returns { unbonding: UMB waiting in all, unbondingNext: null, or what is released first:
 * { amount, release (the block), blocks (from now), hours (about) } }.
 * @param {Array<{amount: number, release: number}>} old
 * @param {ReadonlyArray<number[]>} list
 * @param {number} height
 * @param {number} blockMs
 */
function waitingView(old, list, height, blockMs) {
  const all = [...old.map((u) => [u.amount, u.release]), ...list.map((e) => [e[0], e[1]])].sort((a, b) => a[1] - b[1]);
  const first = all[0];
  const blocks = first ? Math.max(0, first[1] - height) : 0;
  return {
    unbonding: fmt(all.reduce((t, e) => t + e[0], 0)),
    unbondingNext: first
      ? {
          amount: fmt(all.filter((e) => e[1] === first[1]).reduce((t, e) => t + e[0], 0)),
          release: first[1],
          blocks,
          hours: hoursOf(blocks, blockMs),
        }
      : null,
  };
}

module.exports = { fmt, toMicro, batchPayment, hoursOf, aboutHours, waitingView };
