// @ts-check
'use strict';
/**
 * Amounts: the ledger counts micro-UMB (1 UMB = 1,000,000), people type UMB.
 */
const { PARAMS, ADDR_RE, DECIMALS } = require('./chain');

const fmt = (micro) => micro / DECIMALS;

/** micro-UMB from an amount in UMB; refuses anything that isn't a positive amount the ledger can hold. */
const toMicro = (umb) => {
  const n = Number(umb);
  if (!Number.isFinite(n) || n <= 0) throw new Error('enter a positive amount');
  const m = Math.round(n * DECIMALS);
  if (m < 1) throw new Error('the smallest amount is 0.000001 UMB'); // would round to nothing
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

module.exports = { fmt, toMicro, batchPayment };
