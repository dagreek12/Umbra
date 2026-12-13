// @ts-check
'use strict';
/**
 * Payment requests: what a wallet hands to someone who should pay it.
 *
 *   umbra:<address>?net=<chain id>&amount=<UMB>&label=<text>&key=<note key, base64url>
 *
 * Only the address is required. `amount` and `label` fill in the payer's form; `key` is
 * the recipient's ML-KEM note key, so the payer can attach a private note (core/memo.js).
 * `net` stops a request for a test network from being paid on another one. Nothing in a
 * request is secret, but a fresh address per request keeps payers from seeing each
 * other's payments.
 */
const { URLSearchParams } = require('url');
const { toMicro } = require('./amount');

const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const LABEL_MAX = 120;

function makeRequest({ address, chainId, amount, label, kemPub }) {
  if (!ADDR_RE.test(address || '')) throw new Error('bad address');
  const q = new URLSearchParams();
  if (chainId) q.set('net', chainId);
  if (amount !== undefined && amount !== null && amount !== '') {
    const micro = toMicro(amount);
    q.set('amount', (micro / 1e6).toFixed(6).replace(/\.?0+$/, ''));
  }
  if (label) q.set('label', String(label).slice(0, LABEL_MAX));
  if (kemPub) q.set('key', Buffer.from(kemPub).toString('base64url'));
  const qs = q.toString();
  return 'umbra:' + address + (qs ? '?' + qs : '');
}

/** { address, chainId, amount (micro-UMB), label, kemPub } from a request; throws if it is malformed. */
function parseRequest(text, expectChainId) {
  const s = String(text || '').trim();
  const m = /^umbra:(umb1[0-9a-f]{40})(?:\?(.*))?$/.exec(s);
  if (!m) throw new Error('not an Umbra payment request (they start with umbra:umb1…)');
  const q = new URLSearchParams(m[2] || '');
  for (const k of q.keys())
    if (!['net', 'amount', 'label', 'key'].includes(k)) throw new Error(`unknown field "${k}" in the request`);
  const out = { address: m[1] };
  if (q.has('net')) {
    out.chainId = q.get('net');
    if (expectChainId && out.chainId !== expectChainId)
      throw new Error(`this request is for the network "${out.chainId}", not "${expectChainId}"`);
  }
  if (q.has('amount')) out.amount = toMicro(q.get('amount'));
  if (q.has('label')) out.label = q.get('label').slice(0, LABEL_MAX);
  if (q.has('key')) {
    const k = q.get('key');
    if (!/^[A-Za-z0-9_-]+$/.test(k)) throw new Error('bad note key in the request');
    out.kemPub = new Uint8Array(Buffer.from(k, 'base64url'));
    if (out.kemPub.length < 32 || out.kemPub.length > 2048) throw new Error('bad note key in the request');
  }
  return out;
}

module.exports = { makeRequest, parseRequest };
