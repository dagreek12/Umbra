'use strict';
/**
 * Payments that show this wallet's address, by the private route (network/route.js).
 *
 * Such a payment names its sender on the chain, for everyone and for good. What the route
 * takes away is something else: which internet address it came from. A wallet hands its
 * payments to the nodes it is linked to, and those see the wallet's internet address; by the
 * route a webhost three steps away hands it over, and that one sees only the webhost before it.
 *
 * Off unless the wallet's owner chooses it ("publicRoute": "prefer" or "require"), because it
 * is slower: the payment waits for a chance tunnel and is held on its way, half a minute as a
 * rule and more than a minute now and then, where the usual way takes a block or two.
 *
 * What differs from a payment between private notes: this one has a number (nonce) that its
 * sender can use once, so sending it again can never pay twice, and it is sent again more
 * often. The number is taken until the payment has arrived or cannot arrive any more, so
 * that no second payment is signed with it. Payments that follow wait for the ones before.
 *
 * A node that shows its wallet to its peers (a validator, a webhost) sends the usual way:
 * where it is, is public already. So does the wallet RPC.
 */
const { MODES_PUBLIC } = require('../network/route');

/** What a wallet's owner does. (Not a webhost's registration: it says where the wallet is.) */
const ROUTED = new Set([
  'transfer',
  'multi_transfer',
  'stake',
  'unstake',
  'shared_create',
  'shared_propose',
  'shared_approve',
  'shared_cancel',
  'htlc_lock',
  'htlc_claim',
  'htlc_refund',
  'shielded', // (coins moved in from the public balance)
]);
const WAYS = Object.freeze({
  off: 'the usual way',
  prefer: 'by the private route when there is one, else the usual way',
  require: 'by the private route only',
});

const methods = {
  /** The setting for this run: the command line's, else what was chosen in the app, else network.json. */
  _prNet(net) {
    const saved = this.meta && Object.hasOwn(WAYS, this.meta.publicRoute) ? this.meta.publicRoute : undefined;
    const mode = this.opts.publicRoute || saved;
    return mode === undefined ? net : { ...net, publicRoute: mode };
  },

  /** How payments that show this wallet's address leave from now on: "off", "prefer" or "require". */
  setPublicRoute({ mode } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (!this.route) throw new Error('this wallet is not on a network: there is no private route to set');
    if (this.plain) throw new Error('this node runs with --plain: it opens no tunnels, so it has no private route');
    if (!MODES_PUBLIC.includes(mode)) throw new Error('choose one of: off, prefer, require');
    const was = this.route.pubMode;
    this.route.setPublicMode(mode); // (refused while such a payment is still with the route)
    this.meta.publicRoute = mode;
    let kept = true;
    try {
      this._wtSaveMeta();
    } catch (e) {
      kept = false;
      this._log('error', `Could not save how payments leave (${e.message}): it holds until the wallet is closed`);
    }
    if (was !== mode) this._log('tx', `Payments and stakes now leave ${WAYS[mode]}`);
    return { mode: this.route.pubMode, kept };
  },

  /** For the app and the command line, or null where there is no route. */
  _prView() {
    if (!this.route || this.plain) return null;
    const p = this.route.possible(true);
    const c = this.route.publicCounts();
    return { mode: this.route.pubMode, ready: p.ok, why: p.ok ? '' : p.why, direct: this._prShown(), ...c };
  },

  /** This node tells its peers whose it is: the route would hide nothing. */
  _prShown() {
    return !!(this.p2p && this.p2p.wallet && (!this.p2p.showWallet || this.p2p.showWallet()));
  },

  /** The highest number an address has used on a payment that is still with the route (0: none). */
  _prNonce(address) {
    let top = 0;
    for (const [id, tx] of this.prSent || []) {
      if (!this.route || !this.route.tracking(id)) this.prSent.delete(id);
      else if (tx.from === address && tx.nonce > top) top = tx.nonce;
    }
    return top;
  },

  /**
   * Hand a signed payment to the route. False: it goes the usual way, and the caller sends it.
   * True: it waits for a chance tunnel now; `usual` sends it the usual way should none come
   * ("prefer"). prWaits.get(id) resolves with how it left, and rejects if it did not.
   */
  _prSend(tx, usual) {
    const r = this.route;
    if (!r || r.pubMode === 'off' || !ROUTED.has(tx.type) || this._prShown()) return false;
    const p = r.possible(true);
    const name = `Payment ${tx.id.slice(0, 10)}...`;
    if (!p.ok && !p.learning) {
      if (r.pubMode === 'require')
        throw new Error(
          `this payment was not sent: ${p.why}, and this wallet sends payments by the private route only. Nothing was spent`,
        );
      // (one that overtook the payment before it would be held by nodes for a while, and then dropped)
      if (this._prNonce(tx.from))
        throw new Error(
          'an earlier payment is still on its way by the private route, and this one cannot take the route now. Try again when that one has arrived',
        );
      this._log('tx', `${name} is sent the usual way: ${p.why}`);
      return false;
    }
    if (!this.prSent) {
      this.prSent = new Map(); // id -> payment, while it is with the route
      this.prWaits = new Map(); // id -> how it left
    }
    this.prSent.set(tx.id, tx);
    const gone = () => {
      this.prSent.delete(tx.id);
      if (this.pendingTx) this.pendingTx.delete(tx.id);
    };
    const wait = r.send(tx, { open: true }).then(
      (how) => {
        if (how.via === 'route') return how;
        if (!this.running) throw new Error('wallet locked');
        this._log('tx', `${name} is sent the usual way: ${how.why}`);
        this.prSent.delete(tx.id);
        try {
          usual();
        } catch (e) {
          gone();
          this._log('error', `${name} was not sent: ${e.message}`);
          throw e;
        }
        return how;
      },
      (e) => {
        gone();
        if (this.running) this._log('error', `${name}: ${e.message}`);
        throw e;
      },
    );
    wait.catch(() => {}); // (said in the log; whoever waits for it gets it too)
    this.prWaits.set(tx.id, wait);
    if (this.prWaits.size > 256) this.prWaits.delete(this.prWaits.keys().next().value);
    this._log('tx', `${name} (${tx.type}) goes by the private route: keep this wallet open until it has left`);
    return true;
  },
  /** How a payment left this wallet: { via: 'route', hops } or { via: 'direct' }. */
  leftBy(id) {
    return (this.prWaits && this.prWaits.get(id)) || Promise.resolve({ via: 'direct' });
  },
};

const addPublicRoute = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addPublicRoute };
