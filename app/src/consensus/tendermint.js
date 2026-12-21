'use strict';
/**
 * Byzantine-fault-tolerant consensus, following Algorithm 1 of
 * "The latest gossip on BFT consensus" (Buchman, Kwon, Milosevic, 2018) - the
 * algorithm behind Tendermint/CometBFT - with votes weighted by stake.
 *
 * Safety: no two honest nodes ever commit different blocks at the same height as
 * long as validators holding less than 1/3 of the stake misbehave.
 * Liveness: the chain keeps moving while more than 2/3 of the stake is online;
 * if the proposer is offline, timeouts move everyone to the next round and the
 * next proposer.
 *
 * Every proposal and vote is ML-DSA signed. A validator caught signing two
 * different votes for the same height/round/type is reported as evidence, which
 * the chain turns into slashing.
 */
const { random } = require('../core/rand');
const { EventEmitter } = require('events');
const C = require('../core/crypto');
const { canonical, signVote, verifyVote, verifySig, isQuorum } = require('../core/chain');

const NIL = 'nil';

function proposalBytes(chainId, height, round, validRound, hash) {
  return C.hash(canonical({ c: chainId, h: height, r: round, vr: validRound, x: hash, t: 'proposal' }));
}

/** The longest wait between re-sends of one of this validator's own messages (they double up to this). */
const MAX_RESEND_GAP = 30_000;

class Tendermint extends EventEmitter {
  /**
   * chain   : Chain instance (the source of truth for validator set and block validity)
   * signer  : { address, publicKey, secretKey } or null for a non-validating observer
   * send    : (msg) => void  broadcast to the network (our own messages are also handled locally)
   */
  constructor({ chain, signer, send, timeouts = {}, commitDelayMs = 3000, resendMs = 2000 }) {
    super();
    this.chain = chain;
    this.signer = signer;
    this.send = send;
    this.t = { propose: 3000, prevote: 1500, precommit: 1500, delta: 750, ...timeouts };
    this.commitDelayMs = commitDelayMs;
    this.resendMs = resendMs;
    this.future = [];
    this.timers = new Set();
    this.running = false;
  }

  start() {
    this.running = true;
    this._newHeight(0);
    // Re-send our own messages for the current height so peers that connected late or
    // dropped a message still converge (votes are idempotent on the receiving side). Only
    // what has been out for a whole interval: a height that is decided in time re-sends
    // nothing. (The timer used to re-send whatever was there when it fired, a proposal made
    // a moment before included, and every node passes a re-sent message on: with full
    // blocks that was the list of a block's 25,000 transactions, sent round the network again.)
    this.resender = setInterval(
      () => {
        const now = Date.now();
        for (const e of (this.mine || []).slice(-6)) {
          // each re-send waits twice as long as the one before (up to MAX_RESEND_GAP): when
          // the network can't decide (a stall) the same votes used to go round every 2 s, a
          // signature of 3.3 KB each, passed on by every node: gigabytes a day for nothing.
          // A new round or height sends new messages, which start again at resendMs.
          const gap = e.gap || this.resendMs;
          if (now - e.last < gap) continue;
          e.last = now;
          e.gap = Math.min(gap * 2, Math.max(MAX_RESEND_GAP, this.resendMs));
          this.send({ ...e.msg, resend: random() });
        }
      },
      Math.max(50, Math.round(this.resendMs / 2)),
    );
  }
  stop() {
    this.running = false;
    clearInterval(this.resender);
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
  }

  /** Called when a block arrived by sync instead of through our own consensus. */
  onExternalCommit() {
    if (this.running && this.chain.height + 1 !== this.h) this._newHeight(0);
  }

  info() {
    return {
      height: this.h,
      round: this.round,
      step: this.step,
      validator: this._isValidator(),
      lockedRound: this.lockedRound,
    };
  }

  /* ---------------------------------------------------------- state machine */
  _newHeight(delay) {
    // Aim for one block every commitDelayMs, counted from the previous block's own time, so
    // the time spent building, voting and storing a block doesn't stretch the interval.
    if (delay === undefined) {
      const tip = this.chain.tip;
      delay =
        tip && Number.isFinite(tip.timestamp)
          ? Math.min(this.commitDelayMs, Math.max(0, tip.timestamp + this.commitDelayMs - Date.now()))
          : this.commitDelayMs;
    }
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    this.h = this.chain.height + 1;
    this.round = -1;
    this.step = 'new-height';
    this.lockedValue = null;
    this.lockedRound = -1;
    this.validValue = null;
    this.validRound = -1;
    this.proposals = new Map(); // round -> {block, validRound}
    this.votes = new Map(); // "round:type" -> Map(validator -> vote)
    this.tally = new Map(); // "round:type" -> { any: stake that voted, by: Map(hash or 'nil' -> stake) }
    this.valid = new Map(); // block hash -> true/false
    this.fired = new Set(); // one-shot rule guards
    this.decided = false;
    this.mine = [];
    const st = this.chain.state;
    this.vals = new Map(st.validators());
    this.total = [...this.vals.values()].reduce((a, b) => a + b, 0);
    this._later(delay, () => {
      if (this.h !== this.chain.height + 1) return;
      this._startRound(0);
      const queued = this.future.filter((m) => m.height === this.h);
      this.future = this.future.filter((m) => m.height > this.h);
      for (const m of queued) this.handle(m);
    });
  }

  _isValidator() {
    return !!(this.signer && this.vals && this.vals.has(this.signer.address));
  }
  _proposer(round) {
    return this.chain.expectedProposer(round);
  }
  _later(ms, fn) {
    const t = setTimeout(() => {
      this.timers.delete(t);
      if (this.running) fn();
    }, ms);
    this.timers.add(t);
  }

  _startRound(r) {
    this.round = r;
    this.step = 'propose';
    this.emit('round', { height: this.h, round: r });
    const h = this.h;
    // Everyone, the proposer included, moves on if the round stalls in "propose". (The
    // proposer used to have no timeout: if its own proposal went nowhere it waited forever.)
    this._later(this.t.propose + r * this.t.delta, () => {
      if (this.h === h && this.round === r && this.step === 'propose') this._prevote(null);
    });
    if (this._isValidator() && this._proposer(r) === this.signer.address) {
      let block = this.validValue && this.validValue.height === this.h ? this.validValue : null;
      if (!block) {
        try {
          block = this.chain.buildProposal(this.signer, r);
        } catch (e) {
          this.emit('log', `could not build proposal: ${e.message}`);
        }
      }
      if (block) {
        const vr = this.validValue ? this.validRound : -1;
        const sig = C.toHex(
          C.provider().dsa.sign(this.signer.secretKey, proposalBytes(this.chain.chainId, this.h, r, vr, block.hash)),
        );
        this._broadcast({
          kind: 'proposal',
          height: this.h,
          round: r,
          validRound: vr,
          block,
          proposer: this.signer.address,
          sig,
        });
      }
    }
    if (this.h === h) this._check();
  }

  _broadcast(msg) {
    this.mine.push({ msg, last: Date.now() });
    this.send(msg);
    this.handle(msg);
  }

  _vote(type, hash) {
    if (!this._isValidator()) return;
    const v = signVote(this.signer, this.chain.chainId, this.h, this.round, type, hash);
    this._broadcast({ kind: 'vote', ...v });
  }
  _prevote(hash) {
    this.step = 'prevote';
    this._vote('prevote', hash);
  }
  _precommit(hash) {
    this.step = 'precommit';
    this._vote('precommit', hash);
  }

  /* ---------------------------------------------------------- inbound */
  handle(msg) {
    if (!this.running || !msg || typeof msg.height !== 'number') return;
    if (msg.height > this.h || (msg.height === this.h && this.round < 0)) {
      if (msg.height <= this.h + 2 && this.future.length < 5000) this.future.push(msg);
      if (msg.height > this.h) this.emit('behind', msg.height);
      return;
    }
    if (msg.height < this.h) {
      if (msg.height === this.h - 1 && msg.kind === 'vote') this._latePrecommit(msg);
      return;
    }
    if (msg.kind === 'proposal') this._onProposal(msg);
    else if (msg.kind === 'vote') this._onVote(msg);
    this._check();
  }

  _onProposal(m) {
    if (!Number.isInteger(m.round) || m.round < 0 || m.round > 10_000 || this.proposals.has(m.round)) return;
    if (m.proposer !== this._proposer(m.round)) return;
    // A proposal holds a whole block (up to 80 MB). One validator is the proposer of many of
    // the 10,000 rounds, and could fill this node's memory with blocks for rounds far ahead:
    // past 16 held, only this round and the next are taken (the others are sent again when
    // their round comes).
    if (this.proposals.size >= 16 && m.round > this.round + 1) return;
    const pub = this.chain.validatorPub(m.proposer);
    if (!pub || !m.block || typeof m.sig !== 'string') return;
    if (
      !verifySig(
        C.fromHex(pub),
        proposalBytes(this.chain.chainId, m.height, m.round, m.validRound, m.block.hash),
        C.fromHex(m.sig),
      )
    )
      return;
    this.proposals.set(m.round, { block: m.block, validRound: Number.isInteger(m.validRound) ? m.validRound : -1 });
  }

  _onVote(v) {
    // rounds are bounded like proposals' (a validator signing votes for millions of rounds
    // could otherwise grow this height's vote table without limit)
    if (!['prevote', 'precommit'].includes(v.type) || !Number.isInteger(v.round) || v.round < 0 || v.round > 10_000)
      return;
    if (!this.vals.has(v.validator)) return;
    if (!this.votes.has(`${v.round}:${v.type}`) && this.votes.size >= 4096) return;
    const held = this.votes.get(`${v.round}:${v.type}`);
    const same = held && held.get(v.validator);
    if (same && same.sig === v.sig && (same.hash || null) === (v.hash || null)) return; // the vote we already hold: no need to check it again
    const vote = {
      type: v.type,
      height: v.height,
      round: v.round,
      hash: v.hash || null,
      validator: v.validator,
      sig: v.sig,
    };
    if (!verifyVote(this.chain.validatorPub(v.validator), this.chain.chainId, vote)) return;
    const key = `${v.round}:${v.type}`;
    if (!this.votes.has(key)) this.votes.set(key, new Map());
    const box = this.votes.get(key);
    const prev = box.get(v.validator);
    if (prev) {
      if ((prev.hash || null) !== vote.hash) this.emit('evidence', { a: prev, b: vote });
      return;
    }
    box.set(v.validator, vote);
    // the running totals the rules ask for after every message (they used to be counted
    // again from the votes each time: validators squared per height)
    const w = this.vals.get(v.validator) || 0;
    let t = this.tally.get(key);
    if (!t) this.tally.set(key, (t = { any: 0, by: new Map() }));
    t.any += w;
    t.by.set(vote.hash || NIL, (t.by.get(vote.hash || NIL) || 0) + w);
  }

  /**
   * A precommit for the block this node has just decided, arriving after the decision. The
   * commit is cut as soon as 2/3 of the stake has signed, so without this a validator a
   * few hundred milliseconds away from the large ones is never in it, and is counted as
   * down (and in time jailed) while signing every block. Its precommit is added to the
   * stored commit, which the next block's lastCommit is made from.
   */
  _latePrecommit(v) {
    const L = this.last;
    if (!L || v.height !== L.height || v.type !== 'precommit' || v.round !== L.round || v.hash !== L.hash) return;
    if (typeof v.validator !== 'string' || typeof v.sig !== 'string') return;
    if (!L.vals.has(v.validator) || L.have.has(v.validator)) return;
    const vote = {
      type: 'precommit',
      height: L.height,
      round: L.round,
      hash: L.hash,
      validator: v.validator,
      sig: v.sig,
    };
    if (!verifyVote(this.chain.validatorPub(v.validator), this.chain.chainId, vote)) return;
    L.have.add(v.validator);
    this.chain.addTipPrecommit(L.height, L.hash, L.round, v.validator, v.sig);
  }

  /* ---------------------------------------------------------- tallies */
  _power(round, type, hash /* undefined = any */) {
    const t = this.tally.get(`${round}:${type}`);
    if (!t) return 0;
    return hash === undefined ? t.any : t.by.get(hash || NIL) || 0;
  }
  _q(round, type, hash) {
    return isQuorum(this._power(round, type, hash), this.total);
  }

  _isValid(block) {
    if (!block || typeof block.hash !== 'string') return false;
    if (!this.valid.has(block.hash)) {
      let ok = false;
      try {
        this.chain.validateProposal(block);
        ok = true;
      } catch (e) {
        this.emit('log', `rejected proposal ${String(block.hash).slice(0, 10)}: ${e.message}`);
      }
      this.valid.set(block.hash, ok);
    }
    return this.valid.get(block.hash);
  }

  _once(key) {
    if (this.fired.has(key)) return false;
    this.fired.add(key);
    return true;
  }

  /* ---------------------------------------------------------- the rules (line numbers from the paper) */
  _check() {
    for (let guard = 0; guard < 12 && !this.decided; guard++) {
      const before = `${this.h}:${this.round}:${this.step}:${this.fired.size}`;
      this._rules();
      if (`${this.h}:${this.round}:${this.step}:${this.fired.size}` === before) break;
    }
  }

  _rules() {
    const r = this.round;
    if (r < 0) return;
    const h = this.h;
    const moved = () => this.h !== h; // our own vote can complete a quorum and decide the block
    const p = this.proposals.get(r);

    // L22: fresh proposal
    if (p && this.step === 'propose' && p.validRound === -1) {
      const ok =
        this._isValid(p.block) &&
        (this.lockedRound === -1 || (this.lockedValue && this.lockedValue.hash === p.block.hash));
      this._prevote(ok ? p.block.hash : null);
      return;
    }
    // L28: re-proposal backed by a polka from an earlier round
    if (
      p &&
      this.step === 'propose' &&
      p.validRound >= 0 &&
      p.validRound < r &&
      this._q(p.validRound, 'prevote', p.block.hash)
    ) {
      const ok =
        this._isValid(p.block) &&
        (this.lockedRound <= p.validRound || (this.lockedValue && this.lockedValue.hash === p.block.hash));
      this._prevote(ok ? p.block.hash : null);
      return;
    }
    // L34: any 2/3 prevotes -> start prevote timeout
    if (this.step === 'prevote' && this._q(r, 'prevote') && this._once(`L34:${r}`)) {
      const h = this.h;
      this._later(this.t.prevote + r * this.t.delta, () => {
        if (this.h === h && this.round === r && this.step === 'prevote') this._precommit(null);
      });
    }
    // L36: polka for the proposal -> lock and precommit
    if (
      p &&
      (this.step === 'prevote' || this.step === 'precommit') &&
      this._q(r, 'prevote', p.block.hash) &&
      this._isValid(p.block) &&
      this._once(`L36:${r}`)
    ) {
      // record the valid value before voting: the precommit may decide the block and move
      // to the next height, and this height's block must not leak into it
      this.validValue = p.block;
      this.validRound = r;
      if (this.step === 'prevote') {
        this.lockedValue = p.block;
        this.lockedRound = r;
        this._precommit(p.block.hash);
      }
      return;
    }
    // L44: polka for nil
    if (this.step === 'prevote' && this._q(r, 'prevote', null)) {
      this._precommit(null);
      return;
    }
    if (moved()) return;
    // L47: any 2/3 precommits -> start precommit timeout
    if (this._q(r, 'precommit') && this._once(`L47:${r}`)) {
      const h = this.h;
      this._later(this.t.precommit + r * this.t.delta, () => {
        if (this.h === h && this.round === r) this._startRound(r + 1);
      });
    }
    // L49: decision - a proposal from any round with 2/3 precommits for it
    for (const [pr, prop] of this.proposals) {
      if (this._q(pr, 'precommit', prop.block.hash) && this._isValid(prop.block)) {
        this._decide(pr, prop.block);
        return;
      }
    }
    if (moved()) return;
    // L55: f+1 of stake is already in a later round -> skip ahead
    const later = new Map();
    for (const [key, box] of this.votes) {
      const rr = +key.split(':')[0];
      if (rr <= r) continue;
      if (!later.has(rr)) later.set(rr, new Set());
      for (const v of box.keys()) later.get(rr).add(v);
    }
    for (const [rr, who] of [...later].sort((a, b) => a[0] - b[0])) {
      let pw = 0;
      for (const a of who) pw += this.vals.get(a) || 0;
      if (pw * 3 > this.total) {
        this._startRound(rr);
        return;
      }
    }
  }

  _decide(round, block) {
    this.decided = true;
    const box = this.votes.get(`${round}:precommit`);
    const sigs = [...box.values()].filter((v) => v.hash === block.hash).map((v) => ({ v: v.validator, s: v.sig }));
    // what late precommits for this block are checked against (_latePrecommit)
    this.last = { height: this.h, round, hash: block.hash, vals: this.vals, have: new Set(sigs.map((e) => e.v)) };
    const committed = { ...block, commit: { round, sigs } };
    try {
      const res = this.chain.addBlock(committed);
      this.emit('commit', committed, res);
    } catch (e) {
      this.emit('log', `commit of #${block.height} failed: ${e.message}`);
    }
    this._newHeight();
  }
}

module.exports = { Tendermint, proposalBytes };
