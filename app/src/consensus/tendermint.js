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
 *
 * Restarts. The paper's processes never stop and never forget. A validator here records
 * every proposal and vote on disk before it signs it, and keeps the newest block it saw 2/3
 * of the stake prevote for, with those prevotes (consensus/journal.js). Started again in
 * the height it had left, it goes on in the round and step of its last signature, locked as
 * it was: it signs nothing a second time and nothing for a step it has left (_slot, _resume).
 * A block that is proposed again goes out with the prevotes that allow it (_sendProof), so
 * that validators that were not there in that round can check it (rule L28) - the paper
 * takes for granted that every message one correct process has received reaches them all.
 */
const { random } = require('../core/rand');
const { EventEmitter } = require('events');
const C = require('../core/crypto');
const { canonical, signVote, verifyVote, verifySig, isQuorum, txId } = require('../core/chain');
const { Journal, STEPS, BIG_BLOCK_TXS } = require('./journal');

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
   * journalDir : the folder for the record of what this validator signs (consensus/journal.js);
   *           without one (tests, tools) nothing is kept from one run to the next
   * catchingUp : () => true while the node is applying blocks it fetched because it was
   *           behind; nothing is signed meanwhile (see onExternalCommit)
   */
  constructor({
    chain,
    signer,
    send,
    timeouts = {},
    commitDelayMs = 3000,
    resendMs = 2000,
    journalDir = null,
    bigBlockTxs = BIG_BLOCK_TXS,
    catchingUp = null,
  }) {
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
    this.bigBlockTxs = bigBlockTxs; // (a block with more payments is kept on disk a moment later: journal.js)
    this.catchingUp = catchingUp;
    this.journal = journalDir && signer ? new Journal(journalDir, chain.chainId, signer.address) : null;
    if (this.journal)
      this.journal.onError = (e) => this.emit('log', `could not keep a block with its proof: ${e.message}`);
    this.mute = null; // why this validator signs nothing (its journal cannot be opened), or null
    this.noSignUpTo = -1; // nothing is signed at heights up to this one (a damaged journal)
    this.quietUntil = 0; // nothing is signed before this time (the first start with no journal yet; while catching up)
    this.quietWhy = null;
  }

  /** Read the journal. A validator that cannot record what it signs does not sign. */
  _openJournal() {
    if (!this.journal) return;
    this.mute = null;
    this.noSignUpTo = -1;
    this.quietUntil = 0;
    try {
      this.journal.open();
    } catch (e) {
      this.mute = `the record of what it signed cannot be opened (${e.message})`;
      this.emit('log', `This validator will not vote: ${this.mute}`);
      return;
    }
    if (this.journal.unsure) {
      // What was signed at the heights the file covers is not certain: nothing more is signed there.
      this.noSignUpTo = Math.max(this.chain.height + 1, this.journal.highest());
      this.emit(
        'log',
        `The record of what this validator signed is damaged: it will not vote before block #${this.noSignUpTo + 1}`,
      );
    } else if (this.journal.isNew) {
      // No record yet: the first start of a release that keeps one, or a data folder made
      // anew. What this key signed at the height it starts in is not known, so it waits a
      // moment: a node that is behind has begun to catch up by then (onExternalCommit), and
      // signs again at a height it cannot have signed at before. (On a chain that stands
      // still it then votes as every release before this one did.) Not on a chain that has
      // only just been made: there is nothing it could have signed.
      const tip = this.chain.tip;
      const young = this.chain.height === 0 && !(tip && Date.now() - tip.timestamp > 60_000);
      if (!young)
        this._quiet(
          Math.min(10_000, 2 * this.commitDelayMs + this.t.propose),
          'the first moments after a start with no record of earlier signatures',
        );
    }
  }

  start() {
    this.running = true;
    this._openJournal();
    this._newHeight(0);
    // Re-send our own messages for the current height so peers that connected late or
    // dropped a message still converge (votes are idempotent on the receiving side). Only
    // what has been out for a whole interval: a height that is decided in time re-sends
    // nothing. (The timer used to re-send whatever was there when it fired, a proposal made
    // a moment before included, and every node passes a re-sent message on: with full
    // blocks that was the list of a block's 25,000 transactions, sent round the network again.)
    this.resender = setInterval(() => this._resend(), Math.max(50, Math.round(this.resendMs / 2)));
  }
  _resend() {
    if (!this.running) return;
    this._payOwed();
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
      // (a block proposed again goes with the prevotes that allow it, each time)
      if (e.msg.kind === 'proposal' && e.msg.validRound >= 0) this._sendProof(e.msg.validRound, e.msg.block.hash);
    }
  }
  stop() {
    this.running = false;
    clearInterval(this.resender);
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    if (this.journal) this.journal.close();
  }

  /**
   * Another validator's node has connected: what this validator sent last for the block
   * being decided goes to that node now (`send` reaches it alone, and it passes on what is
   * new to it). While a chain stands still the waits between re-sends grow to half a
   * minute, which a validator that has just come back would sit out; and a validator that
   * has itself just started sent its votes before anyone was linked to it.
   */
  again(send) {
    if (!this.running) return;
    for (const e of (this.mine || []).slice(-6)) {
      send({ ...e.msg, resend: random() });
      if (e.msg.kind === 'proposal' && e.msg.validRound >= 0) this._sendProof(e.msg.validRound, e.msg.block.hash, send);
    }
  }

  /**
   * Called when a block arrived by sync instead of through our own consensus. `more`: the
   * node is still catching up (the peer it came from has later blocks). For a moment nothing
   * is signed then, so that a validator does not vote at heights the network has long
   * decided - heights its key may have voted at before, on another machine or before its
   * data folder was made anew, which no journal here knows of. (A moment, and no longer
   * than half a block's time: a peer that hands this node each new block and says it has
   * more must not be able to keep it from voting on the next. While blocks are being
   * applied, and for a height the chain already has, nothing is signed in any case: _behind.)
   */
  onExternalCommit(more = false) {
    if (more) this._quiet(Math.min(2000, this.commitDelayMs / 2), 'it is catching up with the chain');
    if (this.running && this.chain.height + 1 !== this.h) this._newHeight(0);
  }
  _quiet(ms, why) {
    const until = Date.now() + ms;
    if (until <= this.quietUntil) return;
    this.quietUntil = until;
    this.quietWhy = why;
  }

  info() {
    return {
      height: this.h,
      round: this.round,
      step: this.step,
      validator: this._isValidator(),
      lockedRound: this.lockedRound,
      notVoting: this._notVoting(),
    };
  }

  /** Why this validator signs nothing at the moment, in a few words, or null. */
  _notVoting() {
    if (!this._isValidator()) return null;
    if (this.mute) return this.mute;
    if (this.h <= this.noSignUpTo)
      return `its record of signatures is damaged: no votes before block #${this.noSignUpTo + 1}`;
    if (this._behind()) return 'it is catching up with the chain';
    if (Date.now() < this.quietUntil) return this.quietWhy;
    return null;
  }
  /**
   * Whether this node knows it is behind: the chain already has the block this instance is
   * still deciding (blocks are being applied one after another, and it is told at the end:
   * onExternalCommit), or the node is in the middle of applying blocks it fetched.
   */
  _behind() {
    return this.h !== this.chain.height + 1 || !!(this.catchingUp && this.catchingUp());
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
    // what this validator has signed at this height, "round:type" -> { x: hash or null, vr }:
    // the journal's own table, which holds what it signed here before a restart
    this.signed = this.journal ? this.journal.at(this.h) : new Map();
    this.lastSigned = this.journal ? this.journal.last(this.h) : null; // { round, step } of the last signature
    if (this.journal) this.journal.cancelValid(); // (a large block of the height before, not yet written: decided, so not needed)
    if (this.journal && !this.mute) {
      try {
        this.journal.prune(this.h);
      } catch (e) {
        this.emit('log', `could not tidy the record of what this validator signed: ${e.message}`);
      }
    }
    const st = this.chain.state;
    this.vals = new Map(st.validators());
    this.total = [...this.vals.values()].reduce((a, b) => a + b, 0);
    this.owed = new Map(); // what could not be signed for the moment: type -> { round, hash } (see _slot, _payOwed)
    this._later(delay, () => this._begin());
  }

  /** Into this height's first round, or on from where the journal has this validator. */
  _begin() {
    if (this.h !== this.chain.height + 1) return;
    // While it holds its votes back for a moment (_quiet: the first start with no journal,
    // a node that is catching up) a validator takes no step either. A step taken without
    // its vote is a vote that is never cast, and with no more than 2/3 of the stake online
    // the others would wait for it for good - as every validator would for every other on
    // a network that is started again all at once. What arrives meanwhile waits (handle()).
    const wait = this._isValidator() && !this.mute ? this.quietUntil - Date.now() : 0;
    if (wait > 0) {
      this._later(wait + 1, () => this._begin());
      return;
    }
    // (a validator that signed at this height before it stopped goes on from there)
    if (this.lastSigned && !this.mute && this._isValidator()) this._resume(this.lastSigned);
    else this._startRound(0);
    const queued = this.future.filter((m) => m.height === this.h);
    this.future = this.future.filter((m) => m.height > this.h);
    for (const m of queued) this.handle(m);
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
      if (block) this._propose(r, block, this.validValue ? this.validRound : -1);
    }
    if (this.h === h) this._check();
  }

  /**
   * Go on at this height from what the journal has: in the round of this validator's last
   * signature and the step after it, locked on the block of its last precommit, holding the
   * newest block it saw 2/3 of the stake prevote for. What it signed in that round goes out
   * again (the same votes); for an earlier round or step it signs nothing.
   */
  _resume(last) {
    const h = this.h;
    const kept = this.journal.valid(h, { txId, maxTxs: this.chain.maxBlockTxs });
    if (kept) {
      // (read from a file, and checked like what comes from the network: the proposer's
      // signature, the block itself, every vote)
      this._onProposal(kept.proposal);
      const p = this.proposals.get(kept.proposal.round);
      if (p && p.block.hash === kept.proposal.block.hash && this._isValid(p.block)) {
        for (const v of kept.prevotes) this._onVote(v);
        if (this._q(kept.proposal.round, 'prevote', p.block.hash)) {
          this.validValue = p.block;
          this.validRound = kept.proposal.round;
        }
      }
    }
    // Locked on the block of its last precommit that was not for nil: rule L36 is the only
    // place such a precommit is made, and it locks.
    let lr = -1;
    let lx = null;
    for (const [key, e] of this.signed) {
      if (!e.x || !key.endsWith(':precommit')) continue;
      const r = +key.slice(0, key.indexOf(':'));
      if (r > lr) {
        lr = r;
        lx = e.x;
      }
    }
    if (lr >= 0) {
      const have = !!this.validValue && this.validValue.hash === lx;
      this.lockedRound = lr;
      // (without the block itself the lock holds all the same: the rules compare hashes)
      this.lockedValue = have ? this.validValue : { hash: lx, height: h };
      if (!have && (!this.validValue || this.validRound < lr)) {
        // (what is held is older than the lock, so it cannot be proposed against it)
        this.validValue = null;
        this.validRound = -1;
        this.emit(
          'log',
          `locked on block ${String(lx).slice(0, 10)} of #${h} (round ${lr}), which is not on this disk: it goes on when a validator that holds the block proposes it again, or when the block arrives as decided`,
        );
      }
    }
    let r = last.round;
    this.step = last.step === STEPS.precommit ? 'precommit' : last.step === STEPS.prevote ? 'prevote' : 'propose';
    if (this.validRound > r) {
      // (it saw 2/3 prevote in a round it signed nothing in - it was not signing yet, see
      // quietUntil - and rule L36 only runs once a validator is past its prevote there)
      r = this.validRound;
      this.step = 'prevote';
    }
    this.round = r;
    this.emit('round', { height: h, round: r });
    this.emit('log', `back at #${h} in round ${r} (${this.step}), as its record of signatures has it`);
    if (this.step === 'propose')
      this._later(this.t.propose + r * this.t.delta, () => {
        if (this.h === h && this.round === r && this.step === 'propose') this._prevote(null);
      });
    // What it signed last goes out again, as it would have without the restart: the same
    // content, signed again, oldest first - its last six messages, which is what a validator
    // keeps sending while a block is not decided (start()). Of its proposals only this
    // round's, and only if the block is still here: then it is the block it holds with its proof.
    const again = [];
    for (const [key, e] of this.signed) {
      const i = key.indexOf(':');
      again.push({ round: +key.slice(0, i), type: key.slice(i + 1), e });
    }
    again.sort((a, b) => a.round - b.round || STEPS[a.type] - STEPS[b.type]);
    for (const a of again.slice(-6)) {
      if (this.h !== h) return;
      if (a.type === 'proposal') {
        const here = this.validValue && this.validValue.hash === a.e.x && this._proposer(r) === this.signer.address;
        if (a.round === r && this.round === r && here) this._propose(r, this.validValue, a.e.vr);
        continue;
      }
      // (unless a rule has sent it already, on the way here)
      if (this.mine.some((m) => m.msg.kind === 'vote' && m.msg.round === a.round && m.msg.type === a.type)) continue;
      this._broadcast({ kind: 'vote', ...signVote(this.signer, this.chain.chainId, h, a.round, a.type, a.e.x) });
    }
    if (this.h === h) this._check();
  }

  /**
   * The one thing this validator signs for a round and `type` (proposal, prevote or
   * precommit): what it signed there before, also before a restart, or else `hash`, which
   * is on disk before it is signed. Null when nothing may be signed, with the reason in
   * this.why: 'left' for a step it has left (a round before its last signature's, or an
   * earlier step of that round), 'mute' while its journal cannot be relied on, 'held' while
   * it holds its signatures back for a moment (_held), 'write' if the record could not be
   * written. The last two are owed (_cast, _propose) and made afterwards (_payOwed).
   */
  _slot(round, type, hash, validRound) {
    this.why = null; // why nothing could be signed: 'mute', 'left', 'held' or 'write'
    const key = `${round}:${type}`;
    const had = this.signed.get(key);
    if (had) return had;
    if (this.mute || this.h <= this.noSignUpTo) {
      this.why = 'mute';
      return null;
    }
    const step = STEPS[type];
    const L = this.lastSigned;
    if (L && (round < L.round || (round === L.round && step < L.step))) {
      this.why = 'left';
      return null;
    }
    if (this._held()) {
      this.why = 'held';
      return null;
    }
    let rec = type === 'proposal' ? { x: hash, vr: validRound } : { x: hash || null };
    if (this.journal) {
      try {
        rec = this.journal.record(this.h, round, type, rec.x, rec.vr);
      } catch (e) {
        this.why = 'write';
        // (said once in a while: the vote is owed, and tried again every second)
        if (Date.now() - (this.saidWrite || 0) > 30_000) {
          this.saidWrite = Date.now();
          this.emit('log', `not signing a ${type} for #${this.h}: its record could not be written (${e.message})`);
        }
        return null;
      }
    } else this.signed.set(key, rec);
    this.lastSigned = { round, step };
    return rec;
  }

  /** Whether this validator holds its signatures back for the moment (and makes them afterwards: _payOwed). */
  _held() {
    return Date.now() < this.quietUntil || this._behind();
  }

  /**
   * What _slot could not let through for the moment, now that it can: the proposal if this
   * round is still waiting for one, then the prevote, then the precommit, each only if the
   * round is still the one it was meant for. Called every half re-send interval.
   */
  _payOwed() {
    if (!this.owed || !this.owed.size || !this.running || !this._isValidator() || this.decided) return;
    const h = this.h;
    for (const type of ['proposal', 'prevote', 'precommit']) {
      const o = this.owed.get(type);
      if (!o) continue;
      if (this.h !== h) return;
      if (o.round !== this.round || this.signed.has(`${o.round}:${type}`)) {
        this.owed.delete(type);
        continue;
      }
      if (this._held()) return;
      this.owed.delete(type);
      if (type !== 'proposal') this._cast(o.round, type, o.hash);
      else if (this.step === 'propose') this._propose(o.round, o.block, o.vr);
    }
  }

  _propose(r, block, vr) {
    const rec = this._slot(r, 'proposal', block.hash, vr);
    if (!rec && (this.why === 'held' || this.why === 'write')) this.owed.set('proposal', { round: r, block, vr });
    if (!rec || rec.x !== block.hash || rec.vr !== vr) return; // (never a second, different proposal for a round)
    const h = this.h;
    const sig = C.toHex(
      C.provider().dsa.sign(this.signer.secretKey, proposalBytes(this.chain.chainId, h, r, vr, block.hash)),
    );
    this._broadcast({
      kind: 'proposal',
      height: h,
      round: r,
      validRound: vr,
      block,
      proposer: this.signer.address,
      sig,
    });
    if (this.h === h && vr >= 0) this._sendProof(vr, block.hash);
  }

  /**
   * The prevotes of round `round` for a block, sent on: they are what allows that block to
   * be proposed again in a later round (rule L28 asks every validator for 2/3 of them). A
   * validator that was not there in that round, or has been started again since, has none
   * of them, and no validator sends its own old votes again for long.
   */
  _sendProof(round, hash, send = this.send) {
    const box = this.votes.get(`${round}:prevote`);
    if (!box) return;
    for (const v of box.values()) if (v.hash === hash) send({ kind: 'vote', ...v, resend: random() });
  }

  /** The block 2/3 of the stake prevoted in this round, to disk with those prevotes (before this validator precommits it). */
  _keepValid(r, p) {
    if (!this.journal || this.mute || !this._isValidator()) return;
    try {
      const box = this.votes.get(`${r}:prevote`);
      const prevotes = box ? [...box.values()].filter((v) => v.hash === p.block.hash) : [];
      const kept = { round: r, validRound: p.validRound, proposer: p.proposer, sig: p.sig, block: p.block };
      // (a large block: a moment later, and not at all once it is decided - see journal.js)
      const large = Array.isArray(p.block.txs) && p.block.txs.length > this.bigBlockTxs;
      if (large) this.journal.putValidLater(this.h, kept, prevotes);
      else this.journal.putValid(this.h, kept, prevotes);
    } catch (e) {
      this.emit('log', `could not keep block ${String(p.block.hash).slice(0, 10)} with its proof: ${e.message}`);
    }
  }

  _broadcast(msg) {
    this.mine.push({ msg, last: Date.now() });
    this.send(msg);
    this.handle(msg);
  }

  _vote(type, hash) {
    if (this._isValidator()) this._cast(this.round, type, hash);
  }
  /**
   * Sign a vote for a round and send it. One that cannot be signed for the moment (the
   * node is catching up, or the record could not be written) is owed, and made by _payOwed
   * as soon as it can be: a vote that is never cast is one the others may wait for for good.
   */
  _cast(round, type, hash) {
    const rec = this._slot(round, type, hash);
    if (!rec) {
      if (this.why === 'held' || this.why === 'write') this.owed.set(type, { round, hash: hash || null });
      return;
    }
    this._broadcast({ kind: 'vote', ...signVote(this.signer, this.chain.chainId, this.h, round, type, rec.x) });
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
    this.proposals.set(m.round, {
      block: m.block,
      validRound: Number.isInteger(m.validRound) ? m.validRound : -1,
      proposer: m.proposer,
      sig: m.sig,
    });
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

  /**
   * A valid block this validator's operator does not want to vote for (chain.pausePrivate).
   * Asked only for a block that is proposed for the first time while this validator is not
   * locked on one: a block that 2/3 of the stake has voted for already is not held up, so
   * the rules that keep validators from parting ways are untouched, and the round ends like
   * any other in which a proposal did not get enough votes.
   */
  _heldBack(block) {
    if (!this.chain.heldBack || !this.chain.heldBack(block)) return false;
    this.emit(
      'log',
      `not voting for ${String(block.hash).slice(0, 10)}: private payments are paused on this validator`,
    );
    return true;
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
        (this.lockedRound === -1
          ? !this._heldBack(p.block)
          : !!this.lockedValue && this.lockedValue.hash === p.block.hash);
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
      this._keepValid(r, p);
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
