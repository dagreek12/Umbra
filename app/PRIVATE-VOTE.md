# Switching private payments on for mainnet

The plan for the vote on private payments (`shielded`) on umbra-5. What the payments are and
how they work is in PRIVACY-DESIGN.md. Until validators are started with `--signal shielded`,
nothing here happens: installing 1.13.0 votes for nothing new.

## What is being decided

- **It can't be voted off again.** An upgrade that has locked in switches on, and stays on.
  Operators can stop private payments at any time (below), but the rule stays.
- **The proof system has had no outside audit.** It is built from published parts, tested and
  re-read inside the project. That is less than people who trust it with money may assume.
- **What a fault could cost is bounded twice.** The chain counts the coins held privately, so
  a false proof can never make new UMB: at worst someone takes out what others put in. From
  1.12.0 the pool also holds at most **1,000,000 UMB** (`private-limit`, bit 16), 0.1% of the
  supply. Raising that takes another vote.
- **Every private payment expires** (`private-expiry`, bit 17, 1.13.0). It names the last block it
  may be in, six to seven hours ahead and rounded to 900 blocks. One that got lost, or that a
  webhost held back, can then never turn up after its sender has paid again. This has to be a
  rule from the first private payment on, so it is voted in before them.
- **What a fault in the hiding would cost is not bounded.** Payments stay on the ledger. A
  weakness found later would apply to payments made before it was found.
- **One person can fill the pool.** Whoever puts in 1,000,000 UMB leaves no room for others
  until it comes out again. The fee doesn't prevent that.

## Before the vote

1. Every validator, webhost, seed, explorer and exchange node runs **1.13.0 or later**. A node
   on an older release follows the chain until the first rule it doesn't know switches on (1.12.0:
   the expiry; older ones: the ceiling) and stops there with "UPDATE NEEDED" in its log from the
   day before.
2. Validators have at least two cores, better four. A full block of private payments takes
   about 1.3 s of two cores to check (PRIVACY-DESIGN.md, section 3).
3. Exchanges know the two block numbers in advance. Their deposits and withdrawals don't
   change; the node has to be updated.
4. An outside review of `src/zk` and `src/core/shielded.js`, or a decision, said openly, to go
   ahead without one under the ceiling.
5. The rehearsal passes: `node scripts/privatevotetest.js --old <folder of 1.12.0>/app`.
6. Better still: the same vote on a public test network, left running for some weeks.

## The vote

Restart each validator with the flag added, one at a time, waiting until each signs again:

    node scripts/node.js … --signal shielded

(or `"signal": "shielded"` in its network.json).

| When | What happens |
|---|---|
| The restart | The validator votes for the ceiling, in every block it proposes |
| 80% of a 1,000-block window has the vote | The ceiling locks in; the validators go on to vote for the expiry by themselves |
| The next window, 67 minutes later | The expiry locks in; they go on to vote for private payments |
| The one after | Private payments lock in |
| 21,600 blocks (a day) after each lock-in | The ceiling switches on, then the expiry, then private payments |

So it takes a little over a day from the last restart. Windows end at blocks that are
multiples of 1,000. The order is fixed: a validator on this release doesn't vote for private
payments before the other two have locked in. (Validators on 1.12.0 would skip the expiry: another
reason to update all of them first.)

80% is of the stake that proposes blocks. Validators holding more than 20% can keep it from
locking in by doing nothing.

Watch it with `node scripts/wallet.js upgrades`, the node's `upgrades` line, or the app under
Security.

**To call it off before a lock-in:** restart validators without the flag. **After a lock-in**
it can only be stopped by a release that every validator installs, or by pausing.

## Stopping private payments in an emergency

Restart validators with:

    node scripts/node.js … --signal shielded --pause-private

(or `"pausePrivate": true` in network.json). A paused validator puts no private payment into
its blocks and doesn't vote for a new block that has one.

- With **a third or more of the stake** paused, none gets into a block: not in, not between
  notes, not out. Ordinary payments go on. While others still propose blocks with private
  payments, those rounds fail and the next proposer takes over, so blocks can be slower.
- With less than a third, the others' blocks still carry them.
- It changes no rule. Paused validators follow every block the network decides, are not
  counted as down for it, and nobody parts ways.
- Coins in notes stay where they are and can be spent when the pause ends.

Pausing holds honest people's coins as well, so it is for a fault that is being used or is
about to be, and it should be announced when it is done.

## The first days

- Few notes means a small crowd. The app shows how many notes a payment hides among; below a
  few hundred, a private payment hides little more than its amount.
- Amounts going in and out are public. Putting in 1,234.5 and taking out 1,234.5 links the two.
- Watch `umbra_private_payments_waiting` in the metrics, block times, and the pool's size on
  the explorer.
