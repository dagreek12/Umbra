# Private payments for Umbra: a zero-knowledge proof from hash functions only

Status: **implemented, experimental, not audited.** Written December 2026 for Umbra 0.6.0;
the block rules for private payments (section 2.7) and the speeds (section 3) are those of
0.6.1, and how a payment is identified, sent and stored (section 2.7) is that of 0.6.2.
Umbra 1.1.0 adds a second form of the proof (section 2.9), which checks in 47% to 80% of the
time by size, behind the network rule `faster-proofs`; proofs of the first form are
unchanged and stay valid.
The feature is called `shielded`. It is on in the local test network (devnet), off in a new
network unless its genesis lists it, and validators vote for it only when their operator
starts them with `--signal shielded`.

An ordinary Umbra payment shows its sender, recipient address and amount. A private payment
shows none of them. It carries a zero-knowledge proof that the payment is valid, and that
proof is built from one kind of cryptography only: the hash function Umbra already uses
(SHA-3). No elliptic curves, no lattices, no trusted setup.

Every kind of Umbra wallet can use it: the app as a full node, the app as a light wallet,
and the command-line wallet. A payment spends up to eight notes at once.

This document has four parts: what was researched, the algorithm that was chosen and how it
works, what was measured, and what it does not do.

## 1. Research: zero-knowledge proofs a quantum computer doesn't break

A proof system for private payments has to show "I know a note in this set, I know its key,
and the amounts add up" without showing which note or what amounts. The systems in wide use
(Groth16, PLONK, Bulletproofs, Monero's ring signatures) rest on elliptic curves, which a
quantum computer breaks. The alternatives fall into two groups.

**Lattice-based.** MatRiCT and MatRiCT+ are ring signatures with hidden amounts and proofs
of tens of kilobytes, but they exist as research code and MatRiCT is patented. General
lattice proof systems (LaBRADOR and successors) are young: in April 2026 three of five
implementations were found unsound. Not used.

**Hash-based.** Security rests on a hash function behaving like a random function, the most
conservative assumption in cryptography and the one behind SLH-DSA (SPHINCS+). There are
four families, and they trade proof size against simplicity and prover speed:

| Family | How it works | Proof for this statement (8 SHA-3 calls): estimates from published figures, except the last row, which is measured | Verdict |
|---|---|---|---|
| MPC-in-the-head: ZKBoo, ZKB++, KKW (Picnic) | The prover simulates a multi-party computation of the circuit "in its head", commits to every party's view, and opens some of them | megabytes: tens to hundreds of bits per AND gate, and the statement has about 296,000 | too large |
| Ligero | Encodes the computation's wires with Reed-Solomon codes; proof size grows with the square root of the circuit | several hundred KB at 128-bit security | larger and more complex than the choice below |
| STARKs (FRI) | Encodes an execution trace as polynomials and tests that they have low degree | 300 KB to 1 MB with proven parameters when SHA-3 is the hash inside the proof | size depends on conjectures that were partly disproved in November 2025; large code base; the libraries are Rust, which this project can't yet build or audit |
| **VOLE-in-the-head** (Baum, Braun, Delpech de Saint Guilhem, Klooß, Orsini, Roy, Scholl, CRYPTO 2023) with the QuickSilver check (Yang, Sarkar, Weng, Wang, CCS 2021) | Commits to every bit of the computation with a one-time MAC derived from hash trees, then checks all gates at once with one polynomial identity | **143 KB**, linear in the number of committed bits | **chosen** |

Why VOLE-in-the-head:

- **Only symmetric cryptography, and little of it.** The whole proof system is hash trees, a
  stream generator, and arithmetic in the field GF(2^128). The implementation here is about
  1,900 lines of JavaScript with no dependencies.
- **It has had the scrutiny of a standardization process.** The FAEST signature scheme is
  VOLE-in-the-head applied to AES. It was submitted to NIST in 2023 and in May 2026 was one
  of nine candidates NIST advanced to the third round of its additional-signatures process.
  Umbra's proof uses FAEST-128f's parameters and transcript structure.
- **Proof size follows the witness, not the circuit.** QuickSilver's cost depends on how
  many bits are committed and on the degree of the constraints, not on how many gates there
  are. That allows a trade that fits SHA-3 well (section 2.4).
- **No conjectures about codes.** Soundness is a counting argument over GF(2^128) plus the
  random-oracle model, not a proximity-gap conjecture.

What it costs: proofs are not "succinct". A STARK's proof grows slowly as the statement
grows; this one grows in proportion. For one payment the statement is small enough that
this family wins. For proving a whole block of payments at once, a STARK would win, and
that remains a possible later layer.

## 2. The algorithm

Three layers: a note model that says what is being proved, the statement written as
constraints over bits, and the proof system that proves it.

### 2.1 Notes

Private value lives in notes. A note is `(value, owner, rho, r)`:

- `value`: micro-UMB, below 2^52 (the whole supply is below 2^50).
- `owner = SHA3-256("umbra.zk1.pk...." || sk)`: a tag only the holder of the 32-byte
  spending key `sk` can produce. `sk` comes from the wallet's seed, so the 24 words restore
  private funds too.
- `rho`: 32 bytes fixed by the transaction that makes the note, unique to it.
- `r`: 32 random bytes that hide the rest.

The chain stores only the note's commitment

    cm = SHA3-256("umbra.zk1.cm...." || value (8 bytes LE) || owner || rho || r)

in a numbered list. Spending a note publishes its nullifier

    nf = SHA3-256("umbra.zk1.nf...." || sk || rho)

and the chain refuses a nullifier it has seen. Nobody can link `nf` to `cm` without `sk`.
A new note's `rho` is `SHA3-256("umbra.zk1.rho..." || nf1 || ... || nfn || j)`, computed in
the open from the nullifiers of the transaction that makes it, so no two notes share a `rho`
and no two notes share a nullifier.

A payment that spends no note (coins that only come in from a public balance) has no
nullifier to number its notes from. Their `rho` is then
`SHA3-256("umbra.zk1.rho0.." || anchor || j)`, where the anchor is the SHA3-256 of the chain's
name, the sender's address and the sender's transaction number. The chain accepts each
transaction number of an account once (that is what stops any payment from being replayed),
and such a payment must come from an account that pays coins in, so no two of them share an
anchor. The two tags differ, so a `rho` made one way can never equal one made the other way.

Every one of these is a plain SHA3-256 of at most 120 bytes: any SHA-3 library computes
them, and each is exactly one Keccak permutation. This is the note model of Zcash's first
shielded pool (Sprout), with SHA-3 in place of SHA-256.

### 2.2 Rings instead of a Merkle tree

Zcash proves that a spent note is in a Merkle tree of all notes: about thirty more hashes
per note.
In this proof system every hash costs proof bytes, so Umbra proves membership differently.

Notes are numbered in the order they are made. **Ring k** is the 16,384 commitments from
position `k * 8,192` on, so every note is in two rings. A spend names a ring and proves,
without showing the position, that its note is one of the ring's entries. Inside the proof
this costs 14 secret bits (the position) and no hash at all: the ring's entries are public,
and "the entry at a secret position" is a polynomial of degree 14 in the position's bits
(the multilinear extension of the table), which the proof system checks directly.

The price is the size of the crowd. A spend hides among the 16,384 notes of its ring (once
that many exist), not among every note ever made. Monero's rings hold 16.

A ring may use only notes that existed before the current block, and its unused places hold
32 zero bytes, which no note can have as a commitment.

### 2.3 What a payment proves

One transaction spends up to eight notes and makes two. It comes in five sizes, with 0, 1,
2, 4 or 8 places for notes to spend. A wallet uses the smallest size that fits and switches
off the places it doesn't need: none for coins that only come in from its public balance,
one when one of its notes covers the payment. The proof shows, hiding everything else, that
the prover knows values such that:

1. For each input: `owner = H(sk)`, `cm = H(value, owner, rho, r)`, the published
   `nf = H(sk, rho)`, and `cm` is the ring's entry at a position the prover knows. An input
   can be switched off, and then its value must be 0.
2. Each published output commitment is `H(value', owner', rho_j, r')` for values the
   prover knows.
3. `in_1 + ... + in_n + publicIn = out_1 + out_2 + publicOut`, every amount below 2^52.
   The two totals are compared bit by bit, and a bit that only one of them has must be 0.
   (The totals have a different number of bits in most sizes: the outputs' always has 54,
   the inputs' has 53 with one note or none. Leaving the outputs' top bit unchecked there
   would let a payment make 2^53 micro-UMB from nothing; `scripts/zktest.js` builds exactly
   that forgery and checks that this one rule is what refuses it.)

`publicIn` is coins entering from a public balance; `publicOut` is coins leaving to a
public address plus the fee. Knowing `sk` is the authorization: no signature is proved
inside the proof. The proof is bound to the hash of the whole transaction, so no field can
be changed afterwards, by anyone.

One transaction type covers every case: making coins private (`publicIn > 0`), paying a
private address (no public amounts), and making coins public again (`publicOut > 0`).

Every place publishes a nullifier, used or not, and a wallet puts its notes at random
places among the unused ones. So the ledger shows which of the five sizes a payment has,
and nothing finer: not how many of its places it really used. Each size is a statement of
its own; a proof for one is never a proof for another.

The size is the one thing a payment between notes shows about itself, and the two small
sizes show more than the others: that the payment spent at most one note, or none. That
is the price of a proof a third of the length, and a wallet pays it only where it applies:
a payment that needs two notes looks as it always did. Coins moved in were public before
(sender and amount are on the ledger); the smallest size adds only that no note was spent
alongside.

A payment that needs more than eight notes first combines eight into one, in a payment to
itself, waits for the next block and goes on. The wallet does this without being asked and
counts the extra fees before it starts.

### 2.4 The proof system ("umbra-zk1")

**Committing to bits (VOLE-in-the-head).** The prover builds 16 hash trees with 256 secret
leaves each, and stretches every leaf into a long bit string with SHAKE128. From those it
derives a random mask `u` and, for every bit `i` it will commit to, a 128-bit tag `v_i`. It
publishes the trees' commitments and `d = w XOR u`, where `w` is the witness (every secret
bit of section 2.3 and the intermediate states of the hashes). Later a 128-bit challenge
Delta is derived from the transcript; its 16 bytes say which one leaf of each tree stays
hidden. The prover opens all the others (8 sibling seeds per tree). From them anyone can
compute, for every committed bit,

    q_i = v_i + w_i * Delta        in GF(2^128)

without learning `w_i`. The tag is a one-time MAC: a prover who wants to claim a different
bit afterwards would have to guess Delta.

The 16 trees each give their own mask; corrections published with the commitment make them
all describe the same `u`, and a linear universal hash of the strings (checked by the
verifier against what it rebuilt) catches a prover whose corrections are inconsistent.

**Checking every rule at once (QuickSilver).** Each rule of the statement is a polynomial
`C_j` over bits that must equal 0. Write `n_i(beta) = w_i + v_i * beta`. Substituting gives
a polynomial in beta whose constant term is `C_j(w)`: zero exactly when the rule holds. All
rules are combined with challenge coefficients into one polynomial `R(beta)` of degree at
most `d`. The prover, before it knows Delta, sends `R(beta) / beta` plus a random mask
polynomial (as its values at `d` fixed points). The verifier evaluates the same rules once
on `q_i / Delta = n_i(1 / Delta)` and checks that the two agree at `beta = 1 / Delta`. If
any rule is violated, `R` has a non-zero constant term, `R(beta) / beta` is not a
polynomial, and the check passes for at most `d` of the 2^128 possible Delta.

The prover and the verifier run the *same* constraint code: the prover at 16 public points,
the verifier at one secret point. There is one implementation of each rule, not two that
could disagree.

**The trade that fits SHA-3.** A Keccak round has degree 2, so a prover that commits the
1,600-bit state only every 4 rounds gets constraints of degree 2^4 = 16 and commits 5 states
per hash instead of 23. Proof size falls by about four; the verifier's work stays the same
(one field multiplication per AND gate); the prover's work grows with the degree (it runs
the rules 17 times where the verifier runs them once), which is why making a proof takes
several times as long as checking one. The ring lookup has degree 15, so 16 serves both.

**Everything is SHAKE.** Tree nodes, leaf commitments and the stream generator are SHAKE128
with a 128-bit seed and a domain tag that includes a per-proof random value, the tree number
and the node number. Challenges are SHAKE256 over the transcript. FAEST uses AES for the
stream generator; using SHAKE throughout means the proof's security rests on Keccak alone,
the same primitive as the statement.

### 2.5 Parameters

| | |
|---|---|
| Field | GF(2^128), modulus x^128 + x^7 + x^2 + x + 1 |
| Trees | 16, of 256 leaves; 128-bit seeds, 256-bit commitments (FAEST-128f) |
| Hash calls in the statement | SHA3-256, 24 rounds each, FIPS 202: 3 per place for a note, 1 per new note |
| Amounts | 52 bits each; the totals are 53 or more bits, every one of them in a rule |
| Committed state | every 4 rounds (constraint degree 16) |
| Ring | 2^14 = 16,384 commitments, overlapping by half |

By size:

| Places for notes to spend | 0 | 1 | 2 | 4 | 8 |
|---|---|---|---|---|---|
| SHA3-256 calls proved | 2 | 5 | 8 | 14 | 26 |
| Committed bits | 17,233 | 42,632 | 68,032 | 118,835 | 220,453 |
| AND gates checked (hashes), about | 74,000 | 185,000 | 296,000 | 518,000 | 962,000 |
| Multiplications for the ring lookups | 0 | 16,383 | 32,766 | 65,532 | 131,064 |
| Proof, always exactly | 41,524 bytes | 92,468 bytes | 143,156 bytes | 244,788 bytes | 448,052 bytes |

Each proof also commits 15 x 128 mask bits and 256 hash-mask bits. The adders for the
amounts add a few hundred multiplications.

The proof's layout, in order (sizes for two places): `UZK1`, a 16-byte random value, 15
corrections of 8,784 bytes, the 32-byte hash of the mask, the 8,512-byte masked witness, 16
field elements of the masked check polynomial, 16 openings of 160 bytes, and the 16-byte
challenge Delta. The other sizes differ only in the length of the corrections and of the
masked witness.

### 2.6 Transcript

All tags are `"umbra-zk1/" + name + 0x00`. With `iv` the per-proof random value:

    mu      = SHAKE256(mu-tag || statement id || 0 || statement digest || len(message) || message)
    h_com   = SHAKE256(hcom-tag || SHAKE256(tree-tag || 256 leaf commitments), for each tree)
    chall1  = SHAKE256(chall1-tag || mu || h_com || corrections || iv)            -> the universal hash's two keys
    chall2  = SHAKE256(chall2-tag || chall1 || hash of mask || hash of tag hashes || masked witness)
                                                                                  -> every batching coefficient
    chall3  = SHAKE256(chall3-tag || chall2 || masked check polynomial)           -> Delta

The statement id names the size (`umbra-zk1/transfer/seg=4/ring=14` for two places, with
`/in=0`, `/in=1`, `/in=4` or `/in=8` for the others). The statement digest covers every
ring (by its SHA3-256), every nullifier (the anchor, where there is none), both output
commitments and both public amounts. The message is the SHA3-256 of the transaction's
canonical JSON without its proof and signature. A verifier rejects Delta = 0.

`src/zk/proof.js` is the reference for every byte. `scripts/zktest.js` pins the format with
a known-answer test per size: fixed inputs and randomness must give proofs whose SHA3-256
are `17a53b57...0e82` (no place), `33d2a49b...1601` (one), `b2aa12b8...4ea5` (two),
`5efe8ec5...a3cf` (four) and `92d9d621...f632` (eight), on every platform and with every
hashing back end. The three larger ones are what they were before the two small sizes
existed: nothing about them changed.

### 2.7 On the chain

- State: `notes` (position -> commitment), `nullifiers`, the pool's totals, and a running
  hash over the records of the payments (section 2.8), all in the state tree. A chain that
  never uses the feature has exactly the state root it had before.
- The fee follows the hashes a proof covers, which is the work validators do for it: at
  least 0.025 UMB for coins moved in without spending a note, 0.0625 for one place, 0.1 for
  two, 0.175 for four, 0.325 for eight. It is paid inside the
  proof's balance, never from an account. A payment between notes is therefore sent from an
  address made for that one transaction, and such an address leaves no account behind: the
  nullifiers already stop a replay.
- **Turnstile.** The chain counts the coins held in notes in the open and refuses any
  payment that would take the count below zero. If the proof system were ever broken, a
  thief could take other people's private coins but could not create coins: the supply of
  1,000,000,000 UMB holds regardless.
- **Room in a block.** A block has room for private payments apart from its room for
  25,000 ordinary ones: 32 two-place payments by default, which is 8 a second at 4 s blocks.
  It is counted in the hashes a proof covers, the work validators do for it: a two-place
  payment takes 8 units of the block's 256, a four-place one 14, an eight-place one 26 (so 18
  or 9 of those fit), a one-place one 5 (51 fit, 12 a second) and coins moved in 2 (128 fit,
  32 a second). Neither kind of payment can take the other's room: a block full of
  ordinary payments still takes its private ones, and the other way round. The number is a
  rule of the network, set in its genesis (`maxShieldedPerBlock`, 4 to 256); section 3 says
  what the default assumes of a validator. A node holds three blocks' worth of waiting
  private payments, counted by the room they would take, and refuses more.
- Each new note travels encrypted to its recipient: ML-KEM-768, HKDF-SHA256, AES-256-GCM,
  bound to the note's commitment, 1,278 bytes whatever it holds (value, blinding, a message
  of up to 119 bytes). A wallet finds its money by trying to open every encrypted note.
- **The ID covers the proof by its hash.** A transaction's ID is the hash of its content.
  For a private payment the proof is first replaced by its own SHA3-256 (`ph`): the ID,
  the block's transaction root and so the block's hash commit to every byte of the proof,
  and can still be recomputed when only that hash is left.
- **Old proofs are removed.** Once a block is final, more than 2/3 of the stake have signed
  it after checking each proof in it. A node keeps the proofs of its newest 1,000 to 2,000
  blocks (`--keep-signatures`, about an hour or two) and then rewrites older blocks with
  the hash in each proof's place, together with the transaction signatures, which it has
  always removed this way. Such a block is 3% of its size. A node that catches up from it
  accepts it on the strength of its commit and checks no proof for it; everything else in
  the payment (nullifiers, commitments, encrypted notes, amounts) is still covered by the
  block's hash and still checked. A payment in that form is accepted only inside a block
  with a valid commit: never as a new payment, and never in a proposal. `--archive` keeps
  every proof.
- **On the wire and on disk** a proof travels as bytes, not as base64: 150 KB for a
  two-place payment where 0.6.1 sent 198 KB (`core/txcodec.js`).

### 2.8 Wallets that don't hold the chain

A light wallet (the app in light mode, the command-line wallet) follows the chain by its
headers and checks what it is told against the state root each header carries. To use
private payments it needs two things a header doesn't give it: the encrypted notes, to
find its own, and the commitments of a ring, to spend. A node sends it both, and the
wallet trusts neither.

**The record of a payment** is what a wallet needs of it without the proof: how many
places it has, the block and transaction it is in, its nullifiers (its anchor, if it has
none: a wallet paid that way needs it to know its note's `rho`), its two commitments, and
the SHA3-256 of each of its two encrypted notes. The chain keeps a running hash over
the records, one per **chunk** of 4,096 payments (the 8,192 notes between two ring starts):

    acc_0    = SHA3-256("umbra-shielded-chunk/" + chunk number)
    acc_i+1  = SHA3-256(acc_i || places (1 byte) || block height (4 bytes, little-endian)
                        || transaction id || nullifiers (or the anchor) || commitments || note hashes)

The newest `acc` of every chunk is a leaf of the state tree (`r:<chunk>`), next to the
pool's size (`x:shielded`). A full chunk's leaf never changes again.

**Reading the pool.** The wallet asks a node for the records of a chunk from the last one
it verified (`getnotes`). The answer carries the records, and state proofs of the pool's
size and of the chunk's leaf at the node's newest block. The wallet checks the proofs
against the header it has verified for that block, hashes the records on top of the `acc`
it last verified, and accepts them only if the result is the leaf and their number is what
the pool's size says. A node therefore can't leave out a payment, add one, change one or
reorder them. A node that tries is dropped; if the wallet's own saved state was what was
wrong, it reads the chunk again from its start and blames nobody.

**Finding its notes.** For the records it accepted, the wallet asks for the encrypted
notes (`getnoteenc`, 256 payments at a time), checks each against the hash in its record,
and tries to open it. Its own nullifiers showing up in a record mark its notes as spent.

**Rings.** The commitments of the records it verified are the rings (ring `k` is chunks
`k` and `k+1`). The wallet keeps them in a cache on disk and, each time it builds a ring,
checks the cache against a hash it keeps in its encrypted wallet file. This matters: a
wallet that built a ring from data it had not verified could be handed a ring in which
only some of the true notes appear, and whether its payment then went through would tell
the node which note was its own.

**What the node learns:** that this wallet follows private payments, and its network
address. Not which payments are its own: the wallet asks for every record in order and
never for a particular note or nullifier. It also keeps the commitments of the chunk before
the one it started in, because a ring can reach one chunk back; so when it pays, it has
every ring it needs and asks no node anything.

**Where a wallet starts.** A wallet whose keys are new begins at the pool as it finds it
on first connecting, since nothing older can be for it; it shows its private address only
from then on. A wallet restored from its 24 words reads everything. So does a wallet whose
keys were made more than two hours before it first connected (by the chain's clock): it
can't tell whether those keys were already in use somewhere else, in a full node, on
another device, or before its own records were lost. `private --rescan` on the command
line, or "Look for my notes again" in the app, reads everything again at any time.

**What a node keeps for this.** Every full node writes the records and encrypted notes of
finalized payments to a side store (`notes.idx`, `notes.enc`: 2,980 bytes a payment),
checks its newest chunk against the chain when it starts, and rebuilds whatever is
missing or damaged from its blocks. Its own wallet reads the same store. A node that no
longer has old blocks says so, and the wallet asks another.

### 2.9 The second form of proof ("umbra-zk2", 1.1.0)

The first form follows FAEST version 1. FAEST has moved on: its version 3 specification
(2025) changes two things that bear directly on what dominates checking here, which is
rebuilding the hash trees and stretching every opened seed into its long string (61% of a
two-place check, 4,080 seeds stretched to 8.8 KB each). The second form adopts both,
unchanged:

- **Trees of two sizes, and 8 bits paid for in work ("grinding").** 17 trees: one of 256
  leaves and 16 of 128. They give 8 + 16 x 7 = 120 bits of Delta; the last 8 bits of the
  challenge must come out zero, so the prover hashes the transcript with a counter until
  they do (256 tries on average, well under a millisecond) and sends the counter. The
  verifier rebuilds 2,287 leaves instead of 4,080. These are FAEST-128f's version-3
  parameters (tau = 17, k = 8 and 7, w_grind = 8).
- **AES-128 in counter mode as the stream generator**, FAEST's own: the seed is the key; the
  counter block is the proof's 16-byte random value with the tree and leaf number added to
  its third word (FAEST's tweak), its last word counting blocks big-endian from zero. No
  string reaches 2^32 blocks, so the count never runs into the tweak. Setting up a key costs
  about as much as 3 KB of SHAKE on the WebAssembly kernel, and past that AES (with the
  processor's AES instructions) is three times as fast. So a seed's string is stretched
  with AES when it is at least 4 KB long and with SHAKE128 as before when it is shorter. The
  length follows from the statement alone (prover and verifier always agree): coins moved
  in (2.4 KB strings) use SHAKE, every payment that spends notes (5.6 KB and up) uses AES.

Everything else is the first form: the statement, the field, the universal hash, the
QuickSilver check, the openings (now 7 or 8 sibling seeds), tree nodes and leaves in SHAKE128,
challenges in SHAKE256. The tags are `"umbra-zk2/" + name + 0x00` and the statement id
begins `umbra-zk2/transfer/`, so no transcript of one form is a transcript of the other.

    chall3  = SHAKE256(chall3-tag || chall2 || masked check polynomial || counter (4 bytes LE))
              -> Delta, whose bits 120..127 must be zero (and Delta itself not zero)

Layout: `UZK2`, the random value, 16 corrections, the hash of the mask, the masked witness,
the check polynomial, one opening of 160 bytes and 16 of 144, the challenge, and the 4-byte
counter. One more tree than the first form means one more correction: proofs are 5.6% to
6.2% larger.

| Places for notes to spend | 0 | 1 | 2 | 4 | 8 |
|---|---|---|---|---|---|
| Proof, second form | 43,864 bytes | 97,992 bytes | 151,848 bytes | 259,832 bytes | 475,800 bytes |
| Checking it, against the first form (median, one thread) | 76% | 66% | 57% | 53% | 47% |

**Soundness is where the first form had it.** Delta is now uniform over a set of 2^120
values instead of 2^128. The final check passes a cheating prover for at most 16 of them,
2^-116 per attempt; but every attempt now costs 2^8 hashes of grinding, so a forgery still
takes about 2^124 hash evaluations, the figure of section 4. Guessing all of Delta to cheat
on the trees costs 2^120 x 2^8 = 2^128. Zero knowledge is unchanged: the tags are uniform
over the same 2^120 values Delta is drawn from, so `q_i = v_i + w_i * Delta` still says
nothing about `w_i`, and the masks of the check polynomial still cover the whole field.

**On the chain.** Proofs of the second form are taken once the rule `faster-proofs` is on
(bit 12; on from the first block in a genesis made with 1.1.0, and switched on in a running
network by the usual vote). Proofs of the first form stay valid for good. A payment's share
of a block's room follows the measured cost of its form (`unitsOf` in `core/shielded.js`):
the room is counted in tenths of a first-form hash's checking work, 10 a hash for the first
form and 8, 7, 6, 6 and 6 for the second form's five sizes. So a block's room, unchanged,
holds 53 two-place payments of the second form where it held 32 of the first. A payment
whose proof was removed from an old block counts as the second form, so that the count can
never refuse a block that was valid. Wallets make the form the next block takes. The
known-answer proof of the second form (two places) has SHA3-256 `b432bf8e...0c8e`.

## 3. What was measured

On the 2-core cloud machine this was built on (Intel Xeon, 2.3 GHz), one thread:

| | Ordinary payment | Private, no place (coins moved in) | 1 place | 2 places | 4 places | 8 places |
|---|---|---|---|---|---|---|
| Proof | none | 41,524 bytes | 92,468 bytes | 143,156 bytes | 244,788 bytes | 448,052 bytes |
| Transaction on the wire | 3.4 KB | 48 KB | 99 KB | 150 KB | 251 KB | 455 KB |
| The same once its block is old (no proof, no signature) | 0.1 KB | 4 KB | 4 KB | 4 KB | 4 KB | 4 KB |
| Wallet time to make | 1 ms | 0.08 s | 0.20 s | 0.30 s | 0.53 s | 1.0 s |
| Validator time to check | 0.17 ms | 0.025 s | 0.055 s | 0.08 s | 0.14 s | 0.26 s |
| Per block | 25,000 | 128 | 51 | 32 | 18 | 9 |
| A second, at 4 s blocks | 6,250 | 32 | 12.75 | 8 | 4.5 | 2.25 |

**Where the time goes,** for two places. Checking: stretching 4,080 seeds into 36 MB of
SHAKE128 output is 0.05 s; evaluating the rules once (about 330,000 field multiplications)
is 0.01 s; the rest (the consistency hash, the ring tables, turning columns into rows) is
0.02 s. Making: the same 0.05 s for the seeds, and 0.2 s for evaluating the rules 17 times.

**How it is computed.** The inner loops exist twice. The reference is JavaScript
(`proof.js`, `keccak.js`, `gf128.js`). On top of it there are two pieces of WebAssembly,
assembled at start-up from the same tables (there is no binary file to trust):

- `kernel.js` runs two SHAKE128 computations side by side, one in each half of a 128-bit
  vector, straight into the rows they are added up from. That is 1.5 times the speed of
  OpenSSL doing one at a time, and nothing is copied or allocated per seed.
- `field-wasm.js` does the field arithmetic with 64-bit words: a multiplication in
  GF(2^128) takes 37 ns, against 97 ns in JavaScript, which has 32-bit words only.

Each is used only after it has reproduced the JavaScript results on test inputs at start-up;
the tests make every kind of proof both ways and compare the bytes; and the known-answer
proofs of section 2.6 pin both. A runtime that can't run them (no WebAssembly SIMD) uses the
JavaScript alone: the same proofs, 0.18 s to check and 0.77 s to make. Before 0.6.1
everything ran that way.

Where the runtime has no SHA-3 of its own (Electron), a third piece of WebAssembly
(`keccak-wasm.js`) does the remaining hashing; checking then takes 0.09 s. With no
WebAssembly at all, checking takes about 1.4 s. All of these produce byte-identical proofs.

**On a network.** `tools/loadtest-private.js` starts validators as separate processes, makes
payments ahead of time (as that many wallets would have) and releases them at once. On the
same 2-core machine:

| | Private payments a second | Blocks |
|---|---|---|
| One validator, the default limit of 32 a block | 8.0 (32 in every block) | on time, 4.0 s |
| The same with 25,000 ordinary payments in every block (batch payments) | 7.2, and 5,900 ordinary | 4.2 s |
| Limit raised to 64, one proof thread | 10.9 | on time |
| Limit raised to 96, two proof threads | 19.7 | on time |
| Four validators sharing the two cores, limit 32 | 4.3 (every proof is checked four times here) | 4.0 s on average |
| Four-place payments, eight-place payments | 4.4, 2.2 | on time |
| One-place payments (0.6.2) | 12.7 (51 in every block) | on time, 4.0 s |
| Coins moved in, no place (0.6.2), each from its own account | 21.5 (128 in the first block, then as fast as one proof thread checks them) | on time, 4.0 s |

A validator spends about 0.09 s of CPU on a two-place private payment in all (0.08 s of it
checking the proof, on a worker thread), 0.2 s on a four-place one and 0.3 s on an
eight-place one; 0.056 s on a one-place one and 0.026 s on coins moved in. On this machine's
two cores a node has one proof thread, which checks about 38 of the smallest a second: that,
not the block's room for 128, is what held the last row at 21.5. One wallet moving coins in
makes 9 payments a second, one after another (2.3 a second before 0.6.2, when each of them
carried a two-place proof).

**What the default assumes.** 32 a block is set for validators with four cores, two of them
checking proofs: a full block's proofs then take 1.3 of the block's 4 seconds, which leaves
room for processors half as fast as the one measured, and a node that is catching up
checks proofs three times as fast as the chain can add them. One core checking proofs
keeps up as well (it is two thirds busy), with less to spare. A network whose validators
are stronger can start with a higher number; one whose validators have a single core
should start lower.

With second-form proofs (section 2.9) the same room holds more, and a full block is larger:
on the same machine, one validator took 13.0 two-place payments a second (53 a block), 18.1
one-place ones, 38.8 of coins moved in and 4.0 eight-place ones, against 7.9, 12.7, 20.2 and
2.2 with first-form proofs in the same session; a full block of two-place ones is 8.0 MB.
A validator spent 0.078 s of CPU on a two-place payment in all, 0.048 s on a one-place one,
0.026 s on coins moved in and 0.20 s on an eight-place one.

A full block of private payments with first-form proofs is 4.8 MB (two-place ones; 5.0 MB of one-place ones, 6.1
MB of coins moved in), against 80 MB for a full block of ordinary ones: 1.2 to 1.5 MB a
second on every link while it lasts. In a node's store that is 103 GB a day
for the hour or two that blocks keep their proofs, and 3 GB a day after that.

A light wallet's cost is download and trial decryption: 2,980 bytes a payment (424 for the
record, 2,556 for the two encrypted notes), and 0.06 ms to try one note. Reading 100,000
payments is about 300 MB and 13 seconds of one core. In the tests a wallet read a pool of
8,492 payments in three chunks, from a node in the same process, in under half a second.

Other settings that were measured and not chosen, for two places: committing every 6 rounds
instead of every 4 gives a proof of 104,244 bytes that takes 0.07 s to check and 0.9 s to
make (a quarter smaller and quicker for the network, three times slower for the wallet);
every 3 rounds gives 194,100 bytes, 0.11 s and 0.3 s. A ring of 1,024 instead of 16,384
saves about 5 ms of checking and nothing in size.

## 4. Security

### What it rests on

1. SHAKE128 and SHAKE256 behave like random functions (hash trees, stream generator,
   Fiat-Shamir challenges), and SHA3-256 is collision resistant (commitments, nullifiers).
   Proofs of the second form (section 2.9) also rest on AES-128 being a pseudorandom
   function for the strings of payments that spend notes: the assumption FAEST makes, and
   the one that defines NIST's category 1.
2. ML-KEM-768 and AES-256-GCM, for the encrypted notes only. Breaking these would reveal
   amounts and recipients to the attacker; it would not let anyone spend or create coins.

### How strong

The parameters are FAEST-128f's: the 128-bit level, NIST category 1, against both classical
and quantum attackers. That is **one level below** the rest of Umbra, whose ML-DSA-65
signatures are category 3. The individual terms:

| Step | A cheating prover passes with probability |
|---|---|
| The final check (degree 16) | 16 / 2^128 = 2^-124 per attempt |
| Combining every rule into one (17,000 to 220,000 of them, by size) | about 2^-127 |
| Compressing a 256-bit commitment for the ring lookup | 2^-128 |
| Inconsistent trees slipping past the universal hash | about 2^-237 |
| Guessing a hidden seed, or finding a hash collision | 2^-128 work |

An attacker can retry the last step with a different check polynomial each time, so the
first line is what counts: about 2^124 hash evaluations for one forgery. That is the edge of
category 1, four bits under FAEST-128f itself, and the price of the degree-16 trade in
section 2.4. The five sizes have the same degree, so the same bound.

What a light wallet accepts rests on less: the collision resistance of SHA3-256 (the
running hash and the note hashes) and on the headers it verifies, which is the trust a
light wallet already has for balances. The security arguments this relies on are those of the VOLE-in-the-head paper
and of FAEST (whose version 2 specification analyses security against quantum attackers in
the quantum random-oracle model), for the composition with a degree-`d` QuickSilver check
that the VOLE-in-the-head paper describes.

### Zero knowledge

The verifier sees: the masked witness (a one-time pad with `u`), a hash of `u` that is
itself masked by 256 bits of `u` used for nothing else, the masked check polynomial (15
field elements of mask for 16 coefficients with one known relation, which is exactly the
relation the verifier checks), and all leaves but one per tree. The hidden leaf's string is
what keeps `u` and the tags secret. Proof randomness is derived from fresh random bytes
hashed together with the witness and the statement, so a repeated or weak random source
does not repeat a mask.

### What is published work and what is new here

- Published and analysed: VOLE-in-the-head, the SoftSpoken-style consistency check, the
  QuickSilver check and its degree-`d` form, the GGM tree commitment, the Sprout note model,
  SHA-3.
- New in Umbra, and therefore what an audit must look at first:
  - the statement of section 2.3 as constraints (`src/zk/transfer.js`), including the ring
    lookup and the adders, in its five sizes; in the two small ones above all the comparison
    of the totals (section 2.3, rule 3) and the anchor that numbers the notes of a payment
    without nullifiers (section 2.1), which leans on the chain accepting an account's
    transaction number once;
  - the choices that differ from FAEST: SHAKE128 in place of AES for trees and streams (in
    the second form: for trees, and for streams shorter than 4 KB); a universal hash made
    of two GF(2^128) polynomial evaluations; evaluating the check polynomial at 16 points
    rather than expanding its coefficients; in the second form, a degree-16 check with
    Delta in a set of 2^120 (FAEST's own check has degree 2);
  - the implementation itself, and the chain rules around it (`src/core/shielded.js`);
  - the records for light wallets and what a light wallet does with them (section 2.8,
    `src/light/shielded.js`).

No new hardness assumption is introduced. But "assembled from published parts" is not
"proven as a whole": nobody outside this project has reviewed the assembly.

## 5. What it hides and what it doesn't

**Hidden** in a payment between notes: the sender, the recipient, the amount, and which of
the ring's notes was spent. The sender address on the ledger is a throwaway.

**Visible:**

- That a transaction is a private payment, when it was sent, its fee, and its size: whether
  it could spend up to 0, 1, 2, 4 or 8 notes. A payment of the one-note size spent one note
  or none; the larger sizes say less (section 2.3).
- Coins entering or leaving: the public address and the amount. Putting in 1,234.5 UMB and
  taking out 1,234.5 an hour later links the two whatever the cryptography does.
- The ring each spend points at. With few notes on the chain a ring is a small crowd; the
  app shows how many notes each of yours hides among.
- Network metadata. The node that first sends a payment can be seen doing so by whoever
  watches its links, unless Umbra's cover traffic and tunnels are in use. A node that
  serves a light wallet sees that the wallet follows private payments (section 2.8).
- Who handed it to the network. Until 1.7.0 a wallet sent its payments on its own links,
  and a link names the wallet at its other end: the nodes it was linked to learnt that this
  wallet made a private payment at that moment (not what it pays or to whom). From 1.7.0 a
  payment between notes leaves through a chance tunnel and is passed on by webhosts, none
  of which sees both the wallet and the payment. Section 9 says how, and what is still
  left to see. (Umbra's links never run through the system-wide VPN, see LAUNCH.md: a
  payment sent through a webhost's VPN would tie the wallet to everything else leaving
  that webhost.)

## 6. Limits of this version

- **Not audited.** Treat it as a test-network feature. The turnstile bounds the worst case
  for the money supply, not for the people using the pool.
- **A last block, where a network votes for it (1.13.0).** With `private-expiry` on, a payment names
  the last block it may be in (a multiple of 900, six to seven hours ahead), and its proof covers
  that number. A payment that was lost or held back on its way can't arrive after its sender has
  given it up. The number tells, to the hour, when a payment was made; the rings do already, by
  how many notes they hold.
- **A ceiling, where a network votes for it (1.12.0).** With `private-limit` on, the pool holds
  at most 1,000,000 UMB, which bounds what those people could lose together. It can be filled
  by one person, who then keeps others out for as long as the coins stay in. Operators can
  also stop private payments at once with `--pause-private` (PRIVATE-VOTE.md).
- **128-bit level,** as above.
- **Eight notes at once, two new notes.** A payment that needs more than eight notes takes
  one extra transaction, block and fee (0.325 UMB) for every seven notes beyond eight. The
  wallet does it by itself, but the payment takes that much longer. A payment has one
  recipient (the second new note is the change).
- **A light wallet reads every payment.** About 3 KB for each private payment made since
  the wallet began looking; all of them for a wallet restored from its 24 words. A node
  sends one wallet at most 32 MB every ten seconds. There is no shorter way to find a note
  with this encryption: a wallet has to try each one.
- **Finding old notes needs a node with old blocks.** A node that prunes block bodies or
  started from a checkpoint can't supply the records of payments made before the blocks it
  holds, to its own wallet or to light wallets. A light wallet then asks another node; if
  none has them, it says from which payment on it could read.
- **Without absence proofs, a node can hide.** On a network that runs the older state tree
  (`stateTree` 1), a node can tell a light wallet that no private payment exists. It still
  can't show it a false one.
- **A view key is taken on trust for what went out.** What came in is proved by the chain; what
  was spent is what the wallet wrote down (`core/shielded-view.js`), so a wallet changed to leave
  lines out shows more than it holds. A key can't be taken back. (A wallet can have a private address for each payer since 1.12.0:
  independent keys from the same seed, `shielded/spend/<i>` and `shielded/kem/<i>`. Every
  payment on the chain is then tried on each of them, so a wallet has at most 50 more.)
- **Amounts at the edge.** Coins going in and out show their amounts. Since 1.12.0 a wallet can
  move them in parts of 10, 100, 1,000, 10,000 and 100,000 UMB at random times
  (`core/shielded-parts.js`), and out to a new receive address for each part. That hides them
  among others who move the same sizes at about the same time, not better: on a quiet network
  every payment stands out, and spending the parts together later joins them again.
- **Size, for an hour or two.** A payment is 48 to 455 KB while its block is among a
  node's newest 1,000 to 2,000, and about 4 KB afterwards (section 2.7): a chain whose every
  block were full of private payments keeps about 10 GB of recent blocks and grows by 3 GB a
  day behind them. An archive node (`--archive`) keeps everything: 103 GB a day at that
  load.
- **Old blocks are taken on their commits.** A node that catches up from blocks without
  proofs trusts, for those blocks, that more than 2/3 of the stake at the time checked
  them. That is the assumption the chain's finality rests on anyway, and the same one
  under which old transaction signatures are removed, but it is an assumption: someone who
  later obtained the keys of 2/3 of an old validator set could present a false history to a
  node starting from genesis, with false private payments in it as with false ordinary
  ones. A node started from a recent checkpoint (`--state-sync`) is not exposed to that,
  and an archive node can be asked to re-check everything.
- **Not constant-time.** Field multiplication uses tables indexed by secret data, in the
  JavaScript and in the WebAssembly alike. Someone who can measure the cache of the machine
  that makes a proof could learn about the witness. Verification handles no secrets.
- **More code in the path of every check.** The WebAssembly is a second implementation of
  the inner loops. It is tested against the first one (above), and a difference between
  them would show as proofs that some nodes accept and others don't; an audit should read
  both. `UMBRA_ZK_KERNEL=off` runs a node on the JavaScript alone.
- **Catching up takes proof checks for recent blocks only.** A node replaying blocks checks
  the proofs that are still there on all its proof threads, about 12 two-place proofs a
  second for each. From peers that have removed old proofs that is the last hour or two;
  from an archive node it is everything, against a chain that grows by 8 a second when
  full.

## 7. Using it

- App (as a full node or as a light wallet): Wallet, "Private payments". Make coins
  private, pay a private address (`uz1...`), make coins public again, combine notes, look
  for notes again.
- Command line: `node scripts/wallet.js private` (address, balance, notes), `shield
  <amount>`, `send-private <uz1... address> <amount> [--note <text>]`, `unshield <amount>
  [--to <umb1... address>]`, `combine`, and `private --rescan`. Each reads the payments
  made since last time, makes its proof (a second or less) and waits for its block.
- A new network: add `"shielded"` to `params.features` in the genesis ceremony file, and
  set `maxShieldedPerBlock` there if 32 a block doesn't suit its validators.
- A running network: validators that want it start with `--signal shielded`. It locks in
  and activates like every upgrade (LAUNCH.md, "Network upgrades"), after the ceiling on the
  pool. PRIVATE-VOTE.md is the plan for mainnet.
- Validators: proofs are checked on worker threads, half the cores by default
  (`--zk-threads`, 1 to 8). `--metrics-port` shows how many proofs wait and how many were
  checked.
- Tests: `node scripts/zktest.js` (32 checks, about two minutes; `--quick` skips the
  slowest forgeries), `--full` to flip a bit in every byte of a proof. They cover the proof
  system both ways (WebAssembly and JavaScript), the five sizes, the chain rules, the
  wallet, the node's store of records, and what a light wallet accepts and refuses on a
  made-up pool of 8,492 payments. The network test sends private payments between four
  real nodes, a light wallet and the command-line wallet, with nodes that lie to the light
  wallet and a node that catches up on those blocks; the fuzzer mutates payments and the
  answers a light wallet is sent.
- Throughput: `node tools/loadtest-private.js` (section 3).

## 8. What would make it better

1. An outside audit of sections 2.3, 2.4 and 2.8 as implemented.
2. TurboSHAKE (12-round Keccak, RFC 9861) for trees and streams: about a third off the
   checking time, now that hashing is most of it. Left out so that the first version rests
   on FIPS 202 only.
3. Proving the 16 evaluations on several threads: most of the proving time divided by the
   cores.
4. More than one recipient per payment (more than two new notes).
5. A recursive proof per block (a STARK over the block's payments), so that old proofs
   could be dropped without relying on the validators of the time: today they are dropped
   on the strength of the block's commit (section 2.7).

## 9. Who handed it over: the private route (1.7.0)

Sections 1 to 8 are about what a payment says. This one is about who is seen sending it.

### 9.1 The gap

A proof hides the sender on the ledger. It does not hide the wallet from the node it hands
the payment to. A light wallet is linked to a handful of nodes, each link begins with a
hello that names the wallet, and a light wallet passes on nobody else's transactions: a
node that is handed a private payment by a wallet knows that this wallet made it. It
learns no amount and no recipient, but "this address made a private payment at 14:03" is
exactly what a private payment should not say.

### 9.2 What was looked at

| Approach | What it does | Why not, or why |
|---|---|---|
| Dandelion++ (Fanti and others, 2018) | A new transaction is first passed along a line of nodes one at a time, then spread | Every node on the line reads the transaction and sees who gave it to them. A wallet that passes on nothing of others' can only be its origin |
| Through the webhost's VPN | The payment leaves from the webhost's address | The webhost sees wallet and payment together, and the wallet is tied to everything else it sends that way |
| Onion routing with circuits (Tor) | Keys are agreed hop by hop, then data flows both ways | Fresh keys for every circuit give forward secrecy, at the price of several round trips through a tunnel that lasts seconds. Kept for later (9.8) |
| **Layered encryption of one message** (Chaum's mixes, 1981; Sphinx, 2009; with a key encapsulation per hop: Stainton 2023, Outfox 2024) with delays and cover traffic as in Loopix (2017) | The sender wraps the message once for every hop; each hop opens one layer, waits, and passes it on | Chosen. One message, no round trips, and it fits what is already there: webhosts with ML-KEM-768 keys on the chain, and chance tunnels to reach one |

### 9.3 How it works

1. **A cell.** The wallet picks three webhosts: the one its chance tunnel is with at that
   moment, and two more, drawn evenly from the registered webhosts that pass cells on. It
   wraps the payment for the third, the result for the second, that for the first
   (`network/onion.js`). One layer is an ML-KEM-768 encapsulation to the webhost's on-chain
   key, HKDF-SHA256 to keys that are used once, and AES-256-GCM over a small route block
   (what to do, how long to wait, until which block height, who is next) and over the
   rest. A cell has one of three sizes, 169, 273 or 485 KB, at every hop: the sender pads
   the payment inside the innermost layer, and each webhost fills what it took off with
   random bytes.
2. **Into the tunnel.** The cell goes to the first webhost through the tunnel, as one more
   message on the link. Tunnels open by chance as they always did (LAUNCH.md); the wallet
   does not open one because it has something to send. A payment waits up to 75 seconds
   for one.
3. **Passed on.** Each webhost opens its layer, holds the cell for the time the sender
   wrote into it, and sends it to the next webhost: over the link it has to it, or over a
   new link to the address that webhost registered. The times are random: 1.2 s on
   average and 4.8 s at most at the first and the last webhost, and 15 s on average, a
   minute at most, at the one between them. That one long hold does two things. A
   payment lands in any of the blocks of the next minute, so its block says little about
   when its cell was sent. And cells that are at the second webhost together leave it in
   another order than they came, at the one place that neither the first nor the last
   webhost can see. Whatever a cell asks, a webhost holds a customer's cell for ten
   seconds at most and one that a webhost passed to it for eight minutes at most; the
   cells of one webhost may fill a quarter of its room for waiting cells and no more; and
   a cell whose expiry passes while it is held is dropped, not passed on late.
4. **Handed to the network.** The third webhost finds the payment in its layer and gives it
   to its own node, which checks its proof and announces it like any payment a peer sent.
5. **Watched.** The wallet sees its payment in a block like everyone else, when it next
   reads the chain; it asks no node about it. If it is not there after a minute and a
   half, the wallet sends it again as a new cell by other webhosts, three times in all. A
   payment that still has not arrived is given up: it is **not** sent the usual way, its
   notes stay held until its last cell has expired and can no longer arrive (a quarter of
   an hour at most), and then they are free and nothing was spent.
6. **Cover.** Every 20 minutes on average, at random moments, a wallet sends a cell that
   holds nothing, the same way. Only its last webhost can tell, and drops it.
7. **Quiet sending** (`"privateRoute": "quiet"`, or the choice under Wallet > Private
   payments). A payment does not leave when it is made. It waits for the wallet's next
   cover cell and leaves in its place: at the moment that cell was due, in a cell of the
   size that cell would have had, with no cover cell beside it. A payment that goes
   again, or that the first webhost did not take, waits for a later cover cell in the
   same way. The cells a quiet wallet sends are then the same cells, at the same moments,
   whether it pays once a year or ten times a day: this is how Loopix sends. And every
   cell of a quiet wallet, cover or payment, asks the second webhost for a hold of two
   minutes on average and eight at most instead of 15 seconds: a wallet that waits twenty
   minutes to send can wait two more, and it puts eight times as many cells of other
   wallets between a payment and the cell it left in (9.5). Such a wallet takes a payment
   for lost after eight and a half minutes, not one and a half. The price is the wait, 20
   minutes on average, with the wallet left open; a payment that has not left can be
   taken back, and one that still waits when the wallet is closed is not sent.

What each webhost checks: that the cell opens with its key (changed in any bit, it does
not); that it has not seen this cell before (each layer yields a number, kept until the
cell's expiry); that the expiry has not passed and is not far ahead; that the next hop is
a registered webhost; and that the sender stays within its limit (four cells at once from
a customer, then one every ten seconds; forty at once from a webhost, then one a second).

### 9.4 Who learns what

| | Sees the wallet | Sees the payment | Also sees |
|---|---|---|---|
| The other nodes the wallet is linked to | yes (its hello) | when everyone does | nothing of the cell |
| First webhost | yes | no | that this wallet sent a cell just now; its class; the second webhost. With quiet sending, the moments of a wallet's cells say nothing about its payments |
| Second webhost | no | no | the first and the third; how long it is asked to hold the cell, and so whether the cell is a quiet wallet's (not whose) |
| Third webhost | no | yes, first | the second; that the payment came by the route |
| Everyone | no | yes | on the ledger: a one-time sender, and the day it was made |

The time is part of every transaction. For payments between notes a wallet now writes
the day and nothing finer: to the millisecond, it would say how long a payment had been
on its way, which is seconds for most and can be an hour with quiet sending. Coins moved
in from the public balance show the wallet's address in any case; those keep the exact
time and go the usual way.

A webhost publishes a report of its traffic every minute (the website's map is drawn from
these). Cells are in none of its figures: counted there, a cell is large enough to show,
and the reports of a few minutes would say which webhost passed one to which.

A full node that sends its own payment this way does nothing with it that a node which
never saw it would not do: it is not in that node's mempool, not announced by it, and its
proof is not noted as checked, until it comes back from the network.

### 9.5 What it does not hide

Read this before relying on it.

- **Timing, while few wallets are online.** The first webhost knows that a wallet sent a
  cell at 14:03:10. The ledger shows that a private payment appeared soon after. Was it
  in that cell? What stands in the way of "yes" is every other cell that was sent on the
  network while the second webhost held this one, by any wallet through any webhost:
  each of them could have held the payment as well. A first webhost that knows nothing
  else about the wallets is right about one time in (1 + the number of those cells). A
  wallet that is online sends a cover cell every 20 minutes on average, and the hold is
  15 seconds on average. So:

  | Wallets online | Other cells during the hold | The guess is right about |
  |---|---|---|
  | 10 | 0.1 | nine times in ten |
  | 100 | 1.3 | four times in nine |
  | 1,000 | 13 | one time in fourteen |
  | 10,000 | 125 | one time in 126 |

  With quiet sending the hold is two minutes on average, and the same table reads: one
  time in two with 10 wallets online, one in eleven with 100, one in a hundred with
  1,000. These are for a payment that appears soon after the cell; the longer it takes,
  the more cells lie between. So the route gets better with every wallet that stays
  online, and no setting replaces that.
- **What the pattern of a wallet's cells says.** Without quiet sending, a payment leaves
  in a cell of its own, sent when it is made. A wallet that was opened a minute ago and
  sends a cell has all but said that it is paying, because a cover cell so soon is
  unlikely; so has one that sends two cells a minute and a half apart (a payment that
  went again), or several in a row. The first webhost then need not guess among the
  cells of that minute. Quiet sending is the answer to this: every cell of a quiet
  wallet is as likely to hold a payment as the next.
- **The command-line wallet** connects, pays and leaves, which is the case just
  described: its first webhost can take its cell for a payment. It maps quiet sending to
  `"require"`, because a command that ends cannot wait for a cover cell. For cover to
  mean anything a wallet has to stay online.
- **Webhosts that work together.** The first and the third together can match a cell to a
  payment by time, with fewer other cells in the way; all three together know. With every
  webhost in one operator's hands, that operator can do all of this. Drawing webhosts
  evenly from many independent ones is what the protection rests on, and the stake a
  webhost puts up is what makes many of them cost something.
- **Size.** A webhost sees a cell's class: a payment that spends up to two notes (the
  common case, and what 19 cover cells in 20 look like), up to four, or up to eight. With
  quiet sending a payment that needs a larger cell than the cover cell it replaces gets
  the larger one, and a large cell is likelier to be a payment than a small one: one
  cover cell in 25 has the middle size and one in 100 the largest. A wallet whose notes
  are few and large pays from one or two and never meets this.
- **Someone who watches every wire** sees cell-sized messages move from link to link, and
  can follow them by time as the first and third webhost together can. Links are encrypted
  and, when disguised, padded; that hides what a message is, not that a large one passed.
- **Forward secrecy for a cell only since 1.13.0, and only by the half day.** A cell is made for
  the keys its webhosts use for twelve hours, which they erase soon after
  (`src/network/fresh-keys.js`). Someone who kept a cell and gets a webhost's key within those
  hours can still open that webhost's layer, and for a webhost whose short-lived key the sender
  doesn't know (an older release) the layer is made for its on-chain key, as all were before.
- **Given up is not the same as gone, until it expires.** A payment that was given up did not
  arrive in time. A webhost that kept it can still hand it to the network later. Where
  `private-expiry` is on (1.13.0; a network votes for it before private payments), that ends with
  the last block the payment names, six to seven hours after it was made: its notes are held
  until then, and after it nothing can arrive. Without that rule it stays possible for as long
  as the notes it spends are unspent.
- **Dropping.** A webhost can drop cells. The wallet sends again by others, three times in
  all, and then reports the payment as not sent: an annoyance, not a leak. It never falls
  back to the usual way for a payment that has gone into the route, because the webhost
  that dropped it is likely one of the nodes the wallet is linked to, and would then be
  handed the payment by the wallet itself. For the same reason a first webhost's "not
  taken" counts as a try: three cells per payment, whatever becomes of them, so that
  refusing cannot be used to steer which webhosts a wallet ends up with beyond three
  draws.
- **"prefer" sends the usual way when there is no route.** That is before anything has
  gone in: when no linked webhost passes cells on, fewer than two are known, or no tunnel
  opens within 75 seconds. A wallet all of whose nodes belong to one party can be told
  there is no route; so can one whose only webhost keeps its tunnels busy. `"require"`
  refuses instead, and is the setting for anyone to whom this matters.
- **No pay for passing on.** A webhost is paid for the tunnels it serves, as before. Cells
  are not counted in the receipt a customer signs: a receipt goes on the chain, and its
  byte count would say which tunnel carried one. For the same reason cells are left out
  of a webhost's public traffic report altogether.
- **Abuse.** Whoever sends junk cells makes webhosts pass them on and the last one check a
  proof that fails. The limits above bound that, and proofs that come by the route never
  hold up a block; a flood still crowds out real cells at the webhosts it reaches.
- **New code.** About 1,300 lines with their comments, tested as section 9.7 says, read by no
  outside auditor.

### 9.6 What is published work and what is new here

Published: layered encryption for anonymity (Chaum 1981; Tor; Sphinx), one key
encapsulation per hop where keys cannot be re-randomised (Stainton's Post Quantum Sphinx,
Outfox), delays chosen by the sender and cover traffic against timing (Stop-and-Go mixes,
Loopix), sending real messages only in the place of cover messages (Loopix: quiet
sending here), authenticated layers against tagging, replay numbers with an expiry. The
primitives are ML-KEM-768 (FIPS 203), HKDF (RFC 5869) and AES-256-GCM, combined as HPKE
(RFC 9180) combines a key encapsulation with a cipher for one message.

New here, and so unreviewed: this particular cell format (it is simpler than Sphinx or
Outfox because it does not hide a webhost's position on the route, which the first and
last know anyway; it has no proof of its own); entering through a chance tunnel; one
long hold in the middle instead of equal ones at every hop; and the choice of webhosts
from what peers report. The last is the weakest part: a wallet learns
which webhosts pass cells on from the nodes it is linked to. Only webhosts on the wallet's
own verified list are used, so a lying node can add nobody who has not staked, but it can
leave out honest ones it does not like. A wallet asks all its nodes and uses what any of
them said.

### 9.7 Using it

- It is on by default (`"privateRoute": "prefer"`: by the route when one can be had, the
  usual way when none can): nothing to do. The app's private payments page and `node
  scripts/wallet.js private` say whether a route can be had, and each payment says which
  way it went. A payment by the route takes longer than one sent the usual way: a few
  seconds for a tunnel, and the second webhost's hold, 15 seconds on average and a
  minute at most.
- The app has the choice under Wallet > Private payments: by the route when there is
  one, by the route only, quiet, or the usual way. It is kept with the wallet and holds
  after a restart, whatever `network.json` says; it cannot be changed while a payment is
  on its way. With quiet sending a payment that has not left shows as waiting and can be
  taken back.
- `network.json`: `"privateRoute": "require"` (by the route or not at all), `"quiet"` or
  `"off"`; `"routeHops": 2` to `4` (3); `"routeCover": false` for no cover cells (not
  with quiet sending), or `"routeCoverMinutes": 20` for their average gap, which is also
  the average wait of a quiet payment. Cover cells cost a wallet that is online all day
  about 13 MB of it, and the webhosts three times that. `"routeHoldSeconds": 15` and
  `"routeQuietHoldSeconds": 120` are the second webhost's average hold (0 to 120; it
  holds up to four times that). They are for a whole network to agree on: the second
  webhost reads the hold, and a wallet that asks for another than everyone else stands
  out there.
- A webhost passes cells on from 1.7.0 unless it runs with `--plain`, is over its daily
  bandwidth limit, or has `"routeRelay": false`. It needs nothing else: the key is the one
  it registered. It holds a cell for eight minutes at most, whatever the cell asks.
- A route needs two webhosts on 1.7.0 or later that are not at the same host; with three
  or more it uses three.
- Tests: `node scripts/routetest.js` (29 checks, about four minutes): the cell format
  against a second writer made from its description, a bit changed in every part of a
  cell, what a webhost takes and refuses, which webhosts a wallet picks and when it gives
  up, the hold, quiet sending cell by cell, what a traffic report leaves out, and a
  network of six webhosts on which a light wallet's payment arrives without any node
  having been handed it by the wallet, on which a payment that every webhost drops is
  never sent another way, and on which a quiet wallet's payment leaves in the place of a
  cover cell.

### 9.8 What would make it better

1. More independent webhosts and more wallets that stay online. Nothing below matters as
   much.
2. (Done in 1.10.0.) A hello that does not name the wallet, so that the first webhost sees
   an address on the internet and not a wallet address. It learns the wallet from a receipt,
   if the wallet holds enough for one to count: once per webhost and pay period.
3. (In part since 1.13.0: a separate account can sign, core/pay-account.js.) Receipts a webhost can claim without the chain learning which customer signed them
   (anonymous credentials), so that passing cells on can be paid for.
   What it takes with what is here: a proof, with the proof system the notes use, that the signer owns some
   unspent note above the least amount, and a number made from the note's key, the webhost and the pay
   period, so that nobody counts twice. It rests on nothing new, but it needs the pool of private notes:
   it can only follow private payments, by a vote of its own, and the statement needs an audit too.
4. Cover cells from webhosts as well as wallets, and loops by which a wallet notices
   webhosts that drop.
5. (Fresh keys every twelve hours: done in 1.13.0.) Circuits with fresh keys for wallets that stay linked to a webhost
   for long.
6. Which webhosts pass cells on, written on the chain instead of asked of peers.
7. (Done in 1.13.0, `private-expiry`.) An expiry height inside a private payment, checked by the chain, so that one that was
   given up can never arrive later (a change to the chain's rules).
8. An outside audit of `network/onion.js` and `network/route.js`.

## Sources

- VOLE-in-the-head: Baum, Braun, Delpech de Saint Guilhem, Klooß, Orsini, Roy, Scholl,
  "Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures From VOLE-in-the-Head",
  CRYPTO 2023. https://eprint.iacr.org/2023/996
- QuickSilver: Yang, Sarkar, Weng, Wang, "QuickSilver: Efficient and Affordable
  Zero-Knowledge Proofs for Circuits and Polynomials over Any Field", ACM CCS 2021
  (ePrint 2021/076). https://yangkang2048.github.io/publication/2021-11-13-QuickSilver
- FAEST: https://faest.info ; NIST's third-round announcement (May 2026):
  https://csrc.nist.gov/News/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc
- Ligero: Ames, Hazay, Ishai, Venkitasubramaniam. https://eprint.iacr.org/2022/1608
- ZKBoo: Giacomelli, Madsen, Orlandi, USENIX Security 2016.
  https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/giacomelli
- ZKB++ and Picnic: Chase et al., ACM CCS 2017. https://acmccs.github.io/papers/p1825-chaseA.pdf
- Reed-Solomon proximity-gap conjectures disproved (November 2025):
  https://eprint.iacr.org/2025/2046
- MatRiCT: https://eprint.iacr.org/2019/1287 ; MatRiCT+: https://eprint.iacr.org/2021/545
- LaBRADOR implementation failures: https://blog.zksecurity.xyz/posts/labrador-bugs/
- SHA-3 and SHAKE: NIST FIPS 202. Zcash Sprout's note model: the Zcash protocol
  specification.

For section 9:

- Mixes: Chaum, "Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms",
  Communications of the ACM 24(2), 1981.
- Tor: Dingledine, Mathewson, Syverson, "Tor: The Second-Generation Onion Router", USENIX
  Security 2004.
- Sphinx: Danezis, Goldberg, "Sphinx: A Compact and Provably Secure Mix Format", IEEE
  Symposium on Security and Privacy 2009.
- Post Quantum Sphinx: Stainton, 2023. https://eprint.iacr.org/2023/1960
- Outfox: Rial, Piotrowska, Halpin, "Outfox: a Postquantum Packet Format for Layered
  Mixnets", 2024/2025. https://arxiv.org/abs/2412.19937
- Stop-and-Go mixes: Kesdogan, Egner, Büschkes, Information Hiding 1998.
- Loopix: Piotrowska, Hayes, Elahi, Meiser, Danezis, "The Loopix Anonymity System", USENIX
  Security 2017.
  https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska
- Dandelion++: Fanti and others, Proc. ACM Meas. Anal. Comput. Syst. 2(2), 2018.
  https://arxiv.org/abs/1805.11060
- Dropping to steer routes: Borisov, Danezis, Mittal, Tabriz, "Denial of Service or Denial
  of Security?", ACM CCS 2007.
- ML-KEM: NIST FIPS 203. HKDF: RFC 5869. HPKE: RFC 9180.
