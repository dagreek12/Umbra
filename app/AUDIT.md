# Umbra security review guide

This is the starting point for an outside security review of Umbra 0.6.1. It covers what
to review, what each part must guarantee, where the risk is concentrated, and what is
already known. Everything here can be checked against the code and the tests.

Umbra has had no external audit yet. The internal work so far is listed under
"Work already done". It is a starting point for a reviewer, not a replacement for one.

## What Umbra is

Umbra is a proof-of-stake ledger with Tendermint-style BFT finality and post-quantum
cryptography throughout:

- ML-DSA-65 and ML-DSA-44 signatures (FIPS 204).
- ML-KEM-768 key exchange (FIPS 203).
- SHA3-256 hashing.
- AES-256-GCM encryption.
- Optional private payments (feature `shielded`, experimental): a zero-knowledge proof
  system built in this repository from SHAKE and GF(2^128) arithmetic, following
  VOLE-in-the-head and QuickSilver. PRIVACY-DESIGN.md is its specification.

It runs in four forms:

- an Electron desktop app (founder and customer editions);
- a headless node (`scripts/node.js`);
- a light wallet (`scripts/wallet.js`);
- a read-only public API for the website.

Nodes also relay encrypted tunnels and a system-wide WireGuard VPN, and hide their links
inside HTTPS with cover traffic.

## Scope, by priority

Line counts are for 0.6.1. Paths are relative to the app folder.

### 1. Consensus and ledger rules (a bug here can lose or create money, or split the network)

| File | Lines | What it does |
|---|---|---|
| `src/core/chain.js` | 1,498 | Transaction rules (`applyTx`), blocks and what fits in one (ordinary payments and private payments have separate room), proposer choice, commits, slashing, downtime, rewards, webhost pay pool |
| `src/core/state.js`, `params.js`, `canonical.js` | 450 | The ledger state and its tree leaves, protocol numbers, canonical JSON |
| `src/core/upgrades.js` | 250 | Feature signalling, lock-in and activation (new in 0.6.0) |
| `src/core/shared.js` | 182 | Shared (m-of-n) accounts (new in 0.6.0) |
| `src/core/shielded.js` | 432 | Private payments: the rules around the proof (the three payment sizes and the block room each takes, rings, nullifiers, the pool's turnstile, what the proof is bound to) and the running hash over payment records that light wallets check against, new in 0.6.0 and experimental |
| `src/consensus/tendermint.js` | 399 | Rounds, votes, locking, timeouts |
| `src/core/state-tree.js`, `merkle.js`, `layer-map.js` | 344 | State Merkle tree, proofs, copy-on-write state layers |

### 2. Cryptography use

Signatures, key exchange, hashing and encryption use standard primitives from audited
libraries; there what matters is how they are used. The exception is `src/zk`: the
zero-knowledge proof system for private payments is implemented here, from published
constructions, and has not been reviewed by anyone outside the project. It is the part of
Umbra where a specialist's time is best spent, and it is switched off by default.

| File | Lines | What it does |
|---|---|---|
| `src/core/crypto.js` | 574 | Three providers: native OpenSSL 3.5, noble (pure JavaScript), and a test-only stand-in refused unless `UMBRA_TEST_CRYPTO=1`. Seeds, keystore encryption (scrypt + GCM) |
| `src/core/sig-check.js`, `verify-pool.js` | 415 | Signature checks off the main thread, result caching and ordering |
| `src/core/snap.js` | 78 | How a transaction's remembered ID and encoding tell that `tx.data` is still what they were computed from (by its shape and leaves, where 0.6.0 compared its JSON) |
| `src/core/hd.js`, `phrase.js`, `memo.js` | ~250 | Key derivation (HKDF-SHA256), BIP-39 recovery phrase, private notes (ML-KEM + GCM) |
| `src/p2p/node.js` | 718 | Link handshake (ML-KEM + ML-DSA), per-direction AES-GCM keys, counters, framing, rate limits |
| `src/network/mesh.js`, `net-mesh.js` | 762 | Tunnel key exchange and the derived WireGuard pre-shared key |
| `src/zk/proof.js` | 698 | The proof system: GGM tree commitments, the consistency check, the QuickSilver check, the Fiat-Shamir transcript |
| `src/zk/transfer.js` | 597 | The statement of a private payment as constraints, for 2, 4 or 8 notes spent: 8 to 26 SHA3-256 calls, ring membership, amounts |
| `src/zk/gf128.js`, `keccak.js`, `keccak-wasm.js` | 668 | GF(2^128) arithmetic; Keccak on lanes, on bits and on field elements; a WebAssembly Keccak assembled at start-up for runtimes without SHA-3 |
| `src/zk/kernel.js`, `field-wasm.js` | 753 | The proof system's inner loops a second time, in WebAssembly assembled at start-up: two SHAKE128 streams per SIMD vector and the row sums; Keccak rounds on field elements, GF(2^128) multiplication on 64-bit words and the ring lookup. Used after reproducing the JavaScript results on test inputs; verification depends on them wherever they run |
| `src/zk/pool.js`, `worker.js` | 263 | Proofs made and checked on worker threads: one check per payment, a waiting block's proofs first |
| `src/core/shielded-wallet.js` | 734 | Private addresses, note encryption (ML-KEM + HKDF + GCM), finding and spending the wallet's notes, choosing notes and combining them; shared by full nodes and light wallets |
| `src/light/shielded.js` | 606 | Private payments in a light wallet: what it asks nodes for and what it accepts (records checked against the state tree, encrypted notes against the records, rings built only from verified commitments) |
| `src/core/shielded-node.js`, `src/storage/notelog.js` | 519 | A full node's store of payment records, how it is rebuilt from blocks, and what it sends light wallets |

### 3. Parsing of untrusted bytes

| File | What it parses |
|---|---|
| `src/core/txcodec.js` | Binary transactions and batches from peers and wallets |
| `src/storage/blockcodec.js` | Block records (store and catch-up sync) |
| `src/p2p/ws.js` | WebSocket framing for the disguised (Apache2) links |
| `src/core/engine.js` | Message handlers (`_direct`, catch-up sync, compact block rebuilding) |
| `src/light/client.js` | Header and proof verification in light wallets |

### 4. Privileged code

- `scripts/vpn-helper.js` runs as root and is reached over a local socket. It only runs
  `wg`, `ip` and `iptables` with checked arguments, one command at a time.
- `src/vpn/server.js` holds the firewall rules ("fence") that keep VPN clients off the
  webhost and its private networks.
- The Electron app: `main.js` (IPC allowlist, context isolation, sandbox, CSP) and
  `renderer/app.js`.

### Out of scope unless asked

- The website (`website/`). It is static and reads only the public API.
- Build scripts and the dependencies themselves (`@noble/*`, Electron, OpenSSL).

## Threat model

- **Hostile peers** can send any bytes. They can open many links (rate limits apply per
  link) and can lie about heights and holdings.
- **Up to a third of the stake can be Byzantine.** Safety must hold; liveness may be lost
  while more than a third is offline or hostile.
- **A hostile full node serving a light wallet** can withhold data but must not be able to
  forge it. The light wallet checks headers by commit signatures and state by Merkle proof.
- **A network observer (an ISP)** sees encrypted links. The goal is that disguised links
  look like ordinary HTTPS to a web server, with padding and cover traffic.
- **Malware in the renderer** (for example through a hostile site name) must not reach
  keys or the file system. The renderer only reaches allowlisted engine methods.
- **Theft of the keystore file without the passphrase** must not give up the key: scrypt
  (N = 2^15) protects it.

## Invariants a reviewer should try to break

1. The total supply is exactly 1,000,000,000 UMB after every block (checked in
   `buildProposal` and `validateProposal`).
2. A transaction that `applyTx` refuses leaves the state untouched.
3. A block is final only with precommits from more than 2/3 of the stake. Every listed
   signature is verified, and forged entries never count, including for downtime.
4. Every node computes the same state root for the same block, whatever its history:
   - replaying from genesis;
   - starting from a saved snapshot, including one saved by 0.5.0 (the upgrade counts are
     rebuilt from headers);
   - receiving the block compact or whole, or with old signatures removed.
5. Network upgrades:
   - no block is ever refused because of its `signal` field;
   - a feature's rules apply exactly from its activation height;
   - before activation, the state root is what 0.5.0 computes.
6. Shared accounts: nothing can move coins out of one except a proposal approved by
   `need` current members, and no key can sign for the account address.
7. Webhost pay (with `pay-holders` on): a customer counts only if it holds the minimum in
   the payout block.
8. An encoding that decodes is either the exact encoding of the decoded object or has
   none. No transaction can change on the wire.
9. An absence proof verifies only if the bucket it shows is complete, sorted, all in the
   right bucket, without the key, and hashes up to the trusted state root.
10. The link handshake gives forward-secret, mutually authenticated session keys. A frame is
   never processed before its GCM tag checks out, and counters never repeat.
11. Light wallets accept no header without a valid commit from the previous validator set,
    and no state value without a Merkle proof to a trusted header's state root.
12. Private payments (with `shielded` on):
    - no proof verifies unless the prover knows a witness for the statement in
      PRIVACY-DESIGN.md section 2.3, and a proof shows nothing about that witness;
    - a nullifier is accepted once; a ring holds only notes that existed before the block;
    - the proof is bound to every other field of its transaction, so nothing can be changed
      or reused afterwards;
    - the coins counted in the pool never go below zero and are part of the total supply
      (invariant 1 holds even if the proof system fails);
    - verification gives the same answer on every platform and hashing back end, with the
      WebAssembly kernels and without them, takes bounded time, and never throws;
    - a block holds no more private payments than its room for them (in units of proof
      size) and no more ordinary payments than its room for those; neither kind can use
      the other's room, and a block over either limit is refused before any proof is
      checked;
    - a light wallet takes a payment record, an encrypted note or a ring commitment only
      if it hashes to a leaf of the state tree under a header it has verified. A node can
      delay it; a node cannot make it credit a note that isn't on the chain, miss one that
      is (where absence can be proven), or build a ring that differs from the chain's.

## Where the risk is concentrated

- **`applyTx` (chain.js).** All money movement. Content-only checks are cached per
  transaction ID (`TX_STATIC`); check that nothing state-dependent hides in that cache.
- **Caches tied to object identity.** Signature results (`TX_SIG_OK`, `VERIFIED`), the
  encoding memo (`txcodec`), validated proposals (`_rememberValid` / `_validResult`) and
  copy-on-write layers. If any of these can be fooled into reuse after a change, a check
  is skipped. The ID and encoding memos remember `tx.data` by its shape and leaves
  (`snap.js`); the claim to test is that this never passes for unchanged a value whose
  JSON differs.
- **Compact blocks and catch-up sync (engine.js).** A block is rebuilt from mempool
  transactions, and a proposer signature is checked before rebuilding. Look for ways to
  make a node do unbounded work, or to accept a block with different transactions.
- **Upgrade bookkeeping.** It sits outside the Merkle root until activation (on purpose,
  so older nodes keep following). A wrong count only shows up at activation, as a
  state-root mismatch.
- **The root VPN helper and its firewall rules.**
- **Private payments.** New cryptographic code (`src/zk`) and new rules
  (`core/shielded.js`). Look first at: the constraints in `transfer.js` (is every committed
  bit that matters constrained, and is the degree bound respected?); the mask and the
  consistency check in `proof.js`; the proof cache (`state._zkc`), which is keyed by
  transaction ID and relies on a ring's contents never changing once its notes are in a
  finalized block; and the one-time sender that leaves no account (replay must be stopped by
  the nullifiers alone). The WebAssembly kernels (`kernel.js`, `field-wasm.js`) are a
  second implementation of the loops that decide whether a proof verifies: any input on
  which they and the JavaScript disagree would split nodes that run them from nodes that
  don't, so compare them hard (the tests do it for whole proofs, for each step and on
  random states; `UMBRA_ZK_KERNEL=off` runs everything on the JavaScript). In the node
  (`engine.js`): proofs of a block are checked on worker threads before the chain looks at
  it, only after the proposer's signature or the commit and the block's own hash were
  checked, and never for more payments than a block may hold; look for a way to make a node
  spend worker time on proofs nobody signed for. For light wallets (`light/shielded.js`): that nothing unverified
  reaches a ring (a ring that holds only some of the true notes would let a node learn
  which note a wallet spends from whether its payment goes through), that the cache of
  commitments is re-checked on every use, and where a new wallet begins reading the pool
  (a wallet that begins too late misses notes; the rule is in `_lsStart`).

## Known limitations

- **Absence proofs need the incremental state tree and a 0.6.0 peer.** Since 0.6.0 a node
  proves that a key is absent (its bucket of the state tree and the bucket's path), and a
  light wallet talking to such a peer treats an unproven "absent" as unknown. On networks
  still using the legacy tree, or with only older peers, an unproven absence is accepted as
  before. A bucket whose values exceed 1 MB isn't sent, and the key then stays unknown.
- **Ordinary payments are visible on the ledger.** Fresh receive addresses keep payers from
  linking payments to the same recipient, and private notes hide what a note says. Sender,
  recipient address and amount remain public. Moving coins between one's own addresses
  links them.
- **Private payments are experimental.** The proof system is implemented from published
  constructions but is unaudited; it works at the 128-bit level (NIST category 1, and about
  124 bits for the final check) while Umbra's signatures are category 3; a spend hides among
  the 16,384 notes of its ring, not among all notes; coins entering and leaving the pool are
  visible with their amounts; the prover's field arithmetic is not constant-time. The
  turnstile limits a failure of the proof system to the coins inside the pool.
  PRIVACY-DESIGN.md sections 4 to 6 list all of it.
- **Privacy at the network level depends on cover traffic.** Its strength is a matter of
  traffic analysis, not cryptography, and should be judged that way.
- **Proposers are picked in proportion to stake from the previous block hash.** A proposer
  can try different timestamps to influence the next choice slightly (grinding). The
  effect is bounded by stake but not zero.
- **Single-machine measurements.** Throughput figures come from one 2-core machine;
  multi-machine measurements are still to come (`tools/loadtest.js --remote`, see
  LAUNCH.md).

## Work already done

| Area | What exists |
|---|---|
| Unit and integration tests | `scripts/selftest.js` (25 checks), `scripts/featuretest.js` (13), `scripts/nettest.js` (24: four networked validators, private payments between them, a light wallet that makes and receives private payments and is lied to by nodes, a full node that catches up on those blocks with its worker threads, the command-line wallet, a disguised entrance, the VPN), `scripts/vpntest.js` (10), `scripts/traffictest.js`. All run in CI on Node 24 (native crypto) and Node 22 (JavaScript crypto) |
| Private payments | `scripts/zktest.js` (27 checks): field arithmetic against a bit-by-bit reference; Keccak in three forms against OpenSSL; the tag correlation; honest proofs verify; a prover that skips its own check and breaks any single rule is refused (coins from nothing, a note outside the ring, a note without its key, single changed wires); no committed wire is unconstrained (any one flipped bit breaks a rule); every field of a proof and of its public input is bound; a known-answer proof pins the format across platforms and hashing back ends; the same for the four-note and eight-note sizes; the WebAssembly kernels against the JavaScript (each step, whole proofs byte for byte, the same verdict on changed proofs); the chain rules (double spends, replays, rings, the turnstile, fees, the separate block room of private and ordinary payments, snapshots, replay from genesis); proofs of a block checked on worker threads before the chain looks at it, and only for a block whose signed hash matches its body; the wallet (choosing notes, combining more than eight by itself); the node's store of records (rebuilt when lost, cut short, damaged or interrupted); and a light wallet on a made-up pool of 8,492 payments: what it reads, and that it refuses a changed, missing or reordered record, a false encrypted note, an unproven pool size, and drops the node that sent it |
| Interoperability | `scripts/interoptest.js`: native and JavaScript implementations verify and decrypt each other's output, both parameter sets |
| Fuzzing | `tools/fuzz.js` (30 s in CI): mutated input to the transaction and block codecs, `applyTx` (all types), the link before and after the handshake, WebSocket framing, a node's request handlers, payment requests, recovery phrases, notes and upgrade signals, private payments with real proofs, private addresses and encrypted notes, and the answers a light wallet is sent about private payments (it must never throw, and never keep anything that isn't true of the chain); and the memo check for `tx.data` (a changed value must never pass for the unchanged one). Invariants: refusals leave state untouched, accepted transactions move only their fee, decoded data re-encodes exactly, no input takes over a second, nothing throws past the link. Run it longer with `node tools/fuzz.js --seconds 3600`; replay a failure with `--seed` |
| QR codes | `tools/qr-check.py`: every version (1-40) and error-correction level decoded exactly by an independent reader (ZXing via OpenCV) |
| Internal reviews | Two code reviews (0.5.0 and 0.6.0). Fixes are listed in LAUNCH.md. In 0.6.0 the review found that the transaction codec looked type names up on an object with a prototype (`'constructor' in CODE`), so a transaction with such a type could encode as a different type. It would still have been refused by signature, but the codec now uses a prototype-free table |

## How to run everything

```sh
npm install
node scripts/selftest.js && node scripts/featuretest.js
node scripts/zktest.js             # private payments; --full also changes every byte of a proof
node scripts/nettest.js && node scripts/vpntest.js && node scripts/traffictest.js
node scripts/interoptest.js        # needs Node 24+ and the noble packages
node tools/fuzz.js --seconds 600
node tools/loadtest-private.js     # throughput of private payments on a local network
UMBRA_ZK_KERNEL=off node scripts/zktest.js   # the same checks without the WebAssembly kernels
node tools/qr-dump.js | python3 tools/qr-check.py   # needs python3 with opencv-contrib
```

`UMBRA_TEST_CRYPTO=1` lets the tests run with classical stand-in crypto where no
post-quantum library is installed. Never use it for a real network.

## Reporting

Send findings privately to the maintainer before publishing them. Please include the
commit, a description, and a reproduction (a failing test or a fuzz seed) if possible.
