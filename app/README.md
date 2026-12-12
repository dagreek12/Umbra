# Umbra

A privacy-first proof-of-stake blockchain with a desktop wallet and node, built on Electron.

Umbra has three cooperating parts:

1. **Cover nodes.** These load random sites from an on-chain list, so real traffic hides among constant decoy traffic. They also dial random peers from their peer book.
2. **Webhosts.** These are staked operators. They curate the site list, log the peers that contact them, share those logs with other webhosts, and dial random peers from them.
3. **VPN clients.** Each client is paired with a cover node. A client's tunnel opens only when its cover node happens to meet a webhost by random chance. The tunnel key is agreed with ML-KEM-768. Every frame is sealed with AES-256-GCM and padded to 1,024 bytes.

## Quick start

```bash
npm install            # fetches Electron and the post-quantum crypto libraries
npm test               # single-machine self-test (16 checks)
npm run test:network   # real nodes on localhost: consensus, sync, light wallet, system VPN, API, slashing (15 checks)
npm start              # launches the app
npm run dist           # builds an installer for your OS (electron-builder)
```

**To launch the network:**
* [LAUNCH.md](LAUNCH.md) covers the testnet: servers, keys, the genesis ceremony, the system VPN and the public API.
* [MAINNET.md](MAINNET.md) is the mainnet genesis checklist.

**No display?** `node scripts/wallet.js` does everything the app's wallet does from the command line:
* `balance`, `send`, `stake`, `unstake` and `unjail`
* `register-webhost`, `add-site` and `faucet`
* `peers`, `watch`
* `vpn on`, which runs the system VPN until you press Ctrl+C

It's a light wallet, using the same `network.json` and wallet folder as the app. Run `node scripts/wallet.js help` for details.

The app runs in one of two modes:

* **Devnet** (the default): the whole network runs on this computer.
* **Network:** if a `network.json` (see `deploy/network.example.json`) and a `genesis.json` sit next to the app or in its data folder, the app joins that real network instead. With `"light": true` it runs as a light wallet. Without it, it runs as a full node with the block database.

On first launch you choose a passphrase. Umbra then creates your founder wallet and the genesis block.

## Tokenomics (fixed supply, no inflation)

| Allocation | UMB | Notes |
|---|---|---|
| Founder wallet | 100,000,000 | Yours. The key is stored encrypted with your passphrase. |
| Protocol reserve | 860,000,000 | Pays block rewards: 2 UMB per block, split 60% to the validator who made the block and 40% to a webhost pool. It has no private key, so nobody can spend it directly. |
| Bootstrap validators | 40,000,000 | Staked at genesis so the chain can start. Split between the genesis validators (4 × 10M on the devnet). |
| **Total** | **1,000,000,000** | Every block checks this as an invariant. |

* **Webhost pool:** each hour (900 blocks), the pool is shared between webhosts by the customers they served.
  * When a tunnel closes, the customer signs a receipt, and the webhost submits it in a `service_claim` transaction.
  * Each customer wallet holding at least 100 UMB counts once per hour, split across the webhosts it used.
  * Unclaimed pool money returns to the reserve.
  * The split, period and minimum balance can all be set in the genesis.
* **Validators:** stake at least 100,000 UMB. The proposer for each slot is chosen at random, weighted by stake and seeded by the previous block hash.
* **Unstaking:** unstaked UMB returns after 30 blocks.
* **Webhosts:** need 100,000 UMB staked. Only webhosts can add sites to the decoy list.
* **Fees:** the minimum fee is 0.001 UMB and goes to the block proposer.

## Cryptography

| Purpose | Algorithm | Standard |
|---|---|---|
| Transaction and block signatures | ML-DSA-65 (Dilithium) | NIST FIPS 204 |
| Tunnel key exchange | ML-KEM-768 (Kyber) | NIST FIPS 203 |
| Hashing, addresses, state roots | SHA3-256 | FIPS 202 |
| Tunnel and keystore encryption | AES-256-GCM | ~128-bit security against Grover's algorithm |
| Key derivation | HKDF-SHA256, scrypt | |

The implementations come from `@noble/post-quantum` and `@noble/hashes`, which are audited pure-JavaScript libraries.

Some older post-quantum designs are no longer safe to use. SIDH/SIKE was broken in 2022. NewHope was not standardised. Umbra uses only the final NIST standards.

## Project layout

```
main.js / preload.js       Electron main process + locked-down IPC bridge
src/core/crypto.js         PQ crypto provider (ML-DSA, ML-KEM, SHA3, AEAD, scrypt)
src/core/chain.js          Ledger, transactions, PoS proposer selection, validation
src/core/wallet.js         Encrypted founder keystore
src/core/engine.js         Ties chain + wallet + mesh together; the API the UI calls
src/consensus/tendermint.js  BFT consensus: propose / prevote / precommit, rounds, locking
src/core/merkle.js         Merkle trees for the state root and tx root
src/storage/blockstore.js  block database: append-only log, index, snapshots, crash repair
src/light/                 light wallet: header verification, Merkle proofs, light engine
src/vpn/                   system-wide VPN: WireGuard keys, client controller, webhost server
src/api/server.js          read-only public API for the website explorer
src/p2p/node.js            Post-quantum P2P transport, gossip, peer exchange
src/network/net-mesh.js    Chance tunnels between real machines (network mode)
src/network/mesh.js        Simulated mesh for the devnet / preview
src/network/cover-traffic.js  Optional real decoy page loads from this device
renderer/                  UI (HTML/CSS/JS, no framework)
assets/logo.svg, icon.png  Logo and app icon
scripts/selftest.js        single-machine test (16 checks)
scripts/nettest.js         multi-node network test (15 checks)
scripts/keygen.js          offline wallet / validator key generation
scripts/make-genesis.js    genesis ceremony
scripts/verify-genesis.js  check a genesis (add --mainnet for launch checks)
scripts/vpn-helper.js      root helper that switches traffic into WireGuard (installed once)
scripts/node.js            headless server node
scripts/wallet.js          command-line light wallet (no display needed)
deploy/                    systemd units, Dockerfile, Caddyfile, VPN helper installers, testnet/mainnet configs
```

## What this build is and isn't

This is a **working devnet**, not yet a public network.

* **Real:** the ledger, PoS selection, signatures, state roots, the supply invariant, the encrypted keystore, and the ML-KEM handshake and AES-GCM framing on every tunnel. Live cover traffic also does real page loads when you switch it on.
* **Simulated on your machine:** the other validators, webhosts, cover nodes and clients. The 4 bootstrap validator keys are stored unencrypted in `devnet-validators.json`. Never reuse them on a public network.
* **Network mode:** the following are built and tested:
  * peer-to-peer networking with post-quantum handshakes
  * BFT finality, sync and the block database
  * light wallets
  * downtime and double-sign penalties
  * the system-wide VPN on Linux and macOS
  * the public API

  Still left before mainnet: the Windows VPN helper, the audit, and the items marked "you" in MAINNET.md.

**Safety scope.** Nodes only dial peers that joined the overlay network. Nothing scans or connects to arbitrary internet addresses. Live cover traffic only loads sites on the registry, one page every 15 to 45 seconds.

Before anyone holds real value on Umbra, have the protocol independently audited. Also check the legal side in your jurisdiction: a founder allocation of a token you sell or list can raise securities questions.

## Data location

Everything lives in the app's user-data folder, under `umbra-data/`:

* `founder.keystore.json` holds your encrypted founder key.
* `chain.jsonl` holds one block per line. The whole chain is re-verified every time you unlock.
* `devnet-validators.json` holds the local devnet validator keys.

Back up `founder.keystore.json` and your passphrase. Without both, the 100M UMB can't be recovered.
